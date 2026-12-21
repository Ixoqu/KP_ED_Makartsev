"""Логика системы: инвентаризация, дедупликация, метрики токсичности, жизненный цикл, резервные копии."""
import hashlib
import json
import os
import re
import zlib
from collections import defaultdict
from datetime import datetime, timedelta
from fnmatch import fnmatchcase
from itertools import combinations
from pathlib import Path

from models import INSTANCE, Backup, Category, DataObject, Request, Setting, db, fernet, log, nosql

SECTIONS = ["00_ИРД", "01_Исходные", "02_Версии", "03_Копии", "04_Предложения", "05_Переписка", "06_Временные"]
DEPARTMENTS = {"05_переписка": "Канцелярия", "00_ирд": "Служба ГИП", "модель": "BIM-группа",
               "архитектур": "Архитектурный отдел", "конструкц": "Конструкторский отдел",
               "электроснабж": "Отдел инженерных систем", "вентиляц": "Отдел инженерных систем",
               "водоснабж": "Отдел инженерных систем", "смет": "Сметный отдел", "генплан": "Отдел генплана",
               "благоустр": "Отдел генплана", "пожарн": "Отдел безопасности"}
SIGNATURES = {".pdf": b"%PDF", ".docx": b"PK", ".xlsx": b"PK", ".zip": b"PK", ".jpg": b"\xff\xd8", ".png": b"\x89PNG"}
COPY_NAME = re.compile(r"копия|copy|backup|\(\d+\)|\.bak$", re.IGNORECASE)
WEIGHTS = {"R": 0.48, "A": 0.27, "Q": 0.16, "V": 0.09}      # веса групп по методу анализа иерархий (README)
GROUPS = {"R": "Избыточность", "A": "Актуальность", "Q": "Качество", "V": "Объём"}
DARK_DAYS = 365          # «тёмные данные» — нет обращений дольше этого срока
SIMILAR = 0.6            # порог сходства текстов (коэффициент Жаккара) для версий
GIB = 2 ** 30


def setting(key, default=""):
    row = db.session.get(Setting, key)
    return row.value if row else str(default)


def source_dir():
    return Path(setting("source", INSTANCE / "demo_source"))


def read_keep_atime(path):
    """Чтение файла без изменения даты последнего обращения (иначе все данные станут «свежими»)."""
    st = path.stat()
    data = path.read_bytes()
    try:
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    except OSError:
        pass
    return data, st


# ---------------- Подключение источника и инвентаризация ----------------
def file_meta(path):
    data, st = read_keep_atime(path)
    try:
        owner = path.owner()                          # Linux, macOS
    except Exception:
        owner = os.environ.get("USERNAME", "")        # Windows: учётная запись пользователя
    ext = path.suffix.lower()
    text = data.decode("utf-8", "ignore") if ext == ".txt" and len(data) < 131072 else None
    header = re.match(r"Проект (P\d\d_\S+?)\.", text or "")
    return dict(size=len(data), md5=hashlib.md5(data).hexdigest(), sha256=hashlib.sha256(data).hexdigest(),
                packed=len(zlib.compress(data, 6)), fs_owner=owner, text=text,
                header=header.group(1) if header else "",
                signature_ok=data.startswith(SIGNATURES[ext]) if ext in SIGNATURES else True,
                created=datetime.fromtimestamp(min(getattr(st, "st_birthtime", st.st_ctime), st.st_mtime)),
                modified=datetime.fromtimestamp(st.st_mtime), accessed=datetime.fromtimestamp(st.st_atime))


def classify(obj):
    """Категория — по правилам классификации (шаблон пути), подразделение — по ключевым словам, проект — по папке."""
    path = obj.path.lower()
    obj.category = next((c for c in Category.query.order_by(Category.id) if fnmatchcase(path, c.pattern.lower())), None)
    obj.department = next((dep for key, dep in DEPARTMENTS.items() if key in path), "")
    top = obj.path.split("/")[0] if "/" in obj.path else ""
    obj.project = top if re.match(r"P\d\d_", top) else ""


def reclassify(user):
    """Повторное применение правил классификации ко всем файлам (после изменения правил дата-стюардом)."""
    objects = DataObject.query.filter(DataObject.path.isnot(None)).all()
    for obj in objects:
        classify(obj)
    db.session.commit()
    log(user, "Классификация по правилам", f"объектов: {len(objects)}")
    return len(objects)


def scan(user):
    """Сбор метаданных всех файлов источника и сохранение их в БД."""
    root = source_dir()
    if not root.is_dir():
        raise ValueError(f"Источник данных недоступен: папка «{root}» не найдена. Укажите существующую папку.")
    seen, new, errors = set(), 0, 0
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        try:
            meta = file_meta(path)
        except OSError:                               # файл занят другой программой или нет прав
            errors += 1
            continue
        obj = DataObject.query.filter_by(path=rel).first()
        if obj is None:
            obj = DataObject(path=rel, name=path.name, ext=path.suffix.lower())
            db.session.add(obj)
            classify(obj)                             # при повторной инвентаризации ручные правки сохраняются
            new += 1
        for key, value in meta.items():
            setattr(obj, key, value)
        obj.status = "active"
        seen.add(rel)
    for obj in DataObject.query.filter(DataObject.status == "active", DataObject.path.isnot(None)):
        if obj.path not in seen:
            obj.status = "missing"                    # файл исчез из источника
    db.session.commit()
    log(user, "Инвентаризация", f"{root}: файлов {len(seen)}, новых {new}, не прочитано {errors}")
    snapshot(note="инвентаризация")
    return f"Инвентаризация завершена: файлов {len(seen)}, новых {new}" + (f", не удалось прочитать {errors}." if errors else ".")


def upload(files, project, section, user):
    """Регистрация набора данных владельцем: файлы сохраняются в источник и инвентаризируются."""
    if not re.fullmatch(r"P\d\d_[\w\-]+", project or ""):
        raise ValueError("Название набора должно соответствовать стандарту PNN_Название, например P07_Поликлиника.")
    if section not in SECTIONS:
        raise ValueError("Выберите раздел проекта из списка.")
    folder = source_dir() / project / section
    folder.mkdir(parents=True, exist_ok=True)
    saved = []
    for f in files:
        name = re.sub(r'[\\/:*?"<>|]', "_", f.filename or "").strip()
        if name and not (folder / name).exists():
            f.save(folder / name)
            saved.append(f"{project}/{section}/{name}")
    if not saved:
        raise ValueError("Файлы не загружены: они не выбраны или файлы с такими именами уже есть в наборе.")
    scan(user)
    DataObject.query.filter(DataObject.path.in_(saved)).update({"owner_id": user.id})
    db.session.commit()
    log(user, "Загрузка набора данных", f"{project}/{section}: файлов {len(saved)}")
    return len(saved)


# ---------------- Анализ: избыточность, качество, метрики ----------------
def is_copy(o):
    return bool((o.category and o.category.is_copy) or COPY_NAME.search(o.name))


SHINGLES = {}                                         # кэш: хеш содержимого -> множество шинглов


def shingles(o):
    """Множество трёхсловных шинглов текста (последовательностей из трёх слов подряд)."""
    if o.sha256 not in SHINGLES:
        words = re.findall(r"[^\W_]+", o.text.lower())
        SHINGLES[o.sha256] = {tuple(words[i:i + 3]) for i in range(len(words) - 2)}
    return SHINGLES[o.sha256]


def problems(o):
    """Проверка качества: незаполненные поля, правила предметной области, противоречивые и аномальные значения."""
    missing = [name for name, value in (("проект", o.project), ("категория", o.category_id),
                                        ("подразделение", o.department), ("владелец", o.owner_id)) if not value]
    parts, invalid, conflict = (o.path or "").split("/"), [], []
    if o.path:
        if len(parts) < 2 or not re.match(r"P\d\d_", parts[0]):
            invalid.append("файл вне папки проекта PNN_…")
        elif len(parts) < 3 or parts[1] not in SECTIONS:
            invalid.append("нестандартный раздел проекта")
        if (o.ext in (".tmp", ".bak") or o.name.startswith("~$")) and "06_Временные" not in parts:
            invalid.append("временный файл вне 06_Временные")
        if o.size == 0:
            conflict.append("пустой файл")
    if o.header and o.project and o.header != o.project:
        conflict.append(f"в заголовке указан проект {o.header}")
    if not o.signature_ok:
        conflict.append("содержимое не соответствует расширению")
    if any(d and d > datetime.now() + timedelta(days=1) for d in (o.modified, o.accessed)):
        conflict.append("дата в будущем")
    return missing, invalid, conflict


def analyze(objects, now=None):
    """Точные копии, версии, тёмные данные, качество, метрики четырёх групп и интегральный индекс."""
    now = now or datetime.now()
    active = [o for o in objects if o.status == "active"]
    # 1. Полные дубликаты: одинаковый SHA-256; эталон — не копия и самый ранний по дате изменения
    by_hash = defaultdict(list)
    for o in active:
        if o.sha256 and o.size:
            by_hash[o.sha256].append(o)
    dups = [sorted(g, key=lambda o: (is_copy(o), o.modified or now, o.path or ""))
            for g in by_hash.values() if len(g) > 1]
    redundant = {o.id for g in dups for o in g[1:]}
    # 2. Версии одного документа: коэффициент Жаккара по трёхсловным шинглам внутри одного проекта
    docs = defaultdict(dict)                          # проект -> {хеш содержимого: документ}
    for o in sorted(active, key=lambda o: (is_copy(o), o.path or "")):
        if o.text and o.project:
            docs[o.project].setdefault(o.sha256, o)
    versions, old = [], set()
    for project in docs.values():
        for a, b in combinations(project.values(), 2):
            sa, sb = shingles(a), shingles(b)
            jaccard = len(sa & sb) / len(sa | sb) if sa | sb else 0
            if jaccard >= SIMILAR:
                older, newer = sorted((a, b), key=lambda o: o.modified or now)
                versions.append((older, newer, jaccard))
                old |= {o.id for o in active if o.sha256 == older.sha256 and o.project == older.project}
    # 3. Признаки каждого объекта
    flags = {}
    for o in active:
        missing, invalid, conflict = problems(o)
        age = max(0, (now - o.modified).days) if o.modified else 0
        flags[o.id] = dict(redundant=o.id in redundant, backup=is_copy(o), old=o.id in old, age=age,
                           dark=(now - (o.accessed or o.modified or now)).days > DARK_DAYS,
                           expired=bool(o.category and age > o.category.retention_days),
                           missing=missing, invalid=invalid, conflict=conflict)
    # 4. Метрики по группам
    total = sum(o.size for o in active)

    def volume_share(test):
        return sum(o.size for o in active if test(flags[o.id])) / total if total else 0

    def count_share(key):
        return sum(1 for o in active if flags[o.id][key]) / len(active) if active else 0

    files = [o for o in active if o.packed]
    year_ago = sum(o.size for o in active if o.created and o.created <= now - timedelta(days=365))
    ages = [f["age"] for f in flags.values()]
    m = {"total": total, "count": len(active), "growth": (total - year_ago) / year_ago if year_ago else 0,
         "dup": volume_share(lambda f: f["redundant"]), "dup_count": len(redundant),
         "copies": volume_share(lambda f: f["backup"] or f["old"]),
         "k_comp": sum(o.size for o in files) / sum(o.packed for o in files) if files else 1,
         "dark": volume_share(lambda f: f["dark"]), "expired": volume_share(lambda f: f["expired"]),
         "age_mean": sum(ages) / len(ages) if ages else 0, "age_max": max(ages, default=0),
         "missing": count_share("missing"), "invalid": count_share("invalid"), "conflict": count_share("conflict")}
    # 5. Токсичность групп (0 — нет проблем, 1 — максимум) и интегральный индекс
    tox = {"R": (m["dup"] + m["copies"] + (1 - 1 / m["k_comp"])) / 3,
           "A": (m["dark"] + m["expired"] + min(1, m["age_mean"] / 1825)) / 3,
           "Q": (m["missing"] + m["invalid"] + m["conflict"]) / 3,
           "V": min(1, max(0, m["growth"]) / 0.5)}
    index = round(100 * (1 - sum(WEIGHTS[g] * tox[g] for g in tox)), 1)
    biggest = max((o.size for o in active), default=0) or 1
    for o in active:                                  # токсичность отдельного объекта — для сортировки
        f = flags[o.id]
        r = 1 if f["redundant"] else 0.5 if f["backup"] or f["old"] else 0
        a = 1 if f["expired"] else 0.5 if f["dark"] else 0
        q = min(1, (len(f["missing"]) + len(f["invalid"]) + len(f["conflict"])) / 3)
        f["toxicity"] = round(100 * (0.48 * r + 0.27 * a + 0.16 * q + 0.09 * o.size / biggest), 1)
    grade = "A" if index >= 85 else "B" if index >= 70 else "C" if index >= 55 else "D" if index >= 40 else "E"
    return dict(active=active, flags=flags, dups=dups, versions=versions, metrics=m, tox=tox, index=index, grade=grade)


def costs(size):
    """Стоимость хранения (₽/год) и энергопотребление (кВт·ч/год) по удельным показателям из настроек."""
    price, power, pue = (float(setting(k, d)) for k, d in (("price", 2.376), ("power", 0.5), ("pue", 1.56)))
    return {"rub": size / GIB * price * 12, "kwh": size / GIB / 1024 * power * 8760 / 1000 * pue}


def cost_parts(result):
    """Какая часть объёма, стоимости и энергии приходится на избыточные и неактуальные данные."""
    names = ["Избыточные: копии и устаревшие версии", "Неактуальные: тёмные и с истёкшим сроком", "Остальные данные"]
    sizes = [0, 0, 0]
    for o in result["active"]:
        f = result["flags"][o.id]
        sizes[0 if f["redundant"] or f["backup"] or f["old"] else 1 if f["dark"] or f["expired"] else 2] += o.size
    return [dict(name=name, size=size, **costs(size)) for name, size in zip(names, sizes)]


def recommendations(result, now=None):
    """Меры с прогнозом эффекта; каждая оценивается при условии, что предыдущие уже выполнены."""
    flags, active, removed, rows = result["flags"], result["active"], set(), []
    steps = [("Удалить избыточные точные копии", "redundant"), ("Применить правила хранения к данным с истёкшим сроком",
             "expired"), ("Перевести в архив устаревшие версии", "old"), ("Перевести в архив тёмные данные", "dark")]
    for title, key in steps:
        ids = {o.id for o in active if o.id not in removed and flags[o.id][key]}
        if ids:
            removed |= ids
            after = analyze([o for o in active if o.id not in removed], now)
            freed = sum(o.size for o in active if o.id in ids)
            rows.append(dict(title=title, count=len(ids), freed=freed, index=after["index"], **costs(freed)))
    rest = analyze([o for o in active if o.id not in removed], now)
    bad = [o for o in rest["active"] if any(rest["flags"][o.id][k] for k in ("missing", "invalid", "conflict"))]
    if bad:
        rows.append(dict(title="Заполнить метаданные и устранить нарушения качества", count=len(bad), freed=0,
                         index=round(rest["index"] + 100 * WEIGHTS["Q"] * rest["tox"]["Q"], 1), rub=0, kwh=0))
    return rows


def snapshot(objects=None, now=None, note=""):
    """Сохранение текущих значений метрик в историю (документное хранилище) — для графика динамики."""
    result = analyze(objects if objects is not None else DataObject.query.all(), now)
    nosql.table("metrics").insert({"date": (now or datetime.now()).strftime("%Y-%m-%d"), "note": note,
                                   "index": result["index"], "volume": result["metrics"]["total"],
                                   **{g: round(100 * t, 1) for g, t in result["tox"].items()}})
    return result

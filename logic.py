"""Логика системы: инвентаризация, дедупликация, метрики токсичности, жизненный цикл, резервные копии."""
import base64
import hashlib
import html
import io
import json
import os
import re
import time
import zipfile
import zlib
from collections import Counter, defaultdict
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
               "благоустр": "Отдел генплана", "пожарн": "Отдел безопасности", "план_этажа": "Архитектурный отдел",
               "записка": "Служба ГИП"}
SIGNATURES = {".pdf": b"%PDF", ".dwg": b"AC10", ".docx": b"PK", ".xlsx": b"PK", ".zip": b"PK", ".jpg": b"\xff\xd8", ".png": b"\x89PNG"}
COPY_NAME = re.compile(r"копия|copy|backup|\(\d+\)|\.bak$", re.IGNORECASE)
# Номер редакции в названии: «План_ред02», «План v2», «План (изм. 3)»
VERSION = re.compile(r"(?:^|[\s_.(-]+)(?:редакция|ред|версия|вер|изм|rev|ver|v)[\s_.-]*(\d+)\)?", re.IGNORECASE)
WEIGHTS = {"R": 0.48, "A": 0.27, "Q": 0.16, "V": 0.09}      # веса групп по методу анализа иерархий (README)
GROUPS = {"R": "Избыточность", "A": "Актуальность", "Q": "Качество", "V": "Объём"}
SIMILAR = 0.6            # порог сходства текстов (коэффициент Жаккара) для версий
GIB = 2 ** 30


def setting(key, default=""):
    row = db.session.get(Setting, key)
    return row.value if row else str(default)


def source_dir():
    return Path(setting("source", INSTANCE / "demo_source"))


def dark_days():
    """Через сколько дней без обращений данные считаются «тёмными» (задаётся на странице «Жизненный цикл»)."""
    return int(setting("dark_days", 365))


def read_keep_atime(path):
    """Чтение файла без изменения даты последнего обращения (иначе все данные станут «свежими»)."""
    st = path.stat()
    data = path.read_bytes()
    try:
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    except OSError:
        pass
    return data, st


def pack(data):
    """Сжатие и шифрование для архива и резервных копий. Fernet выдаёт текст Base64, который длиннее данных
    на треть, поэтому на диск записывается двоичный вид."""
    return base64.urlsafe_b64decode(fernet.encrypt(zlib.compress(data)))


def unpack(blob):
    return zlib.decompress(fernet.decrypt(base64.urlsafe_b64encode(blob)))


# ---------------- Подключение источника и инвентаризация ----------------
def read_text(data, ext):
    """Текст документа для поиска версий (первые 100 тысяч знаков): .txt и .docx; для остальных форматов — None."""
    try:
        if ext == ".docx":                            # .docx — это zip-архив, текст лежит в word/document.xml
            xml = zipfile.ZipFile(io.BytesIO(data)).read("word/document.xml").decode("utf-8")
            xml = re.sub(r"</w:p>|<w:tab/>|<w:br/>", " ", xml)
            return html.unescape(re.sub(r"<[^>]+>", "", xml))[:100_000]
        if ext == ".txt":
            try:
                return data.decode("utf-8")[:100_000]
            except UnicodeDecodeError:                # старые файлы Windows
                return data.decode("cp1251", "ignore")[:100_000]
    except Exception:                                 # документ повреждён или закрыт паролем
        pass
    return None


def file_owner(path):
    """Владелец файла в операционной системе; пустая строка, если узнать не удалось."""
    try:
        if os.name != "nt":
            return path.owner()                       # Linux, macOS
        from ctypes import WinDLL, byref, c_ulong, c_void_p, create_unicode_buffer
        advapi, sid, descriptor = WinDLL("advapi32"), c_void_p(), c_void_p()    # Windows: владелец из прав доступа NTFS
        if advapi.GetNamedSecurityInfoW(str(path), 1, 1, byref(sid), None, None, None, byref(descriptor)):
            return ""
        name, domain = create_unicode_buffer(256), create_unicode_buffer(256)
        found = advapi.LookupAccountSidW(None, sid, name, byref(c_ulong(256)), domain, byref(c_ulong(256)), byref(c_ulong()))
        WinDLL("kernel32").LocalFree(descriptor)
        return name.value if found else ""
    except Exception:
        return ""


def file_meta(path):
    data, st = read_keep_atime(path)
    ext = path.suffix.lower()
    text = read_text(data, ext)
    header = re.match(r"Проект (P\d\d_\S+?)\.", text or "")
    return dict(size=len(data), md5=hashlib.md5(data).hexdigest(), sha256=hashlib.sha256(data).hexdigest(),
                packed=len(zlib.compress(data, 6)), fs_owner=file_owner(path), text=text,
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
    compare_texts()                                   # проекты могли измениться, а версии ищутся внутри проекта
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
        seen.add(rel)
        try:
            meta = file_meta(path)
        except OSError:                               # файл занят другой программой или нет прав: запись не меняется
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
    for obj in DataObject.query.filter(DataObject.status == "active", DataObject.path.isnot(None)):
        if obj.path not in seen:
            obj.status = "missing"                    # файл исчез из источника
    db.session.commit()
    compare_texts()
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


def shingles(text):
    """Множество трёхсловных шинглов текста (последовательностей из трёх слов подряд)."""
    words = re.findall(r"[^\W_]+", text.lower())
    return {tuple(words[i:i + 3]) for i in range(len(words) - 2)}


def compare_texts():
    """Сходство текстов внутри каждого проекта: коэффициент Жаккара, то есть доля общих шинглов у двух документов.
    Считается один раз при инвентаризации, пары не ниже порога SIMILAR сохраняются в TinyDB."""
    projects, rows = defaultdict(dict), []            # проект -> {хеш содержимого: шинглы}
    for o in DataObject.query.filter_by(status="active"):
        if o.project and o.text and o.sha256 not in projects[o.project]:
            projects[o.project][o.sha256] = shingles(o.text)
    for texts in projects.values():
        holders, common = defaultdict(list), Counter()    # шингл -> где встречается; пара документов -> общих шинглов
        for sha, words in texts.items():
            for shingle in words:
                for other in holders[shingle]:
                    common[other, sha] += 1
                holders[shingle].append(sha)
        for (a, b), count in common.items():
            likeness = count / (len(texts[a]) + len(texts[b]) - count)
            if likeness >= SIMILAR:
                rows.append({"a": a, "b": b, "likeness": likeness})
    nosql.table("similar").truncate()
    nosql.table("similar").insert_multiple(rows)


def version_key(o):
    """Название без номера редакции и сам номер: «План_этажа_v2.dwg» → («план_этажа.dwg», 2)."""
    stem = o.name[:len(o.name) - len(o.ext)]
    mark = VERSION.search(stem)
    return VERSION.sub("", stem).strip(" _.-").lower() + o.ext, int(mark.group(1)) if mark else 0


def find_versions(active, now):
    """Версии одного документа внутри проекта: тройки (устаревшая, новая, сходство текста).
    Если текст есть у обоих файлов, решает его сходство (см. compare_texts). Если текста нет (.dwg, .pdf и другие),
    сравниваются названия без номера редакции, сходство тогда None."""
    docs = defaultdict(dict)                          # проект -> {хеш содержимого: документ}, точные копии не повторяются
    for o in sorted(active, key=lambda o: (is_copy(o), o.path or "")):
        if o.sha256 and o.size and o.project:
            docs[o.project].setdefault(o.sha256, o)
    similar, versions = nosql.table("similar").all(), []
    for project in docs.values():
        names, number = defaultdict(list), {}         # название без номера редакции -> документы; документ -> номер
        for o in project.values():
            name, number[o.id] = version_key(o)
            names[name].append(o)
        pairs = [(project[row["a"]], project[row["b"]], row["likeness"]) for row in similar
                 if row["a"] in project and row["b"] in project]
        pairs += [(a, b, None) for group in names.values() for a, b in combinations(group, 2)
                  if not (a.text and b.text) and (number[a.id] or number[b.id])]
        for a, b, likeness in pairs:                  # новее редакция с большим номером, без номеров — изменённая позже
            by_number = number[a.id] and number[b.id] and number[a.id] != number[b.id]
            older, newer = sorted((a, b), key=lambda o: number[o.id] if by_number else o.modified or now)
            versions.append((older, newer, likeness))
    return versions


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


def analyze(objects, now=None, storage=None):
    """Точные копии, версии, тёмные данные, качество, метрики четырёх групп и интегральный индекс.
    Если objects — данные одного владельца, в storage передаются все объекты: дубликат может лежать в чужом проекте."""
    now = now or datetime.now()
    active = [o for o in objects if o.status == "active"]
    storage = [o for o in storage if o.status == "active"] if storage else active
    # 1. Полные дубликаты: одинаковый SHA-256; эталон — не копия и самый ранний по дате изменения
    by_hash, own = defaultdict(list), {o.sha256 for o in active}
    for o in storage:
        if o.sha256 in own and o.size:
            by_hash[o.sha256].append(o)
    dups = [sorted(g, key=lambda o: (is_copy(o), o.modified or now, o.path or ""))
            for sha, g in by_hash.items() if sha and len(g) > 1]
    redundant = {o.id for g in dups for o in g[1:]}
    # 2. Устаревшие версии (вместе со своими точными копиями)
    versions = find_versions(active, now)
    outdated = {(older.project, older.sha256) for older, _, _ in versions}
    old = {o.id for o in active if (o.project, o.sha256) in outdated}
    # 3. Признаки каждого объекта
    flags, dark_limit = {}, dark_days()
    for o in active:
        missing, invalid, conflict = problems(o)
        age = max(0, (now - o.modified).days) if o.modified else 0
        flags[o.id] = dict(redundant=o.id in redundant, backup=is_copy(o), old=o.id in old, age=age,
                           dark=(now - (o.accessed or o.modified or now)).days > dark_limit,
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
         "dup": volume_share(lambda f: f["redundant"]), "dup_count": sum(1 for f in flags.values() if f["redundant"]),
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
    biggest = max((o.size for o in storage), default=0) or 1
    for o in active:                                  # токсичность отдельного объекта — для сортировки
        f = flags[o.id]
        r = 1 if f["redundant"] else 0.5 if f["backup"] or f["old"] else 0
        a = 1 if f["expired"] else 0.5 if f["dark"] else 0
        q = min(1, (len(f["missing"]) + len(f["invalid"]) + len(f["conflict"])) / 3)
        f["toxicity"] = round(100 * (0.48 * r + 0.27 * a + 0.16 * q + 0.09 * o.size / biggest), 1)
    grade = "A" if index >= 85 else "B" if index >= 70 else "C" if index >= 55 else "D" if index >= 40 else "E"
    return dict(active=active, flags=flags, dups=dups, versions=versions, metrics=m, tox=tox, index=index, grade=grade)


RATES = {"price": 2.376, "price_cold": 1.2672, "power": 0.5, "pue": 1.56}   # значения по умолчанию, источники — README


def costs(size, price="price"):
    """Стоимость хранения (₽/год) и энергопотребление (кВт·ч/год) по удельным показателям из настроек.
    price="price_cold" — цена для архива и резервных копий."""
    price, power, pue = (float(setting(key, RATES[key])) for key in (price, "power", "pue"))
    return {"rub": size / GIB * price * 12, "kwh": size / GIB / 1024 * power * 8760 / 1000 * pue}


def packed_size(objects):
    """Сколько места займут объекты в архиве: объём после сжатия."""
    return sum(o.packed or o.size for o in objects)


def cost_parts(result, archived=(), backups=0):
    """Какая часть объёма, стоимости и энергии приходится на избыточные и неактуальные данные, архив и копии."""
    names = ["Избыточные: копии и устаревшие версии", "Неактуальные: тёмные и с истёкшим сроком", "Остальные данные"]
    sizes = [0, 0, 0]
    for o in result["active"]:
        f = result["flags"][o.id]
        sizes[0 if f["redundant"] or f["backup"] or f["old"] else 1 if f["dark"] or f["expired"] else 2] += o.size
    parts = [dict(name=name, size=size, **costs(size)) for name, size in zip(names, sizes)]
    return parts + [dict(name=name, size=size, **costs(size, "price_cold")) for name, size in
                    (("Архив (после сжатия)", packed_size(archived)), ("Резервные копии", backups)) if size]


def to_archive(o, reason):
    """Куда уходит объект: дубликаты — на удаление, просроченные — по правилу категории, остальные — в архив."""
    return reason in ("old", "dark") or (reason == "expired" and o.category.action == "archive")


def recommendations(result, now=None):
    """Меры с прогнозом эффекта; каждая оценивается при условии, что предыдущие уже выполнены.
    Экономия от архивирования считается за вычетом места и стоимости архива."""
    flags, active, removed, rows = result["flags"], result["active"], set(), []
    steps = [("Удалить избыточные точные копии", "redundant"), ("Применить правила хранения к данным с истёкшим сроком",
             "expired"), ("Перевести в архив устаревшие версии", "old"), ("Перевести в архив тёмные данные", "dark")]
    for title, key in steps:
        group = [o for o in active if o.id not in removed and flags[o.id][key]]
        if group:
            removed |= {o.id for o in group}
            after = analyze([o for o in active if o.id not in removed], now)
            freed = sum(o.size for o in group)
            packed = packed_size(o for o in group if to_archive(o, key))
            saved, spent = costs(freed), costs(packed, "price_cold")
            rows.append(dict(title=title, count=len(group), freed=freed, packed=packed, index=after["index"],
                             **{k: max(0, saved[k] - spent[k]) for k in saved}))
    rest = analyze([o for o in active if o.id not in removed], now)
    bad = [o for o in rest["active"] if any(rest["flags"][o.id][k] for k in ("missing", "invalid", "conflict"))]
    if bad:
        rows.append(dict(title="Заполнить метаданные и устранить нарушения качества", count=len(bad), freed=0, packed=0,
                         index=round(rest["index"] + 100 * WEIGHTS["Q"] * rest["tox"]["Q"], 1), rub=0, kwh=0))
    return rows


def snapshot(objects=None, now=None, note=""):
    """Сохранение текущих значений метрик в историю (документное хранилище) — для графика динамики."""
    result = analyze(objects if objects is not None else DataObject.query.all(), now)
    nosql.table("metrics").insert({"date": (now or datetime.now()).strftime("%Y-%m-%d"), "note": note,
                                   "index": result["index"], "volume": result["metrics"]["total"],
                                   **{g: round(100 * t, 1) for g, t in result["tox"].items()}})
    return result


# ---------------- Сравнение способов дедупликации ----------------
BLOCK = 4096                                          # длина блока: 4 КБ
SAMPLE = 100 * 2 ** 20                                # на большом хранилище сравнение идёт по первым 100 МБ
GEAR = [int.from_bytes(hashlib.sha256(bytes([i])).digest()[:4], "big") for i in range(256)]   # случайное число для каждого байта


def fixed_blocks(data):
    """Блоки одинаковой длины."""
    return [data[i:i + BLOCK] for i in range(0, len(data), BLOCK)]


def content_blocks(data):
    """Блоки переменной длины (content-defined chunking, хеш Gear). Границу задаёт само содержимое: она ставится там,
    где старшие 12 бит скользящего хеша равны нулю, то есть в среднем раз в 4096 байт. Поэтому вставка в начале
    файла меняет один-два блока, а не сдвигает все следующие. Длина блока ограничена: от 1 до 16 КБ."""
    blocks, start = [], 0
    while start < len(data):
        h, end = 0, min(start + 4 * BLOCK, len(data))
        for i in range(start + BLOCK // 4, end):
            h = (h * 2 + GEAR[data[i]]) & 0xFFFFFFFF
            if h < 2 ** 20:
                end = i + 1
                break
        blocks.append(data[start:end])
        start = end
    return blocks


def compare_methods(user):
    """Сколько места занимало бы хранилище при дедупликации по целым файлам и по блокам. Результат — в TinyDB."""
    files, total = [], 0
    for o in DataObject.query.filter(DataObject.status == "active", DataObject.path.isnot(None)):
        path = source_dir() / o.path
        if path.exists() and total + o.size <= SAMPLE:
            files.append(read_keep_atime(path)[0])
            total += len(files[-1])
    if not total:
        raise ValueError("Нет файлов для сравнения. Сначала проведите инвентаризацию.")
    rows = []
    for name, split in (("Целые файлы", lambda data: [data]), ("Блоки по 4 КБ", fixed_blocks),
                        ("Блоки переменной длины", content_blocks)):
        start, unique = time.perf_counter(), {}       # unique: хеш блока -> его длина
        for data in files:
            for block in split(data):
                unique[hashlib.sha256(block).digest()] = len(block)
        volume = sum(unique.values())
        rows.append(dict(name=name, blocks=len(unique), volume=volume, saving=1 - volume / total,
                         ms=round(1000 * (time.perf_counter() - start), 1)))
    nosql.table("methods").insert({"date": datetime.now().strftime("%d.%m.%Y %H:%M"), "files": len(files),
                                   "total": total, "rows": rows})
    log(user, "Сравнение способов дедупликации", ", ".join(f"{r['name'].lower()} {100 * r['saving']:.1f} %" for r in rows))
    return rows


# ---------------- Жизненный цикл: архив, безопасное удаление, заявки ----------------
def read_unchanged(obj):
    """Содержимое файла, если он не менялся после инвентаризации. Иначе операция отменяется:
    решение об удалении или архивировании принималось для другого содержимого."""
    path = source_dir() / obj.path
    if not path.exists():
        raise ValueError(f"Файла «{obj.name}» уже нет в источнике. Проведите инвентаризацию.")
    data, _ = read_keep_atime(path)
    if hashlib.sha256(data).hexdigest() != obj.sha256:
        raise ValueError(f"Файл «{obj.name}» изменился после инвентаризации, операция отменена. "
                         "Проведите инвентаризацию и проверьте файл снова.")
    return data


def twin_on_disk(obj, data):
    """Есть ли на диске другой файл с точно таким же содержимым (сами файлы сравниваются побайтно)."""
    twins = DataObject.query.filter(DataObject.sha256 == obj.sha256, DataObject.id != obj.id,
                                    DataObject.status == "active", DataObject.path.isnot(None))
    paths = [source_dir() / o.path for o in twins]
    return any(path.exists() and read_keep_atime(path)[0] == data for path in paths)


def archive(obj, user):
    """Перевод в архив: файл сжимается, шифруется, сохраняется в архив и удаляется из источника."""
    path, data = source_dir() / obj.path, read_unchanged(obj)
    (INSTANCE / "archive").mkdir(exist_ok=True)
    blob = INSTANCE / "archive" / f"{obj.id}.bin"
    blob.write_bytes(pack(data))
    if unpack(blob.read_bytes()) != data:             # исходный файл удаляется, только если архив читается
        raise ValueError(f"Не удалось записать архив «{obj.name}». Файл оставлен в источнике.")
    path.unlink()
    obj.status = "archived"
    log(user, "Перевод в архив", obj.path, obj.id, {"статус": ["active", "archived"]})


def unarchive(obj, user):
    """Возврат из архива: файл расшифровывается, сверяется по SHA-256 и записывается на прежнее место."""
    if obj.path:
        blob, path = INSTANCE / "archive" / f"{obj.id}.bin", source_dir() / obj.path
        if path.exists():
            raise ValueError(f"В источнике уже есть файл «{obj.path}». Возврат отменён, чтобы его не перезаписать.")
        try:
            data = unpack(blob.read_bytes())
        except Exception:
            data = b""
        if hashlib.sha256(data).hexdigest() != obj.sha256:
            raise ValueError(f"Архивный файл «{obj.name}» повреждён или отсутствует. Восстановите его из резервной копии.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        obj.accessed = datetime.now()                 # дата изменения прежняя, дата обращения — сейчас
        os.utime(path, (obj.accessed.timestamp(), obj.modified.timestamp()))
        blob.unlink()
    obj.status = "active"
    log(user, "Возврат из архива", obj.path or obj.name, obj.id, {"статус": ["archived", "active"]})


def secure_delete(obj, user, duplicate=False):
    """Безопасное удаление: проверка содержимого, перезапись файла случайными байтами, затем удаление."""
    if obj.status == "archived":
        path = INSTANCE / "archive" / f"{obj.id}.bin"
    else:
        path, data = source_dir() / obj.path, read_unchanged(obj)
        if duplicate and not twin_on_disk(obj, data):
            raise ValueError(f"Других копий «{obj.name}» на диске не осталось. Удаление отменено, чтобы не потерять данные.")
    if path.exists():
        path.write_bytes(os.urandom(path.stat().st_size))
        path.unlink()
    log(user, "Безопасное удаление", obj.path, obj.id, {"статус": [obj.status, "deleted"]})
    obj.status = "deleted"


def execute(req, user):
    """Исполнение подтверждённой заявки администратором."""
    obj = req.obj
    if req.status != "approved":
        raise ValueError(f"Заявка №{req.id} ещё не подтверждена дата-стюардом.")
    if obj.status not in ("active", "archived") or (req.action == "archive" and obj.status != "active"):
        raise ValueError(f"Объект «{obj.name}» уже удалён, в архиве или отсутствует в источнике. Отклоните заявку №{req.id}.")
    if obj.path is None:                              # запись без файла: меняется только статус
        log(user, "Исполнение заявки", obj.name, obj.id, {"статус": [obj.status, req.action]})
        obj.status = "archived" if req.action == "archive" else "deleted"
    elif req.action == "archive":
        archive(obj, user)
    else:
        secure_delete(obj, user, duplicate=req.reason.startswith("Точная копия"))
    req.status, req.done_by_id = "done", user.id


def rules_due():
    """Прошли ли сутки с последнего применения правил хранения."""
    last = setting("rules_applied")
    return not last or datetime.now() - datetime.fromisoformat(last) > timedelta(days=1)


def apply_rules(user):
    """Правила хранения: истёк срок → перевод в архив автоматически или заявка на удаление (нужно подтверждение)."""
    db.session.merge(Setting(key="rules_applied", value=datetime.now().isoformat()))
    now, archived, requested, errors = datetime.now(), 0, 0, 0
    for o in DataObject.query.filter_by(status="active").all():
        if not (o.path and o.category and o.modified and (now - o.modified).days > o.category.retention_days):
            continue
        if o.category.action == "archive":
            try:
                archive(o, user)
                db.session.commit()                   # статус сохраняется сразу после переноса каждого файла
                archived += 1
            except (OSError, ValueError):             # файл недоступен или изменился — объект пропускается
                errors += 1
        elif not Request.query.filter(Request.object_id == o.id, Request.status.in_(["pending", "approved"])).first():
            db.session.add(Request(object_id=o.id, action="delete", created_by_id=getattr(user, "id", None),
                                   reason=f"Истёк срок хранения ({o.category.retention_days} дн.)"))
            requested += 1
    db.session.commit()
    log(user, "Применение правил хранения", f"в архив: {archived}, заявок на удаление: {requested}, ошибок: {errors}")
    snapshot(note="правила хранения")
    return archived, requested, errors


# ---------------- Резервное копирование и восстановление ----------------
def manifest(backup):
    return json.loads((INSTANCE / "backups" / str(backup.id) / "manifest.json").read_text("utf-8"))


def create_backup(kind, user):
    """Полная копия — все файлы; инкрементальная — только новые и изменённые. Одинаковое содержимое хранится один раз."""
    previous = Backup.query.order_by(Backup.id).all()
    if kind == "incremental" and not previous:
        raise ValueError("Инкрементальная копия строится на основе полной: сначала создайте полную копию.")
    stored_in = {e["sha256"]: e["in"] for b in previous for e in manifest(b)} if kind == "incremental" else {}
    backup = Backup(kind=kind)
    db.session.add(backup)
    db.session.flush()
    folder = INSTANCE / "backups" / str(backup.id)
    folder.mkdir(parents=True, exist_ok=True)
    entries = []
    for o in DataObject.query.filter(DataObject.status == "active", DataObject.path.isnot(None)):
        path = source_dir() / o.path
        if not path.exists():
            continue
        data, _ = read_keep_atime(path)
        sha = hashlib.sha256(data).hexdigest()
        if sha not in stored_in:                     # содержимого ещё нет в копиях — пишем сжатым и зашифрованным
            blob = pack(data)
            (folder / sha).write_bytes(blob)
            backup.stored += len(blob)
            stored_in[sha] = backup.id
        entries.append({"path": o.path, "sha256": sha, "size": len(data), "in": stored_in[sha]})
    (folder / "manifest.json").write_text(json.dumps(entries, ensure_ascii=False), "utf-8")
    backup.files, backup.size = len(entries), sum(e["size"] for e in entries)
    db.session.commit()
    log(user, "Резервное копирование", f"копия №{backup.id} ({'полная' if kind == 'full' else 'инкрементальная'}): файлов {backup.files}, записано {backup.stored} Б")
    return backup


def read_block(entry):
    data = unpack((INSTANCE / "backups" / str(entry["in"]) / entry["sha256"]).read_bytes())
    if hashlib.sha256(data).hexdigest() != entry["sha256"]:
        raise ValueError("контрольная сумма не совпала")
    return data


def verify_backup(backup, user):
    """Проверка целостности: каждый блок расшифровывается, его SHA-256 сравнивается с манифестом."""
    bad = []
    for entry in manifest(backup):
        try:
            read_block(entry)
        except Exception:
            bad.append(entry["path"])
    backup.verified = not bad
    db.session.commit()
    log(user, "Проверка резервной копии", f"копия №{backup.id}: " + (f"повреждено файлов {len(bad)}" if bad else "ошибок нет"))
    return bad


def restore_backup(backup, user):
    """Восстановление файлов, которых нет в источнике (существующие файлы не перезаписываются)."""
    restored, bad = 0, 0
    for entry in manifest(backup):
        target = source_dir() / entry["path"]
        if target.exists() or ".." in entry["path"].split("/"):
            continue
        try:
            data = read_block(entry)
        except Exception:                             # повреждённый блок не восстанавливается
            bad += 1
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        restored += 1
    log(user, "Восстановление из копии", f"копия №{backup.id}: восстановлено файлов {restored}, повреждено {bad}")
    scan(user)
    return restored, bad

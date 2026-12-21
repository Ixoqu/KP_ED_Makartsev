"""Демо-данные: синтетическое файловое хранилище условной проектной организации, пользователи и правила.

Запуск `python demo.py` пересоздаёт демо-данные (база, журнал, архив и резервные копии очищаются).
Все материалы искусственные. Генератор случайных чисел запускается с постоянным значением, поэтому содержимое
файлов при каждом запуске одинаковое.
"""
import io
import os
import random
import shutil
import zipfile
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

import logic
from models import INSTANCE, Category, DataObject, Setting, User, db, log, nosql

PROJECTS = ["P01_Школа", "P02_Мост", "P03_Склад", "P04_Офис", "P05_Парк", "P06_Депо"]
DISC = ["архитектура", "конструкции", "электроснабжение", "вентиляция", "водоснабжение", "смета", "генплан",
        "пожарная_безопасность"]
TOPICS = ["фасад витраж кровля перегородка проём остекление отделка",
          "арматура бетон колонна балка перекрытие фундамент нагрузка",
          "кабель щит автомат заземление трансформатор розетка мощность",
          "воздуховод фильтр заслонка решётка вентилятор расход давление",
          "трубопровод насос клапан коллектор фильтрация резервуар расход",
          "стоимость ресурс трудозатраты расценка объём коэффициент индекс",
          "рельеф отметка трасса граница уклон проезд благоустройство",
          "эвакуация сигнализация огнестойкость датчик выход преграда оповещение"]
# Сроки проектов: начало (дней назад) и окончание активной работы (дней назад)
SCHEDULE = {"P01_Школа": (2350, 1830), "P02_Мост": (1980, 1370), "P03_Склад": (1600, 900),
            "P04_Офис": (1150, 250), "P05_Парк": (640, 40), "P06_Депо": (260, 20)}
USERS = [("admin", "Admin2026!", "admin"), ("steward", "Steward2026!", "steward"), ("auditor", "Auditor2026!", "auditor"),
         ("gip_ivanov", "Owner2026!", "owner"), ("gip_petrova", "Owner2026!", "owner")]
CATEGORIES = [  # название, шаблон пути, срок хранения (дн.), действие по истечении, категория копий
    ("Временные файлы", "*/06_временные/*", 30, "delete", False),
    ("Резервные копии пользователей", "*/03_копии/*", 365, "delete", True),
    ("Версии документов", "*/02_версии/*", 1095, "archive", False),
    ("Предложения и черновики", "*/04_предложения/*", 1095, "delete", False),
    ("Переписка", "*/05_переписка/*", 1825, "delete", False),
    ("Исходно-разрешительная документация", "*/00_ирд/*", 3650, "archive", False),
    ("Информационные модели", "*/01_исходные/модель*", 3650, "archive", False),
    ("Проектная документация", "*/01_исходные/*", 3650, "archive", False),
    ("Общие материалы", "общие/*", 3650, "archive", False)]


def project_files():
    """Разделы проектов, их копии, вторые редакции, альтернативные предложения и модели."""
    files, rng = {}, random.Random(2026)
    for pi, project in enumerate(PROJECTS, 1):
        for di, disc in enumerate(DISC, 1):
            terms = TOPICS[di - 1].split()
            lines = [f"Проект {project}. Раздел {disc}. Рабочая редакция 01."]
            for k in range(1, 16):
                term, code = terms[(k - 1) % len(terms)], f"P{pi:02d}D{di:02d}K{k:02d}"
                lines.append(f"{code}: {term} {rng.randint(101, 999)}; параметр {code} {rng.randint(1000, 9999)}; "
                             f"контроль {term} {rng.randint(20, 99)}; участок {code}.")
            data = ("\n".join(lines) + "\n").encode()
            files[f"{project}/01_Исходные/{di:02d}_{disc}.txt"] = data
            if di <= 4:
                files[f"{project}/03_Копии/{di:02d}_{disc}_копия.txt"] = data
            if di <= 2:
                changed = lines[:]
                changed[0] = changed[0].replace("01.", "02.")
                changed[4] = changed[4].replace("контроль", "проверка") + " Согласовано с заказчиком."
                for j in range(5, 5 + (pi - 1) + (di - 1)):
                    changed[j] = changed[j].replace("параметр", "уточнённый параметр").replace("контроль", "проверка")
                files[f"{project}/02_Версии/{di:02d}_{disc}_ред02.txt"] = ("\n".join(changed) + "\n").encode()
            if pi <= 3 and di == 3:
                alt = lines[:]
                alt[0] = f"Независимый вариант предложения {project}. Отдельное задание {disc}."
                alt[3], alt[8] = alt[3].replace("контроль", "расчёт"), alt[8].replace("параметр", "оценка")
                files[f"{project}/04_Предложения/{di:02d}_альтернатива.txt"] = ("\n".join(alt) + "\n").encode()
        model = bytes(rng.randrange(256) for _ in range(20480 + pi * 512))
        files[f"{project}/01_Исходные/модель.rvt"] = files[f"{project}/03_Копии/модель_копия.rvt"] = model
    return files


def docx(paragraphs):
    """Простейший документ Word: три обязательных файла внутри zip-архива."""
    package = "http://schemas.openxmlformats.org/package/2006/"
    word = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
    office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
    body = "".join(f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>" for text in paragraphs)
    parts = {"[Content_Types].xml": f'<Types xmlns="{package}content-types"><Default Extension="rels" ContentType='
                                    f'"application/vnd.openxmlformats-package.relationships+xml"/>'
                                    f'<Override PartName="/word/document.xml" ContentType="{word}"/></Types>',
             "_rels/.rels": f'<Relationships xmlns="{package}relationships"><Relationship Id="rId1" Type="{office}" '
                            f'Target="word/document.xml"/></Relationships>',
             "word/document.xml": '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                                  f"<w:body>{body}</w:body></w:document>"}
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        for name, xml in parts.items():
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            z.writestr(info, '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + xml, zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def office_versions(project, rng):
    """Две редакции в рабочих форматах: записка .docx (версии видны по тексту) и чертёж .dwg (по названию).
    Во второй редакции чертежа есть вставка и замена части данных, остальное содержимое прежнее."""
    words = " ".join(TOPICS).split()
    text = [f"Проект {project}. Пояснительная записка."] + [
        f"{n}. " + " ".join(rng.choice(words) for _ in range(12)) + f", показатель {rng.randint(100, 9999)}." for n in range(1, 41)]
    changed = text[:]
    for n in (7, 18, 29):
        changed[n] += " Уточнено по замечаниям экспертизы."
    drawing = b"AC1032" + rng.randbytes(90_000)
    updated = drawing[:20_000] + rng.randbytes(700) + drawing[20_000:60_000] + rng.randbytes(3_000) + drawing[63_000:]
    return {"Пояснительная_записка_ред01.docx": docx(text), "Пояснительная_записка_ред02.docx": docx(changed),
            "План_этажа_v1.dwg": drawing, "План_этажа_v2.dwg": updated}


def generate(target, now):
    """Создаёт файлы хранилища и задаёт им даты изменения и последнего обращения."""
    rng = random.Random(4242)
    files, times = project_files(), {}                     # times: путь -> (обращение, изменение), дней назад
    pdf = lambda size: b"%PDF-1.4\n" + rng.randbytes(size) + b"\n%%EOF\n"
    letter = lambda project, n: (f"Исх. № {n} по объекту {project}\nНаправляем материалы на согласование.\n"
                                 f"Просим дать замечания в срок до {rng.randint(1, 28)} числа.\nГлавный инженер проекта\n").encode()
    shared = pdf(250_000)                             # одна и та же выписка из СП во всех проектах
    for project in PROJECTS:
        start, end = SCHEDULE[project]
        files[f"{project}/00_ИРД/01_ГПЗУ.pdf"] = pdf(rng.randint(150_000, 400_000))
        files[f"{project}/00_ИРД/02_ТУ_электроснабжение.pdf"] = pdf(rng.randint(80_000, 200_000))
        files[f"{project}/00_ИРД/03_СП_42.13330_выписка.pdf"] = shared
        for k in (1, 2):
            files[f"{project}/05_Переписка/письмо_{k}.txt"] = letter(project, rng.randint(10, 990))
        if project in PROJECTS[:4]:                   # вложение к письму — копия технических условий
            files[f"{project}/05_Переписка/вложение_ТУ.pdf"] = files[f"{project}/00_ИРД/02_ТУ_электроснабжение.pdf"]
        files[f"{project}/06_Временные/~$01_архитектура.tmp"] = rng.randbytes(162)
        if project in PROJECTS[:3]:
            files[f"{project}/06_Временные/02_конструкции.bak"] = files[f"{project}/01_Исходные/02_конструкции.txt"]
        for path in [p for p in files if p.startswith(project + "/")]:
            modified = rng.uniform(start - 60, start) if "/00_ИРД/" in path else rng.uniform(end, start)
            accessed = rng.uniform(1, 45) if end < 90 else rng.uniform(max(end - 30, 1), modified)
            times[path] = (min(accessed, modified), modified)
        for di, disc in enumerate(DISC[:2], 1):       # редакция 02 сделана позже исходного раздела
            version, original = f"{project}/02_Версии/{di:02d}_{disc}_ред02.txt", f"{project}/01_Исходные/{di:02d}_{disc}.txt"
            modified = max(1, times[original][1] - rng.uniform(20, 120))
            times[version] = (min(times[version][0], modified), modified)
        extra = random.Random(project)                # записки и чертежи: вторая редакция позже первой
        first = extra.uniform(end + 60, start)
        second = max(1, first - extra.uniform(20, 60))
        for name, data in office_versions(project, extra).items():
            modified = second if "02." in name or "v2" in name else first
            path = f"{project}/02_Версии/{name}"
            files[path], times[path] = data, (min(extra.uniform(1, 45) if end < 90 else end, modified), modified)
    # Намеренные нарушения качества и «тёмные» общие материалы
    water = files["P03_Склад/01_Исходные/05_водоснабжение.txt"].decode().replace("01.", "02.", 1)
    files["P04_Офис/02_Версии/05_водоснабжение_ред02.txt"] = water.encode()   # заголовок другого проекта
    files["P06_Депо/00_ИРД/05_топосъёмка.pdf"] = b"PK\x03\x04" + rng.randbytes(9000)  # не PDF по содержимому
    files["P04_Офис/01_Исходные/~$02_конструкции.tmp"] = rng.randbytes(162)           # временный вне 06_Временные
    files["P02_Мост/Расчёты/расчёт нагрузок (черновик).txt"] = "Расчёт нагрузок, черновик.\n".encode() * 40
    future = now + timedelta(days=120)
    files[f"P06_Депо/05_Переписка/письмо_от_{future:%Y-%m-%d}.txt"] = letter("P06_Депо", 501)
    photo, stamp = b"\xff\xd8\xff\xe0" + rng.randbytes(320_000), "Штамп по ГОСТ Р 21.101-2020\n".encode() * 20
    files.update({"Общие/Шаблоны/штамп_ГОСТ.txt": stamp, "Общие/Шаблоны/Копия штамп_ГОСТ.txt": stamp,
                  "Общие/фото_объекта.jpg": photo, "Общие/фото_объекта (1).jpg": photo,
                  "Общие/Новый текстовый документ.txt": b"", "Общие/scan0001.pdf": pdf(210_000),
                  "readme.txt": "Файловое хранилище проектов: <проект>/<раздел>/<файл>.\n".encode()})
    times.update({"P04_Офис/02_Версии/05_водоснабжение_ред02.txt": (300, 320), "P06_Депо/00_ИРД/05_топосъёмка.pdf": (30, 200),
                  "P04_Офис/01_Исходные/~$02_конструкции.tmp": (400, 400),
                  "P02_Мост/Расчёты/расчёт нагрузок (черновик).txt": (1500, 1520),
                  f"P06_Депо/05_Переписка/письмо_от_{future:%Y-%m-%d}.txt": (-120, -120),
                  "Общие/Шаблоны/штамп_ГОСТ.txt": (900, 1500), "Общие/Шаблоны/Копия штамп_ГОСТ.txt": (1400, 1500),
                  "Общие/фото_объекта.jpg": (800, 820), "Общие/фото_объекта (1).jpg": (810, 820),
                  "Общие/Новый текстовый документ.txt": (700, 700), "Общие/scan0001.pdf": (1100, 1150),
                  "readme.txt": (3, 30)})
    for rel, data in files.items():
        path = target.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        accessed, modified = times[rel]
        os.utime(path, ((now - timedelta(days=accessed)).timestamp(), (now - timedelta(days=modified)).timestamp()))
    return len(files)


def seed():
    """Полностью пересоздаёт демо-данные: справочники, пользователи, файлы, инвентаризация, история метрик."""
    db.drop_all()
    db.create_all()
    nosql.drop_tables()
    for name in ("demo_source", "archive", "backups"):
        shutil.rmtree(INSTANCE / name, ignore_errors=True)
    users = {}
    for username, password, role in USERS:
        users[username] = User(username=username, password_hash=generate_password_hash(password), role=role)
        db.session.add(users[username])
    for name, pattern, days, action, is_copy in CATEGORIES:
        db.session.add(Category(name=name, pattern=pattern, retention_days=days, action=action, is_copy=is_copy))
    db.session.add(Setting(key="source", value=str(INSTANCE / "demo_source")))
    db.session.add(Setting(key="rules_applied", value=datetime.now().isoformat()))   # первые сутки правила сами не применяются
    db.session.commit()
    now = datetime.now()
    count = generate(INSTANCE / "demo_source", now)
    logic.scan(users["admin"])
    for obj in DataObject.query.all():                # владельцы наборов данных — главные инженеры проектов
        if obj.project:
            obj.owner = users["gip_ivanov"] if obj.project in PROJECTS[:3] else users["gip_petrova"]
    db.session.commit()
    nosql.table("metrics").truncate()                 # динамика за 12 месяцев восстанавливается по датам файлов
    objects = DataObject.query.all()
    for months in range(12, 0, -1):
        moment = now - timedelta(days=30 * months)
        logic.snapshot([o for o in objects if o.created and o.created <= moment], moment, "по датам файлов")
    logic.snapshot(note="демо-данные загружены")
    log(None, "Создание демо-данных", f"файлов: {count}")
    return count


if __name__ == "__main__":
    from app import app
    with app.app_context():
        print(f"Демо-данные пересозданы: файлов {seed()}. Пароли пользователей — в README.md.")

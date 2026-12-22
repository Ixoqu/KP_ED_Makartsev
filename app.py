"""DedupSystem — система дедупликации данных в хранилище проектной организации (веб-приложение на Flask).

Запуск: python app.py → http://127.0.0.1:5000. При первом запуске создаются демо-данные (см. demo.py).
"""
import csv
import io
import math
import re
import secrets
from collections import Counter
from datetime import datetime

from flask import Flask, Response, abort, flash, redirect, render_template, request, url_for
from flask_login import LoginManager, current_user, login_user, logout_user
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

import logic
from models import INSTANCE, ROLES, Backup, Category, DataObject, Request, Setting, User, db, log, nosql

secret = INSTANCE / "secret.key"
if not secret.exists():
    secret.write_text(secrets.token_hex(32))
app = Flask(__name__)
app.config.update(SECRET_KEY=secret.read_text(), SQLALCHEMY_DATABASE_URI=f"sqlite:///{INSTANCE / 'app.db'}",
                  MAX_CONTENT_LENGTH=200 * 2 ** 20)
db.init_app(app)
CSRFProtect(app)                                       # защита форм от подделки межсайтовых запросов
login_manager = LoginManager(app)

# Разграничение доступа: какие действия разрешены каждой роли
CAN = {"owner": {"upload", "edit_own", "request"},
       "steward": {"edit", "scan", "quality", "confirm", "approve", "rules", "report"},
       "admin": {"scan", "backup", "costs", "users", "execute", "journal", "report"},
       "auditor": {"journal", "report"}}


def can(action):
    return action in CAN.get(current_user.role, ())


def need(action):
    if not can(action):
        abort(403)


def visible():
    """Владелец данных видит только свои объекты, остальные роли — все."""
    return DataObject.query.filter_by(owner_id=current_user.id) if current_user.role == "owner" else DataObject.query


def analyze_visible():
    """Оценка объектов, доступных пользователю. Дубликаты ищутся по всему хранилищу."""
    return logic.analyze(visible().all(), storage=DataObject.query.all() if current_user.role == "owner" else None)


def number(field, label, cast=int, low=0, high=10 ** 12):
    """Число из формы с понятным сообщением об ошибке ввода."""
    try:
        value = cast(request.form.get(field, "").replace(",", ".").strip())
    except ValueError:
        raise ValueError(f"Поле «{label}»: введите число.") from None
    if not low <= value <= high:                       # сюда же попадают nan и inf
        raise ValueError(f"Поле «{label}»: допустимы значения от {low} до {high}.")
    return value


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.before_request
def require_login():                                   # без входа доступны только вход, регистрация и стили
    if not current_user.is_authenticated and request.endpoint not in ("login", "register", "static"):
        return redirect(url_for("login"))


@app.before_request
def daily_rules():
    """Раз в сутки правила хранения применяются сами: при первом обращении к программе, даже если она была выключена."""
    if request.endpoint != "static" and logic.rules_due():
        logic.apply_rules(None)


# ---------------- Форматирование чисел для шаблонов ----------------
@app.template_filter()
def size(b):
    b = b or 0
    for unit in ("Б", "КБ", "МБ"):
        if b < 1024:
            return f"{b:.0f} {unit}" if unit == "Б" else f"{b:.1f} {unit}".replace(".", ",")
        b /= 1024
    return f"{b:.2f} ГБ".replace(".", ",")


@app.template_filter()
def num(x):
    """Три значащие цифры: 1 234 / 12,3 / 0,000781."""
    if not x:
        return "0"
    digits = max(0, 2 - math.floor(math.log10(abs(x))))
    return f"{x:,.{digits}f}".replace(",", " ").replace(".", ",")


@app.template_filter()
def pct(x):
    return f"{100 * x:.1f} %".replace(".", ",")


@app.template_filter()
def date(d):
    return d.strftime("%d.%m.%Y") if d else "—"


LABELS = {"active": "активен", "archived": "в архиве", "deleted": "удалён", "missing": "нет в источнике",
          "pending": "ждёт подтверждения", "approved": "подтверждена", "rejected": "отклонена", "done": "исполнена",
          "archive": "архивирование", "delete": "удаление", "full": "полная", "incremental": "инкрементальная",
          # названия полей и значений в журнале изменений
          "name": "название", "ext": "тип", "size": "объём", "project": "проект", "department": "подразделение",
          "category_id": "номер категории", "owner_id": "номер владельца", "description": "описание", "pattern": "шаблон пути",
          "retention_days": "срок хранения, дней", "action": "действие", "is_copy": "резервные копии",
          "True": "да", "False": "нет", "None": "не указано"}
app.jinja_env.globals.update(can=can, dark_days=logic.dark_days, ROLES=ROLES, LABELS=LABELS, SECTIONS=logic.SECTIONS, GROUPS=logic.GROUPS,
                             WEIGHTS=logic.WEIGHTS)


# ---------------- Вход, регистрация, выход ----------------
def new_user(username, password, role):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username):
        raise ValueError("Имя пользователя: 3–40 латинских букв, цифр или знаков _ . -")
    if len(password) < 8:
        raise ValueError("Пароль должен содержать не меньше 8 символов.")
    if User.query.filter_by(username=username).first():
        raise ValueError(f"Пользователь «{username}» уже существует — выберите другое имя.")
    user = User(username=username, password_hash=generate_password_hash(password), role=role)
    db.session.add(user)
    db.session.commit()
    return user


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        user = User.query.filter_by(username=name).first()
        if user and check_password_hash(user.password_hash, request.form.get("password", "")):
            login_user(user)
            log(user, "Вход в систему")
            return redirect(url_for("dashboard"))
        log(None, "Неудачная попытка входа", f"имя: {name[:40]}")
        flash("Неверное имя пользователя или пароль.", "error")
    return render_template("auth.html", register=False)


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        if request.form.get("password") != request.form.get("password2"):
            raise ValueError("Пароли не совпадают.")
        user = new_user(request.form.get("username", "").strip(), request.form.get("password", ""), "owner")
        log(user, "Регистрация", "роль: владелец данных")
        login_user(user)
        flash("Регистрация выполнена. Вы вошли как владелец данных.", "ok")
        return redirect(url_for("dashboard"))
    return render_template("auth.html", register=True)


@app.route("/logout")
def logout():
    log(current_user, "Выход из системы")
    logout_user()
    return redirect(url_for("login"))


# ---------------- Дашборд и отчёт ----------------
@app.route("/")
def dashboard():
    result = analyze_visible()
    history = {row["date"]: row for row in nosql.table("metrics").all()}   # последнее значение за день
    charts = [("Объём по категориям, МБ", sum_by(result["active"], lambda o: o.category.name if o.category else "Без категории")),
              ("Объём по типам файлов, МБ", sum_by(result["active"], lambda o: o.ext or "без расширения")),
              ("Объём по подразделениям, МБ", sum_by(result["active"], lambda o: o.department or "Не указано"))]
    return render_template("dashboard.html", r=result, recs=logic.recommendations(result), charts=charts,
                           history=[history[d] for d in sorted(history)], users=User.query.count(),
                           objects=DataObject.query.count())


def sum_by(objects, key):
    """Суммарный объём (МБ) по значению признака: список пар (значение, МБ) по убыванию."""
    totals = Counter()
    for o in objects:
        totals[key(o)] += o.size / 2 ** 20
    return [(name, round(mb, 3)) for name, mb in totals.most_common()]


@app.route("/report.csv")
def report():
    need("report")
    r = analyze_visible()
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(["Отчёт об экологичности данных", datetime.now().strftime("%d.%m.%Y %H:%M")])
    w.writerow(["Интегральный индекс", r["index"], "класс " + r["grade"]])
    w.writerow([])
    w.writerow(["Группа", "Токсичность, %", "Вес"])
    for g, name in logic.GROUPS.items():
        w.writerow([name, round(100 * r["tox"][g], 1), logic.WEIGHTS[g]])
    w.writerow([])
    w.writerow(["Метрика", "Значение"])
    for key, value in r["metrics"].items():
        w.writerow([key, round(value, 4)])
    w.writerow([])
    w.writerow(["Рекомендация", "Объектов", "Высвобождается, Б", "Займёт в архиве, Б", "Экономия, руб./год", "Индекс после"])
    for rec in logic.recommendations(r):
        w.writerow([rec["title"], rec["count"], rec["freed"], rec["packed"], round(rec["rub"], 4), rec["index"]])
    w.writerow([])
    w.writerow(["Путь", "Тип", "Размер, Б", "Категория", "Владелец", "Изменён", "Обращение", "Токсичность", "Признаки"])
    for o in r["active"]:
        f = r["flags"][o.id]
        marks = [name for key, name in (("redundant", "дубликат"), ("backup", "копия"), ("old", "старая версия"),
                                        ("dark", "тёмные"), ("expired", "срок истёк")) if f[key]]
        w.writerow([o.path or o.name, o.ext, o.size, o.category.name if o.category else "", o.owner.username if o.owner else "",
                    date(o.modified), date(o.accessed), f["toxicity"], ", ".join(marks + f["missing"] + f["invalid"] + f["conflict"])])
    log(current_user, "Выгрузка отчёта", f"индекс {r['index']}")
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=report.csv"})


# ---------------- Объекты: таблица, поиск, сортировка, карточка, добавление, изменение, удаление ----------------
@app.route("/objects")
def objects():
    a = request.args
    q = visible()
    status = a.get("status", "active")
    if status:
        q = q.filter(DataObject.status == status)
    if a.get("ext"):
        q = q.filter(DataObject.ext == a["ext"])
    if a.get("category", "").isdigit():
        q = q.filter(DataObject.category_id == int(a["category"]))
    try:
        lo, hi = (float(a[k].replace(",", ".")) * 1024 if a.get(k) else None for k in ("size_min", "size_max"))
        since, until = (datetime.strptime(a[k], "%Y-%m-%d") if a.get(k) else None for k in ("since", "until"))
    except ValueError:
        raise ValueError("Условия поиска: объём укажите числом (например 100 или 2,5), даты — в календаре.") from None
    if lo is not None and hi is not None and lo > hi:
        raise ValueError("Минимальный размер больше максимального — исправьте условия поиска.")
    if lo is not None:
        q = q.filter(DataObject.size >= lo)
    if hi is not None:
        q = q.filter(DataObject.size <= hi)
    if since and until and since > until:
        raise ValueError("Дата «обращение с» позже даты «обращение по» — исправьте условия поиска.")
    if since:
        q = q.filter(DataObject.accessed >= since)
    if until:
        q = q.filter(DataObject.accessed <= until.replace(hour=23, minute=59, second=59))
    rows = q.all()
    text = a.get("q", "").strip().lower()
    if text:                                           # поиск по названию, пути, проекту, подразделению, описанию, хешу
        rows = [o for o in rows if text in " ".join([o.path or o.name, o.project or "", o.department or "",
                                                     o.description or "", o.sha256 or "", o.md5 or ""]).lower()]
    flags = analyze_visible()["flags"]
    keys = {"name": lambda o: (o.path or o.name).lower(), "size": lambda o: o.size,
            "modified": lambda o: o.modified or datetime.min, "accessed": lambda o: o.accessed or datetime.min,
            "toxicity": lambda o: flags.get(o.id, {}).get("toxicity", 0)}
    rows.sort(key=keys.get(a.get("sort"), keys["name"]), reverse=a.get("order") == "desc")
    exts = sorted({e for (e,) in db.session.query(DataObject.ext).distinct() if e})
    return render_template("objects.html", rows=rows, flags=flags, exts=exts, a=a, status=status,
                           categories=Category.query.all(), source=logic.source_dir())


@app.route("/objects/new", methods=["GET", "POST"])
@app.route("/objects/<int:oid>", methods=["GET", "POST"])
def object_page(oid=None):
    obj = db.get_or_404(DataObject, oid) if oid else DataObject(name="", ext="", size=0, owner_id=current_user.id)
    if current_user.role == "owner" and obj.owner_id != current_user.id:
        abort(403)
    editable = can("edit") or can("edit_own")
    if not editable and (oid is None or request.method == "POST"):
        abort(403)
    if request.method == "POST":
        fields = ["name", "ext", "size", "project", "department", "category_id", "owner_id", "description"]
        before = {f: getattr(obj, f) for f in fields}
        form = request.form
        if obj.path is None:                          # у записи без файла вручную задаются имя, тип и объём
            obj.name, obj.ext = form.get("name", "").strip(), form.get("ext", "").strip().lower()
            obj.size = number("size", "Объём, байт")
            if not obj.name or len(obj.name) > 255:
                raise ValueError("Укажите наименование объекта (до 255 символов).")
        obj.project, obj.department = form.get("project", "").strip()[:80], form.get("department", "").strip()[:80]
        obj.description = form.get("description", "").strip()
        obj.category_id = int(form["category_id"]) if form.get("category_id", "").isdigit() else None
        if can("edit"):
            obj.owner_id = int(form["owner_id"]) if form.get("owner_id", "").isdigit() else None
        changes = {f: [str(before[f]), str(getattr(obj, f))] for f in fields if before[f] != getattr(obj, f)}
        if oid is None:
            obj.created = obj.modified = obj.accessed = datetime.now()
            db.session.add(obj)
        db.session.commit()
        log(current_user, "Изменение объекта" if oid else "Добавление объекта", obj.path or obj.name, obj.id, changes)
        flash("Изменения сохранены." if oid else "Объект добавлен.", "ok")
        return redirect(url_for("object_page", oid=obj.id))
    result = analyze_visible() if oid else {"flags": {}}
    history = nosql.table("journal").search(lambda e: e.get("obj_id") == oid) if oid else []
    return render_template("object.html", obj=obj, f=result["flags"].get(obj.id), editable=editable,
                           history=history[::-1], categories=Category.query.all(), users=User.query.all(),
                           requests=Request.query.filter_by(object_id=oid).all() if oid else [])


@app.post("/objects/<int:oid>/delete")
def object_delete(oid):
    obj = db.get_or_404(DataObject, oid)
    if not (can("edit") or (can("edit_own") and obj.owner_id == current_user.id)):
        abort(403)
    Request.query.filter_by(object_id=oid).delete()
    db.session.delete(obj)
    db.session.commit()
    log(current_user, "Удаление объекта из БД", obj.path or obj.name, oid, {"запись": ["есть", "удалена"]})
    flash("Запись удалена из базы. Файл в источнике не изменён: при следующей инвентаризации он появится снова.", "ok")
    return redirect(url_for("objects"))


@app.post("/objects/<int:oid>/request")
def object_request(oid):
    need("request")
    obj = db.get_or_404(DataObject, oid)
    action = request.form.get("action")
    if obj.owner_id != current_user.id or action not in ("archive", "delete"):
        abort(403)
    if obj.status not in ("active", "archived") or (action == "archive" and obj.status != "active"):
        raise ValueError(f"Для объекта со статусом «{LABELS[obj.status]}» такую заявку подать нельзя.")
    if Request.query.filter(Request.object_id == oid, Request.status.in_(["pending", "approved"])).first():
        raise ValueError("По этому объекту уже есть заявка в работе.")
    db.session.add(Request(object_id=oid, action=action, created_by_id=current_user.id,
                           reason=request.form.get("reason", "").strip()[:255] or "Запрос владельца данных"))
    db.session.commit()
    log(current_user, "Заявка на " + ("архивирование" if action == "archive" else "удаление"), obj.path or obj.name, oid)
    flash("Заявка отправлена дата-стюарду на подтверждение.", "ok")
    return redirect(url_for("object_page", oid=oid))


@app.post("/objects/<int:oid>/unarchive")
def object_unarchive(oid):
    need("execute")
    obj = db.get_or_404(DataObject, oid)
    if obj.status != "archived":
        raise ValueError(f"Объект «{obj.name}» не в архиве.")
    logic.unarchive(obj, current_user)
    db.session.commit()
    expired = obj.category and (datetime.now() - obj.modified).days > obj.category.retention_days
    flash("Объект возвращён из архива." + (" Срок хранения у него истёк: чтобы он не ушёл в архив снова, увеличьте срок "
                                           "категории или смените категорию." if expired else ""), "ok")
    return redirect(url_for("object_page", oid=oid))


@app.post("/scan")
def scan():
    need("scan")
    path = request.form.get("source", "").strip()
    if path and path != str(logic.source_dir()):       # путь к демо-хранилищу не записывается: папку проекта можно переносить
        db.session.merge(Setting(key="source", value=path))
    flash(logic.scan(current_user), "ok")
    return redirect(url_for("objects"))


@app.post("/upload")
def upload():
    need("upload")
    count = logic.upload(request.files.getlist("files"), request.form.get("project", "").strip(),
                         request.form.get("section", ""), current_user)
    flash(f"Набор данных зарегистрирован: загружено файлов {count}.", "ok")
    return redirect(url_for("objects"))


# ---------------- Анализ: избыточность и качество ----------------
@app.route("/analysis")
def analysis():
    r = analyze_visible()
    candidates, seen = [], set()
    for key, reason in (("redundant", "точная копия"), ("expired", "истёк срок хранения"), ("old", "устаревшая версия"),
                        ("dark", "тёмные данные")):
        for o in r["active"]:
            if r["flags"][o.id][key] and o.id not in seen:
                seen.add(o.id)
                candidates.append((o, reason, "архив" if logic.to_archive(o, key) else "удаление"))
    open_requests = {q.object_id for q in Request.query.filter(Request.status.in_(["pending", "approved"]))}
    bad = [o for o in r["active"] if any(r["flags"][o.id][k] for k in ("missing", "invalid", "conflict"))]
    dark = [o for o in r["active"] if r["flags"][o.id]["dark"]]
    return render_template("analysis.html", r=r, candidates=candidates, bad=bad, dark=dark, open_requests=open_requests,
                           freed=sum(o.size for o, _, _ in candidates),
                           packed=logic.packed_size(o for o, _, action in candidates if action == "архив"),
                           methods=(nosql.table("methods").all() or [None])[-1])


@app.post("/duplicates/confirm")
def confirm_duplicates():
    need("confirm")
    group = next((g for g in logic.analyze(DataObject.query.all())["dups"] if g[0].sha256 == request.form.get("sha")), None)
    if group is None:
        raise ValueError("Группа дубликатов не найдена — возможно, она уже обработана. Обновите страницу.")
    created = 0
    for o in group[1:]:
        if not Request.query.filter(Request.object_id == o.id, Request.status.in_(["pending", "approved"])).first():
            db.session.add(Request(object_id=o.id, action="delete", status="approved", created_by_id=current_user.id,
                                   approved_by_id=current_user.id, reason=f"Точная копия файла {group[0].path}"))
            created += 1
    db.session.commit()
    log(current_user, "Подтверждение дубликатов", f"эталон {group[0].path}, копий к удалению: {created}")
    flash(f"Дубликаты подтверждены. Заявок на удаление передано администратору: {created}.", "ok")
    return redirect(url_for("analysis"))


@app.post("/methods")
def compare_methods():
    need("scan")
    best = max(logic.compare_methods(current_user), key=lambda row: row["saving"])
    flash(f"Сравнение выполнено. Наибольшая экономия: {best['name'].lower()}, {pct(best['saving'])}.", "ok")
    return redirect(url_for("analysis") + "#methods")


@app.post("/quality")
def quality_check():
    need("quality")
    r = logic.snapshot(note="проверка качества")
    bad = sum(1 for f in r["flags"].values() if f["missing"] or f["invalid"] or f["conflict"])
    log(current_user, "Проверка качества и верификация", f"объектов: {len(r['active'])}, с нарушениями: {bad}")
    flash(f"Проверка качества выполнена. Объектов с нарушениями: {bad} из {len(r['active'])}.", "ok")
    return redirect(url_for("analysis") + "#quality")


# ---------------- Жизненный цикл: правила хранения и классификации, заявки ----------------
@app.route("/lifecycle")
def lifecycle():
    requests = Request.query.order_by(Request.id.desc())
    if current_user.role == "owner":
        requests = requests.join(DataObject).filter(DataObject.owner_id == current_user.id)
    return render_template("lifecycle.html", categories=Category.query.all(), requests=requests.all())


@app.post("/categories")
def save_category():
    need("rules")
    form = request.form
    cat = db.get_or_404(Category, int(form["id"])) if form.get("id", "").isdigit() else Category()
    fields = ["name", "pattern", "retention_days", "action", "is_copy"]
    before = {f: getattr(cat, f) for f in fields}
    cat.name, cat.pattern = form.get("name", "").strip(), form.get("pattern", "").strip()
    cat.retention_days = number("retention_days", "Срок хранения, дней", low=1, high=36500)
    cat.action, cat.is_copy = form.get("action"), bool(form.get("is_copy"))
    if not cat.name or not cat.pattern or cat.action not in ("archive", "delete"):
        raise ValueError("Заполните название, шаблон пути и действие по истечении срока.")
    if cat.id is None:
        db.session.add(cat)
    db.session.commit()
    log(current_user, "Правило хранения и классификации", cat.name, None,
        {f: [str(before[f]), str(getattr(cat, f))] for f in fields if before[f] != getattr(cat, f)})
    flash(f"Правило «{cat.name}» сохранено.", "ok")
    return redirect(url_for("lifecycle"))


@app.post("/dark")
def dark_period():
    need("rules")
    days, before = number("dark_days", "Срок без обращений, дней", low=1, high=36500), logic.dark_days()
    db.session.merge(Setting(key="dark_days", value=str(days)))
    db.session.commit()
    log(current_user, "Срок для тёмных данных", "", None, {"дней без обращений": [str(before), str(days)]})
    flash(f"Сохранено: тёмными считаются данные без обращений дольше {days} дн.", "ok")
    return redirect(url_for("lifecycle"))


@app.post("/classify")
def classify():
    need("rules")
    flash(f"Правила классификации применены. Обработано объектов: {logic.reclassify(current_user)}.", "ok")
    return redirect(url_for("lifecycle"))


@app.post("/rules/apply")
def apply_rules():
    if not (can("rules") or can("execute")):
        abort(403)
    archived, requested, errors = logic.apply_rules(current_user)
    flash(f"Правила хранения применены: в архив переведено {archived}, создано заявок на удаление {requested}"
          + (f", не удалось обработать {errors}." if errors else "."), "ok")
    return redirect(url_for("lifecycle"))


@app.post("/requests/<int:rid>/<op>")
def request_action(rid, op):
    req = db.get_or_404(Request, rid)
    if op in ("approve", "reject"):
        if not (can("approve") or (op == "reject" and can("execute"))):
            abort(403)                                 # администратор может отклонить заявку, которую нельзя исполнить
        if req.status != "pending" and (op, req.status) != ("reject", "approved"):
            raise ValueError(f"Заявка №{rid} уже рассмотрена.")
        req.status, req.approved_by_id = ("approved" if op == "approve" else "rejected"), current_user.id
        log(current_user, "Заявка подтверждена" if op == "approve" else "Заявка отклонена", f"№{rid}: {req.obj.path or req.obj.name}", req.object_id)
    elif op == "execute":
        need("execute")
        logic.execute(req, current_user)
    else:
        abort(404)
    db.session.commit()
    flash(f"Заявка №{rid}: выполнено.", "ok")
    return redirect(url_for("lifecycle"))


# ---------------- Резервное копирование и восстановление ----------------
@app.route("/backups")
def backups():
    need("backup")
    return render_template("backups.html", backups=Backup.query.order_by(Backup.id.desc()).all())


@app.post("/backups/new")
def backup_new():
    need("backup")
    b = logic.create_backup("incremental" if request.form.get("kind") == "incremental" else "full", current_user)
    flash(f"Резервная копия №{b.id} создана: файлов {b.files}, записано {size(b.stored)}.", "ok")
    return redirect(url_for("backups"))


@app.post("/backups/<int:bid>/<op>")
def backup_action(bid, op):
    need("backup")
    b = db.get_or_404(Backup, bid)
    if op == "verify":
        bad = logic.verify_backup(b, current_user)
        flash("Копия цела: контрольные суммы всех файлов совпали." if not bad else
              f"Повреждено файлов: {len(bad)} ({', '.join(bad[:3])}…). Используйте другую копию.", "ok" if not bad else "error")
    elif op == "restore":
        restored, bad = logic.restore_backup(b, current_user)
        flash(f"Восстановлено файлов: {restored}" + (f", повреждено и пропущено: {bad}." if bad else ". Проверьте их в разделе «Объекты»."),
              "ok" if not bad else "error")
    else:
        abort(404)
    return redirect(url_for("backups"))


# ---------------- Стоимость и энергопотребление ----------------
@app.route("/costs", methods=["GET", "POST"])
def costs():
    if request.method == "POST":
        need("costs")
        values = {"price": number("price", "Цена хранения", float), "power": number("power", "Мощность", float),
                  "price_cold": number("price_cold", "Цена архива и копий", float), "pue": number("pue", "PUE", float, low=1)}
        for key, value in values.items():
            db.session.merge(Setting(key=key, value=str(value)))
        db.session.commit()
        log(current_user, "Удельные показатели стоимости", ", ".join(f"{k}={v}" for k, v in values.items()))
        flash("Удельные показатели сохранены.", "ok")
        return redirect(url_for("costs"))
    r = analyze_visible()
    backups = sum(b.stored for b in Backup.query) if current_user.role != "owner" else 0
    parts = logic.cost_parts(r, visible().filter_by(status="archived").all(), backups)
    total = {key: sum(p[key] for p in parts) for key in ("size", "rub", "kwh")}
    rates = {key: logic.setting(key, default) for key, default in logic.RATES.items()}
    return render_template("costs.html", r=r, parts=parts, total=total, rates=rates)


# ---------------- Пользователи (только администратор) ----------------
@app.route("/users", methods=["GET", "POST"])
def users():
    need("users")
    if request.method == "POST":
        role = request.form.get("role")
        if role not in ROLES:
            raise ValueError("Выберите роль из списка.")
        user = new_user(request.form.get("username", "").strip(), request.form.get("password", ""), role)
        log(current_user, "Создание пользователя", f"{user.username}: {ROLES[role]}")
        flash(f"Пользователь {user.username} создан.", "ok")
        return redirect(url_for("users"))
    return render_template("users.html", users=User.query.order_by(User.id).all())


@app.post("/users/<int:uid>/<op>")
def user_action(uid, op):
    need("users")
    user = db.get_or_404(User, uid)
    if user.id == current_user.id:
        raise ValueError("Нельзя изменить роль или удалить собственную учётную запись.")
    if op == "role" and request.form.get("role") in ROLES:
        log(current_user, "Изменение роли", user.username, None, {"роль": [ROLES[user.role], ROLES[request.form["role"]]]})
        user.role = request.form["role"]
    elif op == "delete":
        DataObject.query.filter_by(owner_id=uid).update({"owner_id": None})
        for column in (Request.created_by_id, Request.approved_by_id, Request.done_by_id):
            Request.query.filter(column == uid).update({column: None})
        db.session.delete(user)
        log(current_user, "Удаление пользователя", user.username)
    else:
        abort(404)
    db.session.commit()
    flash("Сохранено.", "ok")
    return redirect(url_for("users"))


# ---------------- Журнал и «Об авторе» ----------------
@app.route("/journal")
def journal():
    need("journal")
    a = request.args
    rows = [e for e in nosql.table("journal").all()
            if (not a.get("user") or a["user"].lower() in e["user"].lower())
            and (not a.get("q") or a["q"].lower() in (e["action"] + " " + e["details"]).lower())
            and (not a.get("since") or e["time"][:10] >= a["since"]) and (not a.get("until") or e["time"][:10] <= a["until"])]
    return render_template("journal.html", rows=rows[::-1], a=a)


@app.route("/about")
def about():
    return render_template("about.html")


# ---------------- Обработка ошибок: сообщение вместо аварийного завершения ----------------
@app.errorhandler(ValueError)
@app.errorhandler(OSError)
def user_error(e):
    db.session.rollback()
    if isinstance(e, OSError):
        e = f"Файл или папка недоступны ({e.strerror}: {e.filename}). Проверьте источник данных и проведите инвентаризацию."
    if request.endpoint == "dashboard":                # ошибка на самой главной странице: перенаправлять некуда
        return render_template("error.html", code=400, title="Ошибка в данных", text=str(e)), 400
    flash(str(e), "error")
    same_page = request.method == "GET" and request.referrer == request.url    # иначе возможен бесконечный круг
    return redirect(request.referrer if request.referrer and not same_page else url_for("dashboard"))


@app.errorhandler(CSRFError)
def csrf_error(e):
    flash("Форма устарела. Обновите страницу и повторите действие.", "error")
    return redirect(request.referrer or url_for("dashboard"))


@app.errorhandler(HTTPException)
def http_error(e):
    advice = {403: ("Доступ запрещён", "Эта функция недоступна для вашей роли. Войдите под пользователем с нужной ролью."),
              404: ("Страница не найдена", "Проверьте адрес или вернитесь на главную страницу через меню."),
              413: ("Слишком большой объём", "Загружайте за один раз не больше 200 МБ.")}
    title, text = advice.get(e.code, (e.name, "Повторите действие или вернитесь на главную страницу."))
    return render_template("error.html", code=e.code, title=title, text=text), e.code


@app.errorhandler(Exception)
def crash(e):
    db.session.rollback()
    app.logger.exception(e)
    return render_template("error.html", code=500, title="Непредвиденная ошибка",
                           text=f"{type(e).__name__}: {e}. Повторите действие; если ошибка повторяется — перезапустите приложение."), 500


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        if not User.query.first():
            import demo
            print(f"Первый запуск: созданы демо-данные (файлов {demo.seed()}).")
    print("DedupSystem: откройте в браузере http://127.0.0.1:5000  (остановка — Ctrl+C)")
    app.run(host="127.0.0.1", port=5000, threaded=False)

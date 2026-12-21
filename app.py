"""DedupSystem — система дедупликации данных в хранилище проектной организации (веб-приложение на Flask).

Запуск: python app.py → http://127.0.0.1:5000. При первом запуске создаются демо-данные (см. demo.py).
"""
import csv
import io
import math
import re
import secrets
from collections import Counter
from datetime import datetime, timedelta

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


def number(field, label, cast=int, low=0):
    """Число из формы с понятным сообщением об ошибке ввода."""
    try:
        value = cast(request.form.get(field, "").replace(",", ".").strip())
    except ValueError:
        raise ValueError(f"Поле «{label}»: введите число.") from None
    if value < low:
        raise ValueError(f"Поле «{label}»: значение не может быть меньше {low}.")
    return value


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@app.before_request
def require_login():                                   # без входа доступны только вход, регистрация и стили
    if not current_user.is_authenticated and request.endpoint not in ("login", "register", "static"):
        return redirect(url_for("login"))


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
          "archive": "архивирование", "delete": "удаление", "full": "полная", "incremental": "инкрементальная"}
app.jinja_env.globals.update(can=can, ROLES=ROLES, LABELS=LABELS, SECTIONS=logic.SECTIONS, GROUPS=logic.GROUPS,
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
    result = logic.analyze(visible().all())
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
    r = logic.analyze(visible().all())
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
    w.writerow(["Рекомендация", "Объектов", "Высвобождается, Б", "Экономия, руб./год", "Индекс после"])
    for rec in logic.recommendations(r):
        w.writerow([rec["title"], rec["count"], rec["freed"], round(rec["rub"], 4), rec["index"]])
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
        q = q.filter(DataObject.accessed < until + timedelta(days=1))
    rows = q.all()
    text = a.get("q", "").strip().lower()
    if text:                                           # поиск по названию, пути, проекту, подразделению, описанию, хешу
        rows = [o for o in rows if text in " ".join([o.path or o.name, o.project or "", o.department or "",
                                                     o.description or "", o.sha256 or "", o.md5 or ""]).lower()]
    flags = logic.analyze(visible().all())["flags"]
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
    result = logic.analyze(visible().all()) if oid else {"flags": {}}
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
        raise ValueError(f"Для объекта со статусом «{obj.status}» такую заявку подать нельзя.")
    if Request.query.filter(Request.object_id == oid, Request.status.in_(["pending", "approved"])).first():
        raise ValueError("По этому объекту уже есть заявка в работе.")
    db.session.add(Request(object_id=oid, action=action, created_by_id=current_user.id,
                           reason=request.form.get("reason", "").strip()[:255] or "Запрос владельца данных"))
    db.session.commit()
    log(current_user, "Заявка на " + ("архивирование" if action == "archive" else "удаление"), obj.path or obj.name, oid)
    flash("Заявка отправлена дата-стюарду на подтверждение.", "ok")
    return redirect(url_for("object_page", oid=oid))


@app.post("/scan")
def scan():
    need("scan")
    path = request.form.get("source", "").strip()
    if path:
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
    r = logic.analyze(visible().all())
    candidates, seen = [], set()
    for key, reason, action in (("redundant", "точная копия", "удаление"), ("expired", "истёк срок хранения", None),
                                ("old", "устаревшая версия", "архив"), ("dark", "тёмные данные", "архив")):
        for o in r["active"]:
            if r["flags"][o.id][key] and o.id not in seen:
                seen.add(o.id)
                act = action or ("архив" if o.category.action == "archive" else "удаление")
                candidates.append((o, reason, act))
    open_requests = {q.object_id for q in Request.query.filter(Request.status.in_(["pending", "approved"]))}
    bad = [o for o in r["active"] if any(r["flags"][o.id][k] for k in ("missing", "invalid", "conflict"))]
    dark = [o for o in r["active"] if r["flags"][o.id]["dark"]]
    return render_template("analysis.html", r=r, candidates=candidates, bad=bad, dark=dark, open_requests=open_requests,
                           freed=sum(o.size for o, _, _ in candidates))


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
    flash(f"Дубликаты подтверждены: {created} заявок на удаление переданы администратору.", "ok")
    return redirect(url_for("analysis"))


@app.post("/quality")
def quality_check():
    need("quality")
    r = logic.snapshot(note="проверка качества")
    bad = sum(1 for f in r["flags"].values() if f["missing"] or f["invalid"] or f["conflict"])
    log(current_user, "Проверка качества и верификация", f"объектов: {len(r['active'])}, с нарушениями: {bad}")
    flash(f"Проверка качества выполнена: нарушения у {bad} объектов из {len(r['active'])}.", "ok")
    return redirect(url_for("analysis") + "#quality")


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
    flash(str(e), "error")
    back = request.referrer if request.referrer and request.referrer != request.url else url_for("dashboard")
    return redirect(back)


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

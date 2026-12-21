"""Хранение данных: реляционная БД (SQLAlchemy ORM + SQLite), документное хранилище (TinyDB), шифрование."""
from datetime import datetime
from pathlib import Path

from cryptography.fernet import Fernet
from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from tinydb import TinyDB

INSTANCE = Path(__file__).resolve().parent / "instance"   # БД, ключи, архив, резервные копии, демо-данные
INSTANCE.mkdir(exist_ok=True)
KEY = INSTANCE / "data.key"
if not KEY.exists():
    KEY.write_bytes(Fernet.generate_key())
fernet = Fernet(KEY.read_bytes())                         # AES-128-CBC + HMAC-SHA256

db = SQLAlchemy()
nosql = TinyDB(INSTANCE / "nosql.json", encoding="utf-8", ensure_ascii=False)  # журнал и история метрик

ROLES = {"owner": "Владелец данных", "steward": "Дата-стюард",
         "admin": "Администратор хранилища", "auditor": "Аудитор"}


class Encrypted(db.TypeDecorator):
    """Строка, которая хранится в БД в зашифрованном виде и расшифровывается при чтении."""
    impl = db.Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return fernet.encrypt(value.encode()).decode() if value else value

    def process_result_value(self, value, dialect):
        return fernet.decrypt(value.encode()).decode() if value else value


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)    # хеш scrypt с солью; пароль не хранится
    role = db.Column(db.String(10), nullable=False, default="owner")


class Category(db.Model):
    """Категория данных: правило классификации (шаблон пути) и правило хранения (срок и действие)."""
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False)
    pattern = db.Column(db.String(120), nullable=False)          # например */03_копии/*
    retention_days = db.Column(db.Integer, nullable=False)
    action = db.Column(db.String(10), nullable=False)             # archive — архив, delete — удаление
    is_copy = db.Column(db.Boolean, default=False)                # категория резервных копий


class DataObject(db.Model):
    """Объект данных: файл источника или запись, внесённая вручную."""
    id = db.Column(db.Integer, primary_key=True)
    path = db.Column(db.String(500), unique=True)                  # путь в источнике; пусто — запись без файла
    name = db.Column(db.String(255), nullable=False)
    ext = db.Column(db.String(20), default="")
    size = db.Column(db.Integer, default=0)
    packed = db.Column(db.Integer)                                 # размер после сжатия zlib
    fs_owner = db.Column(db.String(80), default="")                # владелец файла в ОС
    created = db.Column(db.DateTime)
    modified = db.Column(db.DateTime)
    accessed = db.Column(db.DateTime)
    md5 = db.Column(db.String(32))
    sha256 = db.Column(db.String(64), index=True)
    text = db.Column(Encrypted)                                    # текст документа (зашифрован) — для поиска версий
    header = db.Column(db.String(80), default="")                  # проект, указанный в заголовке документа
    signature_ok = db.Column(db.Boolean, default=True)             # содержимое соответствует расширению
    project = db.Column(db.String(80), default="")
    department = db.Column(db.String(80), default="")
    description = db.Column(db.Text, default="")
    status = db.Column(db.String(10), default="active")            # active, archived, deleted, missing
    category_id = db.Column(db.Integer, db.ForeignKey("category.id"))
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"))     # владелец данных в системе
    category = db.relationship("Category")
    owner = db.relationship("User")


class Request(db.Model):
    """Заявка на архивирование или удаление: создана → подтверждена стюардом → исполнена администратором."""
    id = db.Column(db.Integer, primary_key=True)
    object_id = db.Column(db.Integer, db.ForeignKey("data_object.id"), nullable=False)
    action = db.Column(db.String(10), nullable=False)              # archive или delete
    reason = db.Column(db.String(255), default="")
    status = db.Column(db.String(10), default="pending")           # pending, approved, rejected, done
    created = db.Column(db.DateTime, default=datetime.now)
    created_by_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    approved_by_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    done_by_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    obj = db.relationship("DataObject")
    created_by = db.relationship("User", foreign_keys=[created_by_id])
    approved_by = db.relationship("User", foreign_keys=[approved_by_id])
    done_by = db.relationship("User", foreign_keys=[done_by_id])


class Backup(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(12), nullable=False)                # full — полная, incremental — инкрементальная
    created = db.Column(db.DateTime, default=datetime.now)
    files = db.Column(db.Integer, default=0)
    size = db.Column(db.Integer, default=0)                        # объём данных в копии
    stored = db.Column(db.Integer, default=0)                      # записано на диск (сжато, без повторов)
    verified = db.Column(db.Boolean)                               # результат последней проверки


class Setting(db.Model):
    key = db.Column(db.String(30), primary_key=True)
    value = db.Column(db.String(500), nullable=False)


def log(user, action, details="", obj_id=None, changes=None):
    """Запись в журнал (документное хранилище): кто, когда, что сделал и что изменилось."""
    nosql.table("journal").insert({
        "time": datetime.now().isoformat(sep=" ", timespec="seconds"),
        "user": getattr(user, "username", "система"), "role": ROLES.get(getattr(user, "role", ""), ""),
        "action": action, "details": details, "obj_id": obj_id, "changes": changes or {}})

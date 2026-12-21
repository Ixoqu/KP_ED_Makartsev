#!/bin/sh
# Запуск на Linux и macOS: виртуальное окружение, зависимости, приложение.
cd "$(dirname "$0")" || exit 1
[ -x .venv/bin/python ] || python3 -m venv .venv || exit 1
.venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt || exit 1
exec .venv/bin/python app.py

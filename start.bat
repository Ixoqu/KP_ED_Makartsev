@echo off
chcp 65001 >nul
cd /d "%~dp0"

rem Поиск рабочего Python 3.10+: launcher py, python из PATH, конкретные версии.
rem Каждый кандидат реально запускается, поэтому записи об удалённых версиях пропускаются.
set "PY="
for %%C in ("py -3" "python" "python3" "py -3.14" "py -3.13" "py -3.12" "py -3.11" "py -3.10") do (
  if not defined PY (
    %%~C -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul && set "PY=%%~C"
  )
)
if not defined PY (
  echo.
  echo Не найден рабочий Python 3.10 или новее.
  echo Вероятная причина: Python был удалён или повреждён, а запись о нём в системе осталась.
  echo.
  echo Версии, которые видит py-launcher ^(звёздочка - версия по умолчанию^):
  py -0p 2>nul
  echo.
  echo Что сделать: установите Python 3.12 или 3.13 с https://www.python.org/downloads/
  echo и при установке отметьте "Add python.exe to PATH". Либо почините установленный:
  echo Параметры - Приложения - Python 3.12 - Изменить - Repair. Затем снова запустите start.bat.
  pause
  exit /b 1
)
echo Используется Python: %PY%

rem Окружение, созданное удалённой версией Python, пересоздаётся.
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" -c "import sys" >nul 2>nul || (
    echo Виртуальное окружение повреждено - создаю заново ...
    rmdir /s /q ".venv"
  )
)
if not exist ".venv\Scripts\python.exe" (
  echo Создание виртуального окружения .venv ...
  %PY% -m venv .venv
  if errorlevel 1 (
    echo Не удалось создать виртуальное окружение.
    pause
    exit /b 1
  )
)
echo Проверка зависимостей ...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 (
  echo Не удалось установить зависимости. Проверьте подключение к интернету и повторите запуск.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" app.py
pause

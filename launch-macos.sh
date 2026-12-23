#!/bin/sh
set -eu

resources="$(cd "$(dirname "$0")/../Resources" && pwd)"
for version in 3.13 3.12; do
    python="/Library/Frameworks/Python.framework/Versions/$version/bin/python3"
    if [ -x "$python" ]; then
        exec "$python" -B "$resources/client.py"
    fi
done

/usr/bin/osascript -e 'display alert "airhapp102" message "Установите Python 3 для macOS с сайта python.org. Ссылка и порядок запуска есть в README." as warning'

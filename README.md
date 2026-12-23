# airhapp102

Клиент для Intel Mac с macOS Mojave 10.14.6 с одним сохранённым подключением VLESS + XHTTP + REALITY. Использует локальный HTTP-прокси `127.0.0.1:17890`.

## Запуск на Mac

1. Распакуйте **airhapp102-Intel.zip** через Finder, перенесите **airhapp102.app** в «Программы» и откройте его. Это приложение AppKit со встроенным Xray, без зависимости от Python. Для первого запуска неподписанной сборки используйте пункт **Открыть** в контекстном меню Finder.
2. Скопируйте ссылку целиком. В приложении нажмите **Добавить → Импортировать из буфера**, затем **Подключить**. Можно также вставить ссылку в поле и нажать **Сохранить введённую**. После успешной проверки HTTPS нажмите **Открыть браузер**.
3. Для завершения сеанса нажмите **Отключить**.

Кнопка **Открыть браузер** запускает Chrome, Chromium или Firefox с отдельным профилем, настроенным на локальный прокси. Она ищет браузеры в общей и пользовательской папках «Программы». Для ручной настройки другого браузера укажите HTTP-прокси `127.0.0.1:17890` для HTTP и HTTPS. Приложение работает в режиме браузерного прокси, без TUN и без изменений сетевых настроек macOS.

Статус **Подключено** появляется после получения HTTP 200 с `https://example.com/` через Xray. При ошибке проверки клиент останавливает прокси. Приложение подхватывает сохранённую ссылку из `~/Library/Application Support/Mojave Proxy/connection.txt`. Файл доступен владельцу, а конфигурация передаётся в Xray через стандартный ввод.

## Сборка из исходников

Ядро собирается из [Xray-core v26.12.22](https://github.com/XTLS/Xray-core/tree/v26.12.22) с [Go 1.27 от MetaCubeX](https://github.com/MetaCubeX/go/releases/tag/build), где есть изменения для совместимости с прежними версиями macOS. Для Intel задайте `GOOS=darwin`, `GOARCH=amd64`, `GOAMD64=v1`, `CGO_ENABLED=0` и `GOTOOLCHAIN=local`. В каталоге исходников Xray выполните:

```sh
go build -trimpath -ldflags '-s -w -buildid=' -o /path/to/xray ./main
```

Скомпилируйте интерфейс на Mac с Xcode Command Line Tools. Для кросс-сборки можно использовать Zig Clang и SDK macOS 10.14. Утилита упаковки использует Python только на сборочной машине.

```sh
clang -arch x86_64 -mmacosx-version-min=10.14 -fobjc-arc airhapp102.m \
  -framework AppKit -framework Foundation -o airhapp102
python3 package_macos.py /path/to/xray /path/to/Xray-core/LICENSE \
  airhapp102-Intel.zip --native ./airhapp102
```

Для запуска прежней версии интерфейса из исходников укажите путь к совместимому ядру в переменной `XRAY_PATH` и запустите `python3 client.py`.

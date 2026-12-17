<p align="center"><img src="icon-192.png" width="90" alt="Kiffy"></p>

# Kiffy 3

Мессенджер для своего сервера. Общий чат, личные диалоги, поиск по сообщениям и черновики.

[Скачать для Windows](https://github.com/kazitu-off/kiffy/raw/refs/heads/main/windows.zip) · [Скачать APK для Android](https://github.com/kazitu-off/kiffy/raw/refs/heads/main/kiffy.apk)

## Windows и терминал

Распакуйте `windows.zip` в отдельную папку. Для запуска EXE Python не нужен.

- **Kiffy.exe** открывает графический клиент для Windows x64. Требуется Microsoft Edge WebView2 Runtime. Введите адрес сервера и имя из 3–20 латинских букв, цифр или знаков подчёркивания. PSK находится в разделе «Параметры подключения».
- **KiffyCLI.exe** запускает терминальный клиент. Пример команды для PowerShell — `.\KiffyCLI.exe 127.0.0.1:8888 -u alex`. Пароль PSK можно ввести по запросу или передать через переменную окружения `KIFFY_PSK`.
- **KiffyServer.exe** запускает самостоятельный сервер. Используйте `.\KiffyServer.exe --help` для просмотра параметров.

Чтобы создать чат в доверенной локальной сети, откройте «Запустить свой сервер», задайте пароль администратора и нажмите «Запустить сервер». Войдите через «Войти как Хост» и передайте друзьям веб-ссылку из раздела «Хост». Встроенный сервер работает без PSK и останавливается при закрытии Kiffy. Для PSK запустите отдельный сервер. Шифрование транспорта не скрывает содержимое переписки от сервера.

В окне чата **Ctrl+F** ищет по отображаемым сообщениям текущего диалога (до 400). **Enter** отправляет сообщение, **Shift+Enter** переносит строку. Черновики хранятся в памяти отдельно для каждого диалога. В терминале доступны `/ping`, `/clear`, `/users`, `/s имя текст`, `/help` и `/exit`.

### Сборка для Windows

В PowerShell из корня проекта с установленным Python 3.12 x64 выполните `.\build-windows.ps1`. Скрипт создаёт окружение `.venv`, устанавливает зависимости и собирает три EXE и архив в `dist`. Сервер из исходников Python отдаёт новую сборку по адресу `/windows.zip`, если архив уже создан.

## Быстрый старт

### Python (рекомендуется, ноль зависимостей)

```bash
python3 kiffy_server.py                # порт 8888: чат + веб + websocket
python3 kiffy_client.py                # терминальный клиент
```

Откройте `http://localhost:8888/` — лендинг, `http://localhost:8888/app.html` — веб-чат.

### Rust (без cargo, без crates)

```bash
cd rust && ./build.sh                  # собирает ./kiffy_server чистым rustc
./kiffy_server --selftest              # проверка SHA/AES/HMAC/JSON векторов
./kiffy_server --port 8888
```

### Обычный PHP-хостинг (без Node/Python/БД)

Скопируйте `api.php`, `index.html`, `app.html`, `android.html`, `data/` в
`public_html` — детали в [`php-server/README.md`](php-server/README.md).
`app.html` при недоступности WebSocket сам переключится на long-polling.

### Шифрование (опционально)

```bash
pip install cryptography
python3 kiffy_server.py --psk "наш-общий-секрет"      # сервер
python3 kiffy_client.py 127.0.0.1 --psk "наш-общий-секрет"
```
В веб-приложении укажите тот же пароль в диалоге подключения
(работает по HTTPS или на localhost — требование WebCrypto).

## Производительность

`python3 test_clients.py   # CLI, PSK и параметры встроенного сервера
python3 benchmark.py` (один CPU, один asyncio-поток):

```
ping-pong latency   : p50 0.11 ms   p95 0.23 ms   max 0.35 ms   (200 probes)
broadcast 100 peers  : 30000 msgs in 0.35s  =    85808 msg/s  (  8580754 deliveries/s)
broadcast 200 peers  : 60000 msgs in 1.20s  =    49798 msg/s  (  9959586 deliveries/s)
throughput 50x200   : 10000 msgs sent, 490000 deliveries complete: True,
                      3.72s  =   131720 deliveries/s sustained
concurrent sessions : 500 live connections in 4.39s
```

Почему быстрее v1: один event loop вместо потока на клиента; broadcast
сериализует/шифрует сообщение **один раз** и раздаёт готовые байты, не
блокируясь на медленных получателях (v1 отправлял blocking `send()` по кругу —
один медленный клиент тормозил всю комнату); O(1) token-bucket вместо
пересборки списков таймстемпов; отсутствие locks — всё состояние живёт на
потоке event loop.

## Команды

### Пользователи
```bash
/users            # кто онлайн
/s [user] [msg]   # личное сообщение
/anchor [user]    # все сообщения — только этому пользователю
/unanchor         # отпустить
/exit             # выйти
```

### Админ (имя `admin`)
```bash
/global [msg]     # объявление всем
/star [user]      # выдать звезду
/makeadmin [user] /removeadmin [user]
/ban [user] [reason] /unban [user] /banlist
/setemoji [emoji]
```
Пароль админа: спросит при старте, либо `--admin-password` / `KIFFY_ADMIN_PASSWORD`.

## Опции сервера

```bash
--port N                # или $PORT / $KIFFY_PORT
--psk <passphrase>      # шифрованный транспорт (нужен пакет cryptography)
--admin-password <pwd>  # или $KIFFY_ADMIN_PASSWORD
# лимиты: $KIFFY_RATE_CAP (всплеск, 30), $KIFFY_RATE_PER_SEC (0.5)
```

## Тесты

```bash
python3 test_kiffy.py     # 35 проверок: TCP, WS, HTTP, админ, баны, interop
python3 test_clients.py   # CLI, PSK и параметры встроенного сервера
python3 benchmark.py      # latency / fan-out / throughput / concurrency
```
CI (`.github/workflows/ci.yml`) гоняет тесты Python, `cargo test` +
`--selftest` Rust (векторы FIPS-197/RFC 4231) и `php -l` на каждый пуш.

## Архитектура

```
Один порт 8888
 ├── первый байт 0x00 → TCP-чат:  [4B длина][JSON]
 ├── "GET ..."      → HTTP:       /, /app.html, /android.html, загрузки
 └── "GET /ws"      → WebSocket:  веб-приложение

Протокол (поле "t"): hello/welcome/msg/pm/pm_sent/global/sys/users/
typing/ping/pong/error/exit  — полная спецификация в docstring
kiffy_server.py и в MOBILE_APP_PROMPT.md
```

- **`kiffy_server.py`** — эталонный сервер (asyncio, ~700 строк, stdlib)
- **`kiffy_client.py`** — терминальный клиент (asyncio)
- **`rust/src/main.rs`** — сервер на чистом Rust (потоки + mpsc, crypto с нуля)
- **`app.html`** — веб-приложение (один файл, без фреймворков)
- **`php-server/`** — бэкенд для shared-хостинга
- **`render-server.py`** — headless-точка входа для Render.com/PaaS
- **`MOBILE_APP_PROMPT.md`** — готовый промпт для ИИ: нативное Android-приложение

## На телефоне

На Android установите `kiffy.apk` и укажите адрес компьютера с сервером, например `192.168.1.10:8888`. Версия 3 подписана новым ключом. Android не установит её поверх версии с другой подписью. Перед удалением старой версии сохраните нужные данные и настройки.

На iPhone откройте веб-чат своего сервера в Safari, нажмите «Поделиться» и выберите «На экран Домой». Для работы сервис-воркера используйте HTTPS. Это веб-версия, отдельного IPA нет.

В Windows для сборки Android запустите `.\build-android.ps1` из корня проекта с JDK 17, Android SDK 34 и Gradle 8.14. Ключ подписи и защищённый через DPAPI пароль остаются в `%LOCALAPPDATA%\Kiffy\Signing`. Сохраните резервную копию ключа и пароля для последующих обновлений. Не публикуйте их. Файл пароля DPAPI привязан к профилю Windows. При сборке Android Gradle берёт веб-клиент и иконки из корня проекта.

## License

MIT — делайте что хотите.

---

<p align="center">
  <code>Simple. Honest. Ad-free.</code>
</p>

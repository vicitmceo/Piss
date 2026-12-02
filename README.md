# vidar panel

Панель для приёма логов: сервер, билдер и стаб в одном комплекте.

```
panel/            сервер панели (Python 3.11+, только stdlib) + шаблон стаба
reconstructed/    исходники стаба (C11, MSVC 2022, CMake)
```

## быстрый старт

1. собрать стаб:
   ```
   cmake -S reconstructed -B reconstructed/build -G "Visual Studio 17 2022" -A x64
   cmake --build reconstructed/build --config Release
   copy reconstructed\build\Release\reconstructed_stealer.exe panel\stub\stub.exe
   ```
2. поднять панель:
   ```
   cd panel
   python server.py 8098
   ```
3. открыть http://127.0.0.1:8098/ и войти:

   - `admin / admin` — владелец
   - `worker / worker` — сотрудник

4. раздел **Builder** → собрать профиль → скачать exe.
5. запуск билда: `build.exe --puiyxdrpf9` (флаг обязателен).

Логи приходят на `POST /api/gate` с заголовками `X-Build` и `X-Token`,
раскладываются по SQLite и файлам, видны в разделах Логи / Пароли / Cookies /
Файлы и скачиваются архивом из карточки лога.

## что собирает

- Chromium: `Login Data`, `Cookies`, `Web Data`, `Local State`, `History`
  (v10 расшифровывается: DPAPI + AES-256-GCM);
- Firefox: `logins.json`, `key4.db`, `cookies.sqlite`, `places.sqlite`;
- Discord: токены из `Local Storage\leveldb`, включая `dQw4w9WgXcQ`-шифр;
- Steam: `ssfn*`, `config/*.vdf`, JWT из `local.vdf` (DPAPI);
- Telegram `tdata`, кошельки, съёмные диски;
- recon: ОС, CPU, GPU, RAM, AV, HWID/MD5;
- grabber: правила по каталогам с лимитами;
- evasion: CPUID, реестр, драйверы, процессы, MAC, rdtsc.

## проверки

```
python panel/e2e_test.py       # сборка -> прогон стаба -> лог в панели
python panel/persist_test.py   # рестарт сервера, сохранность логов
reconstructed\build\Release\reconstructed_stealer.exe --selftest
```

`e2e_test.py` собирает билд через API, запускает его на фикстурном профиле
(`make_v10_fixture.py`: DPAPI + AES-GCM, Discord-токен, Steam JWT) и проверяет,
что лог дошёл и таблицы разобрались.

## деплой

`server.py` слушает HTTP. Для https ставьте reverse proxy (nginx/caddy) перед
ним; стаб принимает любой сертификат.

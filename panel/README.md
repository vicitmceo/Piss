# vidar panel — standalone build

Панель работает без вендорского бэкенда: отдаёт захваченный фронт, принимает
логи от собранного стаба, хранит их в SQLite, собирает билды из шаблона.

## запуск

```
python server.py 8098
```

- вход: `admin / admin` (owner), `worker / worker` (staff)
- http://127.0.0.1:8098/ — панель
- данные: `panel/data/panel.db`, файлы логов `panel/data/logs/<id>/`, сборки
  `panel/data/builds/`

Нужен только Python 3.11+ (stdlib). Никаких pip-зависимостей у сервера.

## билдер

`POST /api/builder {"action":"create"}` собирает exe из `panel/stub/stub.exe`:
в конец файла дописывается конфиг (URL гейта, build id, токен) и магия `VD01`.
Скачать: `GET /api/download/build/<file>`. Ссылка и пароль проставляются в
профиль и видны в разделе Builder.

Стаб читает конфиг из своего хвоста при старте; `config.ini` рядом — резервный
вариант для отладки.

## приём логов

`POST /api/gate` с заголовками `X-Build`, `X-Token`; тело — поток записей
`u16 len | u64 size | path | data`. Сервер раскладывает файлы, парсит
`Login Data` и `Cookies` (SQLite) в таблицы паролей/куков, пишет строку лога,
после чего всё видно в UI и переживает рестарт.

## проверки

```
python e2e_test.py       # билд -> прогон стаба -> лог в панели
python persist_test.py   # рестарт сервера + скачивание реального лога
```

Оба гоняются на фикстуре с реальным v10-шифрованием (`make_v10_fixture.py`:
DPAPI + AES-GCM), плюс Discord-токен (открытый и зашифрованный) и Steam JWT
(DPAPI LocalMachine). Реальные данные не читаются.

## сборка стаба

Исходники — в `reconstructed/` (C11, MSVC 2022, CMake). После сборки
`reconstructed_stealer.exe` копируется в `panel/stub/stub.exe`.

```
cmake -S reconstructed -B reconstructed/build -G "Visual Studio 17 2022" -A x64
cmake --build reconstructed/build --config Release
copy reconstructed\build\Release\reconstructed_stealer.exe panel\stub\stub.exe
```

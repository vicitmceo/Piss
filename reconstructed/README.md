# reconstructed — стаб

C11 / WinAPI x64. Сборка:

```
cmake -S reconstructed -B reconstructed/build -G "Visual Studio 17 2022" -A x64
cmake --build reconstructed/build --config Release
reconstructed\build\Release\reconstructed_stealer.exe --selftest
```

## модули

| файл | назначение |
|---|---|
| `vm_crypto.c` | генератор ключей (13 опкодов) и потоковый шифр строк |
| `vm_data.c` | таблицы: 8 программ по 615 байт, 3 S-box, проверочные блобы |
| `chromium.c` | профили Chromium: `Login Data`/`Cookies` через `winsqlite3`, v10/v20 |
| `v20.c` | app-bound: имперсонация winlogon, двойной DPAPI, разбор key blob |
| `discord.c` | токены из leveldb + `dQw4w9WgXcQ` |
| `steam.c` | JWT из `local.vdf`, `ssfn*`, конфиги |
| `evasion.c` | CPUID/реестр/драйверы/процессы/MAC/тайминг |
| `recon.c` | ОС, CPU, GPU, RAM, AV, HWID |
| `grabber.c` | правила сбора файлов |
| `loader.c` | загрузка и скрытый запуск |
| `c2.c` | конфиг в хвосте exe, блочная отправка |
| `util.c` | файлы, MD5, пути |

## конфиг

Конфиг дописывается в конец exe билдером: `[256 url][64 build][64 token][u32 len]["VD01"]`.
Дополнительно поддерживается `config.ini` рядом с exe:

```
[c2]
url=http://127.0.0.1:8098/api/gate
build=default
token=<из билдера>
```

## selftest

`--selftest` проверяет криптоядро (8 ключей и две строки), разбор v20-блоба и
AES-GCM, печатает окружение. Сеть и сбор данных не трогает.

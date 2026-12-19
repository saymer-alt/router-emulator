# RE-DEPENDENCY-01 — целостность и воспроизводимость зависимостей

**Дата:** 2026-12-19 · **Режим:** RESEARCH → EXECUTE → TEST → RECORD
**Ветка:** `feature/dependency-integrity-preflight`
**Исходный HEAD PR #122 (`sync/upstream-v4.2`):** `015698171b36b52bddf2c2e5cd6d4d9793f4bc10`
**База ветки:** `main` = `8dcaa06b4f653af5395ebf6778d2d246b0b49986` (PR #122 имеет base `main` и head `sync/upstream-v4.2`; ветка `sync/upstream-v4.2` не изменялась)
**Статус:** реализовано, локальные тесты пройдены; merge, релиз и изменение `VERSION` не выполнялись.
> Обновление интеграции и MIPS-зависимостей: см. `docs/RE-DEPENDENCY-02.md` (2026-12-19).

## 1. Инвентаризация (RESEARCH)

### 1.1 Lock-файлы

| Файл | Архитектура | Содержимое | Объём пакетов | Потребители |
|---|---|---|---|---|
| `lab/entware.lock.json` | `aarch64-3.10` | installer `EN_aarch64-installer.tar.gz` + 21 пакет (19 entware, 2 keenetic) | 4 789 123 Б | `lab/build_entware.py:build` (ARM64 Entware, KAS и KNVR stage в `lab/ported_e2e.py`), `lab/knvr_e2e.py` |
| `lab/entware-mipselsf.lock.json` | `mipsel-3.4` (soft-float, каталог `mipselsf-k3.4`) | installer `EN_mipsel-installer.tar.gz` + 25 пакетов (23 entware, 2 keenetic) | 5 762 058 Б | `lab/mt7621/entware_e2e.py`, `lab/mt7621/kas_smoke.py`, `lab/mt7621/telemt_lab.py` |
| `lab/kas-packages.lock.json` | `aarch64-3.10` | 24 пакета (23 entware, 1 keenetic) | 6 317 673 Б | `lab/ported_e2e.py` → `build_entware.add_packages` (стадии `kas`, `uninstall-packages`, `kas-update`, `web`, `web-filter`) |
| `lab/knvr-packages.lock.json` | `aarch64-3.10` | 20 пакетов (entware) | 12 724 681 Б | `lab/ported_e2e.py` → `build_entware.add_packages` (стадия `knvr`) |
| `lab/mt7621/kas-base-mipsel.lock.json` | `mipsel-3.4` / `all` | schema `mt7621-kas-base-mipsel-v1`, `for_kas_ref=2fcd1608…`, `required_base` 6 пакетов, 11-пакетный overlay | 3 224 766 Б | `lab/mt7621/kas_base_deps.py:validated_kas_base_overlay` → `kas_smoke.py --kas-base-deps` |
| `lab/kas-assets.lock.json` | — | 7 KAS-ассетов: `entware-go-release.json` (fixture), `mihomo_1.19.34-2_aarch64-3.10.ipk`, `magitrickle-add-repo.sh`, 2 × `Packages.gz`, 2 × magitrickle IPK | — (многоразмерные, не указаны в lock) | `lab/kas_mirror.py:assets` |
| `lab/lab-assets.lock.json` **(новый)** | — | 10 внешних evaluation-ассетов workflow: Router Emulator 3.8/4.1 tar+presets, Ported WR3000P 5.1.8, KeenBOOT KB-41, Breed R3G, Xiaomi R3G 5.1.8, Xiaomi-R3G.7z, mediamtx 1.21.3; только SHA-256/размеры/URL, без бинарников | 152 967 302 Б по сумме заявленных размеров (включая 2 версии emulator) | `lab/fetch_lab_assets.sh`, workflows `keenetic-lab`, `ported-entware-kas`, `knvr-e2e`, `mt7621-*`, `ported-boot-experiment` |

Все штатные пакетные lock-файлы используют поля `Package`, `Version`,
`Architecture`, `Filename`, `Size`, `SHA256sum`, `feed`, `url`; URL и имя
файла согласованы (`{Package}_{Version}_{Architecture}.ipk`), origin —
`https://bin.entware.net/<arch>/` или `.../<arch>/keenetic/`.
Одинаковые `(Package, Version, Architecture)` в разных lock-файлах сейчас
имеют совпадающие SHA-256/размер/имя (проверено; конфликт стал бы
`DIGEST_MISMATCH`/`SIZE_MISMATCH`/`UNKNOWN` в preflight).

### 1.2 Installer-артефакты, прошивки и собственные release assets

- Установщики Entware: `EN_aarch64-installer.tar.gz` (`50f0ead4…`) и
  `EN_mipsel-installer.tar.gz` (`f7fa2611…`) — внутри `entware*.lock.json`;
  скачиваются `build_entware.fetch` в `<cache>/installer.tar.gz`.
- Ported WR3000P / KeenBOOT KB-41: `lab/prepare_ported_wr3000p.py:EXPECTED`
  (SHA-256 + размер), `lab/fetch_lab_assets.sh`, workflow
  `ported-boot-experiment.yml` (те же `710e4a37…` / `8b8615b3…`).
- MT7621 Xiaomi R3G: `lab/mt7621/prepare_ported_mir3g.py:EXPECTED` (breed,
  firmware, uconfig, ustate, eeprom), `lab/mt7621/ci_assets.py` (выбор
  распакованных частей по SHA-256/размеру), workflows `mt7621-*`
  (breed `05ebb31f…`, firmware `05958b97…`, архив `Xiaomi-R3G.7z` — MD5
  `397e07a2…`). Для нового manifest SHA-256 архива
  `54fd4c00aea847687f6024a32725710452196165180cf9144c8af7d6bef5baaa` вычислен
  локально после проверки существующего MD5; workflow-проверка MD5 не
  ослаблялась и не заменялась.
- TeleMT: `lab/mt7621/telemt_lab.py` — `CORE_IPK_SHA`, `PANEL_IPK_SHA`,
  `CORE_ELF_SHA`, `PANEL_ELF_SHA`, `PINS`, `verify_ipk_dir`/`audit_ipk`
  (статический контракт IPK/ELF до гостя). Артефакты берутся из GitHub
  Actions artifacts `saymer-alt/entware-go` (run `43742529964` и
  `43948987955`) через `TELEMT_IPK_TOKEN`; без токена стадия штатно
  пропускается. В preflight не входят как сетевые URL (нужен токен), но
  их аудит остаётся обязательным ранним host-gate в workflow.
- Собственные release assets форка (`saymer-alt/router-emulator` v3.9–v4.1)
  лабораторией не потребляются; `fetch_lab_assets.sh` и workflows берут
  upstream-релизы `stavultras/router-emulator` (v4.1, исторический v3.8).
- Прочие закреплённые константы: `lab/kas_update_e2e.py:OLD_BODY_SHA256`
  (fixture тела KAS), `lab/mt7621/fixtures/*` (проверяются тестами),
  `lab/ported_e2e.py` (evidence firmware/keenboot SHA-256), `lab/mt7621/telemt_lab.py`
  и workflow-ссылки на immutable commit KAS/KNVR/QEMU.

### 1.3 Существующие механизмы fetch / mirror / cache / preflight

| Механизм | Что делает | Ограничения |
|---|---|---|
| `lab/build_entware.py:fetch` | allowlist `bin.entware.net`, bounded retries (502/503/504 и до 2×404), SHA-256 fail-closed, кэш по имени файла в `<cache>/<Filename>` | Нет content-addressed хранилища; кэш создаётся заново в private/workspace; при upstream re-spin падает уже после apt/QEMU-этапов |
| `lab/kas_mirror.py:assets` | allowlist `github.com`, `bin.magitrickle.dev`, fixture для `entware-go-release.json`, retries 502/503/504, SHA-256 fail-closed, кэш по `filename`; guest-facing `url` может быть `latest` | В базовом HEAD PR #122 `fetch_url` mihomo указывал на `latest`; в этой ветке он переведён на immutable-тег `mihomo-1.19.34-2` без изменения SHA-256 (как в уже проверенном коммите `36553b0`), guest `url` оставлен `latest` для совместимости маршрута. `entware-go-release.json` остаётся `latest` в API, но читается только из committed fixture. Нет локального CAS; падение после дорогой подготовки |
| `lab/mirror.py`, `KASMirror` | read-only loopback-раздача уже проверенных локальных файлов/маршрутов в гостя | Не является механизмом получения зависимостей |
| `lab/preflight.py` | **гостевой runtime-preflight** после загрузки QEMU: `ndmc` components, ext4, zram, iptables, tun, RCI, `opkg update`, proxy, DNS | Не проверяет host-зависимости, lock-файлы и хеши; работает уже после запуска QEMU |
| `lab/mt7621/ci_assets.py`, `prepare_ported_mir3g.py`, `prepare_ported_wr3000p.py` | Проверка SHA-256 + размера локальных частей/образов перед сборкой NAND | Только после скачивания; дублирует константы в разных файлах |
| `lab/mt7621/telemt_lab.py --audit-ipks` | Статический IPK/ELF-контракт до гостя | Только TeleMT, требует предварительного download-artifact |
| `lab/mt7621/kas_base_deps.py` | Проверка closure/метаданных MIPSel overlay | Только метаданные overlay, без сети/локальных копий |
| Actions Cache | Только собранные QEMU-бинарники (`ported-qemu-…-<hashFiles(patches)>`, `mipsel-…`) | Нет кэша зависимостей/пакетов; ключ по патчам, не по lock |
| Workflow `curl … | sha256sum -c` / `md5sum -c` | Проверка после скачивания | Нет единого раннего отчёта; при 404/дрейфе падение в середине job; MD5 у `Xiaomi-R3G.7z` и `ported-image-inspect` |

Последствия уже наблюдались в истории: `084886a`, `0156981` (повторный
repin aarch64 Entware/kas/knvr после re-spin feed без изменения версии),
`c623b11` (iptables), `36553b0` (mihomo `latest` ротировался, пришлось
переводить `fetch_url` на rollback-тег). Ни один из этих случаев не имел
единой ранней проверки до QEMU. В этой ветке дополнительно устранён
оставшийся mutable `latest` в `fetch_url` mihomo: выбран immutable
rollback-тег `mihomo-1.19.34-2`, SHA-256/IPK не менялись, `url` гостя не
менялся; это не repin хеша. `lab/test_dependency_preflight.py` проверяет,
что в `kas-assets.lock.json` больше нет mutable `latest` в `fetch_url`
записей без fixture.

## 2. Реализация (EXECUTE)

### 2.1 Единый Dependency Preflight / Doctor

`lab/dependency_preflight.py` (stdlib-only, Python ≥3.8) собирает записи из
существующих lock-файлов (без дублирования их содержимого) и нового
`lab/lab-assets.lock.json` (только недостающие внешние ассеты workflow,
хеши зеркалируют существующие пины; это проверяется тестом).

CLI:

```bash
python3 -m lab.dependency_preflight --profile ported \
  --store "$RUNNER_TEMP/dependency-store" \
  --json-out "$RUNNER_TEMP/dependency-preflight.json" \
  --text-out "$RUNNER_TEMP/dependency-preflight.txt"

python3 -m lab.dependency_preflight --profile all --offline --store /path/to/store
```

Профили: `openwrt`, `ported`, `knvr`, `mt7621`, `mt7621-kas-base`,
`ported-boot`, `all`. `--lock`/`--manifest` позволяют проверить отдельный
lock; `--cache` — существующий filename-кэш; `--full-check` — перекачать и
перехешировать upstream даже при наличии локальной копии. Для отладки и
синтетических тестов есть `--allow-host`/`--allow-http` (в production
используются только `https` и allowlist хостов).

> **RE-DEPENDENCY-02B:** добавлен режим Reproducibility (`--reproducibility`,
> включён в `run_ci_preflight`): проверенная локальная копия достаточна
> независимо от доступности upstream, повреждённые/отсутствующие обязательные
> копии блокируют запуск. Описанное ниже поведение с upstream-проверками —
> режим Upstream Audit (по умолчанию) и сохранено для PR #124
> `lab/upstream_audit.py`. См. `docs/RE-DEPENDENCY-02.md` §7.

Один проход проверяет **каждую** запись и не останавливается на первом
расхождении. Для записи проверяются:

1. **Метаданные lock**: формат SHA-256, размер, имя файла, `url ↔ Filename`,
   `Package/Version/Architecture`, feed, разрешённые scheme/host, безопасность
   fixture-пути, mutable-признаки URL.
2. **Согласованность между lock-файлами**: одинаковые
   `(Package, Version, Architecture)` не должны расходиться по SHA-256,
   размеру или имени.
3. **Локальные проверенные копии**: content-addressed store (полная проверка
   размера и SHA-256 при каждом обращении), legacy filename-кэш (`--cache`,
   тоже с проверкой; повреждённый файл не перезаписывается и даёт отказ),
   committed fixture.
4. **Upstream availability/размер/SHA-256**: для пакетов — `Packages.gz`
   соответствующего feed (одна загрузка индекса на feed за проход) и
   сравнение метаданных; при отсутствии локальной копии — GET байтов с
   проверкой размера/SHA-256 и записью только проверенных байтов в store.
   Для остальных ассетов без локальной копии — GET; при наличии локальной
   проверенной копии — HEAD (доступность и `Content-Length`) без лишней
   загрузки, если не задан `--full-check`.
5. **Mutable latest**: если `fetch_url` содержит сегмент `latest` и нет
   fixture, запись принимается только при наличии проверенной локальной
   копии (store/cache/после успешной загрузки); иначе `UNKNOWN`
   (`mutable_latest_without_verified_local_copy`). `url` гостя с `latest`
   при immutable `fetch_url` — только warning.

Статусы (ровно требуемый набор):

| Статус | Значение |
|---|---|
| `VERIFIED` | метаданные согласованы, есть проверенный источник (fixture/store/cache/скачанные байты/feed-индекс + локальная копия/HEAD) |
| `MISSING` | HTTP 404 (артефакт или feed-индекс), отсутствует fixture, либо `--offline` без проверенной локальной копии |
| `HTTP_ERROR` | не-404 HTTP-ошибка, timeout, отказ соединения, недоступность feed-индекса |
| `DIGEST_MISMATCH` | SHA-256 байтов не совпал с lock (скачанные, store, cache, fixture, конфликт lock-файлов) |
| `SIZE_MISMATCH` | размер не совпал с `Size` (скачанные, store, cache, fixture, `Content-Length` HEAD, конфликт lock-файлов) |
| `UPSTREAM_DRIFT` | feed-индекс показывает для того же `Package/Version` другие SHA-256/Size/Filename, изменившуюся версию или удаление пакета |
| `UNKNOWN` | некорректные метаданные/происхождение lock, symlink/не-regular объект, mutable `latest` без локальной копии, прочая неопределённость |

Итог `ok=false` при любом статусе кроме `VERIFIED`; CLI возвращает 1
(fail closed) и печатает человекочитаемый отчёт; JSON и текст пишутся в
`--json-out`/`--text-out`. Lock-файлы не изменяются, автоматического repin
нет ни в preflight, ни в store.

### 2.2 Неизменяемое хранилище

`lab/content_store.py` — минимальный content-addressed store:

- Адрес объекта: `<root>/sha256/<первые 2 hex>/<полные 64 hex>`;
  соответствие только SHA-256 из lock-файла.
- Запись только новых объектов: временный файл в том же каталоге, `fsync`,
  `chmod 0444`, атомарная публикация `os.link` (не перезаписывает
  существующий объект). При гонке/существующем объекте — повторная полная
  проверка; повреждённый объект никогда не перезаписывается и не удаляется
  автоматически — `StoreIntegrityError`/fail closed.
- Повторное использование только после проверки размера (если задан) и
  SHA-256; symlink и не-regular файлы отвергаются; `restore` не
  перезаписывает существующий destination.
- `put_bytes`/`put_file` отказываются принимать байты, не совпадающие с
  ожидаемым SHA-256/размером: новый hash не становится доверенным
  автоматически, API для изменения lock-файлов отсутствует.
- Работа без сети: `restore`/`inspect` полностью локальны.
- Интеграция с существующим fetch (минимальная): при заданном
  `LAB_DEPENDENCY_STORE` `build_entware.fetch` и `kas_mirror.assets` сначала
  пытаются восстановить проверенный объект из store, а после успешной
  проверки скачанных байтов кладут его в store; без переменной окружения
  поведение и сообщения об ошибках прежние. `kas_mirror.assets` получил
  необязательный `lock_path` для тестов/локалей.
- Store не коммитится в Git (`.lab-deps/` добавлен в `.gitignore`),
  не публикуется в GitHub Releases/artifacts, не содержит бинарников в
  репозитории; в CI используется эфемерный каталог `$RUNNER_TEMP/dependency-store`.

### 2.3 Сравнение вариантов хранения

| Вариант | Оценка | Решение |
|---|---|---|
| Локальное ФС CAS (`lab/content_store.py`) | 0 ₽, offline, без внешних зависимостей, проверка каждого объекта, нет публикации | **Выбрано**; в CI — эфемерный каталог runner, локально — `.lab-deps/` или любой путь |
| GitHub Actions Cache | Бесплатный лимит обычно 10 ГБ на репозиторий, 7 дней eviction; удобно для повторного использования между запусками, но это хранение вне репозитория и требует согласования политики/лицензий для прошивок | **Отложено** до согласования политики; store-код и CLI к нему готовы (достаточно подключить restore/save с ключом по sha256 lock-файлов) |
| GitHub Releases | Публикация артефактов, требует лицензионного согласия, mutable-редактирование ассетов, отдельные бинарники | **Не используется** для хранения; preflight лишь читает существующие upstream-релизы |
| Git / Git LFS | Большие бинарники в истории Git запрещены условием; LFS не решает offline-проверку и лицензии | **Отклонено** |
| Внешний S3 / платный кэш / OCI | Платный сервис/секреты/сетевая зависимость | **Отклонено** (Simple First, без обязательных платных сервисов) |

### 2.4 Оценка затрат на хранение

- Сумма заявленных размеров пакетов в 5 пакетных lock-файлах — 32 818 301 Б
  (31,3 МиБ) до дедупликации по SHA-256; `kas-assets.lock.json` — 7 записей
  (mihomo IPK ~13,3 МБ + magitrickle ~1–2 МБ + мелкие индексы/fixture).
- `lab-assets.lock.json` — 152 967 302 Б (145,9 МиБ) по сумме всех 10
  записей, включая обе версии emulator; один профиль использует меньше:
  `openwrt` ≈ 15,3 МБ, `ported` ≈ 72 МБ, `knvr` ≈ 93 МБ, `mt7621` ≈ 68,5 МБ.
- Полный дедуплицированный store всех профилей — ориентировочно ≤ 200 МБ.
  На локальном диске/`$RUNNER_TEMP` стоимость 0; в GitHub Actions Cache
  такой объём укладывается в типовой бесплатный лимит (проверять текущий
  тариф GitHub перед включением персистентного кэша; при платной ставке
  стоимость = 0,2 ГБ × ставка провайдера). Платные сервисы не требуются.

## 3. Интеграция CI

Workflow-файлы `.github/workflows/*.yml` не изменялись (и не отключались):
ранняя проверка встроена в уже выполняемые точки входа CI через
`--ci-auto`/`run_ci_preflight`:

| Workflow (env) | Профиль | Ранняя точка входа до QEMU |
|---|---|---|
| `keenetic-lab.yml` (job `openwrt-boot-reset`, без unittest) | `openwrt` | `lab/build_qemu.sh` при cache miss (до сборки QEMU), иначе `lab/run.py:main` до запуска QEMU |
| `ported-entware-kas.yml` | `ported` | `unittest discover` (`CiDependencyPreflightHookTests`) до QEMU; плюс hook в `lab/build_qemu.sh` |
| `knvr-e2e.yml` | `knvr` | `unittest discover` до QEMU; плюс hook в `lab/build_qemu.sh` |
| `mt7621-cloud-lab.yml` | `mt7621` | `unittest discover` до QEMU; плюс hook в `lab/mt7621/build_qemu_mipsel.sh`/`lab/run.py` |
| `mt7621-kas-smoke.yml` | `mt7621` | `unittest discover` до QEMU; плюс hook в `lab/mt7621/build_qemu_mipsel.sh` |
| `mt7621-kas-base-ipk-lab.yml` | `mt7621-kas-base` | `unittest discover` до QEMU; плюс hook в `lab/mt7621/build_qemu_mipsel.sh` |
| `mt7621-kas-ext-utils-lab.yml` | `mt7621` | `unittest discover` до QEMU; плюс hook в `lab/mt7621/build_qemu_mipsel.sh` |
| `mt7621-telemt-lab.yml` (job `real-guest-telemt`) | `mt7621` | `unittest discover` до QEMU; плюс hook в `lab/mt7621/build_qemu_mipsel.sh` |
| `ported-boot-experiment.yml` | `ported-boot` | `lab/run.py:main` до запуска QEMU |
| `keenetic-lab.yml` job `harness-unit` | — | пропуск: unit-job без QEMU; QEMU-job проверяется своими hook'ами |
| `build.yml`, `upstream-watch.yml`, `ported-image-inspect.yml` | — | не лабораторные QEMU-этапы, профиль не выбран |

Механика:

- `CiDependencyPreflightHookTests` в `lab/test_dependency_preflight.py`
  определяет workflow по `GITHUB_WORKFLOW_REF`/`GITHUB_WORKFLOW` и
  `GITHUB_JOB`, вызывает `run_ci_preflight()` и падает с полным
  человекочитаемым отчётом при любом статусе кроме `VERIFIED`.
- `lab/build_qemu.sh`, `lab/mt7621/build_qemu_mipsel.sh` и `lab/run.py:main`
  при `GITHUB_ACTIONS=true` вызывают
  `python3 -m lab.dependency_preflight --ci-auto` (для локальных запусков
  hook ничего не делает).
- `run_ci_preflight` пишет `$RUNNER_TEMP/dependency-preflight.json`,
  `dependency-preflight.txt` и `dependency-preflight.profile`, добавляет
  полный отчёт в `$GITHUB_STEP_SUMMARY`, экспортирует
  `LAB_DEPENDENCY_STORE=$RUNNER_TEMP/dependency-store` через `$GITHUB_ENV`
  (последующие `build_entware.fetch`/`kas_mirror.assets` восстанавливают
  проверенные пакеты из store без повторной сети в том же job) и при
  повторном вызове в том же job переиспользует уже готовый отчёт.
- При нарушении целостности шаг падает fail closed до QEMU с полным
  диагностическим отчётом в логе и step summary; JSON-файл и его путь
  печатаются в логе (отдельный artifact не публикуется, чтобы не менять
  workflow-файлы). Существующие `curl`/`sha256sum -c`/`md5sum -c` и
  хост-аудиты TeleMT оставлены без изменений.

## 4. Тестирование

Новые тесты (stdlib unittest, синтетические fixtures, локальный scripted
HTTP-сервер, без реальной сети):

- `lab/test_content_store.py` — write-once, проверка при повторном
  использовании, отказ при неверном SHA/размере, повреждённый объект не
  перезаписывается, symlink/destination защита, offline env.
- `lab/test_dependency_preflight.py` (26 активных + 1 CI-hook) — корректный пакет; HTTP 404 → `MISSING`;
  изменение пакета без изменения версии (`UPSTREAM_DRIFT`); несовпадение
  SHA-256; несовпадение размера; повреждение локального кэша; недоступность
  upstream (`HTTP_ERROR`); offline-работа с проверенным store без сети;
  несколько расхождений за один проход; отсутствие автоматического repin
  (lock bytes/mtime неизменны, новые хеши не сохраняются); конфликт
  lock-файлов; mutable `latest`; fixture; CLI JSON/text отчёты и коды
  возврата; соответствие `lab-assets.lock.json` существующим пинам;
  интеграция store с `build_entware.fetch` и `kas_mirror.assets`.

Команды и результат (2026-12-19, Python 3.8.13):

```text
python3 -m unittest lab.test_content_store lab.test_dependency_preflight -v
Ran 27 tests ... OK (skipped=1)

python3 -m unittest discover -s lab -p 'test*.py' -q
Ran 363 tests ... FAILED (errors=1, skipped=3)
```

Полный набор: 363 теста (336 исходных + 27 новых), единственная ошибка — известная до изменений локальная
TLS-проверка `test_kas_mirror.test_committed_sources_remain_data_and_tls_checks_hostname`
(`SSLCertVerificationError` на этом хосте; тот же результат был на исходном
HEAD PR #122: 336 тестов, 1 error, 2 skip). Все 26 новых тестов зелёные; 27-й — CI-hook, локально skipped (в Actions запускает preflight).
CI-прогоны выполняются на GitHub Actions; статус фиксируется в PR.

Фактическая online-проверка upstream на 2026-12-19 (без изменения lock-файлов,
без автоматического repin):

- aarch64 `entware.lock.json`, `kas-packages.lock.json`, `knvr-packages.lock.json` —
  метаданные и `Packages.gz` совпадают с lock (0 расхождений).
- `entware-mipselsf.lock.json` — 9 из 25 пакетов разошлись с текущим
  `mipselsf-k3.4/Packages.gz` (re-hash без смены версии, `dropbear`
  2026.94-4 → 2026.94-4a, старый файл 404).
- `mt7621/kas-base-mipsel.lock.json` — 9 из 11 записей разошлись
  (`cron`, `curl`, `iptables`, … re-hash/размер).
- `kas-assets.lock.json` — `mihomo` immutable rollback-тег доступен
  (Content-Length 13 317 150), `entware-go-release.json` fixture
  проверяется offline; magitrickle upstream уже 0.9.2-1: два pinned IPK
  0.8.2-1 отвечают 404, `Packages.gz` изменился (preflight даст
  `MISSING`/`DIGEST_MISMATCH`).
- `profile openwrt` online с пустым store: 2/2 VERIFIED после загрузки; повторный
  online с локальным store: 2/2 VERIFIED по HEAD за ~1,5 с; offline с тем же
  store: 2/2 VERIFIED.

Эти расхождения — ожидаемый fail-closed сигнал: в задаче не выполнялся
owner-approved repin MIPSel/magitrickle lock-файлов, поэтому ранний preflight
для профилей `ported`/`mt7621`/`mt7621-kas-base` остановит соответствующие
workflow до QEMU с полным JSON/text-отчётом и ссылкой на конкретные записи.

## 5. Ограничения

- Политика хранения и лицензий не согласована: реальные артефакты и
  прошивки никуда не публикуются; `lab-assets.lock.json` содержит только
  URL/размеры/SHA-256, не бинарники; store в CI эфемерный, без
  персистентного Actions Cache.
- В CI из-за неизменённых workflow-файлов JSON-отчёт лежит в
  `$RUNNER_TEMP/dependency-preflight.json` (путь в логе), а полный текст
  доступен в логе и `$GITHUB_STEP_SUMMARY`; отдельный artifact не
  загружается.
- Если есть проверенная локальная копия, online-режим по умолчанию делает
  HEAD (доступность/`Content-Length`), а SHA-256 проверяет у локальной
  копии; для перепроверки удалённых байтов нужен `--full-check`.
- Feed-индекс Entware не подписан; окончательный SHA-256-контроль байтов
  остаётся в `build_entware.fetch`/`kas_mirror.assets` fail-closed.
- TeleMT IPK требуют `TELEMT_IPK_TOKEN` и GitHub Actions artifact; их
  статический аудит остаётся отдельным обязательным host-gate, в сетевой
  preflight они не входят.
- Legacy MD5-пины (`Xiaomi-R3G.7z` в существующих workflow-проверках и
  `ported-image-inspect.yml`) не заменялись; SHA-256 архива добавлен в
  manifest после проверки MD5. `ported-image-inspect.yml` остаётся
  inspection-only и в профили не входит.
- Git-зависимости (QEMU source tag/commit, серия патчей, KAS/KNVR refs)
  проверяются существующими checkout/`git am`/revision-контрактами; сетевой
  preflight проверяет только HTTP-артефакты.
- Никакого автоматического repin: при `UPSTREAM_DRIFT`/`DIGEST_MISMATCH`
  требуется ручное решение владельца.
- Merge PR, релиз и изменение `VERSION` не выполнялись; ветка
  `sync/upstream-v4.2` не изменялась.

## 6. GitHub и доказательства

- Ветка: `feature/dependency-integrity-preflight`, создана от точного
  `015698171b36b52bddf2c2e5cd6d4d9793f4bc10` (HEAD PR #122).
- Draft PR создаётся отдельно от PR #122 (без merge, релиза и изменения
  `VERSION`); точный SHA коммита, ссылка на Draft PR и результат одного
  запроса состояния CI после push фиксируются в итоговом отчёте задачи и
  описании Draft PR.
- Ветка `sync/upstream-v4.2` не изменялась; GitHub-авторизация сохранена.

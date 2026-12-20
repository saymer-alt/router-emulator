# RE-DEPENDENCY-03 — постоянное хранилище лабораторных артефактов

**Дата:** 2026-12-19 · **Режим:** RESEARCH → DESIGN → EXECUTE → TEST → RECORD
**Ветка:** `feature/persistent-artifact-store` (PR #124, base `main`)
**База ветки:** `main` = `836a90563b7ff3e32aa99d253f9cede9f6ab1226` после синхронизации
(merge-коммит `d7fe7705d079beb5f482c54c0dacd330677f937b`; исходный HEAD `12dbd31899e5367a1d924b87dfe57ca137f74caa` был от `362bf8a`)
**Предлагаемый репозиторий хранилища:** `saymer-alt/router-emulator-lab-assets` (приватный; **не создавался**)
**Статус:** механизмы восстановления, резервного копирования, read-only аудита и синтетические тесты реализованы; ветка синхронизирована с актуальным `main` (RE-DEPENDENCY-04), все исправления RE-DEPENDENCY-02B (Reproducibility, Upstream Audit, безопасный telnet reconnect) сохранены. Репозиторий хранилища не создавался, реальные пакеты и прошивки не публиковались, PR #122/#123 не изменялись, merge и релиз PR #124 не выполнялись.

> **Актуализация RE-DEPENDENCY-05:** приватный репозиторий `saymer-alt/router-emulator-lab-assets` создан, immutable releases включены, release `cas-20261219-batch1` опубликован с 5 ALLOWED OSS-объектами (Router Emulator 3.8/4.1 + presets, MediaMTX), `lab/artifact-store.lock.json` наполнен и проверен restore/backup/Reproducibility-приёмкой. См. `docs/RE-DEPENDENCY-05.md` и `docs/RE-DEPENDENCY-05-registry.tsv`.

## 1. Анализ существующего `lab/content_store.py` (PR #123)

`lab/content_store.py` — локальное write-once SHA-256 content-addressed хранилище:

| Свойство | Реализация |
|---|---|
| Адрес объекта | `<root>/sha256/<первые 2 hex>/<полные 64 hex>` |
| Проверка при повторном использовании | полная проверка размера (если задан) и SHA-256 через `inspect()` |
| Запись | временный файл в том же каталоге, `fsync`, `chmod 0444`, атомарная публикация `os.link`; существующий объект не перезаписывается |
| Ошибка существующего объекта | `StoreIntegrityError`, повреждённый объект не удаляется и не перезаписывается |
| Защита путей | отвергаются symlink-объекты, symlink/существующий destination при `restore()` |
| Ограничение | нового hash нельзя принять без ожидаемого SHA-256; API изменения lock-файлов отсутствует |
| Сеть | `inspect()`/`restore()` полностью локальны; `ContentStore.from_env()` читает `LAB_DEPENDENCY_STORE` |
| Пробел | нет удалённого источника, закреплённого манифеста, резервной копии и механизма восстановления после очистки runner/локального кэша |

Недостающее звено — не локальная проверка (она уже fail-closed), а **восстановление проверенных байтов** после ротации внешних feed и без ручного участия. `lab/content_store.py` в этой задаче не изменялся.

## 2. Проект постоянного хранилища на GitHub Releases

### 2.1 Адресация и раскладка

- Репозиторий: приватный `saymer-alt/router-emulator-lab-assets` (создаётся только после согласования политики хранения и лицензий).
- Объект адресуется только по SHA-256; имя release-asset строго равно 64-символьному lowercase hex SHA-256 (`asset_name == sha256`).
- Локальный CAS остаётся прежним: `<root>/sha256/<aa>/<sha256>`.
- GitHub Release — неизменяемый пакет (batch) с тегом `cas-<YYYYMMDD>-<batch>`; в одном release до 1000 объектов, каждый объект строго меньше 2 GiB (лимиты GitHub).
- В Git коммитится только JSON-манифест `lab/artifact-store.lock.json`; бинарники в Git-историю не добавляются. Начальный манифест пустой (`releases: []`), пока нет согласованных объектов.

### 2.2 Закреплённый манифест

Формат (`schema: 1`):

```json
{
  "schema": 1,
  "repository": "saymer-alt/router-emulator-lab-assets",
  "policy": "lab/artifact-policy.json",
  "releases": [
    {
      "tag": "cas-20261220-batch1",
      "immutable": true,
      "objects": [
        {
          "sha256": "<64 hex>",
          "size": 12345,
          "asset_name": "<тот же 64 hex>",
          "asset_id": 123456789,
          "category": "oss_binary",
          "license": "MIT",
          "redistribution": "allowed",
          "source_url": "https://upstream.example/release/artifact",
          "evidence_url": "https://upstream.example/LICENSE"
        }
      ]
    }
  ]
}
```

`asset_id` необязателен, но если указан — восстановление требует точного совпадения id. `immutable` обязан быть `true` при действующей политике. Валидатор также проверяет:

- `repository` совпадает с разрешённым в `lab/artifact-policy.json` (default-deny);
- допустимые категории (`oss_binary`, `oss_package`, `oss_index`, `oss_script`, `test_fixture`);
- запрещённые категории (`vendor_firmware`, `closed_component`, `unknown_license`, `proprietary`) и запрещённые значения лицензии (`proprietary`, `unknown`, `noassertion`, `none`);
- `redistribution == "allowed"`, непустые `license`, `source_url` и `evidence_url` (только `https`), корректные SHA-256/размер, отсутствие дублей SHA-256;
- лимиты GitHub: ≤ 1000 объектов в release, размер объекта < 2 GiB.

### 2.3 Публикация (проект; не выполнялась)

1. Владелец создаёт приватный репозиторий `saymer-alt/router-emulator-lab-assets` и включает **immutable releases**.
2. Для нового batch создаётся **draft** release, в него загружаются только объекты, прошедшие проверку лицензии и политики; имя asset = SHA-256; после загрузки сверяются размер и SHA-256.
3. Draft публикуется; с этого момента assets и tag неизменяемы. Новые объекты добавляются только в новый release, старые assets не заменяются и не удаляются.
4. В `router-emulator` добавляется запись в `lab/artifact-store.lock.json` с тегом, `sha256`, `size`, `asset_id`, лицензией и ссылками на источник/лицензию; коммитится только JSON.
5. Загрузчик в этой задаче намеренно не включён: до согласования лицензий и политики он не должен давать возможность публикации.

## 3. Восстановление локального CAS из GitHub Releases

Реализация: `lab/artifact_store.py`, команда `restore`.

Порядок для каждого объекта манифеста:

1. Проверка манифеста и политики (до любых сетевых действий).
2. Локальный `ContentStore.inspect(sha256, size)`: проверенный объект переиспользуется без сети; повреждённый локальный объект — ошибка без перезаписи и без скачивания.
3. Если объекта нет: GitHub API `GET /repos/{owner}/{repo}/releases/tags/{tag}`; проверяются тег, отсутствие `draft`, `immutable == true`, наличие ровно одного asset с именем `sha256`, `state=uploaded`, размер, `digest` (если API его отдал), закреплённый `asset_id`.
4. Скачивание asset через API (`Accept: application/octet-stream`) с ограничением размера, таймаутом и ретраями только для 429/502/503/504; разрешённые хосты — GitHub/`objects.githubusercontent.com`/`release-assets.githubusercontent.com`; при redirect на другой хост заголовок `Authorization` удаляется.
5. Байты пишутся во временный файл; обязательная проверка размера и SHA-256; только затем `ContentStore.put_file()` повторно проверяет SHA-256/размер и атомарно публикует объект.
6. Любое несовпадение (размер, SHA-256, имя, `asset_id`, метаданные release, сбой загрузки) — fail closed для объекта и ненулевой итог; повреждённые байты в CAS не попадают.

Токен читается только из переменной окружения `LAB_ARTIFACT_STORE_TOKEN` (имя можно изменить через `--token-env`), не передаётся аргументом командной строки и не печатается в отчётах. Есть режимы `--offline` (только проверенный локальный CAS) и `--dry-run` (проверка манифеста и локального состояния без сети).

```bash
python3 -m lab.artifact_store validate-manifest \
  --manifest lab/artifact-store.lock.json

export LAB_ARTIFACT_STORE_TOKEN='<fine-grained token: Contents read only>'
python3 -m lab.artifact_store restore \
  --manifest lab/artifact-store.lock.json \
  --store "$RUNNER_TEMP/dependency-store"

python3 -m lab.artifact_store restore \
  --manifest lab/artifact-store.lock.json \
  --store "$RUNNER_TEMP/dependency-store" --offline
```

Пока `lab/artifact-store.lock.json` пуст, `restore` не делает сетевых запросов и завершается успешно с `total=0`. После наполнения манифеста восстановление можно выполнять перед `python3 -m lab.dependency_preflight --profile <имя> --reproducibility --store ...` (режим Reproducibility из RE-DEPENDENCY-02B принимает проверенный локальный CAS без обращения к upstream; `--offline` также сохранён). Существующие workflow в этой задаче не изменялись.

## 4. Резервное копирование на MOSTech и восстановление без GitHub

Реализация: `lab/artifact_store.py`, команды `backup` и `restore-backup`.

Backup — самодостаточный каталог на файловой системе MOSTech (путь выбирает оператор; фактическое копирование реальных артефактов не выполнялось):

```text
<backup-root>/
  backup-manifest.json
  manifests/<sha256 манифеста>.json
  sha256/<aa>/<sha256>              # тот же CAS-формат, что у ContentStore
```

- `backup` берёт один или несколько закреплённых манифестов, проверяет политику и **все** объекты в локальном CAS; при отсутствии/повреждении хотя бы одного объекта индекс backup не создаётся/не обновляется.
- Копирование выполняется через `ContentStore(backup_root).put_file(...)`: write-once, повторная проверка SHA-256/размера, существующий повреждённый объект не перезаписывается.
- `backup-manifest.json` хранит `created_at`/`updated_at`, список объектов (`sha256`, `size`), список манифестов (`name`, `sha256`, `size`) и суммарный размер. Повторный запуск инкрементально добавляет новые манифесты/объекты и сохраняет уже накопленные.
- `restore-backup --check-only` только проверяет backup; `restore-backup` без сети и без GitHub проверяет каждый объект backup по SHA-256/размеру, каждый сохранённый манифест по SHA-256, затем копирует проверенные объекты в локальный CAS. Существующий повреждённый объект локального CAS не перезаписывается.
- Восстановление из backup не требует токена, GitHub API и доступа к внешним package feeds.

```bash
python3 -m lab.artifact_store backup \
  --manifest lab/artifact-store.lock.json \
  --store .lab-deps \
  --backup-root /path/on/MOSTech/router-emulator-lab-assets-backup

python3 -m lab.artifact_store restore-backup \
  --backup-root /path/on/MOSTech/router-emulator-lab-assets-backup \
  --store .lab-deps --check-only

python3 -m lab.artifact_store restore-backup \
  --backup-root /path/on/MOSTech/router-emulator-lab-assets-backup \
  --store .lab-deps
```

## 5. Read-only аудит upstream drift и предложения repin

Реализация: `lab/upstream_audit.py`, команда `python3 -m lab.upstream_audit`.

- Использует существующие сборщики lock-записей и проверки `lab.dependency_preflight` (без записи в store, `store=None`), поэтому lock-файлы открываются только на чтение.
- Для каждой записи фиксирует `VERIFIED` либо расхождение (`UPSTREAM_DRIFT`, `DIGEST_MISMATCH`, `SIZE_MISMATCH`, `MISSING`, `HTTP_ERROR`, `UNKNOWN`).
- Для расхождений формирует `proposed` только как черновик для владельца: `sha256`, `size`, `version`, `filename`, `url`/`fetch_url`, `notes`, `observed_upstream`; для пакетов учитывает изменения feed-индекса (включая вывод нового имени файла и URL из контракта `Package_Version_Architecture.ipk`), для прямых URL — фактические SHA-256/размер только после полной загрузки.
- Каждый элемент содержит `requires_owner_approval: true` и `auto_apply: false`; при недостатке данных или неоднозначности состояние `incomplete`/`no_repin`, а не готовый pin.
- Вывод пишется только в явно указанные `--json-out`/`--text-out`/`--md-out`; путь вывода, совпадающий с любым входным lock-файлом (в том числе через symlink), отвергается. Автоматического изменения lock-файлов нет.

```bash
python3 -m lab.upstream_audit --profile all \
  --json-out /tmp/upstream-audit.json \
  --md-out /tmp/upstream-audit.md \
  --text-out /tmp/upstream-audit.txt
```

`--lock`/`--manifest` позволяют проверить отдельный набор; `--allow-host`/`--allow-http` предназначены только для синтетических тестов. Аудит не заменяет ручное решение владельца о repin.

## 6. Лицензии и условия распространения (проверка 2026-12-19)

Проверены GitHub API/README/индексы upstream. Решение по всем реальным объектам — **не публиковать до утверждения политики и object-level проверки**; `lab/artifact-policy.json` действует по принципу default-deny.

| Тип артефактов | Примеры | Лицензия/условия (факт проверки) | Решение для хранилища |
|---|---|---|---|
| Router Emulator releases | v3.8/v4.1 tar+presets | GitHub API: `stavultras/router-emulator` — `GPL-2.0`; README репозитория: `GPL-2.0-or-later`, образы прошивок в репозиторий не входят и имеют собственные лицензии | Условно допустимо после утверждения политики: только неизменённый upstream-релиз, с source URL и license evidence |
| Пакеты и installer Entware | 5 lock-файлов, 101 запись пакетов | `Entware/Entware` API: `NOASSERTION`; `Entware/entware-packages` — `GPL-2.0`; в `Packages.gz` лицензии различаются по пакетам (GPL-3.0-with-GCC-exception, MIT, GPL-3.0-or-later, GPL-2.0, Unlicense, BSD, Apache-2.0, Zlib, LGPL, …). На 2026-12-19: 99/101 записей найдены в индексах, 90 имеют поле `License`, 11 записей без него (`entware-release`, `locales`, `opt-ndmsv2`, `cron`), 2 записи отсутствуют в текущем индексе из-за drift (`dropbear 2026.94-4`, `nano 9.3-3`) | Только поштучная проверка лицензии; записи без `License` и проприетарно выглядящие (`opt-ndmsv2`) — deny до evidence; смешанные лицензии не считать автоматически разрешёнными |
| Mihomo IPK | `mihomo_1.19.34-2_aarch64-3.10.ipk` из `saymer-alt/entware-go` | `saymer-alt/entware-go` API: `GPL-2.0`; upstream `MetaCubeX/mihomo` API: `MIT`; asset опубликован 2026-11-19 | Условно допустимо после проверки состава IPK и сохранения license/source notice |
| MagiTrickle | 2 IPK, `add_repo.sh`, `Packages.gz` | `MagiTrickle/MagiTrickle` API: `GPL-3.0`; у `add_repo.sh` явный лицензионный заголовок не обнаружен; по данным RE-DEPENDENCY-01 часть закреплённых IPK уже отсутствует upstream | Не публиковать до отдельной проверки скрипта/пакетов и решения по repin |
| MediaMTX | `mediamtx_v1.21.3_linux_amd64.tar.gz` | GitHub API `bluenviron/mediamtx`: `MIT` | Условно допустимо после утверждения политики и сохранения license notice |
| Прошивки Ported WR3000P 5.1.8, Xiaomi R3G 5.1.8, Xiaomi-R3G.7z, KeenBOOT KB-41 | ассеты `lab-assets.lock.json` | Явная лицензия на перераспространение не найдена; README проекта прямо указывает, что прошивки производителей сохраняют собственные лицензии | **Запрещено** (`vendor_firmware`/`closed_component`) без письменного разрешения правообладателя |
| Breed bootloader | `breed-mt7621-xiaomi-r3g.bin` | На `breed.hackpascal.net` указан copyright Weijie Gao, явной лицензии не найдено | **Запрещено** (`unknown_license`) до подтверждения лицензии/разрешения |
| Синтетические тестовые данные | генерируются тестами | Собственные тестовые байты, не третьи стороны | Разрешены только для `test_fixture` тестов; в реальный remote не публикуются |
| Код и документация `router-emulator` | `lab/`, `docs/` | `GPL-2.0-or-later` (LICENSE/README репозитория) | В Git как исходный код; в release-store не требуется |

Итог: для 5 внешних ассетов `lab-assets.lock.json` (прошивки/Breed) и части Entware/MagiTrickle действует запрет или ручная проверка. Автоматический allowlist ограничен политикой и обязательными `license`/`evidence_url`; без явного решения владельца ничего не публикуется.

## 7. GitHub: лимиты, бесплатное хранение, стоимость и минимальные права

Проверено по официальной документации 2026-12-19:

- [About releases](https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases): до **1000 release assets** на один release; каждый файл **строго меньше 2 GiB**; ограничения на общий размер release и трафик не указано (страница: «There is no limit on the total size of a release, nor bandwidth usage»).
- [Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases): после публикации immutable release assets и тег нельзя изменить/удалить; рекомендуется создавать draft, прикреплять все assets, затем публиковать. GitHub создаёт release attestation. Это обязательное условие политики (`require_immutable_releases: true`).
- [REST API release assets](https://docs.github.com/en/rest/releases/assets): API поддерживает `digest`/`size`/`state`; asset можно получить по id, загрузка использует upload URL и требует прав на запись в репозиторий.
- [Управление personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) и [fine-grained permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens): для доступа к приватному репозиторию рекомендуется fine-grained PAT, ограниченный одним репозиторием.

Оценка объёма и стоимости:

| Показатель | Значение |
|---|---|
| Пакетные lock-файлы (5 файлов, до дедупликации) | 32 818 301 Б (31,3 МиБ) по 101 записи |
| Уникальные пакетные объекты по SHA-256 | 27 809 377 Б (26,5 МиБ), 85 объектов |
| `lab-assets.lock.json` (10 записей) | 152 967 302 Б (145,9 МиБ), включая обе версии emulator и прошивки |
| Из них запрещённые/непроверенные прошивки и Breed (5 записей) | 94 605 327 Б (90,2 МиБ) — не хранить без разрешения |
| Ориентир по разрешённым после проверки lab-ассетам | 58 361 975 Б (55,7 МиБ): emulator 3.8/4.1 + presets + mediamtx |
| KAS-ассеты | mihomo IPK 13 317 150 Б; остальные мелкие/≈1–4 МБ; точный размер определяется при проверке лицензий |
| Полный будущий CAS (при согласовании всех разрешённых типов) | ориентировочно ≈ 100–110 МБ; верхняя оценка со всеми lab-ассетами и будущими батчами ≤ 200–300 МБ |
| GitHub Releases | 0 ₽: отдельной платы за release assets и трафик по документации нет; лимиты 2 GiB/asset и 1000 assets/release с запасом |
| MOSTech backup | 0 ₽ дополнительно: существующий диск, ≈ 0,2–0,5 ГиБ с запасом на будущие батчи; оплачиваемых сервисов нет |
| CI | новых платных сервисов нет; восстановление — несколько HTTPS-запросов на объект/батч |

Аутентификация CI с минимальными правами:

| Сценарий | Механизм | Права |
|---|---|---|
| Восстановление в CI/локально | fine-grained PAT (или GitHub App installation token) только на `saymer-alt/router-emulator-lab-assets`, хранится в secret/environment secret, передаётся через `LAB_ARTIFACT_STORE_TOKEN` | `Contents: Read` (Metadata read выдаётся автоматически); без `Actions`, `Administration`, `Workflows`, `Packages`; классический PAT с широкими scope не требуется |
| Публикация (отдельный ручной процесс после согласования) | отдельный fine-grained PAT/App token только на assets-репозиторий в защищённом environment с ручным подтверждением; либо job-level `permissions: contents: write` внутри самого assets-репозитория | `Contents: Read and write` только на assets-репозиторий; без доступа к `router-emulator` на запись. Если коммит-цель release меняет `.github/workflows/`, REST-документация требует также Workflows write — этого следует избегать, не меняя workflow в assets-репозитории |
| `GITHUB_TOKEN` в `router-emulator` | не может писать в другой репозиторий; для чтения приватного assets-репозитория нужен отдельный secret | не расширять права `GITHUB_TOKEN` всего workflow |

Текущая GitHub-авторизация (`gh auth status`) не изменялась.

## 8. Реализация и проверка

Добавлено в отдельную ветку:

- `lab/artifact_store.py` — валидация политики/манифеста, GitHub Release client с redirect-защитой, `restore`, `backup`, `restore-backup`, CLI;
- `lab/upstream_audit.py` — read-only аудит drift и генерация предложений repin;
- `lab/artifact-policy.json`, `lab/artifact-store.lock.json` (пустой стартовый манифест);
- `lab/test_artifact_store.py`, `lab/test_upstream_audit.py` — 25 синтетических тестов (без реальной сети и без реальных бинарников; включая 2 интеграционных теста Artifact Store → `ContentStore` → `lab.dependency_preflight --reproducibility`);
- `docs/RE-DEPENDENCY-03.md` — этот отчёт.

Команды и результаты (2026-12-19, Python 3.8.13, после синхронизации с `main`):

```text
python3 -m unittest lab.test_artifact_store lab.test_upstream_audit -v
Ran 25 tests ... OK

python3 -m unittest lab.test_artifact_store lab.test_upstream_audit \
  lab.test_dependency_preflight lab.test_content_store lab.test_runner -q
Ran 115 tests ... OK (skipped=1)

python3 -m unittest discover -s lab -p 'test*.py' -q
Ran 403 tests ... FAILED (errors=1, skipped=3)
```

Единственная ошибка полного набора — известная локальная TLS-проверка `test_kas_mirror.test_committed_sources_remain_data_and_tls_checks_hostname` (`SSLCertVerificationError` на этом хосте); она уже была зафиксирована в RE-DEPENDENCY-01 до изменений. Все 25 тестов Artifact Store/аудита зелёные.

Синтетические тесты покрывают:

- default-deny политику: запрет `vendor_firmware`/`proprietary`, недопустимых лицензий, неверного repository, отсутствие evidence;
- лимиты манифеста: `< 2 GiB` на объект, ≤ 1000 объектов/release, совпадение `asset_name == sha256`, дубли SHA-256, требование `immutable`;
- успешное восстановление из fake GitHub Releases и повторное использование проверенного локального объекта без сети;
- отказ при несовпадении скачанного SHA-256/размера, неверном размере/digest/asset_id, отсутствии asset, draft/не-immutable release, повреждённом локальном объекте (без перезаписи);
- реальный локальный HTTP-тест `GitHubReleaseClient`: API-запросы с токеном, redirect и удаление `Authorization` на другом хосте;
- `offline` и `dry-run` режимы;
- roundtrip `backup` → удаление локального CAS → `restore-backup` без GitHub, `--check-only`, инкрементальное слияние манифестов;
- отказ backup при отсутствии локального объекта без создания индекса, отказ при повреждённом объекте backup/локального CAS, обнаружение подмены манифеста backup;
- read-only аудит: drift пакета с выводом нового `sha256`/`size`/`version`/`filename`/`url`, drift прямого URL, отсутствие изменений lock-файла (байты и mtime), `auto_apply=false`, невозможность записать отчёт поверх lock-файла;
- совместимость с обновлённым Dependency Preflight: объект, восстановленный из GitHub Release (`restore`) или из офлайн-backup (`restore-backup`), принимается `run_preflight(..., reproducibility=True)` как `verified_local_store` без сетевых запросов; lock- и artifact-манифест не изменяются.

## 9. Ограничения и условия перехода к публикации

1. Политика хранения и лицензии **не согласованы**; `lab/artifact-store.lock.json` пуст; реальные бинарники никуда не загружены.
2. Репозиторий `saymer-alt/router-emulator-lab-assets` **не создан**; immutable releases нужно включить до первой публикации.
3. Прошивки производителей, KeenBOOT, Breed и иные закрытые/неясные компоненты не подлежат хранению без письменного разрешения; для Entware/MagiTrickle нужна поштучная проверка лицензий и evidence.
4. Backup на MOSTech — это каталог на доступном MOSTech хранилище; конкретный путь и фактическое копирование выполняет владелец после появления согласованных объектов.
5. Аудит upstream drift является read-only и не выполняет repin; предложения требуют ручного review и отдельного изменения lock-файлов владельцем.
6. Workflow-файлы не изменялись; собственная функциональность `lab/dependency_preflight.py` в PR #124 не расширялась, исправления RE-DEPENDENCY-02B пришли из `main` при синхронизации. Подключение restore перед preflight — следующий шаг после согласования политики, манифеста и токена с минимальными правами.
7. GitHub-лимиты и условия бесплатного хранения проверены по документации 2026-12-19; перед включением постоянного хранилища следует повторно сверить актуальные условия аккаунта.

## 10. GitHub и доказательства

- Ветка: `feature/persistent-artifact-store` (PR #124), синхронизирована с `main` merge-коммитом `d7fe7705d079beb5f482c54c0dacd330677f937b`; исходный HEAD `12dbd31899e5367a1d924b87dfe57ca137f74caa`.
- PR #124 (Draft, base `main`), PR #122 и PR #123 не изменялись (кроме синхронизации PR #124 с `main`).
- Merge PR #124, релиз, изменение `VERSION`, публикация пакетов и создание удалённого репозитория не выполнялись.

## 11. RE-DEPENDENCY-04 — синхронизация PR #124 с main

- `main` на момент синхронизации: `836a90563b7ff3e32aa99d253f9cede9f6ab1226` (merge PR #123, включая RE-DEPENDENCY-02B).
- Ветка `feature/persistent-artifact-store` (`12dbd31`) влила `main` merge-коммитом `d7fe7705d079beb5f482c54c0dacd330677f937b`; автоматическое слияние без конфликтов (`ort`), ручных разрешений не потребовалось.
- Сохранены все исправления RE-DEPENDENCY-02B: `lab/run.py` (классификация telnet-команд и запрет неконтролируемого повтора), `lab/dependency_preflight.py` (режимы Reproducibility и Upstream Audit), тесты и документация `docs/RE-DEPENDENCY-02.md`.
- Совместимость Artifact Store с обновлённым preflight подтверждена: `lab/upstream_audit.py` использует `run_preflight` в режиме Upstream Audit по умолчанию (`reproducibility=False`) без изменений; `restore`/`restore-backup` наполняют `ContentStore`, который `run_preflight(..., reproducibility=True)` проверяет по SHA-256 без обращения к upstream.
- Восстановление из хранилища, SHA-256, офлайн backup/restore, политика лицензирования (default-deny) и запрет автоматического repin проверены целевыми тестами (`lab.test_artifact_store lab.test_upstream_audit` — 25 OK; полный блок — 115 OK, skipped=1; полный `discover` — 403 теста, единственная ошибка — известная локальная TLS-проверка `test_kas_mirror`, skipped=3).
- `VERSION`, `main`, lock-файлы и внешние feed не изменялись; удалённое хранилище не создавалось; реальные артефакты не публиковались; merge PR #124 не выполнялся.

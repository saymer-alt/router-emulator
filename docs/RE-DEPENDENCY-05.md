# RE-DEPENDENCY-05 — Artifact Store Deployment & Acceptance

**Дата:** 2026-12-19 · **Ветка:** `feature/artifact-store-deployment` (отдельный PR, base `main`)
**Хранилище:** `saymer-alt/router-emulator-lab-assets` (PRIVATE)
**VERSION:** 4.2 (не изменялся) · **Router Emulator release:** не создавался
**Dependency pins:** не изменялись

## 1. Хранилище

- Репозиторий создан строго приватным: `https://github.com/saymer-alt/router-emulator-lab-assets`;
  GitHub API подтверждает `private=true`, `visibility=private`.
- Immutable releases включены **до первой публикации**: `GET /repos/.../immutable-releases`
  → `{"enabled": true}` (проверено до создания release и повторно после).
- В Git хранилища находится только текстовый `README.md` (коммит `170a3121828213b56cd8b15b7d7af4a9492541f4`);
  бинарные файлы в Git не размещались.
- Публикация выполнена существующими `lab/artifact_store.py` / `lab/content_store.py`:
  release `cas-20261219-batch1`
  (`https://github.com/saymer-alt/router-emulator-lab-assets/releases/tag/cas-20261219-batch1`),
  `immutable=true` подтверждён API после публикации.
- Объектов: **5**, общий размер **58 361 975 Б**; имя каждого asset равно его SHA-256,
  API `digest` каждого asset равен `sha256:<sha256>`.

## 2. Инвентаризация и лицензионный реестр

Источник: 7 актуальных lock-файлов на main `2095c2dc9f264a48412e85898e11b354d7923a1b`:
`lab/entware.lock.json`, `lab/entware-mipselsf.lock.json`, `lab/kas-packages.lock.json`,
`lab/knvr-packages.lock.json`, `lab/kas-assets.lock.json`, `lab/lab-assets.lock.json`,
`lab/mt7621/kas-base-mipsel.lock.json`.

- Всего записей: **120**; уникальных SHA-256: **104** (устранено дублирование 16 записей,
  15 групп дублей между lock-файлами/версиями).
- Реестр: **ALLOWED = 5**, **DENIED = 6**, **UNKNOWN = 93**.
- Полный реестр с доказательствами: [`RE-DEPENDENCY-05-registry.tsv`](RE-DEPENDENCY-05-registry.tsv)
  (поля: статус, sha256, размер, имена, license metadata из IPK control, reason_code, причина).
- Политика default-deny сохранена (`lab/artifact-policy.json`); lock-файлы dependency pins
  не изменялись, автоматический repin не выполнялся.

### 2.1 ALLOWED и опубликовано (5 объектов)

| Объект | SHA-256 | Размер, Б | Лицензия | source_url / evidence_url |
|---|---|---:|---|---|
| router-emulator-3.8-linux-x86_64 | `77fa6f8a6a00af1164c9e144dc2f8bda7154877271498666bb9f17355d2e74d6` | 14 508 578 | GPL-2.0-or-later | `.../router-emulator/tree/v3.8` / `raw.../v3.8/LICENSE` |
| router-emulator-3.8-presets | `ef98b33c7636b5e792dcb16bcd1ad54f247639fccc19e9d9662fd422954d0732` | 29 929 | GPL-2.0-or-later | `.../router-emulator/tree/v3.8/presets` / `raw.../v3.8/LICENSE` |
| router-emulator-4.1-linux-x86_64 | `8ae277cc0fecfb99da3a452fb4226f272ee6d571f362898ca2176513f3adb0b7` | 15 284 129 | GPL-2.0-or-later | `.../router-emulator/tree/v4.1` / `raw.../v4.1/LICENSE` |
| router-emulator-4.1-presets | `8146b505a9d75407c4504bf90638d7e3d3e3ccfc529d09c45a40b2b6868604a2` | 33 727 | GPL-2.0-or-later | `.../router-emulator/tree/v4.1/presets` / `raw.../v4.1/LICENSE` |
| mediamtx-1.21.3-linux-amd64 | `0a2ea7eba96023631efa1bea7804823a9145b043b6646a8a05798d4ac24ed635` | 28 505 612 | MIT | `.../mediamtx/tree/v1.21.3` / `raw.../v1.21.3/LICENSE` |

Проверка лицензионных обязательств:
- Router Emulator: в архивах tar.gz присутствует файл `Router-Emulator/LICENSE` (GPL-2.0),
  README архива заявляет `GPL-2.0-or-later`; соответствующий исходный код доступен в публичном
  репозитории `stavultras/router-emulator` на точном теге `v3.8`/`v4.1` (теги и файлы проверены
  GitHub API/raw URL, HTTP 200). Presets — файлы из того же тега; текст лицензии поставляется в
  том же immutable release batch (в архиве эмулятора).
- MediaMTX: в архиве присутствует `LICENSE` (MIT, copyright aler9); исходный код доступен на
  теге `v1.21.3`; архив неизменён, SHA-256/размер совпадают с lock.
- Все опубликованные архивы проверены на отсутствие рабочих образов, checkpoint, реальных
  конфигураций роутеров, паролей, ключей, сертификатов и токенов (поиск по именам/текстам).

### 2.2 DENIED (6 объектов) — не загружались и остаются локально

| Объект | SHA-256 (prefix) | Причина |
|---|---|---|
| ported-wr3000p-5.1.8 | `710e4a37b1aa` | vendor firmware / working image; строгий запрет |
| xiaomi-r3g-5.1.8 | `05958b978662` | vendor firmware / working image; строгий запрет |
| xiaomi-r3g-installer-7z | `54fd4c00aea8` | vendor firmware installer; строгий запрет |
| keenboot-wr3000p-kb41 | `8b8615b345d9` | closed component / boot; строгий запрет |
| breed-mt7621-xiaomi-r3g | `05ebb31fd889` | unknown license / bootloader; строгий запрет |
| ca-bundle (2 записи) | `2b59fb803ede` | содержит CA-сертификаты (`/opt/etc/ssl/certs/ca-certificates.crt`); строгий запрет загрузки сертификатов |

### 2.3 UNKNOWN (93 объекта) — не публиковались

- **78** — OSS-лицензия указана в метаданных (`License` точного IPK control, включая MIT/BSD/
  Apache-2.0/Zlib/GPL/LGPL/Unlicense), но сам артефакт не содержит текста уведомления об
  авторских правах/лицензии, а точная соответствующая сборка/исходный пакет не закреплены;
  публикация воздержана до выполнения обязательств по уведомлениям/исходному коду.
- **14** — лицензия не заявлена: `entware-release` (2), `locales` (2), `opt-ndmsv2` (2),
  `cron` (2), installers Entware (2), `magitrickle-add-repo.sh`, 2 × `Packages.gz`,
  `entware-go-release.json` fixture.
- **1** — `mihomo_1.19.34-2_aarch64-3.10.ipk`: control заявляет `GPL-3.0-or-later`
  (`LicenseFiles=LICENSE`), архив не содержит LICENSE, upstream `MetaCubeX/mihomo` — MIT;
  конфликт метаданных, публикация воздержана.
- Итог: перечисленные зависимости нельзя восстановить из GitHub-хранилища по лицензионным
  причинам на текущем этапе; они не загружались и не считаются разрешёнными.

## 3. Строгие запреты

Не загружались: рабочие образы NAND/USB, checkpoint эмулятора, конфигурации реальных роутеров,
пароли/ключи/сертификаты/токены, проприетарные прошивки/закрытые компоненты, артефакты с
неподтверждённой лицензией. Рабочие образы (`ported-wr3000p-5.1.8`, `xiaomi-r3g-5.1.8`,
`xiaomi-r3g-installer-7z`, boot components) остались локально, в хранилище не попали.

## 4. Наполнение и резервное копирование

- Draft release `cas-20261219-batch1` заполнен 5 asset, размер/digest проверены API,
  затем опубликован; `immutable=true` подтверждён API.
- `lab/artifact-store.lock.json` обновлён: release `cas-20261219-batch1`, `immutable: true`,
  5 объектов с `asset_id`, `sha256`, `size`, `asset_name`, `category`, `license`,
  `redistribution: allowed`, `source_url`, `evidence_url`; `validate-manifest` — OK.
- Локальный CAS: `evidence-redep05/local-cas` (ContentStore, 5 объектов, SHA-256/размер
  проверены).
- Локальная резервная копия на MOSTech:
  `/home/leaderpc/Документы/MultiTool/HomeChats/Chat-22/mostech-backup/router-emulator-lab-assets`
  (создана одним процессом `lab.artifact_store backup`: `PASS objects=5 copied=5
  already_present=0 manifests=1 bytes=58361975`).
- Контрольная сумма резервного манифеста сохранена отдельно:
  `mostech-backup/backup-manifest.sha256` и `evidence-redep05/mostech-backup-manifest.sha256`:
  `db31bbb8090deb3ea8450041b8d3e50e10ac61fdd91788b8fcb3402eb66967fb  backup-manifest.json`.

## 5. Практическая приёмка

- Восстановление из GitHub (`lab.artifact_store restore`, токен только в окружении, новый пустой CAS
  `evidence-redep05/cas-remote-empty`): **PASS** `mode=online total=5 verified_local=0 restored=5
  would_restore=0 failed=0`; все 5 объектов скачаны из опубликованного release и проверены по
  SHA-256/размеру.
- Офлайн восстановление из MOSTech backup (`restore-backup`, без GitHub/token, другой пустой CAS
  `evidence-redep05/cas-offline-empty`):
  **PASS** `objects_total=5 verified=5 restored=5 failed=0 manifests=1/1`, все объекты со статусом
  `restored/backup_digest_verified`.
- Независимая проверка SHA-256 и размеров всех 5 объектов в обоих CAS + консистентность
  backup index + контрольная сумма backup-манифеста: `ACCEPTANCE_OK` (см.
  `evidence-redep05/acceptance-check.json`).
- Dependency Preflight в режиме Reproducibility без upstream (`run_preflight(...,
  reproducibility=True)` с сетевым клиентом, падающим при любом запросе, для 5 восстановленных
  записей): **PASS 5/5 VERIFIED** в обоих CAS (`reason=verified_local_store`,
  `checks.reproducibility.detail=verified_local_copy_reused`), сетевых запросов к upstream не было.
- Пустой манифест не использовался для приёмки; опубликовано и восстановлено 5 реальных объектов.

## 6. Оставшиеся ограничения

- 93 объекта UNKNOWN не опубликованы: нужна отдельная проверка уведомлений/исходников
  (включая точные source package/commit и включение license notice в распространяемые пакеты).
- 6 объектов DENIED (прошивки/boot/certificates) не подлежат публикации.
- Полный профиль `all` Dependency Preflight не может быть VERIFIED из одного только GitHub-хранилища,
  пока UNKNOWN/DENIED объекты не разрешены; приёмка подтверждает восстановленные разрешённые
  зависимости.
- Удалённое хранилище создано только как приватный репозиторий GitHub Releases; иных
  удалённых хранилищ не создавалось; реальные артефакты кроме 5 ALLOWED не публиковались.
- `VERSION` 4.2, dependency pins, Router Emulator release и merge PR не изменялись;
  GitHub-токены не отзывались, logout не выполнялся; фоновых агентов/watch не было.

## 7. GitHub и доказательства

- Отдельный PR: `feature/artifact-store-deployment` → `main` (только manifest, тест манифеста,
  отчёт и реестр; без merge).
- Доказательства в `evidence-redep05/`: `license-registry.json`, `license-registry.tsv`,
  `inventory2.json`, `release-draft-assets.json`, `release-published.json`,
  `release-verified.json`, `remote-restore-report.json`, `offline-restore-report.json`,
  `acceptance-check.json`, `remote-cas-preflight-reproducibility.json`,
  `offline-cas-preflight-reproducibility.json`, `backup-report.json`,
  `mostech-backup-manifest.sha256`.

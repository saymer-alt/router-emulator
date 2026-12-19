# RE-DEPENDENCY-02 — интеграция PR #123 и восстановление MIPS-зависимостей

**Дата:** 2026-12-19 · **Режим:** EXECUTE → TEST → RECORD
**Ветка:** `feature/dependency-integrity-preflight` (PR #123)
**База (main):** `14ae2c1ea23894ac89c0ccd89bd460820cd456d2` (Router Emulator 4.2)
**Статус:** PR #123 переназначен на `main`, ветка обновлена от main; MIPS lock-файлы и
MagiTrickle актуализированы по официальным feed-индексам с проверкой скачанных байтов;
целевые тесты пройдены. Merge PR #123, изменение VERSION и постоянное удалённое хранилище
не выполнялись.

## 1. Интеграция с main

- Base PR #123 переназначен с `sync/upstream-v4.2` на `main`.
- Ветка обновлена обычным merge-коммитом от `main` (`14ae2c1`); VERSION остался `4.2`
  (из main, не изменялся).
- Исправления Mihomo и MagiTrickle из PR #122 сохранены: `fetch_url` mihomo остаётся на
  immutable rollback-теге `mihomo-1.19.34-2` (`sha256 ed5385fe…`), guest `url` — `latest`;
  MagiTrickle-пины взяты из свежего состояния main и дополнительно актуализированы (см. §3).
  Гостевые `url` MagiTrickle сохранены на `http://bin.magitrickle.dev/...`, `fetch_url` — https.

## 2. Причина падения MT7621 Ported CI (run 50477078623)

- Run: `MT7621 Ported - hosted QEMU guest lab`, head `362bf8a`, jobs
  `Real MT7621 guest (boot)` и `(entware)` — failure.
- Оба job остановились на шаге **Dependencies and offline contract tests** ещё до QEMU:
  ранний Dependency Preflight вернул `FAIL` (`VERIFIED=20`, `UPSTREAM_DRIFT=9`, остальные 0).
- 9 из 25 пакетов `lab/entware-mipselsf.lock.json` разошлись с текущим
  `https://bin.entware.net/mipselsf-k3.4/Packages.gz`: re-hash без смены версии
  (`bash`, `busybox`, `findutils`, `grep`, `libncursesw`, `libpcre2`, `libreadline`, `opkg`)
  и `dropbear 2026.94-4 → 2026.94-4a` (старый файл 404).
- Дополнительно проверены все MIPS-записи: 9 из 11 записей
  `lab/mt7621/kas-base-mipsel.lock.json` также разошлись (`cron`, `curl`, `iptables`, `jq`,
  `libcurl`, `libnghttp2`, `libopenssl`, `zlib` re-hash; `nano 9.3-3 → 9.3-3a`).
- Других MIPS lock-файлов в репозитории нет. Aarch64 lock-файлы (`entware.lock.json`,
  `kas-packages.lock.json`, `knvr-packages.lock.json`) сверены с текущими feed — 0 расхождений.

## 3. Обновлённые зависимости (2026-12-19)

Каждое новое значение взято из официального Packages-индекса и подтверждено отдельной
HTTPS-загрузкой с локальной проверкой размера и SHA-256 (два независимых канала).
Инварианты `Filename`/`url` сохранены; существующие проверки не ослаблены.

### `lab/entware-mipselsf.lock.json` (9 пакетов)

- re-hash без смены версии: `bash 5.3-5`, `busybox 1.38.0-5`, `findutils 4.10.0-1`,
  `grep 3.12-2`, `libncursesw 6.6.20260801-4a`, `libpcre2 10.49-2`, `libreadline 8.3-1`,
  `opkg 2025.11.05~80503d94-1`;
- `dropbear 2026.94-4 → 2026.94-4a` (`dropbear_2026.94-4a_mipsel-3.4.ipk`,
  sha256 `c50d7625da4201ec63653b5e14d671dbca2229c25fa46d03b75259927542026a`).
- installer `EN_mipsel-installer.tar.gz` и остальные 16 пакетов не изменились (preflight 37/37 VERIFIED).

### `lab/mt7621/kas-base-mipsel.lock.json` (9 пакетов)

- re-hash без смены версии: `cron 4.1-7`, `curl 8.23.0-1`, `iptables 1.4.21-5`, `jq 1.8.2-1`,
  `libcurl 8.23.0-1`, `libnghttp2 1.70.0-1`, `libopenssl 3.5.9-3`, `zlib 2.3.3-2`;
- `nano 9.3-3 → 9.3-3a` (`nano_9.3-3a_mipsel-3.4.ipk`,
  sha256 `710faf637f2bae365f24838116fbd91e18d7cfa099a0bcdfc15d97a90b33ba45`).
- `validated_kas_base_overlay()` проходит: 25 baseline + 11 overlay, `required_base` closure
  6 пакетов, ограничения размера и ключей соблюдены.

### `lab/kas-assets.lock.json` (MagiTrickle)

- В 12:12 UTC 2026-12-19 feed `bin.magitrickle.dev` повторно сменил версию
  `0.9.2-1 → 0.9.3-1` (пины 0.9.2-1 из PR #122 стали 404; `Packages.gz` изменились).
  Исправление Mihomo из PR #122 сохранено (`mihomo_version 1.19.34-2`, rollback-тег).
- Обновлены `magitrickle_version = 0.9.3-1`, оба `Packages.gz` и оба IPK:
  - `magitrickle_0.9.3-1_entware_aarch64-3.10.ipk`,
    sha256 `d8d1bcd332266e67d22eb6b7449211cf2083b423fcf421008cc7eaf7987c3010`;
  - `magitrickle_0.9.3-1_entware_aarch64-3.10_kn.ipk`,
    sha256 `172bef2ab1a47bb5d64fbe12272e24b95cce5c2c919b770f3969ad98f8f8d7ea`.
  Размеры и MD5Sum IPK совпали с официальным индексом; в IPK сохранён
  `/opt/etc/init.d/S99magitrickle` и `magitrickled` (совместимость с KAS 6dd6438 и Doctor).

## 4. Dependency Preflight / Doctor / CAS

- `lab/content_store.py`: без изменений; write-once `sha256/<aa>/<64hex>`, `0444`,
  проверка размера/SHA-256 при каждом использовании, отказ symlink/повреждённых объектов,
  offline `restore`; тесты CAS — 5/5 OK.
- `lab/dependency_preflight.py`: добавлено кеширование GET-ответа по URL в пределах одного
  прохода `Preflight` — одинаковые записи в разных lock-файлах не скачивают один URL повторно;
  проверка SHA-256/размера для каждой записи сохранена, ошибки остаются fail-closed.
  Индекс `Packages.gz` по-прежнему загружается один раз на feed за проход; `--full-check`
  и offline-режим не ослаблены.
- Проверено на реальной сети:
  - MIPS (`entware-mipselsf` + `kas-base-mipsel`, 37 записей): PASS 37/37 VERIFIED;
    первый проход (пустой store) — 39 GET (2 индекса + 36 пакетов + 1 installer);
    повторный online с store — 3 запроса (2 индекса + 1 HEAD installer), без повторных
    скачиваний пакетов; offline с store — 0 сетевых запросов.
  - `kas-assets.lock.json` (7 записей): PASS 7/7 VERIFIED; первый проход 6 GET,
    повторный с store — 6 HEAD (без скачиваний), mihomo и MagiTrickle доступны.
  - `profile openwrt`: PASS 2/2.
  - `profile mt7621`: PASS 29/29 (25 пакетов + installer + 3 manifest-ассета).
- Целевые тесты: `python3 -m unittest lab.test_content_store lab.test_dependency_preflight
  lab.test_entware lab.test_mt7621_kas_base_deps lab.test_mt7621_kas_smoke
  lab.test_mt7621_ci_assets lab.test_mt7621_prepare lab.test_lifecycle lab.test_kas_update_stage
  lab.test_mirror lab.test_preflight -q` — **115 tests OK (skipped=1)**; 27 (+1 новый) тест
  preflight/CAS OK; skipped — CI-hook вне GitHub Actions.
- Известное локальное ограничение (не связано с изменениями): `test_kas_mirror`
  `test_committed_sources_remain_data_and_tls_checks_hostname` падает на хосте из-за
  `SSLCertVerificationError` (как зафиксировано в RE-DEPENDENCY-01).

## 5. Ограничения

- VERSION остаётся `4.2` (не изменялся); PR #123 не сливался (Draft/Open).
- Постоянное удалённое хранилище (Actions Cache и т.п.) — RE-DEPENDENCY-03, не выполнялось.
- SHA-256 и fail-closed проверки не ослаблялись; автоматический repin не реализовывался.
- Feed `bin.entware.net` и `bin.magitrickle.dev` могут смениться повторно — preflight
  обнаружит расхождение как `UPSTREAM_DRIFT`/`MISSING` до дорогих стадий CI.

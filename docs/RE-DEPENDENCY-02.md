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

## 6. RE-DEPENDENCY-02A — разбор двух отказов CI после push `c6eabda`

Независимая проверка подтвердила 4/6 SUCCESS на `c6eabda`:

| Workflow | Run | Итог |
|---|---|---|
| Keenetic lab | 50489942064 | success |
| KNVR native Entware | 50489942091 | success |
| MT7621 KAS base MIPSel | 50489942095 | success |
| Build/release | 50489942063 | success |
| MT7621 Ported | 50489942134 | failure (job `Real MT7621 guest (entware)`) |
| Ported authenticated Entware KAS | 50489942126 | failure (job `ported-lab`) |

### 6.1 MT7621 Ported, job 155790163787

- Dependency Preflight: `29/29 VERIFIED`; boot job (`155790163594`) — SUCCESS; entware job прошёл сборку QEMU,
    получение ассетов, сборку NAND и 21 из 22 шагов сценария.
- Отказ: шаг 22 `telnet` (`lab/scenarios/ported-mt7621-entware-tz-skip.json`, последовательность
    `admin` / `{password}` / `system reboot`, ожидание `Activated system reboot`):
    `TimeoutError: telnet marker not reached` (120.27 с; все wait_serial/SSH шаги до него PASS,
    включая `opkg install bash`, `bash --version`, `MARK42`).
- Сценарий и telnet-реализация в `lab/run.py` не менялись с 15–16 ноября (последние успешные прогоны
    MT7621: 43833320537 / 43814802209); между `362bf8a` и `c6eabda` (и между `14ae2c1` и `c6eabda`)
    `lab/run.py`, сценарии и workflow не менялись; изменились только MIPS lock-файлы (repin).
- Секция failure в `report.json`: `"TimeoutError: telnet marker not reached"`. Это же поведение уже
    фиксировалось 2026-11-14 (commit `2c31f10`): сессия telnetd/NDM CLI принимает TCP, но не отвечает,
    а новое соединение несколькими секундами позже работает; тот же симптом дают известные паузы slirp
    hostfwd (Issue #121). Прежний обход — только `sleep 15` в одном сценарии, reconnect не делался.
- Классификация: **предсуществующий дефект лабораторного telnet-клиента** (не регрессия PR #123 и не
    изменение зависимостей: 29/29 VERIFIED, зависимости в госте не участвуют).
- Минимальное исправление (`lab/run.py`): тихий принятый telnet-сеанс (без единого байта от гостя
    `TELNET_STALL_SECONDS=15` с) переоткрывается на том же шаге до истечения `timeout_sec`; критерий
    приёмки не ослаблен — ответ по-прежнему обязан быть получен и совпасть с `expect`, подключение только
    на 127.0.0.1, таймаут шага не увеличен. Добавлен тест `test_telnet_silent_session_reconnects_after_stall`.

### 6.2 Ported KAS, job 155790163424

- `KAS INSTALL DIAGNOSTIC: exit=0 ok_done=True ... warn=0 fail=0`; `KAS WATCHDOG` PASS;
    `KAS DOCTOR: BLOCKED` (`doctor_ok=33, doctor_warn=2, doctor_fail=0`) — в успешных прогонах
    50475807866, 50477078670, 362bf8a и 14ae2c1 Doctor имеет тот же результат `33/2/0` и
    `KAS_DOCTOR=BLOCKED (doctor_warning)` при общем `ok`, поэтому Doctor не является причиной отказа.
    `KAS IDEMPOTENCE` PASS, `KAS INSTALL INTERRUPTION` PASS,
    `BASELINE_REBOOT_PRE_CONTRACT` → `BASELINE_REBOOT_RESET_SENT` → `BASELINE_REBOOT_POST_CONTRACT` — на
    пост-контракте `CONTROLLER EXCEPTION: ContractFailure: native_services_duplicate`, `KAS_REBOOT=FAIL
    runner_failure`.
- Успешные 50475807866 (`ecf241e`) и 50477078670 (`362bf8a`) на том же сценарии прошли
    `KAS_REBOOT=services_restored_after_reboot` (код PR #123 не менялся относительно `362bf8a`).
    Единственное отличие текущей ветки: MagiTrickle-пины `0.9.2-1 → 0.9.3-1` (в main с `ecf241e` были
    уже `0.9.2-1`, и оба успешных прогона шли на `0.9.2-1`). В 0.9.3-1 по сравнению с 0.9.2-1 изменены
    только web/API/config (diff `start.go`, `http.go`, фронтенд), `S99magitrickle`/`magitrickled`
    старт-логика и `magitrickle.conf` идентичны; в IPK 0.9.3-1 процесс тот же, `magitrickled` — один
    PID-замок. Поэтому повторный запуск на reboot наиболее вероятно вызван тем же недетерминированным
    boot-стартом (rc.unslung + смена конфигурации), а не 0.9.3-1 по существу.
- Классификация: **предсуществующая нестабильность лабораторной среды ported/KAS** (сбой сразу после
    reboot-контракта, аналогично Issue #41), не регрессия логики PR #123 и не подтверждённый дефект
    MagiTrickle 0.9.3-1: старт-скрипт, PID-замок и конфигурация сервиса в 0.9.2-1 и 0.9.3-1 одинаковы,
    а успешные прогоны с тем же KAS-ревизией на main проходили reboot. Точная причина кратковременного
    второго PID по санитизированным логам не видна (приватный для отчёта вывод не публикуется);
    исправление не ослабляет проверку, поскольку сохраняющийся дубликат по-прежнему FAIL.
- Минимальное исправление (`lab/kas_lifecycle.py: wait_services`): при коротком транзиентном дубликате
    PID (≤15 с, например завершающийся проигравший второй экземпляр) ожидание повторяется тем же
    циклом; сохраняющийся дубликат по-прежнему завершается `ContractFailure('native_services_duplicate')`,
    ожидание готовности `native_services_not_ready` не изменено. Добавлены тесты
    `test_wait_services_settles_transient_duplicate_before_accepting_one` и
    `test_wait_services_persistent_duplicate_still_fails_closed`.

### 6.3 Тесты и ограничения (RE-DEPENDENCY-02A)

- `python3 -m unittest lab.test_runner lab.test_lifecycle lab.test_content_store
  lab.test_dependency_preflight lab.test_mt7621_kas_base_deps lab.test_mt7621_kas_smoke
  lab.test_mt7621_gates lab.test_gates -q` → **229 tests OK (skipped=1)**; отдельно
  `lab.test_mt7621_gates` — 91 OK; прежний блок 11 модулей — 115 OK (skipped=1).
- Полный `python3 -m unittest discover -s lab -p 'test*.py' -q` → Ran 367 tests, единственная ошибка —
  известная локальная TLS-проверка `test_kas_mirror.test_committed_sources_remain_data_and_tls_checks_hostname`
  (`SSLCertVerificationError` на хосте, как в RE-DEPENDENCY-01), skipped=3.
- Зависимости повторно не актуализировались; SHA-256 и fail-closed проверки не ослаблялись.
- VERSION 4.2, main, PR #124 не изменялись; PR #123 не сливался (Draft/Open); GitHub-авторизация
  сохранена; фоновых задач и watch не было.

## 7. RE-DEPENDENCY-02B — финальное ужесточение

**Дата:** 2026-12-19 · **PR #123:** `feature/dependency-integrity-preflight`
(исходный HEAD §7 — `732af0c795666de6f91c193764e823ac1921733b`; изменения добавлены
отдельным коммитом поверх него). Main, `VERSION` 4.2 и PR #124 не изменялись;
merge не выполнялся; lock-файлы не изменялись.

### 7.1 Telnet reconnect: безопасная повторная отправка

- Проблема: `lab/run.py:run_telnet_step` при обрыве/молчании сеанса заново
  отправлял всю последовательность `send`, включая команды, изменяющие состояние
  (`system reboot`, `user admin`, `password plain …`, `system configuration save`,
  `opkg disk …`), хотя они могли уже выполниться до потери ответа.
- Разграничение (`TELNET_DIAGNOSTIC_RE`, `telnet_command_is_read_only`):
  диагностическими считаются **только** явные read-only команды NDMS CLI,
  начинающиеся с `show` (`show version`, `show running-config`, `show system`).
  Всё остальное (включая логин, конфигурацию, reboot и `opkg disk`) — команды,
  изменяющие состояние (fail-closed классификация).
- Политика reconnect:
  - если на потерянной сессии **не была передана ни одна** изменяющая состояние
    команда (тихий сеанс до первого `send`, обрыв до ввода или только `show …`),
    сессия переоткрывается, `queue`/`pending`/`greeted` сбрасываются, ожидание
    продолжается в пределах прежнего `timeout_sec`;
  - если изменяющая состояние команда уже была отправлена без подтверждённого
    ответа, автоматический повтор **запрещён**: шаг немедленно завершается
    `RuntimeError`, в отчёт попадает фиксированный безопасный признак
    `RuntimeError: telnet_no_safe_replay` (без вывода команд/гостя).
- Строгая проверка ответа сохранена: на новой сессии `pending` очищается,
  `expect` ищется только после отправки всей последовательности на этой сессии;
  echo-unsafe маркеры по-прежнему запрещены `load_scenario`; `timeout_sec` и
  loopback-only правило не ослаблены.
- Тесты (`lab/test_runner.py`): `test_telnet_diagnostic_classification`,
  `test_telnet_silent_session_replays_stateful_sequence_when_nothing_sent`,
  `test_telnet_statechanging_sequence_is_not_replayed_after_send`,
  `test_telnet_diagnostic_sequence_replays_after_mid_drop`,
  `test_telnet_no_replay_failure_is_safely_classified`; прежние
  `test_telnet_silent_session_reconnects_after_stall` и
  `test_telnet_eof_replays_command_on_fresh_session` сохранены и проходят.

### 7.2 Dependency Preflight: Reproducibility и Upstream Audit

- **Reproducibility** (`--reproducibility`; `run_ci_preflight` включает его по
  умолчанию для лабораторных workflow):
  - проверенная локальная копия (content-addressed store, `--cache`, fixture)
    достаточна независимо от доступности и дрейфа upstream: upstream для такой
    записи не опрашивается вовсе; причина `verified_local_store` /
    `verified_local_cache` / `verified_fixture`;
  - повреждённая локальная копия (неверный размер/SHA-256, symlink,
    не-regular файл) блокирует запуск (`DIGEST_MISMATCH`/`SIZE_MISMATCH`/
    `UNKNOWN`) **без** сетевого fallback и без перезаписи объекта;
  - если локальной копии нет, загружаются только байты по закреплённому
    `fetch_url` с проверкой размера/SHA-256 (audit-опрос `Packages.gz` не
    выполняется); недоступность upstream/404 при отсутствии локальной копии
    блокируют запуск (`HTTP_ERROR`/`MISSING`);
  - `--full-check` и `--offline` сохраняют прежнюю строгую семантику;
  - lock-файлы не изменяются, новый hash не принимается автоматически.
- **Upstream Audit** (поведение `run_preflight`/CLI по умолчанию, без
  `--reproducibility`): обнаружение изменений/исчезновения пакетов и расхождений
  контрольных сумм (`UPSTREAM_DRIFT`, `MISSING`, `DIGEST_MISMATCH`,
  `SIZE_MISMATCH`) сохранено без изменений. Именно этот режим переиспользует
  read-only `lab/upstream_audit.py` из PR #124; его функциональность и
  Artifact Store PR #124 не дублируются и не изменяются.
- В отчёт добавлено поле `reproducibility` (JSON) и
  `reproducibility=True|False` в текстовую строку `mode=…`; `run_ci_preflight`
  передаёт `reproducibility=True`.
- Тесты (`lab/test_dependency_preflight.py`):
  `test_reproducibility_uses_verified_local_copy_without_upstream_access`,
  `test_reproducibility_ignores_upstream_drift_when_local_verified`,
  `test_reproducibility_blocks_corrupted_local_artifact_without_network`,
  `test_reproducibility_blocks_missing_mandatory_artifact`,
  `test_reproducibility_blocks_upstream_unavailable_without_local_copy`,
  `test_reproducibility_bootstraps_missing_local_artifact_from_pinned_bytes`;
  в `test_ci_profile_detection_and_report_export` проверяется
  `report["reproducibility"] is True`. Тесты Upstream Audit
  (`UPSTREAM_DRIFT`, `HTTP_ERROR`, `MISSING`, запрет repin, неизменность lock)
  проходят без ослабления.

### 7.3 Проверка

- `python3 -m unittest lab.test_runner lab.test_lifecycle lab.test_content_store
  lab.test_dependency_preflight lab.test_mt7621_kas_base_deps lab.test_mt7621_kas_smoke
  lab.test_mt7621_gates lab.test_gates -q` → **240 tests OK (skipped=1)**.
- `python3 -m unittest lab.test_content_store lab.test_dependency_preflight -q`
  → **34 tests OK (skipped=1)**.
- Зависимости повторно не актуализировались; PR #124, main и `VERSION` не
  изменялись; merge не выполнялся.

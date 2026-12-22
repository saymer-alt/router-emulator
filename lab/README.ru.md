# Keenetic CI Lab — автоматическая лаборатория маршрутизаторов

Первая реализация на основе исходного [Router Emulator](https://github.com/stavultras/router-emulator).
Задача — убрать повторяющиеся ручные 30-минутные циклы: сценарий запускает виртуальную
плату, ждёт события UART, проверяет HTTP через `127.0.0.1`, выполняет перезагрузку и
пишет `report.json` + `junit.xml`. Само по себе появление файла пресета НЕ
доказывает работу конкретной прошивки.

## Два независимых пути

| Путь | Состояние | Что доказывает |
|---|---|---|
| **MT7981 / Cudy WR3000P / OpenWrt** | Автоматическая CI-проверка в `.github/workflows/keenetic-lab.yml` | Загрузка QEMU, WAN offline, LuCI, эмулированный reset и повторная доступность |
| **MT7621 / Xiaomi Mi Router 3G / Keenetic Ported** | **Эксперимент, нужен локальный образ и фактический лог** | Наличие UART-маркеров портированной системы до и после reset; **ещё не** поддержка/прохождение KAS |
| **KN-1012 / оригинальная KeeneticOS** | Локальные исторические отчёты (5.1.10) и материалы совместимости 5.2.2 — см. [lab/kn1012/README.md](kn1012/README.md) и `docs/RE-KN1012-522*.md` | Не публичный CI, не приёмка KAS и не физическая приёмка; базовый пресет — `presets/keenetic-kn-1012.ini` |

Ветка Keenetic Ported **не заблокирована** ожиданием оригинального KN-1012:
есть пресеты `xiaomi-mi-router-3g-uboot` и `xiaomi-mi-router-3g-breed`, а
проект [Router Ported](https://keeneticported.dev/wiki/) выпускает портированные
прошивки для Xiaomi. Но образ должен соответствовать именно **аппаратной модели,
загрузчику и раскладке разделов**, иначе лабораторный запуск ничего не скажет.
Заранее проверять формат образа — обязательно. Нельзя загружать произвольный
firmware.bin как полный дамп NAND без корректной подготовки.

## Автоматическая OpenWrt-проверка

На GitHub: Actions → **Keenetic lab - isolated QEMU regression**.
При изменении `lab/**` в PR тест запускается самостоятельно; доступны
отдельные быстрые unit-тесты и тяжёлый запуск на QEMU.

Для самостоятельного запуска на Linux x86_64 с подготовленным upstream
`Router-Emulator` и его флеш-папкой (`tools/prepare-nand.sh`):

```bash
python3 lab/run.py \
  --emulator-root . \
  --scenario lab/scenarios/openwrt-mt7981.json \
  --preset cudy-wr3000p-v1 \
  --nand-dir ./nand-wr3000p \
  --output-dir ./work/lab-reports/openwrt \
  --max-seconds 1500
```

Здесь `emulator.sh`, `qemu/`, `presets/` и `nand-wr3000p` должны
находиться в рабочем каталоге. Содержимое flash копируется в отдельную
временную директорию; исходный образ **не изменяется**. На каждый запуск
использовать новый пустой каталог отчётов. WAN = `offline`, LAN = `user`
(только loopback). Ни мост к физической сети, ни домашняя маршрутизация,
ни роутеры или VPS не используются.

## Keenetic Ported — следующий реальный эксперимент

После локальной подготовки **правильных разделов** под
`xiaomi-mi-router-3g-uboot` / `xiaomi-mi-router-3g-breed`:

```bash
python3 lab/run.py \
  --emulator-root . \
  --scenario lab/scenarios/keenetic-ported-mt7621.template.json \
  --preset xiaomi-mi-router-3g-uboot \
  --nand-dir /PRIVATE/ported-r3g-flash \
  --output-dir ./work/lab-reports/ported-r3g-$(date +%s) \
  --max-seconds 1500
```

**Это шаблон исследовательского прогона, а не утверждение, что Ported уже загрузился.**
У портированной системы и загрузчика фактические строки UART могут отличаться;
сначала записать их из реального лога и только затем уточнить regex в отдельном
сценарии. Любое несовпадение — FAIL или BLOCKED, не принудительный PASS.
Критерий для следующих этапов: подтверждённые версии `KeeneticOS`,
доступность `ndmc`, `opkg`, корректное `/opt`, среда Entware,
аппаратное соответствие, изоляция сети и восстановление после reboot.

**Не публиковать** файлы портированных или оригинальных прошивок,
дампы NAND, EEPROM/eFuse, ключи, конфигурации, приватные serial-логи,
токены, пароли или snapshots с персональными данными. GitHub hosted runners
запускают **только официальные публичные образы OpenWrt**; для Ported
использовать личный изолированный компьютер/runner, проверить происхождение
образа, условия распространения и убрать секреты из отчётов.

## Формат сценария

JSON в `lab/scenarios/` — массив шагов:
`wait_serial` (Python regex по UART-логу), `send_serial` (одна команда),
`probe_http` (разрешён **только** http://127.0.0.1, без редиректов/proxy),
`reset` (HMP `system_reset`), `sleep`.
У каждого ожидания свой timeout; общий лимит задаётся `--max-seconds`.
После reset прошлый UART-лог **не может** засчитаться как новая загрузка.
Для `telnet` молчащий/оборванный сеанс переоткрывается только пока на нём не была
передана ни одна изменяющая состояние команда (диагностикой считаются только
`show …`); иначе шаг завершается `RuntimeError: telnet_no_safe_replay`, а ответ
по-прежнему обязан точно совпасть с `expect`.

`evidence` фиксируется в результате:
`OPENWRT_QEMU_SMOKE`,
`KEENETIC_PORTED_EXPERIMENTAL`,
`KEENETICOS_VIRTUAL`. Даже `PASS` не повышает степень доказательности
автоматически и не разрешает релиз KAS/KNVR/KeenWhite.

## Проверка целостности зависимостей до QEMU

Перед дорогостоящими лабораторными этапами CI выполняет
`python3 -m lab.dependency_preflight --profile <имя>`: единый проход по
lock-файлам, проверка метаданных, локальных проверенных копий и upstream,
человекочитаемый и JSON-отчёт. Любой статус кроме `VERIFIED` завершает шаг
с ошибкой (fail closed) до сборки QEMU и запуска гостя. Проверенные байты
складываются в локальное SHA-256 content-addressed хранилище
(`--store`, `LAB_DEPENDENCY_STORE`); существующие объекты не
перезаписываются, lock-файлы не изменяются и новый hash не принимается
автоматически. Два режима: **Reproducibility** (`--reproducibility`, включён
в CI) считает проверенную локальную копию достаточной независимо от
доступности/дрейфа upstream и блокирует запуск при повреждённой или
отсутствующей обязательной копии; **Upstream Audit** (по умолчанию) выявляет
изменения, исчезновение пакетов и расхождения контрольных сумм и
переиспользуется read-only аудитом PR #124. Подробности, инвентаризация и
ограничения: [`docs/RE-DEPENDENCY-01.md`](../docs/RE-DEPENDENCY-01.md) и
[`docs/RE-DEPENDENCY-02.md`](../docs/RE-DEPENDENCY-02.md).

## Постоянное хранилище артефактов (RE-DEPENDENCY-03)

Для воспроизводимости после очистки runner и ротации внешних feed добавлены
инструменты постоянного SHA-256 хранилища на GitHub Releases и офлайн-копии
на MOSTech (политика default-deny, только JSON-манифесты в Git, бинарники в
Git не добавляются):

```bash
python3 -m lab.artifact_store validate-manifest --manifest lab/artifact-store.lock.json
python3 -m lab.artifact_store restore --manifest lab/artifact-store.lock.json --store .lab-deps
python3 -m lab.artifact_store backup --manifest lab/artifact-store.lock.json \
  --store .lab-deps --backup-root /path/on/MOSTech/router-emulator-lab-assets-backup
python3 -m lab.artifact_store restore-backup \
  --backup-root /path/on/MOSTech/router-emulator-lab-assets-backup --store .lab-deps
python3 -m lab.upstream_audit --profile all --json-out /tmp/upstream-audit.json
```

`restore` требует проверенный SHA-256 (токен только `Contents: Read` из
`LAB_ARTIFACT_STORE_TOKEN`); `restore-backup` работает без GitHub; аудит
upstream drift только формирует предложения repin и не изменяет lock-файлы.
Восстановленные в `--store` объекты проверяются обновлённым
`python3 -m lab.dependency_preflight --profile <имя> --reproducibility --store ...`
без обращения к upstream.
Приватный репозиторий хранилища `saymer-alt/router-emulator-lab-assets` создан
с immutable releases; в release `cas-20261219-batch1` опубликовано 5 ALLOWED
OSS-объектов (Router Emulator 3.8/4.1 + presets, MediaMTX), а
`lab/artifact-store.lock.json` наполнен. Остальные зависимости получили статус
UNKNOWN/DENIED и не публикуются до подтверждения лицензионных обязательств.
Подробности, лицензионный реестр, результаты restore/backup/Reproducibility:
[`docs/RE-DEPENDENCY-05.md`](../docs/RE-DEPENDENCY-05.md),
[`docs/RE-DEPENDENCY-05-registry.tsv`](../docs/RE-DEPENDENCY-05-registry.tsv),
[`docs/RE-DEPENDENCY-03.md`](../docs/RE-DEPENDENCY-03.md).

## Последующие задачи

1. Убедиться, что сценарий OpenWrt успешно дошёл до **второй** проверки HTTP
после reset, и сохранить конкретный Actions run.
2. Завести у локального испытателя корректный и проверенный образ
Keenetic Ported MT7621, подтвердить загрузчик, UART, `ndmc` и Entware.
3. На подтверждённой виртуальной KeeneticOS добавить реальные сценарии
KAS: clean install → Doctor → повтор → reboot → Doctor → rollback → uninstall.
4. Отдельно перенести сценарии KeenWhite/WDTT и KNVR; жёстко разделять
результаты QEMU и испытания на физическом железе.
5. Синхронизировать upstream QEMU без автоматического слияния, сохраняя GPL-2.0,
авторство и исходный код.

Ранние результаты — экспериментальные. Промышленную сеть, `stable` и
аппаратные устройства они не затрагивают.

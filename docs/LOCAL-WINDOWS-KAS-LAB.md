# Локальный стенд KAS на домашнем Windows-ПК — первый этап

> **Статус:** только read-only проверка существующего Windows Router Emulator и план
> безопасного локального запуска. Это **не** подтверждение, что KAS уже работает
> в Windows GUI, и **не** готовый fast-uninstall snapshot runner.
> [Бэклог оптимизации KAS #214](https://github.com/saymer-alt/keenetic-auto-setup/issues/214).

## Область WINDOWS-HOME и переиспользование

- Рабочие файлы WINDOWS-HOME хранить в `C:\AI-Test` (отдельный подкаталог на задачу);
  существующий клон и артефакты переиспользовать, новый клон без необходимости не создавать.
- Не смешивать WINDOWS-HOME с `MOSTECH-WORK`: не изменять и не использовать рабочие
  артефакты MOSTech в этом сценарии; обращение к MOSTech/Private KAS требует отдельной задачи.
- Границы хранения: Windows-артефакты, checkpoints, резервные копии и архивные копии — `C:\AI-Test`;
  активные Linux NAND/EXT4, рабочие диски QEMU и UNIX sockets — нативная файловая система WSL2
  (например, `~/keenetic-lab`), не `/mnt/c/...`. Реальные дампы, пароли, ключи и приватные журналы
  остаются локально и не попадают в Git (`nand*/`, `work/`, `logs/`, `factory/`, `dumps/` уже в `.gitignore`).
- Simple First: это документация и read-only preflight; новые сервисы, runner'ы и фреймворки
  не создаются. Переиспользуются существующие `lab/PORTED-E2E.md`, `lab/run.py`,
  `lab/ported_e2e.py`, `lab/fetch_lab_assets.sh`, `lab/build_qemu.sh` и `tools/prepare-nand.sh`.

## Что уже есть

- **Windows Router Emulator**: пакет собирается на Linux
  ([README.build.windows.ru.md](../README.build.windows.ru.md)) и содержит `emulator.exe`,
  `qemu\qemu-system-aarch64.exe`, `languages\`, `presets\` (из отдельного presets-архива),
  `usb\`, `logs\`; папки NAND (`nand-wr3000p\` и др.) в релиз не входят и создаются
  `tools/prepare-nand.sh` в Linux/WSL либо берутся из дампов. Штатная инструкция пакета
  ориентирована прежде всего на **OpenWrt**. В Windows launcher NAND-папка меняется гостем
  *на месте*, поэтому резервная копия до любых экспериментов обязательна.
- **Нативная лаборатория KAS**: `lab/ported_e2e.py` и `lab/run.py` — Linux-сценарии для
  Keenetic **Ported 5.1.8 на Cudy WR3000P/MT7981** и Entware. Актуальные требования,
  подготовка и границы описаны в [lab/PORTED-E2E.md](../lab/PORTED-E2E.md) (раздел
  «Local Linux / WSL preparation»). Для Ported нужен отдельный QEMU из `lab/build_qemu.sh`
  с патчами репозитория; наличие Windows `emulator.exe` не доказывает совместимость
  Windows-пакета с Ported/KAS.
- `lab/run.py` запускает QEMU в приватной рабочей копии (исходный flash не изменяется) и
  умеет снимать согласованный snapshot через monitor после `stop`; `lab/ported_e2e.py`
  сохраняет приватный снимок `prepared-entware` до KAS. Это **не** готовый
  **post-install + Doctor PASS** эталон для мгновенного удаления: для него нужен отдельный
  честный эталон и отдельное решение/проверка. Текущие статусы гейтов и известные ограничения
  (включая `KAS_UNINSTALL=BLOCKED` для пинового KAS) смотреть в `lab/PORTED-E2E.md`, а не
  считать исторические прогоны актуальной приёмкой.

## 1. Проверка установленного Windows-эмулятора

Открой **PowerShell** в корне существующего клона `saymer-alt/router-emulator`
(расположенного в `C:\AI-Test`; новый клон не требуется):

```powershell
# Пример пути: подставь каталог, где уже лежит emulator.exe
$EmulatorRoot = 'D:\Router-Emulator\Router-Emulator'

# Запускается ИЗ корня клона saymer-alt/router-emulator:
powershell.exe -NoProfile -File .\lab\local-windows-preflight.ps1 -EmulatorRoot $EmulatorRoot
wsl --status
wsl --list --verbose
```

`lab/local-windows-preflight.ps1` **ничего не устанавливает, не запускает и не изменяет**.
Он только читает наличие GUI, QEMU, пресетов, необязательного NAND-каталога и команды WSL,
а также считает SHA256 Windows QEMU. **Не выводить сюда** конфиги домашнего Keenetic,
`credentials`, дампы/EEPROM, приватные журналы и ключи. Код возврата `0` означает только
наличие `emulator.exe`, `qemu\qemu-system-aarch64.exe` и `presets\`; он не доказывает загрузку
Ported, наличие FE IRQ-патчей, Entware или приёмку KAS.

Если приложение уже работает, **не переустанавливай его**, а используй только для отдельной
проверки **OpenWrt** на тестовой NAND-копии: выключить виртуальный роутер → создать локальную
копию его NAND-папки в `C:\AI-Test` → выбрать **копию** в пресете → WAN = отключено/offline,
LAN = «только этот ПК». Отключи **Bridge to adapter**, передачу физических USB и любой доступ
к действующим Keenetic. Проверять можно загрузку и локальный HTTP. Это **не тест KAS** и
**не Keenetic Ported acceptance**.

## 2. Для KAS нужен Linux backend; Windows остаётся хостом

Рекомендуемый путь — **WSL2 Ubuntu** (или изолированная Linux VM) при наличии поддержки
виртуализации. Актуальный список пакетов, команд подготовки ассетов и запуска находится в
[lab/PORTED-E2E.md](../lab/PORTED-E2E.md): `lab/fetch_lab_assets.sh`,
`lab/prepare_ported_wr3000p.py`, `lab/ported_e2e.py` и `lab/build_qemu.sh`. Текущий
автоматический сценарий использует `emulator.sh`, UNIX sockets, Bash и POSIX-утилиты, а не
`emulator.exe`.

- Не запускать новую сборку Windows-эмулятора: она здесь не нужна. Существующие
  QEMU/ассеты/NAND-артефакты переиспользовать, если их SHA/происхождение подтверждены.
- В WSL2 использовать **Linux filesystem** (короткий приватный путь, например
  `~/keenetic-lab`), не `/mnt/c/...` для больших NAND/EXT4 и UNIX-сокетов.
- Подготовить однажды проверенные QEMU + assets + Ported NAND и тестовый Entware с
  **только синтетическими** учётными данными. Пиновать SHA и проверять хеши, как в
  `lab/build_qemu.sh` и `lab/fetch_lab_assets.sh`. Не использовать реальные flash dumps и
  пароли. Приватные файлы хранить локально: активные Linux NAND/EXT4, рабочие диски QEMU и
  UNIX sockets — в нативной ФС WSL2; checkpoints, резервные копии и Windows-артефакты — в `C:\AI-Test`.
- Первый полный нативный прогон делать существующим `lab.ported_e2e` после подтверждения
  актуального состояния лаборатории по `lab/PORTED-E2E.md`; сохранить только приватные файлы
  локально. Любые FAIL/BLOCKED фиксировать как FAIL/BLOCKED, а не обходить. Проверять
  актуальные гейты (`BOOT_READY`, `AUTH_READY`, `ENTWARE_READY`, `KAS_PREFLIGHT`,
  `KAS_INSTALL`, `KAS_DOCTOR` и последующие по текущему коду/документу).
- Для ускоренного удаления в отдельной небольшой задаче можно подготовить
  **post-install + Doctor PASS эталон** и targeted fast-uninstall на одноразовых NAND+OPT
  копиях с независимым `PASS/FAIL/BLOCKED`; после каждого теста уничтожать клон, **не**
  исходный эталон. Процедура подготовки эталона должна гарантировать `sync` и согласованную
  остановку дисков QEMU (как в текущем snapshot-механизме `lab/run.py`/`lab/PORTED-E2E.md`).
  Это не входит в текущую задачу и не является готовым инструментом.
- Пересобирать QEMU только после смены upstream/patched-source; при правке лишь KAS scripts
  **не** пересобирать QEMU и не проходить весь bootstrap. OpenWrt/QEMU regression — при
  изменениях QEMU/board; полный KAS E2E — контрольная приёмка до merge/release.

## 3. Ожидания по скорости и приватности

Исторические ориентиры из ранней редакции (не текущая квалификация и не измерение
сегодняшнего состояния): ранний boot-run 39975253995 показывал около 14 секунд для первых
восьми UART-этапов без SSH/Entware, около 37 секунд — всю короткую job; полный KAS-run
40102040574 занимал около 19 минут. Эти числа **не являются** доказательством готовности
установленного KAS или текущей производительности; реальную скорость fast-uninstall нужно
измерять локально на актуальных SHA/коде/окружении после реализации.

На домашнем ПК не включать публичный self-hosted runner для чужих PR. Любые гостевые образы,
пароли, виртуальный USB, UART и снапшоты оставлять локально (Windows-артефакты, checkpoints и
резервные копии — `C:\AI-Test`; активные Linux NAND/EXT4 и UNIX sockets — нативная ФС WSL2),
не в GitHub artifacts/cache. Проброс LAN строго loopback/offline. Для рабочего ПК необходимы отдельное
разрешение и отделение от корпоративной сети; начинать с домашнего.

## Следующее практическое действие

Сначала запустить **только read-only PowerShell preflight** из корня существующего клона в
`C:\AI-Test` и определить, готовы ли текущий Windows-пакет и WSL2. После этого — точечная
настройка Linux backend по `lab/PORTED-E2E.md`, без изменения рабочего эмулятора, без
обращения к MOSTECH-WORK и без длинных облачных CI.

# RE-UPSTREAM-42 — интеграция upstream Router Emulator 4.2

**Дата:** 2026-12-18 · **Режим:** RESEARCH → EXECUTE → ACCEPT → RECORD
**Ветка:** `sync/upstream-v4.2` (worktree `/home/leaderpc/KN1012-07/router-emulator-sync-v42`)
**Статус:** интеграция выполнена, сборка и приёмка KN-1012 пройдены; merge в `main`, релиз и изменение
`VERSION` не выполнялись.

## 1. Исходные данные и GitHub

| Объект | Значение |
|---|---|
| Наш форк (`origin/main`) | `8dcaa06b4f653af5395ebf6778d2d246b0b49986` (merge PR #117) |
| Upstream v4.2 (тег) | `de5b1f44f8a87e255839b9da9bdfc0f95ed15fc1` (релиз [v4.2](https://github.com/stavultras/router-emulator/releases/tag/v4.2)) |
| Upstream `main` | `47788a0c21fea4f6d69eb791e1b7bb61e4b66803` (пресет Cudy WR1300S; **не входит** в фиксированный v4.2 и не интегрирован) |
| PR #119 | https://github.com/saymer-alt/router-emulator/pull/119 — OPEN, Draft, head `bb9e0ce0c8117ff07b1db2ff4b81be8a413af6a5`, mergeable; CI (build linux/linux-aarch64/win64, flash, lab runner, QEMU MT7981, test-linux) — зелёный |
| Issues | #118 (синхронизация 4.2), #119 (PR — фикс 5.2.2), #120 (воспроизводимость сборки QEMU), #121 (паузы slirp hostfwd — не исправлялись) |

## 2. Изменения upstream v4.1 → v4.2

Наша база ответвлялась от `2687edebaf58b2ba92ba2c39e35196ba69265255` (v4.1 + CI timeout). Новые для форка
коммиты upstream:

- `2cd1902`, `41e81be`, `fe487e7`, `6308a77` — `AGENTS.md` и `REFERENCE.md` (руководство для агентов);
- `de5b1f4` — `qemu-patches/0064-hw-mips-mt7621-honor-BOOT_SRAM_BASE-for-self-loading.patch`:
  MIPS MT7621 учитывает `BOOT_SRAM_BASE` для самозагружающихся NAND-стадий (SPL загружает U-Boot сам);
- `VERSION` upstream — 4.2 (в форке **оставлен 4.1**, см. §6);
- `build.yml` upstream — `timeout-minutes: 180`; в форке уже был 180.

`README.md`/`README.ru.md` upstream между 4.1 и 4.2 не менялись; `README.upstream.md` и `README.ru.md`
форка совпадают с upstream v4.2 (проверено `diff`). Upstream `main` (`47788a0`) добавляет пресет Cudy
WR1300S и документацию к нему — в интеграцию фиксированного v4.2 не включён.

## 3. Сравнение с форком, конфликты и решения

- **`AGENTS.md`** — конфликт добавления/добавления: наш `AGENTS.md` (правила владельца) сохранён; текст
  upstream v4.2 сохранён дословно в `AGENTS.upstream.md` с пометкой о происхождении; `REFERENCE.md`
  интегрирован из upstream.
- **Коллизия номеров патчей.** Upstream добавил свой `0064`; наши патчи перенумерованы:
  - `0064` (наш FE IRQ) → **`0065-hw-arm-filogic-preserve-Keenetic-4.9-FE-receive-IRQ.patch`**;
  - `0065` (наш GIC/GCR) → **`0066-hw-GIC-GCR-fixes-for-the-4.9-ndm-kernel-SMP-bring-up.patch`**;
  - `0066` (WO ring reset из PR #119) → **`0067-hw-arm-filogic-mtk_wo-reset-ring-index-on-host-ring-reinit.patch`**.
  Обновлены path-фильтры `.github/workflows/build.yml`, `knvr-e2e.yml`, `ported-entware-kas.yml` и
  `lab/test_fe_routing.py`. Серия: 67 патчей, `tools/check-patch-series.sh qemu-patches 67` — OK.
- **PR #119** перенесён merge-коммитом `833294b` вместе с его историей (без дублирования исправления и
  документов): `c8abf19`, `ca665e7`, `72ba683`, `f9409fe`, `bb9e0ce`. PR #119 не закрывался и остаётся
  Draft до независимой приёмки интеграции.
- **README.md** форка не изменялся; `README.ru.md` и `README.upstream.md` байт-в-байт соответствуют
  upstream v4.2 (README.upstream — с сохранённой шапкой о происхождении).
- **Собственные наработки сохранены:** поддержка KN-1012, лабораторные инструменты KAS (`lab/*`),
  отчёты и доказательства RE-KN1012-522/522A/522B, `docs/evidence-kn1012-522a/`, существующие checkpoint.
  Незакоммиченные пользовательские изменения в исходной рабочей копии (`lab/*`, KAS lock) не затронуты.
- **VERSION:** в merge upstream изменил бы 4.1 → 4.2; по ограничению задачи оставлен **4.1**
  (изменение и релиз — только с согласия владельца; см. Issue #118 и §7).

Коммиты ветки:

| Коммит | Назначение |
|---|---|
| `cf2056c06a17e7370050a9732240ea2324c1a703` | merge upstream v4.2 (`de5b1f4`) |
| `833294b43183bad97f458bde87d6575d5743afa8` | merge PR #119 (история и документы) |
| `04578d319cb30746fe0a34638bf05a05307246dd` | перенумерация патчей 0065–0067 и фильтров |
| `a9ab59525a23ab91ad329f92ad9f3cabe3cb8229` | `build.sh`: Python ≥3.9, `-ldl`, libslirp ≥4.7 (Issue #120) |

## 4. Сборка QEMU

Серия 67 патчей применена на чистом клоне QEMU v10.1.0 (`f8b2f64`) через `git am` — без ошибок;
`tools/check-patch-series.sh qemu-patches 67` — OK. Сборка штатным `build.sh` (обе цели:
`aarch64-softmmu,mipsel-softmmu`).

Минимальное исправление `build.sh` (коммит `a9ab595`, Issue #120):
- выбор Python ≥3.9 (`PYTHON=` override; на хосте `/usr/libexec/python3.11`) и `--python` для configure;
- проба `-ldl` и добавление флага (glibc < 2.34);
- отказ от libslirp < 4.7 (`dhcp=off` требует ≥ 4.7) и rpath для несистемного `libdir` из `pkg-config`.

Окружение и зависимости: gcc 11.4.0 (ROSA), glibc 2.33, ninja 1.11.1, Meson 1.5.1 (venv QEMU),
Python 3.11.13, glib 2.72.3, pixman 0.38.4, zlib 1.2.13, libslirp 4.9.7
(`/home/leaderpc/KAS-LAB/EMULATOR/libslirp-local/lib64`, `libslirp.so.0.4.0` sha256
`ef57e2ef25cbca29ed7adc590d94c441c1484959d1c881a1ba8efcf59974abcc`).
Лог: `re-upstream-42/qemu-build.log`.

| Артефакт | Размер | SHA-256 |
|---|---|---|
| `src/qemu/build/qemu-system-aarch64` | 115 933 912 | `03e30157f8076af82ebc117769c509acc34d08e32b8322f5fe6cceb292042747` |
| `src/qemu/build/qemu-system-mipsel` | 65 010 504 | `4e209e511c5223757c29ebd68986fd59e2d7657b672126cc1363b0cee38e99a1` |

Проверено: `-M help` содержит `mt7981/7986/7987/7988-router` и `mt7621-router`; rpath на libslirp 4.9.7
и `libslirp.so.0` загружается из локального префикса; `ldd` без отсутствующих библиотек.

## 5. Приёмка

Драйвер `re-upstream-42/accept_sync42_driver.py` (изолированный netns, `QEMU_BIN` — интеграционный
`src/qemu/build/qemu-system-aarch64`, `emulator.sh` — интеграционного worktree). Проверки: Web `/auth`+`/`,
RCI `/rci/show/version`, `startup-config` sha256, UART CLI login+`show version`, SSH NDMS 8022 и Entware 2222,
опрос RCI каждые 15 с, маркеры консоли `ndmf` / `LinkDetector` / `WO configure failed`. Паузы hostfwd
фиксируются как `RCI_STALL` (известное ограничение #121, восстановление ≤12 с).

| Прогон | Версия | Checkpoint | READY_AT, с | Итог | Стабильность | RCI polls / stalls | max stall |
|---|---|---|---|---|---|---|---|
| a1 | 5.2.2 (`5.02.C.2.0-1`) | `checkpoint-522a` | 31.0 | PASS 14/14 | 611 с | 38 / 2 | 1.0 с |
| a2 | 5.2.2 | `checkpoint-522a` | 36.0 | PASS 14/14 | 604 с | 38 / 2 | 1.0 с |
| a3 | 5.2.2 | `checkpoint-522a` | 31.0 | PASS 14/14 | 613 с | 38 / 3 | 1.0 с |
| r510 | 5.1.10 (`5.01.C.10.0-0`) | `checkpoint-before` | 31.0 | PASS 14/14 | 609 с | 38 / 2 | 1.0 с |

Во всех прогонах: Web, RCI, UART CLI, SSH NDMS/Entware доступны; `startup-config` sha256
`daf8252e1cb63be16ab5adff8fc7907bca26ff28c83492e779156c01b6977875` (совпадает до/после); маркеры
`ndmf=False linkdet=False wocfg=False`; NDM Core не зависал; WO-ошибок нет. Все паузы hostfwd
восстановились за 1.0 с (`not_recovered=0`).

- **Совместимость с существующими checkpoint:** `checkpoint-before` (5.1.10) и `checkpoint-522a` (5.2.2)
  загружены и работают; контрольные суммы существующих checkpoint после испытаний не изменились.
- **Новый checkpoint интеграционной версии:** `re-upstream-42/checkpoint-upstream42/` (снят с `work-a3`
  после чистого завершения QEMU):
  - `kn1012.mtd0.full.bin` — sha256 `98553326069f467d9b7291d859df56d11c737160238b209d01a7aedf65cdbd2c` (268 435 456 Б);
  - `entware-work.ext4.img` — sha256 `01c2384340195c2b1535f02062f8193bdb6f19278c306f202777ed7ef4dcca28` (269 484 032 Б);
  - `SHA256SUMS` (файлы 0400, каталог 0700).
  Холодная загрузка нового checkpoint: PASS 14/14, READY_AT 37.0 с, 121 с, 6 опросов RCI / 1 пауза 1.0 с, config sha совпадает.
- **Локальные тесты:** `python3 -m unittest discover -s lab` — 336 тестов, 1 ошибка (`test_kas_mirror`:
  TLS-проверка локального CA на этом хосте, код синком не менялся) и 2 skip; `tests/check-patch-series-test.sh` — PASS.
  CI Build/release и Keenetic lab — см. PR ветки (ссылка в отчёте/PR).
- **Checkpoint-after (5.2.2 исходный):** PASS 14/14 (холодная загрузка 122 с, READY_AT 33.0 с, 7 опросов RCI / 0 пауз).

## 6. Ограничения и соблюдение правил

- Merge в `main`, релиз и изменение `VERSION` не выполнялись; `VERSION` = 4.1.
- PR #119 не закрывался; merge PR #119 в `main` не выполнялся.
- PR в upstream не отправлялся; оригинальная прошивка Keenetic не изменялась; физические роутеры
  не затрагивались; KAS не устанавливался.
- Issue #121 (паузы slirp hostfwd) не исправлялся: наблюдались короткие паузы 1.0 с, восстановление
  в пределах 12 с (известное ограничение, не регрессия 5.2.2).
- Upstream `main` (`47788a0`, пресет Cudy WR1300S) не входил в задачу фиксированного v4.2.
- Дампы, прошивки, конфигурации, секреты и учётные данные не публиковались.
- Незакоммиченные изменения пользователя в исходной рабочей копии не затронуты.

## 7. Рекомендация по номеру следующего релиза

После независимой приёмки и merge интеграционной ветки в `main` рекомендуется выпустить **`4.2`**
(бинарный релиз: upstream v4.2 + собственные патчи KN-1012, включая исправление WO 5.2.2). Не использовать
`4.2.1`/`X.Y.Z` для пакетного релиза: по правилу `build.yml` версия `X.Y.Z` — presets-only (без сборки
пакетов). Изменение `VERSION` и публикация релиза — только после отдельного согласия владельца; при
изменении `VERSION` на `main` без тега `v4.2` релиз публикуется автоматически.

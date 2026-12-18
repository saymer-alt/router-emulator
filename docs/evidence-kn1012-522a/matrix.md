# RE-KN1012-522A — матрица совместимости KeeneticOS 5.1.10 / 5.2.2 в Router Emulator

Хост: Linux x86-64, QEMU v10.1.0 (aarch64-softmmu, libslirp 4.9.7), TCG; изолированный netns.
Модель: Keenetic Giga KN-1012 (`hw_id=KN-1012`, aarch64), пресет `mt7981-router`.
Конфигурация во всех прогонах: `startup-config` sha256 `daf8252e1cb63be16ab5adff8fc7907bca26ff28c83492e779156c01b6977875`.

| Параметр | 5.1.10 (`checkpoint-before`) | 5.2.2 (`checkpoint-after`) |
|---|---|---|
| Ядро | 4.9-ndm-5 | 4.9-ndm-6 |
| Драйвер WO | `warp_dev0`: кольца инициализируются один раз | `warp_dev0`: **переинициализация колец после handshake** (W 020/024/028, W 050/054/058, CIDX=0) |
| WO-трассировка (оригинальный эмулятор) | 1 206 строк, 80 kick, `cmd 24` нет | 914 706 строк, 27 761 kick, 27 675 `cmd 24`, 20× flag 0xffff |
| WO-трассировка (после фикса 0066) | — | 2 415 строк, 162 kick, `cmd 24` нет |
| NDM Core после `system ready` (оригинал) | работает | **зависание через ~28 с**: `ndmf: failed to receive an answer`, `LinkDetector` 30 s; `warp_dev0, WO configure failed` |
| NDM Core (после фикса 0066) | работает | работает; маркеров `ndmf`/`LinkDetector`/`WO configure failed` нет |
| UART CLI | работает | работает |
| Web (`/auth`, `/`, `/ci/startup-config.txt`) | работает | работает (оговорка: короткие паузы hostfwd, см. 522A §5) |
| SSH NDMS 8022 / Entware 2222 | работают | работают |
| RCI `/rci/show/version` | `title=5.1.10`, `release=5.01.C.10.0-0` | `title=5.2.2`, `release=5.02.C.2.0-1` |
| `startup-config` после обновления | — | байт-в-байт совпадает с 5.1.10 |
| Приёмка (3 холодных старта ≥10 мин) | регрессия PASS 14/14 (602 с) | PASS 14/14 × 3 (608 / 603 / 609 с) |
| Checkpoint | NAND `a1632fe6…`, USB `56939914…` | NAND `560e7375…`, USB `bf53ba1f…`; рабочий `checkpoint-522a`: NAND `a6e28324…`, USB `2ea8e794…` |

**Общий для обеих версий:** эпизодические короткие (1–15 с) паузы HTTP через hostfwd (TCP ESTABLISHED,
запрос не доставляется гостю; HTTP изнутри гостя и SSH работают; `dmesg` чист) — свойство сетевого пути
slirp hostfwd ↔ NIC на TCG, не связано с WO/NDM; воспроизводится и на 5.1.10 (4 fail / 5 slow за 150 с)
и на 5.2.2 (6 fail / 6 slow за 150 с).

## Интеграционная сборка sync/upstream-v4.2 (RE-UPSTREAM-42, 18.12.2026)

QEMU v10.1.0 + 67 патчей: upstream `0064` (MIPS MT7621 BOOT_SRAM_BASE), наши `0065` (Filogic FE IRQ),
`0066` (GIC/GCR), `0067` (WO ring reset из PR #119). Сборка `build.sh` с исправлением Issue #120;
`qemu-system-aarch64` sha256 `03e30157f8076af82ebc117769c509acc34d08e32b8322f5fe6cceb292042747`,
libslirp 4.9.7. Драйвер приёмки — `re-upstream-42/accept_sync42_driver.py`.

| Проверка | Результат интеграционной сборки |
|---|---|
| 5.2.2: три холодных старта ≥600 с (`checkpoint-522a`) | PASS 14/14 × 3 (611 / 604 / 613 с; 2–3 паузы RCI по 1.0 с) |
| 5.1.10: регрессия ≥600 с (`checkpoint-before`) | PASS 14/14 (609 с; 2 паузы RCI по 1.0 с) |
| UART / Web / RCI / SSH NDMS / Entware / конфиг | PASS во всех прогонах; `startup-config` sha256 `daf8252e…7875` |
| NDM Core / WO | маркеры `ndmf` / `LinkDetector` / `WO configure failed` отсутствуют |
| Новый checkpoint `checkpoint-upstream42` | холодная загрузка PASS 14/14 (121 с); NAND `98553326…`, USB `01c23843…` |
| Существующий `checkpoint-after` | холодная загрузка PASS 14/14 (122 с) |
| Существующие checkpoint | контрольные суммы до/после испытаний не изменились |

Паузы slirp hostfwd (Issue #121) остаются известным ограничением: в этой приёмке все паузы восстановились
за 1.0 с (`not_recovered=0`), не исправлялись.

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

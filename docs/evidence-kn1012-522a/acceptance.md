# RE-KN1012-522A — обезличенные доказательства приёмки

**Дата:** 2026-12-18. Здесь приведены только результаты и метрики, зафиксированные драйверами приёмки.
Исходные логи, дампы NAND, образы USB, файлы прошивки, конфигурации и учётные данные в репозиторий не
публикуются (остаются в лаборатории).

**Окружение:** QEMU v10.1.0 (aarch64-softmmu, TCG), libslirp 4.9.7, изолированный netns; модель KN-1012
(`hw_id=KN-1012`, aarch64). Runtime QEMU до работы: `a99edcc2…0080`, после фикса: `83f736a4…b929`.

**14 проверок в каждом прогоне:** `web_gateway`, `web_login`, `version_rci` (title + hw_id), `web_root`,
`config_startup_sha`, `uart_cli` (login + `show version`), `ssh_ndms`, `ssh_entware`, `stability_duration`,
`no_fail_markers` (`ndmf` / `LinkDetector` / `WO configure failed`), `rci_responsive`, `final_rci`,
`final_config_sha`, `final_ssh`.

## Приёмка 5.2.2 (холодные старты из checkpoint-after, 600 с)

| Прогон | READY_AT, с | Итог | Стабильность | RCI polls / stalls | max stall | config sha256 |
|---|---|---|---|---|---|---|
| a1 | 71.1 | PASS 14/14 | 608 с | 38 / 3 | 2.5 с | `daf8252e…7875` |
| a2 | 33.0 | PASS 14/14 | 603 с | 37 / 3 | 1.0 с | `daf8252e…7875` |
| a3 | 47.0 | PASS 14/14 | 609 с | 38 / 2 | 1.0 с | `daf8252e…7875` |
| cp522a (новый checkpoint) | 28.0 | PASS 14/14 | 63 с | 3 / 0 | — | `daf8252e…7875` |

Версия: `title=5.2.2`, `release=5.02.C.2.0-1`, `hw_id=KN-1012`, `model=Giga (KN-1012)`.
Все паузы RCI (`RCI_STALL`) восстановились в пределах 12 с (фактически max 2.5 с); маркеров остановки NDM нет.

## Регрессия 5.1.10 (холодные старты из checkpoint-before)

| Прогон | READY_AT, с | Итог | Стабильность | RCI polls / stalls | max stall | config sha256 |
|---|---|---|---|---|---|---|
| reg510 (первый) | 34.0 | 13/14 — FAIL только `uart_cli` из-за ошибки проверки в драйвере* | 612 с | 38 / 2 | 1.0 с | `daf8252e…7875` |
| reg510b (после исправления проверки) | 31.0 | PASS 14/14 | 602 с | 38 / 2 | 1.0 с | `daf8252e…7875` |

\* UART фактически работал (в консоли получен ответ `show version`: `title: 5.1.10`); проверка искала
`KeeneticOS version`/`5.2.2`. Условие исправлено, регрессия повторена целиком.
Версия: `title=5.1.10`, `release=5.01.C.10.0-0`.

## WO-трассировка (`MTK_WO_TRACE=1`, диагностические сборки)

| Прогон | Строк | `cmd 24` | flag 0xffff | kick (W 004) |
|---|---|---|---|---|
| 5.2.2, оригинальный эмулятор | 914 706 | 27 675 | 20 | 27 761 |
| 5.1.10, оригинальный эмулятор | 1 206 | 0 | 0 | 80 |
| 5.2.2 + патч 0066 | 2 415 | 0 | 0 | 162 |

## Диагностика паузы hostfwd (`diag3_driver.py`, 150 с)

| Версия | HTTP fail | slow |
|---|---|---|
| 5.1.10 | 4 | 5 |
| 5.2.2 | 6 | 6 |

В момент паузы: TCP `ESTABLISHED` с пустыми очередями, HTTP изнутри гостя отвечает мгновенно
(`nc 192.168.1.1 80` → `HTTP/1.1 401 Unauthorized`), SSH/UART работает, `dmesg` чист. Та же картина на
5.1.10 — свойство сетевого пути эмулятора (slirp hostfwd ↔ NIC на TCG), не регрессия 5.2.2.

## Контрольные суммы контрольных точек (sha256)

| Объект | NAND (`kn1012.mtd0.full.bin`) | USB (`entware-work.ext4.img`) |
|---|---|---|
| `checkpoint-before` (5.1.10) | `a1632fe66cf23a8552f4a48fcc0a77394025ee5cdf90e34949ba84956fe5c525` | `56939914b9dd7c3ca89bd6eaea466b4836fdf790284d7c2af969c5b88d3cb222` |
| `checkpoint-after` (5.2.2) | `560e7375142b9266efaf0e1b29a23419b1fc2a0bf3d81e7cbe27d8cc4323380a` | `bf53ba1f410298343d4753c5cbf1094084266d3088d278ec226e445cfd218225` |
| `checkpoint-522a` (новый рабочий) | `a6e28324723d6e3c67b57c510ad01a39e83038ae98baf993cee2698872378424` | `2ea8e794f9f4b46932cac8072cfe308eb40c663a1ae531d3937b6b3f5f6b73de` |

`startup-config` sha256: `daf8252e1cb63be16ab5adff8fc7907bca26ff28c83492e779156c01b6977875` (одинаков до/после
обновления и во всех прогонах приёмки).

QEMU runtime: `83f736a42c0bd7be6686d0397a2023b639ff0874a0d9232a2b080ae6eeabb929` (исправленный),
`a99edcc23693e846bd6976a6544da55366cc0fd1e9b141b7188f754b2f8d0080` (оригинал, бэкап).

## Воспроизведение

Драйверы в `scripts/` (требуют лабораторных путей `~/KN1012-07/...` и приватных файлов учётных данных,
которые в репозиторий не входят): `wo_trace_driver.py`, `test_fix_driver.py`, `accept522a_driver.py`,
`diag522a_driver.py`, `diag2_driver.py`, `diag3_driver.py`, `run_accept2.sh`.

# AGENTS.md — правило владельца для всех проектов saymer-alt

> **Обязательно для всех агентов и постановщиков задач (решение владельца 30.10.2026):** [Общий контракт подробных технических заданий без «эффекта обезьяньей лапки»](https://github.com/saymer-alt/saymer-alt/blob/main/AGENT-TASK-CONTRACT.md). Перед реализацией прочитать его, проверить исходные refs/SHA и готовые наработки, подробно зафиксировать цель, scope, non-goals, защищённые данные, зависимости, owner GO, негативные проверки и Definition of Done. Не сокращать существенные требования ради токенов. Формальный результат, нарушающий смысл задачи, — **FAIL**. Местные safety/architecture-правила сохраняются.

## Proof Before Build: сначала защита, потом внедрение (26.10.2026)

Перед новой функциональностью или существенной архитектурной переделкой **докажите её необходимость**: воспроизводимая проблема; альтернативы (включая ничего не менять, штатные средства, существующие проекты или ожидание upstream); реальная польза; **технико-экономическое обоснование (ТЭО)** и совокупная стоимость сопровождения; последствия/риски; минимальный эксперимент с измеримым критерием успеха и STOP-условием.

**Единый источник:** [Proof Before Build](https://github.com/saymer-alt/saymer-alt/blob/main/PROOF-BEFORE-BUILD.md) ([общий PR #9](https://github.com/saymer-alt/saymer-alt/pull/9)). Если доказанной пользы нет — зафиксируйте результат исследования и отложите/откажитесь; не раздувайте проект ради идеи.

Оформлять кратко в существующем Issue; мелкие очевидные исправления не требуют отдельной бюрократии. Соблюдать все действующие README/CONTRIBUTING/политики, требования безопасности, лицензий, CI и разрешений владельца. **План/Issue сам по себе не является разрешением на merge, release или изменение рабочих систем.**

## Evidence-first lab rules (30.10.2026)

Следовать [общему инженерному стандарту](https://github.com/saymer-alt/saymer-alt/pull/11) вместе с Proof Before Build. Для каждого теста сохранять commit KAS, образ Ported/KeeneticOS, QEMU/профиль, команды и реальные артефакты (JSON/JUnit/log), фиксировать `PASS`, `FAIL`, `BLOCKED`, `NOT_TESTED` без превращения последних двух в успех. Если регрессия воспроизводится, стремиться к минимальному падающему тесту до исправления. Повторный запуск должен проверять idempotency, остатки от предыдущего запуска, ownership, rollback и реальные side effects. Отдельно фиксировать границы виртуального стенда: физический Keenetic, его reboot, USB, Wi-Fi и ISP не считаются покрытыми. Не увеличивать количество одинаковых E2E прогонов без новой гипотезы и измеримой пользы.

## Token economy loop guard (14.11.2026)

Для агентных циклов действует [KAS token economy](https://github.com/saymer-alt/keenetic-auto-setup/blob/main/docs/agent-token-efficiency.md), адаптированная к QEMU-лаборатории: одно задание — одна ветка; сначала дешёвые host-проверки и существующие evidence, потом native QEMU; после двух одинаковых попыток без новой информации — новая гипотеза или BLOCKED, а не повтор запуска; тяжёлый прогон повторяется только под изменившийся SHA/код/окружение. Правила §1–2 (Loop Guard, Evidence Reuse) имеют приоритет над любыми бюджетными ориентирами.

Практический порядок и учёт GitHub Actions: [docs/agent-token-economy.md](docs/agent-token-economy.md). Он дополняет, а не отменяет обязательные proof, safety-gates и owner GO.

## KN-1012 — reuse existing lab before running anything

For tasks involving original KN-1012 KeeneticOS, first read [lab/kn1012/README.md](lab/kn1012/README.md) and [agent-contract.json](lab/kn1012/agent-contract.json), then the approved local `IMAGE-USAGE.json` for the actual checkpoint. The local reports KN1012-11C/12/13 already cover base Entware, selected runtime capabilities, manual setup and cold persistence on matching inputs. Do not repeat initial setup, rebuild QEMU or reinstall Entware just because the agent changed. Use verified NAND+USB copies, isolate the physical-derived image from external and production networks, protect all image-specific data, and perform only the assigned delta/application gates. If the manifest or required helpers are unavailable, report the exact missing dependency; do not reconstruct an unverified environment or bypass safety. This record is not execution approval, KAS acceptance or physical qualification.

# Синхронизация с upstream (stavultras/router-emulator)

После слияния PR #4 форк намеренно расходится с upstream: `README.md` — наш лендинг
Keenetic Virtual Lab, а не документация upstream. **Кнопка «Sync fork» больше не является
гарантированно безопасным fast-forward**: при расхождении она предложит merge-коммит или
discard наших коммитов. Не пользоваться ею без полной процедуры ниже. Автоматический
merge upstream не настраивается без отдельного решения владельца.

## Процедура

1. **Получить изменения upstream:**

   ```bash
   git remote add upstream https://github.com/stavultras/router-emulator.git  # один раз
   git fetch upstream main
   git log --oneline main..upstream/main        # что нового
   git merge-base --is-ancestor main upstream/main && echo FAST-FORWARD-POSSIBLE
   ```

2. **Проверить изменения upstream** — особое внимание:

   - `qemu-patches/` — новый патч с номером, уже занятым лабораторным (случай 3.9:
     upstream добавил `0059-hw-mips-…`, лабораторная ветка имеет свой `0059-hw-arm-…`).
     Порядковый номер — часть имени файла; коллизия требует перенумерации лабораторного
     патча (например, в `0060-…`) в ветке PR #3, обновления path-фильтров workflow
     (`.github/workflows/ported-*.yml`) и одного прогрева кэша сборки QEMU.
     Сами патчи независимы по файлам (`hw/mips` и `hw/arm/filogic`), `git am` применяет
     их вместе; сломаться может резюм-логика `build.sh` (`patches[have:]` по счётчику
     коммитов) на старых незаново склонированных `src/qemu`.
   - `README.md`, `README.ru.md`, `README.build.*.md` — документация (шаг 5);
   - `VERSION` — выход новой версии upstream;
   - `.github/workflows/` — изменения базового CI.

3. **Подготовить sync-ветку** (никогда не пушить в `main` напрямую при расхождении):

   ```bash
   git checkout -b sync/upstream-<короткий-sha> main
   git merge --ff-only upstream/main   # если fast-forward возможен
   # иначе: git merge upstream/main    # merge-коммит, конфликты — по шагам ниже
   ```

4. **Сохранить наш `README.md`.** При конфликте всегда оставлять нашу версию лендинга:
   `git checkout --ours README.md`.

5. **Перенести изменения upstream `README.md` в `README.upstream.md`:**
   применить diff upstream-изменений к сохранённой английской документации
   (заметка о происхождении в шапке файла остаётся). `README.ru.md` и build-доки
   держать байт-в-байт равными upstream — тогда они мержатся без конфликтов.

6. **Разрешить конфликты QEMU-patches** по шагу 2; убедиться, что оба патча
   (upstream и лабораторный) присутствуют и применяются: свежий клон QEMU +
   `git am qemu-patches/*.patch` должен проходить целиком.

7. **Проверить CI:** дождаться зелёного прогона `Build/release` на sync-ветке/PR;
   отсутствие CI-прогона из-за path-фильтров не считается успешной сборкой.

8. **PR в `main`:** открыть PR из sync-ветки, получить подтверждение владельца,
   merge обычным merge-коммитом (не squash — история upstream сохраняется).

## Быстрая проверка после sync

```bash
git diff --stat main upstream/main                                  # должно быть пусто (кроме наших файлов)
git cat-file -p main:VERSION                                        # версия upstream
diff <(git show upstream/main:README.md | tail -n +2) \
     <(tail -n +9 README.upstream.md | tr -d '\r')                  # тело документации совпадает
```

## Синхронизация с версией 4.1 (27.10.2026)

- Исходный релиз upstream: [v4.1](https://github.com/stavultras/router-emulator/releases/tag/v4.1), коммит `2687edebaf58b2ba92ba2c39e35196ba69265255`.
- Собственный IRQ-патч Filogic перенумерован с 0063 на 0064; upstream 0063 — flash chips by type and ID.
- README.md форка сохранён как лендинг лаборатории, README.upstream.md обновлён английским текстом upstream.
- В `build.yml` сохранены наши фильтры лабораторных workflow, а базовая конфигурация сборки взята из 4.1.
- Параметр CLI `emulator.sh -n` сохранён в upstream 4.1; он передаётся в QEMU как `dump-dir`. Это позволяет сохранить совместимость существующего `lab/run.py --nand-dir`.
- Применение обоих патчей и полная совместимость E2E подтверждены зелёными прогонами CI от 27.10.2026.
  На sync-ветке 4.1 (PR #40, коммит `82189a9`): [Build/release](https://github.com/saymer-alt/router-emulator/actions/runs/40546172122),
  [OpenWrt lab (Keenetic lab)](https://github.com/saymer-alt/router-emulator/actions/runs/40546171916),
  [Ported Entware KAS](https://github.com/saymer-alt/router-emulator/actions/runs/40546172056),
  [KNVR E2E](https://github.com/saymer-alt/router-emulator/actions/runs/40546172038).
  Повторная валидация лабораторий в PR #43 (коммит `94d447d`, вошёл в `main`):
  [OpenWrt lab](https://github.com/saymer-alt/router-emulator/actions/runs/40556374502),
  [KAS](https://github.com/saymer-alt/router-emulator/actions/runs/40556374489),
  [KNVR](https://github.com/saymer-alt/router-emulator/actions/runs/40556374393).
- Старые собранные `src/qemu` не использовать для первичной проверки: чистая сборка обязательна.

## Синхронизация с версией 4.2 (18.12.2026)

- Исходный релиз upstream: [v4.2](https://github.com/stavultras/router-emulator/releases/tag/v4.2), коммит `de5b1f44f8a87e255839b9da9bdfc0f95ed15fc1`. Upstream `main` `47788a0` (пресет Cudy WR1300S) в фиксированный v4.2 не входит и не интегрирован.
- Интеграционная ветка `sync/upstream-v4.2` от `main` (`8dcaa06`): merge upstream `cf2056c`, перенос PR #119 `833294b`, перенумерация `04578d3`, `build.sh` `a9ab595`.
- Коллизия `0064`: upstream добавил `0064-hw-mips-mt7621-honor-BOOT_SRAM_BASE-for-self-loading.patch`; наши патчи перенумерованы в `0065` (FE IRQ), `0066` (GIC/GCR) и `0067` (WO ring reset из PR #119). Path-фильтры workflow и `lab/test_fe_routing.py` обновлены; серия из 67 патчей применяется на чистом клоне QEMU v10.1.0.
- `AGENTS.md` форка сохранён; текст upstream — в `AGENTS.upstream.md`; `REFERENCE.md` добавлен. `README.md` форка не изменялся; `README.ru.md` и тело `README.upstream.md` совпадают с upstream v4.2.
- `VERSION` намеренно оставлен `4.1`: изменение и релиз — только с согласия владельца (см. Issue #118). Рекомендация: следующий бинарный релиз `4.2`; версия `X.Y.Z` в `build.yml` — presets-only.
- `build.sh` исправлен отдельным коммитом `a9ab595` (Python ≥3.9, `-ldl`, libslirp ≥4.7/rpath, Issue #120).
- Приёмка KN-1012 и сборка: `docs/RE-UPSTREAM-42.md`; матрица совместимости обновлена в `docs/evidence-kn1012-522a/matrix.md`.
- CI `Build/release` и лабораторные проверки — по Draft PR ветки; merge в `main` не выполнялся.

# План hardening remu64 / rdex

> Точка отката: git-тег `pre-hardening-2026-09-17` (commit `223b2e5`).
> Откат: `git checkout pre-hardening-2026-09-17`.
> Очередь production: `docs/plans/production.md`. Этот файл — **дыры в честности доказательств и документации**, не третья копия ISA-roadmap.
> Операционный вход для автономной доработки: `DOREALIZATSIYA.md` (в корне).

Работать локально. Облачных агентов нет. Не клонировать чужие эмуляторы «для образца».

## Уже сильно (не переписывать)

- Дифференциальный оракул vs хост-CPU, `isa_surface.expected`, `ORACLE_STRICT_ENV`, `cargo xtask gate` + preflight + tree digest.
- rdex: PE/minidump/WoW64/ABI оракулы со своими `RDEX_REQUIRE_*`.
- Production.md почти закрыт; открытый пункт там — TUI (P5.4).

## Доделать

### H1 — Словарь утверждений (docs)  [сделано]

Файл `docs/CLAIMS.md`. Ссылаться из README / production, не копировать цифры покрытия в прозу.

**Остаток H1.** Короткая ссылка из `README.md` / `README.ru.md` и шапки `docs/plans/production.md` на `docs/CLAIMS.md`. Не дублировать таблицы.

### H2 — Сводка ignored/passed шага `test` в gate  [сделано]

`run_gate` наследовал stdio и не суммировал `test result:` cargo. После зелёного test-шага человек не видел, сколько бинарей что-то **сравнили**.

Сделано: для шага `test` cargo бежит с tee stdout/stderr, строки `test result: … passed; … ignored` разбираются, печатается `test-summary: …`. Нулевой набор `test result:` при exit 0 — подозрительно, громкая note (не fail: формат cargo может смениться).

Не превращать любой `ignored` в fail: законный `#[ignore]` существует. Хост-skip закрывают `REQUIRE_*`.

### H3 — ISA vs machine в одном абзаце у каждого оракула rdex  [сделано 2026-09-17]

В шапках `rdex/tests/*oracle*` уже есть «эталон — хост». Добавить одну строку: «провал здесь не баг `remu64::Engine`, пока сравнение не на инструкции». Чтобы агент не чинил CF в CPU из-за IAT.

### H4 — 32-bit ISA census (из README, не из production checklist)  [остаток закрыт 2026-09-17]

На `2026-09-17` census печатает `CODE32: 577 covered / 1558 twin-covered / 132 exempt / 0 residue`. Закрывающий файл — `remu64/tests/differential/mode32_residue.rs`; попутно найдены и исправлены два бага движка (FXSAVE/XSAVE-семейство вне 64-bit режима писало XMM8–15). Дальше H4 — не «дыры», а **качество twin-covered**: twin-правило слепо к тому, что SDM определяет по-разному в двух режимах (см. заголовок `mode32_residue.rs`); кандидаты на прогон «в режиме» — семьи с явной оговоркой «in 64-bit mode» в SDM.

Источник истины — вывод `cargo test -p remu64 --test differential census -- --nocapture`, не цитата в README. Если в gap list снова появится строка (новая кодировка начала диспатчиться без кейса) — закрывать **по оракулу**, не «добавить arm без кейса».

### H5 — TUI P5.4

Breakpoints, editable state, memory panel, без busy-poll — как в production.md. Не смешивать с H2–H4. **Вне scope автономной дореализации** (см. `DOREALIZATSIYA.md`).

### H6 — Не делать

- JIT/native lowering без admission + verify против интерпретатора.
- Новые ISA-семьи (Arm и т.п.).
- Утверждение Complete без инвентаря и исключений.
- Тихий skip в новом оракуле без имени в `ORACLE_STRICT_ENV` и без теста, что список согласован с исходниками (уже есть тест на семьи переменных — новый `REQUIRE_*` обязан попасть туда).

## Порядок

1. H1 ссылки из README (коротко).
2. H2 tee + summary в xtask (тесты парсера обязательны, в духе этого крейта).
3. H3 одна строка в оракулах rdex — по мере касания файла, не массовый шум.
4. H4 только по census, отдельными коммитами на семейство.
5. H5 отдельно, когда понадобится продукт TUI.

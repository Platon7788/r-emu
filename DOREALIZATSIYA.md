# Дореализация remu64 / rdex — задание автономному агенту

> **Rollback:** git-тег `pre-hardening-2026-09-17` (commit `223b2e5` на `main`).
> Откат: `git reset --hard pre-hardening-2026-09-17` (только если работа безнадёжно сломана; иначе — чинить вперёд).
>
> Работать **локально** в `D:\GitHub\Rust_Projects\remu64`. Облачных агентов нет.
> Не клонировать чужие эмуляторы «для образца». Не копировать чужие деревья IR/VMM.
> **TUI (`remu64-tui`) вне scope** — не трогать, даже если `docs/plans/production.md` ещё упоминает P5.4.

Смежные docs в дереве:

| Файл | Зачем |
| --- | --- |
| [`docs/CLAIMS.md`](docs/CLAIMS.md) | словарь утверждений; ISA vs machine; какая команда что доказывает |
| [`docs/plans/hardening.md`](docs/plans/hardening.md) | очередь H1–H10 (H1–H4, H7–H9 закрыты по census 2026-09-18; H5 = TUI — **игнорировать**; H10 — куча и трамплины на фиксированных адресах в диапазоне DLL — открыт 2026-09-23 задачей BAND волны 6, закрыт 2026-09-24 задачей H10, `af30b9a`, fix round 1 `c766e47`); волна 5 закрыта 2026-09-18; дальше — волна 6 `docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md` |
| [`docs/VECTRE-HANDOFF.md`](docs/VECTRE-HANDOFF.md) | что remu64/rdex дают VectRE и как этим пользоваться (для агента на стороне VectRE; 2026-09-18) |
| [`docs/plans/production.md`](docs/plans/production.md) | историческая очередь production; не раздувать scope |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | детали по ISA и производительности; **не** порядок работ |
| [`docs/plans/dual-architecture.md`](docs/plans/dual-architecture.md) | 32 бита, загрузка PE, стенд девиртуализации; исполнялся через очередь production.md (Stage 4–6, X-пункты) — не порядок работ |
| `docs/research/…` | датированные исследования; цифры — дерево на дату файла, живые числа печатают команды |
| `docs/superpowers/plans/2026-09-17-hardening-wave-2.md`, `2026-09-18-hardening-wave-3.md`, `2026-09-18-hardening-wave-4.md`, `2026-09-18-hardening-wave-5.md`, `2026-09-18-vectre-requests-wave-6.md` | планы волн 2–6 (2, 3, 4 — COMPLETE; 5 — COMPLETE 2026-09-18; 6 — запросы VectRE `D:\GitHub\Rust_Projects\VectRE\docs\rdex-requests-2026-09-18.md`, пункты 3–29, в порядке приоритета потребителя; остановлена 2026-09-23 на `4b5dbe8` после 15 влитых задач, затем влиты BAND (стек размещается вне памяти процесса) и PAD (начало `.pdata` в заполнителе `int3`); порядок — в разделе «Stop point 2026-09-23» этого плана) |
| `docs/plans/stage2-*.md`, `stage3a-debt.md` | история, баннер COMPLETE |
| [`CLAUDE.md`](CLAUDE.md) | как собирать/тестировать; правила оракула и gate (gitignored — есть только в рабочем чекауте) |

Этот файл — **единственный операционный вход** для автономной доработки надёжности. При конфликте с устаревшей прозой в README — правы `CLAIMS.md` + этот файл + вывод команд.

---

## Контекст экосистемы (обязательно понять)

- **remu64** — чистый Rust x86-64/32 эмулятор + **rdex** — машинный слой Windows: минидампы и PE обеих разрядностей (включая .NET-метаданные, происхождение и идентичность образа), функции и типы без PDB (`function_map`, RTTI, таблицы указателей), символайзер, эмулируемый Windows API и вызов функций. Воркспейс — семь членов (`Cargo.toml`): `remu64`, `rdex`, `remu64-tui`, `remu64-protocol`, `remu64-coverage`, `xtask`, `vendor/undname` (с волны 6, задача DEMANGLE-UNDNAME; до неё — `vendor/msvc-demangler`). Remote: `Platon7788/r-emu` (на 2026-09-23 он стоит на `b83df8f`, локальный `main` впереди).
- Параллельно пилится **VectRE** (`D:\GitHub\Rust_Projects\VectRE`) — декомпилятор / RE-стек. Он уже зависит path-deps:

  ```toml
  remu64 = { path = "../remu64/remu64" }
  rdex   = { path = "../remu64/rdex", default-features = false }
  ```

- Позже remu **целиком войдёт** в VectRE. Сейчас репозитории разделены, чтобы ускорить разработку.
- VectRE делает **другой агент**. Сюда не тащить задачи VIR/декомпа/UI VectRE. **Решение владельца 2026-09-21: API ломать можно, если это даёт правильную и качественную форму** — главное корректность, качество и стабильность remu/rdex; импортирующая сторона (VectRE) чинит свой код. Нельзя ломать *молча* и *без причины* (см. п. 1 ниже). Семантику, на которую опирается VectRE, по-прежнему не менять без оракула.

### Контракт совместимости с будущим вливанием

1. Breaking change в `remu64` / `rdex` допустим, когда правильная форма его требует (решение владельца 2026-09-21), и никогда — ради косметики. Каждый такой разрыв объявлен: сдвиг `rdex/semver-baseline.rev` + строка `breaking:` в коммите с причиной (правило — `docs/VECTRE-HANDOFF.md` §5, шаг `api` gate его проверяет), строка в HANDOFF «было → стало» для потребителя, и поведение оракулов сохранено. Худшая форма ради аддитивности — не довод.
2. Не менять смысл `Engine`, `MemoryTrait`, `HookManager`, `emu_start*` «ради удобства» без differential.
3. Не добавлять git-зависимости в publishable shape `rdex` без default-features (см. gate step `clippy-no-pdb`).
4. Баги **флагов / инструкций / CPUID** → только `remu64`. Баги **PE / IAT / TEB / dump / ABI** → только `rdex`. VectRE-агент не должен чинить CPU; ты не должен чинить декомп.
5. Любой новый оракул обязан получить имя в `ORACLE_STRICT_ENV` (`xtask/src/gate/strict_env.rs`) и не уметь тихо skip’аться под зелёный gate.
6. `rdex::process_trait::VmMemory` — `Arc<dyn MemoryTrait + Send + Sync + 'static>` (решение владельца 2026-09-18, было `Rc`): ядро VectRE — salsa, его входы обязаны быть `Send + Sync`, и `Engine<CowMemory<VmMemory>>: Send` закреплён compile-time пином (`rdex/tests/vm_memory_send_test.rs`), `MinidumpMemory: Send + Sync` — const-assert рядом с типом. Обратно в `Rc` не возвращать; новый backing за `VmMemory` обязан быть `Send + Sync` (hint — `AtomicU64`, не `Cell`/`RefCell`).

---

## Цель этой дореализации

Усилить **надёжность и качество доказательств** эмулятора и machine-слоя:

- честный gate и словарь утверждений;
- жёсткая граница ISA / machine;
- закрытие **CODE32** дыр differential census **по оракулу**, семействами.

**Не цель:** TUI, JIT/native lowering, другие архитектуры CPU, «портировать чужой эмулятор», рефакторинг ради рефакторинга, работа в дереве VectRE.

---

## Уже сделано (проверить и довести)

Закоммичено на `main`:

| ID | Состояние | Где |
| --- | --- | --- |
| H1 | docs: `CLAIMS.md`, ссылки из README / README.ru / production — `9f1b6d1` | `docs/CLAIMS.md`, READMEs |
| H2 | gate печатает `test-summary: …` после шага `test` (tee + парсер) — `9f1b6d1` | `xtask/src/gate/test_summary.rs` + unit-тесты |
| H3 | шапка каждого rdex-оракула называет слой сравнения — `ebee23c` | `rdex/tests/*oracle*.rs` |
| Tag | `pre-hardening-2026-09-17` | git |

**Первый шаг агента:** `git status` — дерево должно быть чистым; затем прогнать:

```bash
cargo test -p xtask cargo_test_summary
cargo test -p xtask the_gate_test_step
cargo xtask gate
```

Gate долгий (часто десятки минут из‑за пересборки test-бинарей). Красный gate → чинить до зелёного, прежде чем H4.

---

## Очередь работ

### H1 — Словарь утверждений (docs)

**Сделано**, если `docs/CLAIMS.md` на месте и READMEs на него ссылаются.

**Добить только если чего-то нет:** короткая ссылка, без копирования цифр покрытия в прозу. Цифры — только с вывода команд.

**Готово когда.** Новый читатель понимает: Implemented ≠ Differentially compared ≠ Complete; зелёный тест без `REQUIRE_*` не равен «оракул бежал».

---

### H2 — Сводка test-шага в gate

**Сделано**, если после шага `test` печатается `test-summary: N binaries, …` и есть unit-тесты парсера.

**Не делать:** превращать любой `ignored` в fail. Хост-skip закрывают `REMU64_REQUIRE_*` / `RDEX_REQUIRE_*`. `ignored` после strict env — это `#[ignore]` / cfg.

**Готово когда.** `cargo test -p xtask` зелёный на новых тестах; один полный `cargo xtask gate` зелёный на этой машине.

---

### H3 — Граница ISA vs machine в оракулах rdex

**Проблема.** Провал PE/ABI/WoW64 оракула легко принять за баг `Engine`.

**Сделать.** В модульной шапке каждого `rdex/tests/*oracle*.rs` (и близких host-oracle файлов) — **один явный абзац**:

- эталон сравнения = хост Windows / загрузчик / dump / ABI (как уже принято в файле);
- **провал здесь не баг `remu64::Engine`**, пока кейс не сравнивает семантику одной инструкции / короткой последовательности на уровне CPU;
- чинить сначала loader/ABI/shim; лезть в `remu64/src/engine` только если расхождение воспроизводится на голом `Engine` без PE.

Не устраивать массовый reformat. Только шапки + при необходимости одна строка в `docs/CLAIMS.md` (там таблица уже есть).

**Готово когда.** Все активные `*oracle*` в `rdex/tests/` содержат этот контракт; `cargo test -p rdex --tests` (или затронутые) зелёные; clippy чистый.

---

### H4 — CODE32 differential (главная долгая работа)

**Статус: остаток закрыт 2026-09-17 (residue 0); секция ниже — метод, а не очередь.**

**Источник истины — не этот файл.** Актуальный gap:

```bash
cargo test -p remu64 --test differential census -- --nocapture
```

Смотри секции **CODE64** и **CODE32**. CODE64 gap list должен быть пуст (или только документированные исключения). CODE32 — именованные дыры («не заявлено» / «заявлено, но нет оракула» и т.п. — как печатает census).

Также:

```bash
# поверхность ISA (инвентарь, не семантика)
# авторитет: remu64/tests/isa_surface.expected
# bless только: REMU64_ISA_SURFACE_BLESS=1
```

Правила проекта (см. `CLAUDE.md`):

- инструкция «готова», когда есть **differential** кейс, а не только hand-written regression;
- не заявлять CPUID-бит без dispatch;
- `Mode32` обязан быть hardware-gated (`REMU64_REQUIRE_MODE32`);
- один логический коммит ≈ **одно семейство** (например VEX float forms, string ops, …) — не «закрыл 40 мнемоник вперемешку».

**Алгоритм одного семейства**

1. Взять из census **одну** именованную дыру / кластер.
2. Найти или добавить кейсы в `remu64/tests/differential/` (рядом с существующими `*_forms.rs` / mode32 путями).
3. Реализовать / починить семантику в `remu64/src/engine/instructions/…`.
4. Прогнать узко: `cargo test -p remu64 --test differential …` с нужным фильтром + при изменении поверхности — isa_surface тест.
5. Если менялся claimed surface — обновить `isa_surface.expected` **только** через bless env, осознанным diff.
6. Коммит. Затем периодически (не обязательно каждый микрошаг) — `cargo xtask gate`.

**Запреты H4**

- Не закрывать дыру «заглушкой», которая расходится с хостом.
- Не править rdex, чтобы спрятать баг CPU.
- Не объявлять Complete по CODE32, пока census не показывает честный статус.
- Не цитировать старые проценты из README — только свежий вывод.

**Готово для «сессии».** Не обязательно весь CODE32 за один прогон. Критерий хорошей сессии:

- N семейств закрыты оракулом;
- census показывает прогресс (меньше дыр / больше covered);
- gate зелёный хотя бы в конце сессии;
- в `docs/plans/hardening.md` или коротком log в конце `DOREALIZATSIYA.md` (секция «Журнал сессий» ниже) записано, что сделано.

**Готово для «H4 закрыт».** Census: CODE32 без недокументированного gap (все остатки — явные исключения со смыслом «так и задумано», как в политике CODE64 exclusions). Это может занять дни — нормально.

---

## Команды, которые агент обязан уметь

```bash
cargo build --workspace
cargo test  --workspace          # долго; для узкой работы — -p remu64 / -p rdex / -p xtask
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo xtask gate                 # preflight + fmt + clippy + clippy-no-pdb(+serde) + test с ORACLE_STRICT_ENV + api (semver-checks: rdex и remu64) — 6 шагов
cargo test -p remu64 --test differential census -- --nocapture
cargo xtask coverage             # другой знаменатель; не путать с census; не обязан каждый коммит
cargo xtask bench                # не шаг gate; idle host; при изменении remu64/src — см. perf.recorded / engine-digest
cargo bench -p rdex --bench readers   # не шаг gate; rdex/benches/readers.recorded — датированные абсолюты (волна 6 T0, D4)
cargo deny check licenses advisories bans   # лицензии и RUSTSEC по `deny.toml` (волна 6 T0); не шаг gate
```

Тест `the_api_step_reds_on_breaking_changes_in_a_scratch_copy` (`cargo test -p xtask`, ~80 s) — три инъекции
breaking-изменений в scratch-worktree → api-шаг красный, объявленный сдвиг baseline → зелёный, плохой
`--baseline-rev` → «nothing was measured»; не `#[ignore]`, гоняется каждым gate.

Ночные job'ы (без агентов, не шаги gate): `cargo xtask mutants` (T4 — мутации 15 дешёвых файлов);
`cargo fuzz` (D12, волна 6 Task 9 — `rdex/fuzz`, libFuzzer на nightly, каждый минимизированный
краш коммитится в `rdex/tests/corpus/<reader>/`; крейт появится в Task 9).

Хост: **Windows x86-64 + AVX**; для Mode32 — compatibility segment (preflight gate это проверяет). Инструменты, которые preflight требует по имени: `cargo-semver-checks` (`cargo install cargo-semver-checks --locked`, шаг api) и Python с `pefile` (`pip install pefile==2024.8.26` — эталон imphash/Rich-header в `pe_provenance_host_oracle.rs`, волна 6 T4; без него gate останавливается на `[1/6]`, а не на шаге 5). Хранилище символов (задача HOS, 2026-09-24): PDB-ноги `function_map_host_oracle.rs`, `pe_seh_host_oracle.rs` и `pointer_tables_host_oracle.rs` сравнивают с публичными PDB Microsoft из `RDEX_SYMBOL_STORE` (корни через `;`), иначе `D:\remu64-symbols`, затем `C:\Symbols` (раскладка `symstore`). Список — `GATE_IMAGES` в `rdex/tests/symbol_store/mod.rs`: образы, а не имена PDB, потому что `combase.dll` из System32 и из SysWOW64 называют один `combase.pdb` с разными ключами. Там же цикл `symchk`, которым хранилище пересобирается с публичного сервера символов Microsoft (~260 МБ; после каждого обновления Windows заново — ключи меняются все). `D:\remu64-symbols` — не scratch задачи и не на C: (там мало места); preflight читает запись `RSDS` каждого образа и называет каждый образ, точного ключа PDB которого нет ни в одном корне, вместе с командой для скачивания, а строка успеха называет проверенные корни; нога, сравнившая меньше модулей, чем её пол, под своим `RDEX_REQUIRE_*` падает по имени, а не читает ноль. На другой машине не имитировать зелёный gate.

Hooks: `.githooks/`; `git config core.hooksPath .githooks` если ещё не. `git push --no-verify` — только осознанно.

---

## Definition of done (вся дореализация без TUI)

1. H1–H2 закоммичены; `cargo xtask gate` зелёный.
2. H3 контракт в шапках rdex-оракулов.
3. H4: либо закрыт по census, либо оставлен **явный** остаток в журнале + актуальный вывод census (не «потом как-нибудь»).
4. Публичный API remu/rdex не сломан для path-deps VectRE (минимум: `cargo test -p remu64 --lib` и типичные rdex oracle зелёные).
5. Нет упоминаний чужих проектов-семплов в новых docs; нет TUI-работы в diff.
6. `docs/CLAIMS.md` и этот файл согласованы с реальностью.

---

## Чего не делать (краткий стоп-лист)

- TUI / breakpoints UI / `remu64-tui` фичи.
- JIT / SMIR-подобные lowerers / KVM / другие ISA.
- Клонировать внешние эмуляторы и «переносить идеи» текстом в код без оракула.
- Править VectRE из этой задачи.
- Тихий skip нового оракула.
- `REMU64_ISA_SURFACE_BLESS=1` без понимания diff.
- Массовый rustfmt unrelated файлов.
- Force-push / rewrite истории без запроса человека.

---

## Журнал сессий (агент дописывает)

Шаблон:

```
### YYYY-MM-DD
- commit(s):
- census CODE32 before → after (кратко):
- gate: green / red (если red — почему):
- next family:
```

(ниже агент добавляет записи)

### 2026-09-17
- commit(s): `9f1b6d1` (H1+H2: CLAIMS.md/hardening.md переписаны — в исходниках были съедены все бэктики PowerShell-строкой, `\r`→перенос строки, `	`→TAB; test-summary в gate, один launch-site), `21d33dd` (rdex: баг `read_pe_exports` — любой экспорт с RVA выше директории читался как forwarder; три «теста, которые не могут упасть» из PE-коммитов другого агента заменены fixture-кейсами: delay-load blob обеих ширин, export blob, zero-size import directory), `ebee23c` (H3: шапки 10 оракулов rdex), далее H4 (см. ниже).
- census CODE32 before → after: 562 covered / 1575 uncovered (1564 twin, **11 residue**) / 130 exempt → **577 / 1558 (все twin) / 0 residue / 132 exempt**. CODE64 без изменений: 2283 / 0 / 135.
- H4: `remu64/tests/differential/mode32_residue.rs` — 9 строк остатка прогнаны в режиме (UD2/IRETD/IRETW faulting; LDMXCSR; XSAVE/XSAVEC/XRSTOR; EVEX Vpcmpeqb k1 ×2), `Sgdt_m1632_16`/`Sidt_m1632_16` — в exemption хост-состояния. **Два бага движка**: вне 64-bit режима XSAVE-семейство и FXSAVE/FXRSTOR писали/восстанавливали XMM8–15 (железо не трогает эти байты) — twin-правило этого структурно не видит (сравнивает remu64 с remu64). Исправлено в `system.rs`/`x87.rs`, закреплено оракулом. Все floors census подняты/опущены на замер, `perf.recorded` re-digested с `note:`.
- gate: `cargo test -p remu64` 1751 passed / 0 failed (127 бинарей, strict env), `cargo test -p rdex` зелёный, clippy `-D warnings` чист, `cargo test -p xtask` 105. Полный `cargo xtask gate` — на push через hook.
- next family: H4 по «дырам» закрыт (см. запись 2026-09-18 ниже).

### 2026-09-18 — волна 2 (оркестратор + свежие субагенты на каждую задачу, план `docs/superpowers/plans/2026-09-17-hardening-wave-2.md`)
- commit(s): T2 `4581383` (мёртвый tracer-API rdex, `byteorder`→std, CPUID leaf 2 AL=01H), T3 `97bd384` (структурный census rdex), T1 `ecdab8a` (region hint в памяти), `5834ee9` (интеграционный фикс: пины leaf 2 в machine_identity_hook_test), T5 `344c19d` (VEX shift count из памяти + слепота shape_equivalence закрыта), T4 `2318f3c` (POPF CPL3, VZERO* scope, 42 Mode32-кейса), `7b777b5` (perf.recorded перемерен), `10756a4` (fix-волна финального ревью: POPFD/POPFQ чистят RF по SDM + hand-written пин; floors 123/1129).
- census CODE32 before → after: 577 / 1558 twin / 132 exempt / 0 residue → **584 / 1551 / 132 / 0**; Mode32 58 тестов / 663 кейса; `TWIN_PROBE_EXECUTIONS_FLOOR` 1872 (= 1879 от T5 − 7 от T4, замерено на слитом дереве).
- баги движка (оракул): POPF/POPFD/POPFQ при CPL 3 ставил IF/IOPL из образа (кремний хранит: 0x202 vs 0x3002); VZEROUPPER/VZEROALL обнуляли YMM0–15 в любом режиме (SDM: YMM0–7 вне 64-bit). Оба найдены вопросом, который ни один кейс не задавал.
- находки о собственных инструментах: (1) «живой дефект» из памяти был исправлен 06.09 — премисса устарела на день; (2) `.from_memory()` и draw `shape_equivalence` не видят чтение count не из той половины операнда (инъекция выживает 20 000 draws) — закрыто ростером в форме `zeroing` и tally в shape_equivalence; (3) инвалидация кеша региона нефальсифицируема — заменена документированным инвариантом; (4) hint-путь `find_region_mut` не покрывался ни одним тестом — найдено пробником контроллера в другой точке.
- rdex structure census: PE ignored 5 (RESOURCE, EXCEPTION, SECURITY, LOAD_CONFIG, IAT), minidump ignored 8. Это очередь H8.
- perf: straight_line −20.4%, cold_line −13.6%, exec_check −26.7%, hot_loop −4.9%; два gated-ratio вышли из полосы воспроизводимо → запись перемерена девятью прогонами, полосы 7/4/11/5%.
- gate: полный `cargo xtask gate` — на push (hook).
- уроки оркестрации: worktree режутся от origin/main (нужен `merge --ff-only`); sonnet трижды отклонён safeguards на этом репо — все субагенты на opus; после слияния любого изменения `remu64/src` гонять ВЕСЬ `cargo test -p remu64` и census под ВСЕМИ strict-переменными (иначе hand-written floors пропускаются молча — так и случилось).
- находка fix-волны (не исправлено, в очереди): PUSHFD/PUSHFQ сохраняют RF/VM как есть, SDM обнуляет оба в образе; сегодня их никто не ставит.
- next: волна 3 (см. запись ниже).

### 2026-09-18 — волна 3 (тот же режим: оркестратор + свежие субагенты, план `docs/superpowers/plans/2026-09-18-hardening-wave-3.md`)
- commit(s): T2 `15c6b1f` (8 legacy-SSE count rows из памяти, Mode16 VZERO, один `subject32`), T3 `e536073` (`syscall::float_argument` удалён, общий `dump_fixture`, minors structure census), T1 `da3115d` (CLI/STI → #GP при CPL 3, четвёртая партиция census), T5 `2429599` (ThreadNames + UnloadedModuleList), T4 `56a0f7f` (PE EXCEPTION reader + оракул vs host unwinder), T6 `a24aa7d` (ExceptionStream; crash dump загружается как crash), docs `c63bf34`.
- баг движка (оракул): CLI/STI исполнялись как ring 0 (двигали IF), кремний — 0xC0000096 на обеих битностях. Теперь `FaultsInUserMode("Cli (#GP: I/O privilege level)")`, три hand-written теста инвертированы.
- census remu64: MODE32 59 тестов / 665 кейсов; `TWIN_PROBE_EXECUTIONS_FLOOR` 1880; hand-written 123 / 1131; новая партиция `PRIVILEGED_REFUSAL_FLOOR` 4 (ANY_HOST 2). CODE32 без изменений (584 / 1551 / 132 / 0).
- census rdex: PE ignored **5 → 4**, minidump ignored **8 → 6**, STREAM_CLASSIFIED 7 → 10, PE_CLASSIFIED 7 → 8.
- находки об инструментах: (1) `api_census` считал гейты только по литеральному `env::var("RDEX_REQUIRE_…")` — маршрут через fixture-`const` был невидим, счётчик стоял на 9 при 10 гейтах после T3 и 11 после T5; детектор расширен, пин 13; (2) `MINIDUMP_EXCEPTION_INFORMATION` — `pshpack4`, натуральное выравнивание отдало бы dbghelp полуказатель (const-assert); (3) `RaiseException` возвращает `ExceptionFlags = 0x80` (EXCEPTION_SOFTWARE_ORIGINATE), не 0; (4) первый черновик T5 отказывал в загрузке дампа при битом вспомогательном потоке — правило «пусто = отсутствует или нечитаем» запинено tolerance-тестами.
- правила (rulings): четвёртая партиция census вместо строк в surface (surface rule 3 не трогаем); вспомогательный поток никогда не отказывает в загрузке; `Rc→Arc` для `VmMemory` — не трогать без голоса владельца (VectRE импортирует `ProcessTrait`). **Голос владельца получен 2026-09-18 (T7):** `VmMemory` = `Arc<dyn MemoryTrait + Send + Sync>`, `Engine<CowMemory<VmMemory>>: Send` запинен; `Rc`-impl'ы `MemoryTrait` в `remu64` оставлены рядом с `Arc` (их используют `remu64/tests/{decode_cache_test,memory_adapters_test}.rs`); hint `MinidumpMemory` — `AtomicU64`-ключ по образцу `OwnedMemory::last_hit`; контракт совместимости п. 6.
- perf: `remu64/src` тронут только T1 (misc.rs); digest переписан с note; `cargo xtask bench` — см. коммит bench в конце волны.
- next: H8 остаток (PE: RESOURCE, SECURITY, LOAD_CONFIG, IAT; streams: HandleData, FunctionTable, ThreadInfoList, Token, SystemMemoryInfo, ProcessVmCounters), unwind-shim `RtlLookupFunctionEntry` над `pe_exception`, PUSHFD/PUSHFQ RF/VM, `veh.rs` имя для 0xC0000096, `privileged_in_sequence` wording, ~~`mode32_residue.rs` re-export `subject32` убрать~~ (сделано `d4c5915`), forward-половина union-теста structure census (`pe_symbolizer:1110`), ~~`Rc→Arc` (владелец)~~ — сделано T7. Дальше — качество twin-covered: семьи, где SDM оговаривает «in 64-bit mode» (кандидаты: `MOVSXD`, `PUSH/POP` ширины, `CMPXCHG16B` vs `8B`, `ENTER` в режиме, `FXSAVE64`-семейство уже покрыто) — прогонять в режиме, как `mode32_residue.rs`. Также: `remu64-coverage` для 32-bit по anchored descent (X3).

### 2026-09-18 — волна 4 (тот же режим; план `docs/superpowers/plans/2026-09-18-hardening-wave-4.md`, все 8 задач)
- commit(s): T1 `bea7a82` (PUSHFD/PUSHFQ обнуляют RF/VM в образе, имя для 0xC0000096), T2 `1f52970` (гигиена: self-dumping в fixture, api census считает все написания гейта), docs-аудит `e5d89a2` (12 неверных / ~60 устаревших утверждений), T3 `d014793` (`RtlLookupFunctionEntry` над `.pdata`, запись-в-запись с хостом; `ShimAbi::X64Only`), deps `ead1415`, T5 `400a9ea` (LOAD_CONFIG + cookie), T4 `49cbaa4` (SECURITY против imagehlp + IAT-проверка импортов), T6 `06c16eb` (RESOURCE + 8 шимов FindResource*), T7 `5febe8e` (потоки 13/17/21/22 + динамические таблицы в unwind-шиме), T8 `88c7bad` (HandleData seed + Token). План волны 5 — `6bb36b6`; HANDOFF — `dbeba49`.
- **H8 закрыт на обеих половинах:** PE_CLASSIFIED 8 → **12**, PE_IGNORED_CAP 4 → **0**; STREAM_CLASSIFIED 10 → **16**, STREAM_IGNORED_CAP 6 → **0**. `PE_ORACLES` 7. H7 остаток (PUSHF) закрыт.
- api census: 165 → **174** зарегистрированных API (`RtlLookupFunctionEntry` + 8 resource-шимов), 16 distinct `RDEX_REQUIRE_*` (новые: `UNWIND_ORACLE`, `PE_CERTIFICATES_ORACLE`, `PE_RESOURCES_ORACLE`), `BINARY_FLOOR` 29 → 36 (7 новых тестовых файлов). census remu64: hand-written 1131 → 1132 (T1). `cargo xtask bench` в конце волны на idle-хосте: все 4 ratio в полосах (decode_share 0.5287, straight_vs_hot 0.9256, cold_vs_hot 1.4796, modelled_share 0.9885); `perf.recorded` — note под digest, запись стоит.
- где хост победил бриф (все запинены): `RtlLookupFunctionEntry` на промахе внутри модуля пишет `*ImageBase`, на промахе внутри динамической таблицы — нет; хост отвечает первой таблицей, чей диапазон держит pc, даже если запись есть только в следующей; LOAD_CONFIG `Size` меньше структуры (jscript9 0x40 vs 0xC4) — читать до `Size`, граница — образ; `CERT_SECTION_TYPE_ANY` imagehlp отказывает — фильтр по типу; невыровненная таблица сертификатов — imagehlp «не подписан (count 0) и подписан (header(0) читается)» одновременно — отказ по имени; `dwLength` 4 — ошибка 87; `FindResource` смотрит thread **UI** language, явный LANGID никогда не падает на первую запись (1815), нейтральный — thread UI → primary → user default → primary → 0x0409 → 0x0009 → 0 → первая; host upper-cases запрос и сравнивает со stored name как есть (mixed-case stored name недостижимо); стрим 21 — `MINIDUMP_SYSTEM_MEMORY_INFO_2` по флагам, не по revision; working set не монотонен (держится `(0, peak]`).
- находки об инструментах: (1) два `MiniDumpWriteDump` в одном тестовом бинарнике подвешивают потоки друг друга — оракул волны 3 был красным 3/5 на занятом хосте, писатели теперь сериализованы в `dump_fixture` (T8); (2) token-only дамп ~13.4 KB < sanity-floor 0x4000 фикстуры — все фикстурные дампы несут `MiniDumpWithProcessThreadData` (измерено: потоков не добавляет); (3) `api_census` отказывает при stale sibling-бинарниках и при загрузке хоста (4 бинарника «без result line», когда рядом шёл cargo другого worktree) — гонять после `--no-run` и на тихом хосте; (4) `clippy::absurd_extreme_comparisons` стреляет при cap = 0 — cap-assert'ы census записаны как `len().saturating_sub(CAP) == 0`; (5) `git apply -3` при слиянии hunk'а, начинающегося внутри item'а, режет item — трижды (pe_fixture, process_trait ×2), проверять строку перед `<<<<<<<`.
- правила (rulings): reader RESOURCE/SECURITY/LOAD_CONFIG bounds — по образу (`SizeOfImage`), не по заголовку; `RtlLookupFunctionEntry` под 32 бита — `X64Only`-отказ; cookie `(placeholder ^ (base >> 12)) | 1` на ширине директории, non-placeholder не трогать; seed handle-таблицы: Event unsignalled/manual-reset, Mutant unowned, Semaphore 0/LONG_MAX (дамп состояния не несёт), прочие типы — foreign с именем типа; один странный дескриптор (sentinel/дубль) валит `install_windows_environment` громко; вспомогательный поток по-прежнему никогда не отказывает дампу.
- оркестрация: T7/T8 запущены параллельно против текста плана («T8 ждёт T7») — слияние аддитивно, стоило одного seam-fix; каждая задача — свежий opus-имплементер → ревью → fix-раунд(ы) → scoped re-review → проба контроллера на другой площадке → весь rdex под всеми strict-переменными → коммит по явным путям.
- next: волна 5 (`docs/superpowers/plans/2026-09-18-hardening-wave-5.md`): A: T1 `RtlVirtualUnwind` vs хост ∥ T5 (`census.recorded`, README xtask-тест, wow64-оракул на фикстуре); B: T2 unwind-шимы → T3 диспетчер исключений (VEH, `__C_specific_handler`, `RaiseException`, UEF); C: T6 32-bit FS:[0] SEH; T4 мутации 15 дешёвых файлов — ночью. Отложено: `dump_directory`/`write_dump_of` для wow64-оракула, общий `mapped_data_directory`, `base + rva` без checked в `resources_of`.

---

### 2026-09-18 — волна 5 (тот же режим; план `docs/superpowers/plans/2026-09-18-hardening-wave-5.md`, задачи 1–3, 5–7; T4 — ночью)
- commit(s): T5 `2c1fbd9` (README-числа = `remu64/tests/census.recorded`, xtask-тест `the_readme_numbers_are_the_recorded_ones`; `ProcessTrait` как одна поверхность; wow64-оракул пишет дампы через fixture), T1 `3bac772` (`rdex::unwind::virtual_unwind` — x64-unwinder, сверенный с `RtlVirtualUnwind` кадр за кадром: 6 417 функций, 7 видов опкодов, 63 960 сравнений; `pe_exception::read_unwind_info`; эпилог-матчер по формам), фикс движка `cc17316` (`execute_call` читает операнд до push — `call [rsp+disp]` читал слотом ниже; differential-кейс `indirect_call_through_memory_addressed_by_rsp`), T2 `f3a6765` (шимы `RtlVirtualUnwind`/`RtlUnwindEx`/`RtlCaptureContext`/`RtlRestoreContext`, гостевой `CONTEXT` 1232 байта), T3 `e49a154` (диспетчер: VEH, `__C_specific_handler` scope-таблицы, `RaiseException`, unhandled-filter; вложенные гостевые вызовы с sentinel-глубиной 16; хост диспетчирует те же байты через `RtlAddFunctionTable` — 26 кейсов), T7 `c33e234` (блок A заявок VectRE: `read_pe_exports_from_memory`, `mapped_headers`/`mapped_data_directory` — один обход заголовка вместо трёх, `pe_debug.rs` публичный, `chain_parent`, `find_module_for_address -> ModuleHit` — **breaking по просьбе VectRE**, §A5; `docs/VECTRE-REQUESTS-STATUS.md` — все 29 пунктов), T6 `9a24d51` (32-битная цепочка `FS:[0]`: x86-диспетчер, `RtlUnwind`, `ChainWalk` с границами/выравниванием/циклом/глубиной; i686-дочерний процесс `win32_fixture/seh32.rs` исполняет те же обработчики — 9 кейсов a..i), bench `bc0041b`, фикс-раунд финального ревью `745f680` (8 Low + 9 doc: один `RUNTIME_FUNCTION_INDIRECT`, depth-0 landing, двойной `First=0` VEH host-кейс), **T8 `b83df8f` — loader parity** (добавлена 2026-09-18 по находке VectRE на `Engine.dll`: `object` отказывал невыровненным reloc-блокам `0xa`/`0x12` и таблицам экспорта ниже директории, Windows-загрузчик — нет; теперь `pe_relocations.rs` по правилу `LdrProcessRelocationBlockLongLong` и одно ядро экспортов над `RvaSource` для файла и памяти; каталог `LoadNote` PE1001..PE1013; корпус-оракул `loader_parity_oracle` на обеих разрядностях через child-процессы: System32/SysWOW64 + `RDEX_PE_CORPUS` — 613 x86-модулей, 127 191 сверенных ординалов/имён, 0 расхождений, 1 006 файлов побайтно == image-resource-отображению хоста; 15+ host-измеренных фикстур послаблений; proptest never-panics; `rdex/tests/mutants.recorded` `unmeasured=0`). Хост победил бриф T8: `SizeOfBlock 0` — **отказ** (PE1002 зарезервирован), HIGHADJ **zero-extends** (WRK ошибается), `SizeOfBlock 9` → следующий блок на +8, `AddressOfFunctions 0` читается с RVA 0 (`base+0x5a4d`, PE1012), `SizeOfRawData` округляется до 512-байтного сектора (PE1011, `bb.dll`). Gate волны: 186 бинарей, 3164 passed, 0 failed; push `ecbfd4d..b83df8f`.
- структура: PE `DEBUG` → compared (T7), `PE_CLASSIFIED_FLOOR` 12 / cap 0, `PE_ORACLES` 8 (+`virtual_unwind_host_oracle`). api census: 174 → **185** API (`RtlVirtualUnwind`, `RtlUnwindEx`, `RtlCaptureContext`, `RtlRestoreContext`, `RtlUnwind`, `AddVectoredExceptionHandler`/`Remove…`, `RaiseException`, `SetUnhandledExceptionFilter`, …), 19 distinct `RDEX_REQUIRE_*` (+`VIRTUAL_UNWIND_ORACLE`, `SEH_ORACLE`, `SEH32_ORACLE`), `BINARY_FLOOR` 36 → **41**; 18 never-called (ceiling 18). Bench в конце волны: 4 отношения в полосах, digest `a265b712a99794b9 39` подтверждён (`perf.recorded`, note).
- где хост победил бриф (все запинены в оракулах): `RtlLookupFunctionEntry` пишет `*ImageBase` только на промахе внутри модуля; `f3 c2` — не return, `41 ff e3` отвергается эпилог-матчером; `RtlCaptureContext` даёт `ContextFlags 0x10000f`, restore без `CONTEXT_INTEGER` → `rax` 0; на `int3` `Rip` указывает **на** int3; аппаратное исключение `ContextFlags 0x10005f`, `RaiseException` — `0x10004f`; VEH-continue noncontinuable исполняется, frame-handler-continue → `STATUS_NONCONTINUABLE_EXCEPTION` с flags `0x81`, `ExceptionRecord` NULL (x64) — на x86 flags `0x1`, chained к первой записи, `ContextFlags 0x1007f`; x86 `RtlUnwind` игнорирует `TargetIp` (возврат к caller с `eax = ReturnValue`), `RaiseException` на x86 — flags `0`, callee-saved через `RtlUnwind` не сохраняются, child нужен `/SAFESEH:NO`; off-stack голова цепочки под VEH: VEH видит flags `0`, обработчик не вызывается, процесс гибнет `0xC0000005` (`STATUS_BAD_STACK`/`EXCEPTION_STACK_INVALID` — inferred, так и написано).
- находки: (1) движок — `call [rsp+disp]` (oracle T2 нашёл, `cc17316`); (2) H1 ревью T6 воспроизведён на дампе: TEB `0xafd000..0xb00000` против записи на `0x7fefefc8` — границы теперь «TEB **или** полоса стека», `win32_join_oracle` cell 2 получил `__try`-строку; (3) проба контроллера: невыровненная голова цепочки ничем не пришпилена — тест добавлен; (4) T7: all-or-nothing debug-ридер лишал `get_pdb_info` ключа PDB при одной нечитаемой записи — crate-private CodeView-only путь; `DebugPayload` `#[non_exhaustive]`; `mapped_headers` держит `e_lfanew` внутри `SizeOfHeaders`, `NumberOfRvaAndSizes` cap 16.
- правила (rulings): движок не имеет un-stop API — на `execute_with_hooks` с чужими hooks аппаратный fault остаётся Err движка, `__except`-unwind отказывается по имени (HANDOFF §1.3); `FaultsInUserMode` читается по подстроке сообщения (enum в remu64/src — позже); синтетический TEB держит `StackBase/StackLimit` = 0 (fallback на полосу); x86 `RtlCaptureContext`/`RtlRestoreContext` для 32-битного caller всё ещё отказ (capture измерен probe'ом child'а — маленький follow-up).
- оркестрация: wave C (T6 ∥ T7) на одной базе `e49a154` — один конфликт (`BINARY_FLOOR`: каждый мерил 40, union 41) и один шов типов (`ModuleHit` в oracle T6); диск C: забился под 0 двумя 5-ГБ выхлопами фоновых задач от «голого» `python -` heredoc субагента (третий случай) — нужен PreToolUse-hook, не память.
- отложено: мелочи в fix-раунде финального ревью (двойной `First=0` VEH host-кейс; `Landing` на depth 0; `TargetFrame` в сообщениях cycle/limit `RtlUnwind`; `Structures` destructure/rebuild; `census_record` packaging-фраза; T1 `Checked` literal newline); `NotRead` вариант `DebugPayload` (волна 6); третий export-парсер `pe_symbolizer::parse_export_table` → `read_pe_exports_from_memory` (волна 6 T7/T9).
- fix-раунд финального ревью (`.superpowers/sdd/2026-09-18-hardening-wave-5/final-review.md`, APPROVED, 0 High / 0 Medium / 8 Low / 9 doc): один коммит `rdex+docs: wave-5 final review — the parked minors, one RUNTIME_FUNCTION_INDIRECT, and the numbers the HANDOFF still owed` — `RUNTIME_FUNCTION_INDIRECT`/`PeRuntimeFunction::from_bytes`/`resolve_indirect` определены один раз в `pe_exception.rs` (L1), `RECORD_FLAGS` `pub(super)`; отказ depth-0 в `run_owned` с host-free тестом (L3, `winapi_test.rs`); двойной `First=0` VEH host-кейс, arena 43 — хост ответил `["veh A", "veh B", "after RaiseException"]`, мутация «всё в голову» красная (L4); HANDOFF 184 → 185 (L5); census row 3 + `chain_parent` и его оракул, row 6 + `read_codeview_from_memory`, ни одно число не сдвинулось (L6); `TargetFrame` в сообщениях `RtlUnwind` (N5), `Structures` без destructure/rebuild (N6), два arm `status_name` (N7), `primary_of` без `unreachable!` (N9); L7 (`ExceptionState` pub-поля) и измерение L2/`into` — в план волны 6 (Task 1, Task 9). Шаг 9 манифеста (переименование теста в `pe_image.rs`) не делался — файл держит T8.
- next: волна 6 (`docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md`, аудит D1–D12; **Task 10 — unpack-by-emulation** на `Engine.dll` (`.ncg*`) и `clmods.dll` (`.aaz*`) с хостовым дампом как оракулом, после wave C): Task 0 (deps, `limits.rs`, C/C++-фикстуры `cl.exe`/clang, semver-checks в gate, benches) → Task 1 (typed refusals) → wave A (2, 4, 5 + критика/blind-фикстуры T6) → wave B (3, 6, 7) → wave C (6b, 8) → Task 9. T4 (мутации 15 дешёвых файлов) — ночью без агентов.

## Быстрый старт (чеклист)

1. Прочитать `docs/CLAIMS.md`, `CLAUDE.md`, этот файл.
2. `git status` + убедиться, что тег rollback существует: `git tag -l pre-hardening-2026-09-17`.
3. `cargo xtask gate`.
4. H3 — сделано (`ebee23c`).
5. H4 закрыт по census 2026-09-17, H7/H8 — 2026-09-18 (волна 4, оба cap = 0); волна 5 (unwinder, диспетчер исключений x64/x86, SEH, блок A VectRE) закрыта 2026-09-18; волна 6 (`docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md`, заявки VectRE) остановлена 2026-09-23 на `4b5dbe8` после 15 влитых задач; возобновлена по её разделу «Stop point 2026-09-23»: Task PAD и BAND влиты; дальше H2-A/C/D, H2-B/E, H2-F, T10 рядом с T9 (хранилище символов вернула задача HOS 2026-09-24: `D:\remu64-symbols`, x86-нога сравнивает все шесть образов SysWOW64, `EH_THUNK_HANDLERS_CAP` читает 1 на combase (11 thunk-ов) и ucrtbase (22), `EH_THUNK_UNMEASURED_CAP` = 0), H10 и bench на простаивающем хосте.
6. В конце сессии — запись в журнал + зелёный gate по возможности.

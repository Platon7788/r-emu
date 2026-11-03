# Что считается доказанным

Этот файл — словарь утверждений. Зелёный `cargo test` сам по себе **ничего** не доказывает: часть сравнений умеет тихо пропустить кейс, если нет AVX, нет 32-битного сегмента, нет Windows, нет `cl`. Ворота `cargo xtask gate` существуют, чтобы skip оракула стал красным, а не `ok`.

Не говорить «всё верно» / «полный ISA» / «железо доказало эмулятор». Говорить имя ступени, команду, проекцию состояния и хост.

## Словарь

| Слово | Значит | Не значит |
| --- | --- | --- |
| **Implemented** | в исходнике есть достижимый decode/execute | гость это исполнял; есть оракул |
| **Exposed** | публичный API / CLI это выбирает | покрыто тестом |
| **Tested** | именованный тест гоняет утверждение | согласие с кремнием |
| **Differentially compared** | харнесс сравнил проекцию P(state) с названным эталоном (хост-CPU, загрузчик, kernel32, …) на **исполненных** кейсах | формальная верификация; корректность эталона; ненаблюдаемое состояние |
| **Gated** | `cargo xtask gate` ставит `REQUIRE_*`, и skip становится fail | то же на машине без preflight |
| **Complete** | только если есть конечный инвентарь (`isa_surface.expected` и т.п.) **и** названы исключения | «почти всё» |

## Граница CPU / машина

Два продукта, две корзины багов.

| Слой | Крейт | Сюда класть | Сюда не класть |
| --- | --- | --- | --- |
| **ISA** | `remu64` | семантика инструкции, флаги, AVX, #DE, CPUID honesty | PE, IAT, TEB/PEB, GetProcAddress, delay-load |
| **Machine** | `rdex` | minidump, PE map, relocs, Win64/Win32 ABI, WoW64, API shims, символы | «исправить CF у SHLD» |

Потребитель (VectRE `vect-image`) только подкладывает память rdex/remu64 под VIR. Он не чинит CPU.

Практическое правило для оракулов `rdex/tests/*oracle*.rs`: **провал там — не баг `remu64::Engine`**, пока кейс не сравнивает семантику одной инструкции (или короткой последовательности) на голом `Engine` без PE/dump. Сначала чинить loader / ABI / shim; в `remu64/src/engine` идти только с воспроизведением на голом `Engine`.

## Какая команда что доказывает

Цифры покрытия **не копировать из документов** — брать с вывода команды. Дата в README устаревает.

| Утверждение | Команда | Проекция / оговорка |
| --- | --- | --- |
| Кодировка заявлена и как отвечает движок | `remu64/tests/isa_surface.expected` + `cargo test -p remu64 --test isa_surface`; bless только `REMU64_ISA_SURFACE_BLESS=1` | инвентарь, не семантика |
| Семантика ≡ хост-CPU | `cargo test -p remu64 --test differential census -- --nocapture` и весь `remu64/tests/differential/` | GPR/флаги/XMM по кейсу; skip без AVX → не доказательство |
| Тот же оракул **обязан** пробежать | `cargo xtask gate` (`ORACLE_STRICT_ENV` + preflight; шесть шагов: preflight, fmt, clippy, clippy-no-pdb, test, api) | хост: Windows x86-64 + AVX + Mode32, плюс `cargo-semver-checks` и Python с `pefile` — preflight отказывает без них по имени |
| Публичный API `rdex` и `remu64` не сломан молча | шаг `api` гейта: `cargo semver-checks check-release` против коммита в `rdex/semver-baseline.rev` | ломающее изменение допустимо только со сдвигом baseline и строкой `breaking:` в коммите; не говорит, что семантика не изменилась |
| Реальные бинарники | `cargo xtask coverage` | **другой знаменатель**, не путать с census |
| Скорость интерпретатора | `cargo xtask bench` vs `remu64/benches/perf.recorded` | не шаг gate; нужен idle host |
| Начала функций без PDB против чужого эталона | `cargo xtask funcpeval --corpus <FuncPEval>`; запись — `rdex/tests/funcpeval.recorded` | не шаг gate, корпуса нет в репозитории; precision и recall — отдельно, по определению корпуса и по второму, явно названному; датировано |
| Разбор враждебного ввода `rdex` не паникует, держит память и работу в границах, а `clr_metadata` читает как SRM | `cargo xtask fuzz <target> --time <s>` (`rdex/fuzz/`, cargo-fuzz на nightly; цели — `[[bin]]` в `rdex/fuzz/Cargo.toml`); сохранённый корпус `clr_metadata` против SRM — `RDEX_FUZZ_CORPUS=<dir> cargo test -p rdex --test clr_metadata_host_oracle every_clr_metadata_fuzz_input`; каждая находка — `rdex/tests/fuzz_regressions/<target>/` | не шаг gate (фаззинг открыт); gate прогоняет только регрессии и семена (`tests/fuzz_regressions.rs`); часы и exec — датированы, «ноль находок» значит только «за эти часы» |
| Тесты вообще могут упасть | `cargo xtask mutants --recheck` (область из 8 файлов `remu64`, `remu64/tests/mutants.recorded`); `rdex/tests/mutants.recorded` | не шаг gate; область — не весь движок, неизмеренные файлы перечислены с ценой |
| PE / dump / ABI / WoW64 | `cargo test -p rdex --test *_oracle` и `RDEX_REQUIRE_*` | эталон — хост Windows, не CPU-семантика |
| API-шим перепись | `RDEX_REQUIRE_API_CENSUS=1 cargo test -p rdex --test api_census` | |
| Структуры PE / minidump | `RDEX_REQUIRE_STRUCTURE_CENSUS=1 cargo test -p rdex --test structure_census -- --nocapture` | инвентарь 16 директорий + 22 потоков; ignored — с cap |
| Числа в README — те, что измерили цензы | `remu64/tests/census.recorded` + `cargo test -p xtask` (`the_readme_numbers_are_the_recorded_ones`); bless только `REMU64_CENSUS_BLESS=1` (дифференциальный ценз) и `RDEX_CENSUS_BLESS=1` (структуры, API-шимы), каждый — своя секция | клетка `<!-- census:key -->` равна записи, а запись — измерению; **не** говорит, что число хорошее: за это отвечают полы и капы самого ценза |

## x86 discovery (facts version 30, не опубликовано)

Структурное открытие функций x86 (`FunctionMap`, включено по умолчанию; `FunctionMapOptions::without_x86_discovery` возвращает карту версии 29).

**Что измерено и чем.**

- **Хост-оракул SysWOW64, шаг gate.** `RDEX_REQUIRE_FUNCTION_MAP_ORACLE=1 cargo test -p rdex --test function_map_host_oracle the_x86_map -- --nocapture`. Шесть DLL этого хоста против их PDB. Эталон — PDB-функции и публичные символы PDB ровно на старте (решение 2a в доке `X86_START_PR_FLOORS`). Рядом печатается карта версии 29.
  - Полы precision и recall на старте, в миллионных: `X86_START_PR_FLOORS` в `rdex/tests/function_map_host_oracle.rs`. Recall вырос на каждом образе (ntdll 512 837 → 986 821, user32 282 174 → 560 606).
  - Капы ложных стартов: `X86_MATH_LABEL_CAPS` (множество RVA, только вниз) и `X86_DISCOVERY_FALSE_START_CAP` = 0 для всех остальных.
  - Кандидаты: `X86_CANDIDATE_RATCHETS`, капы на оба числа. При включённом открытии кандидат — запись об отказе с `CandidateReason`, а не подсказка: PDB-функций среди кандидатов от 0,13 % (ntdll, 2 из 1 558) до 11,9 % (kernel32, 38 из 319).
- **Разработка и прокси, офлайн, не шаг gate.** `cargo xtask funcpeval` и пример `funcpeval --mode nocfk`; корпусов нет в репозитории. Библиотека равна лабораторной ревизии `rdex/examples/funcpeval/x86_recall_nocfk.rs` (`nocf-k`, оракул решений) по стартам и причинам. Наборы: разработка 138, прокси C2 40, D1 100, qjs 24, SysWOW64 6, в прямом и обратном порядке обхода. Тестовая сборка держит ту же ревизию как тень (`rdex/build.rs`).

**Недобор precision против версии 29 (объявлен здесь, его требует решение 2c).**

| Образ | Версия 30 | Версия 29 | Ложных стартов |
| --- | --- | --- | --- |
| ntdll | 998 393 | 1 000 000 | 7 из 4 356 (было 0 из 2 260) |
| ucrtbase | 990 353 | 991 412 | 45 из 4 665 (было 22 из 2 562) |

- **Причина.** Именованный класс «внутренняя метка диспетчера x87/SSE2-математики CRT, достигнутая вызовом». Это код после вызова диспетчера (`_CI*`, `*_default`, `*_pentium4`, `__ctrandisp*`, x87-помощники `__fF*`) и общие тела, в которые они входят. Вызов такой метки принимается за функцию, потому что ничто пока не говорит, что вызов туда возвращается.
- **Чем держится.** Новые ложные старты — 7 на ntdll и 23 на ucrtbase (45 − 22) — все этого класса, по RVA (`X86_MATH_LABEL_CAPS`). Любой другой ложный старт открытия краснит оракул.
- **Чем закроется.** Задача X86-MATH-LABELS, после X86-NORETURN-BEHAVIOUR.

**Что ещё не судили.**

- **Held-out.** Прогон S4 на втором отложенном наборе не сделан. До него нет утверждения о precision и recall открытия на невиданных образах; есть только разработка, прокси и SysWOW64 выше.
- **Цена.** Время и пик против версии 29 не утверждаются, пока не закрыта задача производительности X86-NOCF-PERF.

**X86-D3-RECALL — открытое исследование recall, не дефект.** Цифры даны с датой (2026-11-02). Это лабораторные измерения вне дерева; в репозитории они не воспроизводятся.

- **Доступный выигрыш, 0 потерянных истинных стартов.**
  - DATAPTR boundary∪column: +1 120 истинных стартов (разработка +1 109, прокси +11), 0 ложных.
  - F1: −14 ложных на SysWOW64 (kernelbase), по эталону лаборатории. Это не эталон хост-оракула (решение 2a): по нему у kernelbase ложных стартов нет (precision 1 000 000).
  - F4-i: +4 истинных на прокси.
- **Почему не выпущено.**
  - Звучные формы стоят дорого: жадная подготовка всего образа — 1,7–2,6× лабораторного времени `nocf-abdl`. На chrome.dll каждое доказательство упиралось в кап, и выигрыш был нулевой.
  - Доказательства на границе раунда (D3e) провалили заранее заданные ворота: 2,48× на прокси и 5,60× на разработке против 1,15×. Они удержали 32 из 85 добавлений на дымовом наборе.
  - Положительная фикстура F4 красная: граница F4 должна существовать до первого чтения таблицы.
  - Библиотека уже около 4× main по времени, у владельца ворота скорости 4×.
- **Следующий подход.** Заранее посчитанный индекс кандидатов на образ, в существующем проходе предварительного чтения, с бюджетом производительности до дизайна.

Шаблон отчёта о прогоне (для людей и агентов):

```
commit:
host OS / CPU / features:
command:
REQUIRE_* set:
tests run / ignored / failed:
which oracles actually compared:
first divergence (if any): bytes, initial state, which register/flag/memory:
```

`ignored > 0` при зелёном gate не равен «оракул скипнулся»: `REQUIRE_*` превращает хост-skip в panic. Остаток `ignored` — это `#[ignore]` или `cfg`. Смотреть строку `test-summary:` после шага `test` в выводе gate.

## Чего этот репозиторий сознательно не моделирует

См. `remu64/src/lib.rs` («What this emulator does not model»): MMX и дескрипторные запросы (LAR/LSL/VERR/VERW/STR) отказывают `UnsupportedInstruction`; привилегированные (CLI/STI, IN/OUT без хука) — `FaultsInUserMode` (#GP) как на кремнии; расширенное состояние вне x87/SSE/AVX — XRSTOR отказывает, XCR0 = 0x7 намеренно; Mode16 — плоский 16-bit без сегментации; AVX-512 отвергается по фиче, а не исполняется как VEX. Режим движка фиксирован: дальний переход в сегмент кода другой разрядности отвергается `FarTransferChangesCodeWidth`, а дальний возврат на менее привилегированный уровень — `FarReturnToOuterPrivilege` (`remu64/src/error.rs`, волна 6, 2026-09-22). `Budget` пока только словарь: ничто в движке его не расходует (`remu64/src/budget.rs`, 2026-09-23).

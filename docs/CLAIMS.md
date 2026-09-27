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

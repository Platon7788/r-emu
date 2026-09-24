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

### H7 — Качество twin-covered (CODE32)  [волна 2–3, 2026-09-18]

Twin-правило (CODE64-оракул + remu64-vs-remu64 probe) слепо ко всему, что SDM определяет по-разному «in 64-bit mode». Найдено и исправлено по оракулу: XSAVE/FXSAVE (8 vs 16 регистров вне Mode64), POPF при CPL 3 (IF/IOPL сохраняются), VZEROUPPER/VZEROALL (только YMM0–7 вне Mode64). Промерены и совпали: a16-адресация под `67` (строки, XLATB, ModRM, MASKMOVDQU, LEA), `VEX.vvvv[3]`/`is4[7]`. Файлы: `remu64/tests/differential/mode32_residue.rs`, `mode32_blind.rs`. Волна 3: CLI/STI при CPL 3 → `FaultsInUserMode` (кремний: 0xC0000096 на обеих битностях; четыре `.faulting()`-строки; в census — четвёртая партиция `PRIVILEGED_REFUSAL_FLOOR` 4 / ANY_HOST 2, только solo-блобы, с правилом: каждая привилегированная строка обязана hand-written пином варианта, потому что ни harness, ни партиция не отличают `FaultsInUserMode` от `UnsupportedInstruction`). Mode16-арм VZERO запинен. Остаток PUSHFD/PUSHFQ (RF/VM в образе) закрыт волной 4 (`bea7a82`, четыре пина).

### H8 — Структурный census rdex  [инвентарь 2026-09-17; закрыт 2026-09-18, волна 4: оба cap = 0]

`rdex/tests/structure_census.rs` (`RDEX_REQUIRE_STRUCTURE_CENSUS`): 16 PE-директорий и 22 minidump-потока, каждый — read / compared / refused-by-name / ignored, с floors и cap на `ignored`. **Находка (это очередь):** PE ignored = 5 (RESOURCE, EXCEPTION/.pdata, SECURITY, LOAD_CONFIG, IAT), minidump ignored = 8 (HandleData, FunctionTable, UnloadedModuleList, ThreadInfoList, Token, SystemMemoryInfo, ProcessVmCounters, ThreadNames). Закрывать по одному со своим оракулом или явным refusal; cap опускать в том же коммите. **Волна 3 (2026-09-18):** PE EXCEPTION → `rdex/src/pe_exception.rs` (`read_pe_exception_directory`, `lookup_runtime_function`), оракул против `RtlLookupFunctionTable`/`RtlLookupFunctionEntry` (15 543 записи побайтно, 938 lookup) — **PE ignored 4** (RESOURCE, SECURITY, LOAD_CONFIG, IAT). Minidump: `thread_names()`, `unloaded_modules()`, `exception()` + контекст падающего потока из ExceptionStream — оракулы пишут дамп этого процесса (именованный поток, загруженная и выгруженная winhttp.dll, `RaiseException` под VEH) — **minidump ignored 6** (HandleData, FunctionTable, ThreadInfoList, Token, SystemMemoryInfo, ProcessVmCounters). Правило: вспомогательный поток никогда не отказывает в загрузке дампа (пусто = отсутствует или нечитаем; отказывают только core-потоки) — запинено tolerance-тестами. Общий dump-fixture `rdex/tests/dump_fixture/mod.rs` (`MINIDUMP_EXCEPTION_INFORMATION` — `packed(4)`, как в `minidumpapiset.h`). **Волна 4 (2026-09-18, план `docs/superpowers/plans/2026-09-18-hardening-wave-4.md`): остаток закрыт целиком.** PE: LOAD_CONFIG → `pe_load_config.rs` + security cookie как у `LdrpInitSecurityCookie` (`400a9ea`); SECURITY → `pe_certificates.rs` против `imagehlp` (невыровненная таблица — отказ по имени: imagehlp отвечает «не подписан и подписан одновременно»; `dwLength` 4 — ошибка 87) и IAT как проверка собственного обхода импортов (`49cbaa4`); RESOURCE → `pe_resources.rs` + восемь шимов `FindResource[Ex][A/W]`/`LoadResource`/`SizeofResource`/`LockResource`/`FreeResource` против загрузчика хоста (1734 тройки языкового fallback; thread **UI** language; host upper-cases запрос и сравнивает со stored name как есть) (`06c16eb`) — **PE_CLASSIFIED 12, PE_IGNORED_CAP 0**. Minidump: 13/17/21/22 → `minidump_streams.rs` (+ `RtlLookupFunctionEntry` смотрит динамические таблицы дампа: хост отвечает первой таблицей, чей диапазон держит pc, промах внутри неё — промах, `*ImageBase` не тронут) (`5febe8e`); 12 HandleData → `handles()` и seed таблицы объектов на значениях гостя (Event/Mutant/Semaphore по типу, остальное — foreign с именем типа), 19 Token → `token()` (`88c7bad`) — **STREAM_CLASSIFIED 16, STREAM_IGNORED_CAP 0**. Найдено и исправлено попутно: два `MiniDumpWriteDump` в одном тестовом бинарнике подвешивают друг друга (оракул волны 3 был красным 3/5 на занятом хосте) — писатели сериализованы в `dump_fixture`. Остаток H7 (PUSHFD/PUSHFQ RF/VM) закрыт `bea7a82`; unwind-shim `RtlLookupFunctionEntry` — `d014793`. **Волна 5 (2026-09-18, `2026-09-18-hardening-wave-5.md`): закрыта** — `rdex::unwind::virtual_unwind` против `RtlVirtualUnwind` (63 960 сравнений), unwind-шимы, диспетчер исключений x64 (VEH, `__C_specific_handler`, `RaiseException`, UEF — хост диспетчирует те же байты) и x86 (`FS:[0]`-цепочка, `RtlUnwind`, i686-child), блок A заявок VectRE (PE `DEBUG` → compared, `PE_CLASSIFIED` 12 / cap 0 стоят). Найден и исправлен баг движка `call [rsp+disp]` (`cc17316`). Следующее — волна 6 (`2026-09-18-vectre-requests-wave-6.md`).

### H9 — Производительность памяти  [сделано 2026-09-18]

One-slot region hint в `OwnedMemory`/`CowMemory` (ключ + живая перевыборка + `contains`, без инвалидации; Bloom перед hint; `Send + Sync` закреплены const-assert). `cargo xtask bench`: straight_line −20.4%, cold_line −13.6%, exec_check −26.7%, hot_loop −4.9%; `perf.recorded` перемерен девятью прогонами. Следующий кандидат — `find_region_mut` hit-path (get+get_mut) и инвалидация decode cache по записи в страницу вместо побайтового сравнения.

Дополнение 2026-09-18 (решение владельца, волна 3 T7): `VmMemory` — `Arc<dyn MemoryTrait + Send + Sync>`, движок над памятью процесса — `Send` (пин `rdex/tests/vm_memory_send_test.rs`, `Send` и `Sync` оба держатся). Hint `MinidumpMemory` — тот же `AtomicU64`-ключ вместо `RefCell<Option<MemoryRegionRef>>` (по-значению memo, которое `protect` должен был чистить; ключ не стареет), `MinidumpMemory: Send + Sync` — const-assert рядом с типом. `Rc`-impl'ы `MemoryTrait` в `remu64` оставлены рядом с `Arc`-impl'ами, оба покрыты `memory_adapters_test.rs`. Bench не снимался: путь доступа не менялся (одна `Relaxed`-загрузка вместо `borrow_mut`), rdex-бенча нет. Fix round 1: инвариант «регионы не пересекаются», на котором стоит и hint, и tree search, для дампа не был установлен (memory list вставлялся в `BTreeMap` без проверки) — теперь `MinidumpMemory::new` строит множество регионов без пересечений (позднее начинающийся диапазон выбрасывается целиком и записывается в `overlapping_regions()`, `new` остаётся infallible), а `MinidumpLoader::from_handle` отказывает такому дампу, называя оба диапазона; оба слоя запинены на реальном дампе с пересечением (`minidump_context_test.rs`). `Engine<OwnedMemory>: Send + Sync` — const-assert в `engine.rs`, там, где контракт и держится.

### H10 — Куча и трамплины на фиксированных адресах внутри диапазона DLL  [открыто 2026-09-23, волна 6 task BAND, fix round 1; закрыто 2026-09-24, task H10, `af30b9a`, fix round 1 `c766e47`]

**Экспозиция.** 64-битная куча (`DEFAULT_HEAP_BASE` `0x7FFC_0000_0000`, 1 MiB) и трамплины (`DEFAULT_TRAMPOLINE_BASE` `0x7FFE_0000_0000`, 64 KiB) стоят на фиксированных точках внутри диапазона, куда Windows грузит 64-битные DLL (`0x7FF8_0000_0000..0x8000_0000_0000`; база DLL выбирается раз на загрузку ОС, DLL пакуются вниз от неё — замер 2026-09-23 в `address_space.rs`, `WINDOWS_IMAGE_RANGE_64`). Защищает их только повтор: `HeapAllocator::install` — 64 шага по 1 MiB (64 MiB), `Trampolines::install` — 256 шагов по 64 KiB (16 MiB), слоя (layout) повтор не спрашивает. Загрузка ОС, при которой кластер DLL в дампе накрывает базу дальше этого, даёт громкий отказ `install_windows_environment` с люком (`WindowsEnvironment::with_heap_region` / `with_trampoline_base`), не тихую ошибку. На загрузке 2026-09-23 кластер был `0x7FFF_3E32_0000..0x7FFF_E9CE_7000` — не задел. У 32-битного слоя тот же повтор может зайти в соседнюю полосу TEB/PEB/трамплинов (зазоры 1 MiB, охват 64 MiB).

**Форма исправления.** Как у стека (`AddressSpaceLayout::with_stack_placed`, тот же поиск): `with_heap_placed` / `with_trampolines_placed` над `captured_ranges` + модулями процесса (байт-точно, шагами по диапазонам) и `is_mapped` по одной странице для последнего кандидата, в обход прочих полос; вызывать там, где слой строится (`VMContext::new`, `WindowsEnvironment::from_process`), чтобы `layout.heap()`/`layout.trampolines()` называли то, что замаплено; повтор в `install` оставить как страховку. Красный тест первым: процесс с памятью, накрывающей базу кучи на 65 MiB, — сейчас отказ, после — куча под/над ней. Меняет `GetProcessHeap` для такого процесса — строка в `VECTRE-HANDOFF.md` §0 (вид «semver-checks не видит»).

**Закрыто (2026-09-24, task H10, `af30b9a`, fix round 1 `c766e47`).** `AddressSpaceLayout::with_heap_placed` / `with_trampolines_placed` (аддитивно) — тот же поиск, что у стека (`highest_free_top`, вниз от предпочтительного верха, диапазоны `captured_ranges` + модули байт-точно, затем `is_mapped` по последнему кандидату, в обход всех прочих полос, пол 4 GiB / `0x40_1000`); `VMContext::new` и `WindowsEnvironment::from_process` ставят стек, кучу и трамплины в этом порядке одним `with_bands_placed`, так что `layout.heap()`/`layout.trampolines()` — то, что замаплено, и `GetProcessHeap` возвращает поставленную базу. Повтор в `install` оставлен страховкой и решает только для памяти, замапленной после размещения: сдвиг в свободное место слой принимает (`layout.heap()` и слой исполнителя следуют), сдвиг в чужую полосу — громкий отказ с её именем (fix round 1, M3). `PEB.ProcessHeap` переписывает сам `WindowsEnvironment::install`, так что путь `from_process` + свой `install` больше не оставляет в нём базу полосы по умолчанию (fix round 1, I1/I2). 64 бит: любое пересечение с полосой кучи (даже один байт) сдвигает её в самый высокий свободный слот под полосой `VirtualAlloc` с зазором 1 MiB (`0x7FEF_FFE0_0000` для 1 MiB, если свободен) — ниже всего диапазона образов; раньше повтор сдвигал такую кучу на 1 MiB вверх, теперь — примерно на 48 GiB вниз (fix round 1, M1/M2); трамплины — под то, что их накрыло. **32 бит:** куча и трамплины ложатся под то, что накрыло их базу, и никогда — в полосы TEB/PEB/трамплинов (раньше повтор по 1 MiB с `0x7000_0000` при занятых 2 MiB ставил кучу на `0x7020_0000`, в полосу TEB — красный тест). Красные тесты первыми (`rdex/tests/address_space_test.rs`): 65 MiB над базой кучи и 17 MiB над базой трамплинов (64 бит) — был отказ `install_windows_environment`; 65 MiB и 2 MiB над базой 32-битной кучи; свойство над 512 случайными процессами (captured ranges + модули, обе ширины). Правило 3: модули выключены из учёта — красные свойство и тест модуля; `is_mapped` выключен для кучи/трамплинов — красные пять интеграционных и три unit-теста; округление размера до страниц убрано — красный тест неполностраничной кучи.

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
6. H7/H8/H9 — по census; закрыты волнами 2–4 (`docs/superpowers/plans/2026-09-18-hardening-wave-{2,3,4}.md`). Волна 5 (`2026-09-18-hardening-wave-5.md`) закрыта 2026-09-18. Дальше — волна 6: `docs/superpowers/plans/2026-09-18-vectre-requests-wave-6.md`.

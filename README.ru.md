<div align="center">

# remu64

**Эмулятор процессора x86-64 на чистом Rust с API в стиле Unicorn Engine.**

[![Rust](https://img.shields.io/badge/rust-1.98-orange.svg)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#лицензия)
[![Arch](https://img.shields.io/badge/target-x86--64-lightgrey.svg)](#)

[English](README.md) · **Русский**

</div>

---

remu64 декодирует и исполняет 64-битный машинный код x86 целиком на Rust — без QEMU, без
C-тулчейна, без мучений с линковкой. Он реализует современные инструкции **AVX / AVX-512**,
которых нет в устаревшем QEMU-ядре Unicorn (те самые, на которые натыкаешься, как только
реальный Windows-бинарь вызывает `memcpy`), и делает это за небольшим, легко читаемым API
на трейтах.

> **Происхождение.** Изначально remu64 был собран за выходные
> [@trumank](https://github.com/trumank). Это продолжающийся форк: оригинальный проект
> затих, поэтому здесь работа сфокусирована на **корректности** — каждая инструкция
> сверяется с реальным «железом» дифференциальным оракулом (см. ниже).

## Ключевые возможности

- **Чистый Rust.** Декодирование через [`iced-x86`](https://crates.io/crates/iced-x86); никаких нативных зависимостей.
- **Современный векторный ISA.** SSE/SSE2/SSE4, AVX/AVX2 (256 бит) и AVX-512F (opmask-регистры EVEX, embedded broadcast).
- **Подключаемая память.** `Engine` обобщён по трейту `MemoryTrait`: бэкендом могут быть
  полностью владеемые страницы (`OwnedMemory`, как у Unicorn) либо read-only база со слоем
  copy-on-write (`CowMemory`, используется загрузчиком минидампов). Размер страницы — `const`-дженерик.
- **Эргономичные хуки.** Инструментирование — это Rust-трейт (`HookManager`), а не C-колбэк.
- **Проверка на «железе».** Дифференциально-фаззинговый оракул исполняет *ту же* закодированную
  инструкцию на remu64 и на CPU хоста и сравнивает регистры, флаги и память.
- **Всё в комплекте.** Загрузчик минидампов и вызов функций (`rdex`) и **TUI** для трассировки
  и инспекции (`remu64-tui`, на базе ratatui).

## Архитектура

```mermaid
flowchart TB
    subgraph WS["воркспейс remu64"]
        direction TB
        subgraph CORE["remu64 · ядро движка"]
            direction TB
            DEC["декодер iced-x86"]
            ENG["Engine&lt;M, const PS&gt;"]
            INSTR["instructions/*<br/>arith · bitwise · control_flow<br/>sse · avx · x87 · strings · system"]
            CPU["CpuState<br/>GPR · XMM/YMM · RFLAGS · x87"]
            MEM["MemoryTrait"]
            HOOK["трейт HookManager"]
        end
        OWNED["OwnedMemory"]
        COW["CowMemory<br/>read-only база + CoW-слой"]
        subgraph RDEX["rdex"]
            LOAD["MinidumpLoader"]
            SYM["символайзер PE + PDB"]
        end
        TUI["remu64-tui · TUI на ratatui"]
        PROTO["remu64-protocol · удалённая память"]
    end

    DEC --> ENG
    INSTR --> ENG
    ENG --> CPU
    ENG --> MEM
    ENG --> HOOK
    MEM --> OWNED
    MEM --> COW
    LOAD --> COW
    RDEX --> CORE
    TUI --> CORE
    TUI --> RDEX
    TUI --> PROTO
```

### Крейты

| Крейт | Роль |
|-------|------|
| [`remu64`](remu64) | Движок: состояние CPU, трейты памяти, хуки и семантика инструкций, разбитая по семействам в `src/engine/instructions/`. |
| [`rdex`](rdex) | Загрузчик минидампов + утилиты для вызова функций внутри дампа (символизация PE/PDB). |
| [`remu64-tui`](remu64-tui) | Терминальный интерфейс для пошаговой трассировки и инспекции CPU/памяти в любой момент времени. |
| [`remu64-protocol`](remu64-protocol) | Небольшой бинарный протокол удалённого доступа к памяти. |

## Быстрый старт

Добавьте ядро в `Cargo.toml` (пока как path/git-зависимость):

```toml
[dependencies]
remu64 = { git = "https://github.com/Platon7788/r-emu" }
```

### Исполнить код

```rust
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, Permission, Register};

let mut engine = Engine::new(EngineMode::Mode64);
engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();

// mov rax, 0x1337; mov rbx, 0x42; add rax, rbx
let code = [0x48, 0xC7, 0xC0, 0x37, 0x13, 0x00, 0x00,
            0x48, 0xC7, 0xC3, 0x42, 0x00, 0x00, 0x00,
            0x48, 0x01, 0xD8];

engine.memory.write(0x1000, &code).unwrap();
engine.emu_start(0x1000, 0x1000 + code.len() as u64, 0, 0).unwrap();

assert_eq!(engine.reg_read(Register::RAX), 0x1337 + 0x42);
```

### Хук на каждую инструкцию

```rust
use remu64::hooks::HookManager;
use remu64::memory::MemoryTrait;
use remu64::{Engine, EngineMode, Permission, Register};

struct MyHooks;

impl<M: MemoryTrait> HookManager<M> for MyHooks {
    fn on_code(&mut self, engine: &mut Engine<M>, address: u64, _size: usize) -> remu64::Result<()> {
        println!("exec @ {:#x}, RAX = {:#x}", address, engine.reg_read(Register::RAX));
        Ok(())
    }
}

let mut engine = Engine::new(EngineMode::Mode64);
let mut hooks = MyHooks;
let code = [0x48, 0xC7, 0xC0, 0x37, 0x13, 0x00, 0x00,
            0x48, 0xC7, 0xC3, 0x42, 0x00, 0x00, 0x00,
            0x48, 0x01, 0xD8];
engine.memory.map(0x1000, 0x1000, Permission::ALL).unwrap();
engine.memory.write(0x1000, &code).unwrap();
engine.emu_start_with_hooks(0x1000, 0x1000 + code.len() as u64, 0, 0, &mut hooks).unwrap();
```

### Вызвать функцию внутри минидампа

`rdex` умеет загрузить Windows-минидамп и вызвать функцию внутри него — например, пример из
[Dumpulator](https://github.com/mrexodia/dumpulator#calling-a-function), расшифровывающий строку:

```console
$ cargo run --release --example string_encryption_fun
Using TEB address 0x24e000 from thread 2476
decrypted: 'this is an encrypted string'
```

Больше примеров — в [`remu64/examples`](remu64/examples) и [`rdex/examples`](rdex/examples).

## Сборка и тесты

```bash
cargo build --workspace
cargo test  --workspace          # юнит + интеграционные + дифференциальный оракул
cargo clippy --workspace --all-targets
```

- **Тулчейн зафиксирован на Rust 1.98.0** (`rust-toolchain.toml`); MSRV воркспейса — `1.98`.
- **Тесты должны запускаться на хосте x86-64 с AVX** — дифференциальный оракул JIT-компилирует
  тестируемую инструкцию и исполняет её на CPU *хоста*. На хостах без AVX / другой архитектуры такие кейсы пропускаются.

| Переменная окружения | Эффект |
|----------------------|--------|
| `REMU64_DIFF_ITERS`, `REMU64_DIFF_SEED` | Фаззить сильнее / воспроизвести падение (детерминированно, seeded SplitMix64). |
| `REMU64_REQUIRE_AVX=1` | Превратить *пропуск* по возможностям AVX-хоста в жёсткое падение (для CI на подходящем железе). |
| `REMU64_REQUIRE_AVX512F=1` | То же для сравнений AVX-512F. |

```bash
# пример: нагрузить оракул
REMU64_DIFF_ITERS=200000 cargo test -p remu64 --test differential
```

## Как работает дифференциальный оракул

Тесты, написанные вручную тем же человеком, что писал реализацию, разделяют «слепые зоны»
(однажды баг в carry-out у ADC пережил полностью зелёный набор тестов). Оракул устраняет
этот класс багов структурно, используя **CPU хоста как источник истины**:

```mermaid
flowchart LR
    SEED["seeded RNG<br/>состояние машины"] --> ST["закодированная инструкция"]
    ST --> REMU["remu64 исполняет"]
    ST --> HOST["CPU хоста исполняет<br/>(JIT-стаб)"]
    REMU --> CMP{сравнение<br/>регистры · флаги · память}
    HOST --> CMP
    CMP -->|совпало| OK["пройдено"]
    CMP -->|расхождение| FAIL["падение + точный seed для repro"]
```

Покрытие охватывает 64-битное целочисленное ядро, всё семейство сдвигов/вращений, условные
переходы для всех 16 кодов условий, ближний поток управления (CALL/RET/непрямые), строковые
операции REP, packed-integer SSE2, скалярную/упакованную плавающую точку, x87 и 256-битный AVX.
См. [`remu64/tests/differential`](remu64/tests/differential).

## Дорожная карта

Куда движется remu64 — по этапам, correctness-first, с **test-gate на каждой задаче** —
отслеживается в [docs/ROADMAP.md](docs/ROADMAP.md).

## Благодарности

- Оригинальный автор: [@trumank](https://github.com/trumank) — [`trumank/remu64`](https://github.com/trumank/remu64).
- Этот форк поддерживает [@Platon7788](https://github.com/Platon7788); работа над корректностью
  ведётся с помощью Claude.

## Лицензия

Двойное лицензирование на выбор:

- Лицензия MIT ([LICENSE-MIT](LICENSE-MIT) или <https://opensource.org/licenses/MIT>)
- Лицензия Apache 2.0 ([LICENSE-APACHE](LICENSE-APACHE) или <https://www.apache.org/licenses/LICENSE-2.0>)

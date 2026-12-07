# Lost functionality — checked against the code, 2026-09-11 (task 93)

> **A record of 2026-09-11, not open work.** Every row below was resolved then; the
> file name is historical. The TUI work still open is H5 in
> [docs/plans/hardening.md](../docs/plans/hardening.md).

This file used to list five pieces of functionality as lost. **Three of them had
already been restored** and the document had not noticed; the other two were
real and are now fixed. Every row below records what was found when it was
checked, so that nothing here gets resurrected from git history as a fresh
to-do.

The order of verification was "what does a user notice first", and the first
question asked of each row was whether it was still true — a stale TODO is
worse than no TODO, because it aims the next person's attention at work that is
already done.

| # | Original claim | Verdict | What the code does now |
|---|---|---|---|
| 1 | Config hot-reloading "reduced to `\|\| false`" | **No longer true** | `MinidumpSetupProvider::check_reload_signal` calls `ConfigLoader::check_watcher_changes`, a debounced `notify` watcher on the config file's *directory* (so an editor's write-and-rename does not kill it), filtered by canonicalised path. `App`'s event loop clears the snapshot cache on a reload and shows `Config reloaded`. There is no `\|\| false` anywhere in `src/`. |
| 2 | Symbol resolution in the UI "disabled" | **No longer true** | `ui.rs` calls `Symbolizer::resolve_address` in three places: the instruction panel's trailing `module!symbol+0x…` column, and twice in the stack panel — including the pointer-chain following with symbol names that the row asked for as future work. The generic interface it says is undefined is `rdex::symbolizer::Symbolizer`, and `draw` is generic over it. |
| 3 | Instruction-skip toggle "logic incomplete — stored in app but not synchronised with provider" | **True in effect, wrong about the cause** | Nothing was stored anywhere: the `s` handler's body was a `debug!` and two commented-out lines, so there was no synchronisation to complete. Fixed — see below. |
| 4 | Config error messages "removed" | **No longer true** | `StatusMessage::ConfigError` is set from the `Err` arm of `check_reload_signal` in `app.rs` and rendered by `draw_header` as white-on-red, with no expiry, so a broken config file stays on screen until it is fixed. |
| 5 | Display name "is just the raw minidump path" | **Still true** | Fixed — see below. |

The "Compilation Issues Remaining" section this file carried (memory-type
mismatch, unused imports, missing `Clone`s) was stale too: the crate builds
under `cargo clippy --workspace --all-targets -- -D warnings`, which the gate
runs, so none of the three can be outstanding.

## What task 93 changed for rows 3 and 5

- **`s` toggles a skip** (`app.rs`, `tracer::apply_skip_overrides`).
  `AppState::skip_overrides` is a per-session `HashMap<usize, bool>` folded on
  top of the config file's `instruction_actions` on every frame — the provider
  rebuilds `VmConfig` from the TOML each frame, so anything written into that
  struct would be erased by the next redraw. Three states and not two, because
  the key has to be able to *undo* a skip the file asked for as well as add one
  it did not. Toggling clears the snapshot cache, for the same reason a config
  reload does: skipping changes what executes, so every snapshot taken under the
  old list is a state the run no longer passes through.
- **The header names the dump and the function**
  (`minidump_provider::format_display_name`): `fixture.dmp @ 0x140001000`
  rather than `<dump-directory>/fixture.dmp`. The directory is dropped because the
  header is one line shared with the trace timing and any status message; the
  address is added because without it two windows on two functions of one dump
  are indistinguishable. Rebuilt on every hot reload, since both halves come out
  of the file that changed.

## Testing

The reason this crate went untested is that nobody had decided how to test a
terminal. The decision, applied by task 93: **lift the decision out of the loop
and assert on rendered cells.** Pure functions (`app::poll_timeout`,
`tracer::apply_skip_overrides`, `minidump_provider::format_display_name`) are
tested with no backend at all, and anything that has to be *drawn* is rendered
into `ratatui::backend::TestBackend` — which ships with the `ratatui` this
workspace already pins, needs no terminal, and adds no dependency. See
`ui::tests::render`.

Still not covered by a test, and honestly so:

- trace navigation and panel switching (`handle_up`/`handle_down`/`next_panel`
  and friends) — reachable only through `crossterm` key events inside
  `run_app_with_provider`, which is not decomposed enough to drive without a
  terminal;
- the `goto` seek's incremental stepping across frames;
- `ConfigLoader`'s watcher, which needs a real file-system event.

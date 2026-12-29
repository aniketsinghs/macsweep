# AGENTS.md

Guidance for coding agents and contributors working in `macsweep`.

## Repository Layout

- `crates/macsweep-core`: Core library (APFS plist parser, parallel block-size scanner, TCC/xattr permission checks, running-process matcher, safety-guarded executor, local JSONL history).
- `crates/macsweep-rules`: Built-in macOS/developer rules and `~/.config/macsweep/rules.toml` loader.
- `crates/macsweep-tui`: `ratatui` + `crossterm` interactive TUI (`macsweep ui`).
- `crates/macsweep-cli`: `clap` binary (`macsweep`) exposing human tables and `--json` contracts.
- `apps/MacSweepApp`: Native Swift 6 SwiftUI desktop dashboard & `MenuBarExtra` (SwiftPM, macOS 14+).
- `scripts/bundle_app.sh`: Builds release binaries, bundles `dist/MacSweep.app`, copies `AppIcon.icns`, and code-signs with Hardened Runtime.

## Build, Test & Check Commands

Run these before finishing changes:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
swift build -c release --package-path apps/MacSweepApp
```

To rebuild and package the macOS app bundle:

```bash
./scripts/bundle_app.sh
```

> If `cargo` isn't on `PATH` (e.g., non-login shell), use `$HOME/.cargo/bin/cargo`.

## Architecture & Safety Invariants

1. **Dry-run by default:** Mutating commands in `macsweep-cli` and `macsweep-tui` must never delete anything without explicit confirmation or `--apply`.
2. **Respect protected paths:** All removals go through `macsweep_core::executor::validate_target_path`. Never weaken the denylist (`/`, `/System`, `/usr`, `/Library/Apple`, `$HOME`).
3. **Avoid macOS TCC popup storms:** Keep `ScanOptions { skip_tcc: true }` as the default. When adding rules or scan paths, never call `read_dir()` on `Pictures`, `Music`, `Movies`, `Mail`, `Messages`, `Safari`, `Desktop`, `Documents`, `Downloads`, or `Group Containers` unless the user opts in via `--include-protected`. Always normalize `/System/Volumes/Data` firmlink prefixes before checking `HOME_TCC_REL_PATHS`.
4. **Never bypass macOS protections:** Detect `com.apple.macl` / read-only `.app` bundles via `perms::check_app_management_blocker` and surface manual remediation (`blocks_auto: true`). Do not attempt to strip system flags or bypass TCC.
5. **Physical APFS accounting:** Use `meta.blocks() * 512` (not `meta.len()`), never follow symlinks, and stay on the same `st_dev`. Match the APFS Data volume via `Roles` containing `"Data"`, not solely `MountPoint`.
6. **Keep the Rust ↔ Swift JSON contract in sync:** `apps/MacSweepApp/Sources/MacSweepApp/Models.swift` decodes exact snake_case fields from `macsweep scan --json`, `macsweep audit --json`, and `macsweep clean --id ... --json`. Update both sides together and run `cargo test` + `swift build -c release`.
7. **Concurrent subprocess pipe reading:** In `MacSweepCLI.swift`, always drain `stdout` and `stderr` concurrently (`DispatchGroup`) before `waitUntilExit()` to prevent 64 KB pipe deadlocks.
8. **Never overwrite a running signed binary in-place:** On Apple Silicon macOS, replacing an active executable's inode causes `SIGKILL (CODESIGNING / Invalid Page)`. Always remove the old `dist/MacSweep.app` bundle first (as `scripts/bundle_app.sh` does) and sign the inner `Contents/MacOS/macsweep` binary **before** signing the outer `.app` bundle.
9. **Native macOS window behavior (`MacSweepApp`):**
   - Keep `Window` (single-instance) instead of `WindowGroup` when paired with `MenuBarExtra`.
   - Do **not** add `.moveToActiveSpace` to `collectionBehavior` (breaks Space pinning).
   - Keep `window.isReleasedWhenClosed = false` and handle Dock clicks in `AppDelegate.applicationShouldHandleReopen`.
   - Keep the compact top bar free of floating `.toolbar` items when using `.windowToolbarStyle(.unifiedCompact(showsTitle: false))` so buttons never overlap view headers.

## Code Conventions

- **Rust:** Idiomatic Rust 2021, zero `clippy` warnings (`-D warnings`), formatted with `rustfmt`. Add unit tests for new parsers, path guards, or matching helpers.
- **Swift:** Swift 6 strict concurrency (`@MainActor @Observable` for UI state, `Sendable` models). Zero compiler warnings.
- **No hardcoded user paths:** Never commit `/Users/<name>/...` paths in source code, scripts, or workflows.
- **No generated build artifacts:** Keep `target/`, `dist/`, and `apps/MacSweepApp/.build/` gitignored.

# macsweep

**Fast, safety-first macOS storage auditor and developer cache cleaner** — powered by a modular **Rust** core with a **CLI**, interactive **`ratatui` TUI**, and a lightweight **~4 MB native SwiftUI desktop & menu-bar app**.

Zero telemetry. Dry-run by default. Built around real macOS/APFS internals instead of naive `du` dumps or hardcoded delete lists.

---

## Features

- **Accurate APFS accounting** — parses `diskutil apfs list -plist` (matching volumes by APFS `Roles`), inode stats (`df -k`), separate mounted simulator/cryptex volumes, and local Time Machine snapshots (`tmutil`). Explicitly displays the `df` vs. `du` gap (`Used − Scanned = Unaccounted`).
- **True allocated disk size** — walks filesystems in parallel with `rayon` using `st_blocks * 512`, skips symlink loops, stays inside same-device (`st_dev`) boundaries, and deduplicates hardlinks.
- **Smart, project-aware rules** — classifies findings into `Quick Win`, `Regenerable`, `Review`, and `System`:
  - **Gradle:** parses `gradle-wrapper.properties` across your workspaces so unused wrapper/cache versions are flagged `Quick Win` while active project versions stay protected.
  - **VS Code:** cross-checks `~/.vscode/extensions/.obsolete` against active `extensions.json` before flagging extensions, plus `CachedExtensionVSIXs`.
  - **Xcode & iOS:** `DerivedData`, `iOS DeviceSupport`, `Archives` (`Review`), unavailable simulators (`xcrun simctl delete unavailable`), and simulator device data.
  - **Flutter / Dart / Node / Python / Rust:** project `build/`, `.dart_tool/`, `node_modules/`, `target/`, `~/.pub-cache`, `~/.dartServer`, `~/.npm`, `uv`, `pip`, `swiftpm`, Playwright, and TypeScript caches.
  - **Browsers & updaters:** surgical `GoogleUpdater/crx_cache` cleanup (preserves active updater binary), old `AndroidStudio*` profiles (keeps newest), and Chrome cache.
  - **AI / agent backups:** `.gemini/tasks/users/*/c_*/backup` (verifies the live workspace original still exists before marking `Quick Win`), Codex runtimes, and Copilot caches.
  - **Uninstalled app leftovers:** conservative `Review`-tier detection cross-referencing `~/Library/{Caches,Application Support}` against installed app bundles in `/Applications`, `/System/Applications`, and `~/Applications`.
  - **Homebrew:** previews reclaimable items via `brew cleanup -n`.
- **Safety guardrails & macOS permissions**
  - Dry-run by default; permanent delete or macOS **Trash** (`--trash`).
  - Active-process checks via `ps` (blocks deleting `~/.pub-cache`, `~/.dartServer`, Gradle caches, or Codex runtimes while live tools are running).
  - Hard-blocked system/home root denylist (`/`, `/System`, `/usr`, `/Library/Apple`, `$HOME`).
  - **TCC popup prevention:** skips `Photos`, `Music`, `Movies`, `Mail`, `Messages`, `Safari`, `Desktop`, `Documents`, `Downloads`, and sensitive `Application Support` subdirs by default (including `/System/Volumes/Data` firmlink normalization). Opt in explicitly with `--include-protected`.
  - **App Management pre-flight:** detects nested read-only / `com.apple.macl` `.app` bundles (e.g., `dotslash/.../React Native DevTools.app`) before failing and provides Finder / System Settings remediation.
- **Three native interfaces sharing one engine:**
  - **CLI** (`scan`, `audit`, `doctor`, `clean`, `history`, `diff`) with `--json` output.
  - **TUI** (`macsweep ui`) — dual-pane `ratatui` Audit checklist + Storage Tree explorer with proportional bars, confirmation modal, live progress gauge, and Finder reveal.
  - **SwiftUI App** (`dist/MacSweep.app`) — ~4 MB native desktop dashboard + `MenuBarExtra` popover with Apple Development code signing, window state persistence, Dock reopen support, native titlebar double-click action, right-click context menus, and zero Electron/Node overhead.

---

## Architecture

```text
macsweep/
├── crates/
│   ├── macsweep-core/     # APFS plist parser, parallel block scanner, TCC/xattr perms,
│   │                      # process guards, safe executor (Trash/rm/native cmd), JSONL history
│   ├── macsweep-rules/    # Built-in macOS & developer rules + ~/.config/macsweep/rules.toml loader
│   ├── macsweep-tui/      # Interactive ratatui terminal UI (Audit checklist + Storage Tree)
│   └── macsweep-cli/      # clap CLI binary (`macsweep`) with human tables and --json mode
├── apps/
│   └── MacSweepApp/       # Swift 6 SwiftUI desktop dashboard & MenuBarExtra (SwiftPM, macOS 14+)
│       ├── Resources/     # AppIcon.icns (squircle HIG iconset)
│       └── Sources/MacSweepApp/
├── scripts/
│   └── bundle_app.sh      # Builds Rust + Swift release binaries, bundles & signs dist/MacSweep.app
└── .github/workflows/
    └── ci.yml             # macOS CI: rustfmt, clippy (-D warnings), cargo test, release + Swift builds
```

### Key Engineering Decisions

| Challenge on macOS | How `macsweep` handles it |
| --- | --- |
| `du` vs. `df` mismatch & sparse VM files | Measures `st_blocks * 512` (not `len()`), skips cross-device mounts (e.g., cryptex simulator runtime volumes), deduplicates hardlinks, and explicitly reports `Unaccounted = Data Used − Scanned`. |
| `diskutil apfs list -plist` omits `MountPoint` on some volumes | Identifies the main Data volume via `Roles` containing `"Data"` (falling back to `MountPoint`). |
| Launching triggers macOS Photos/Music/Mail permission storms | Default `ScanOptions { skip_tcc: true }` skips TCC-prompting directories (normalized across `/System/Volumes/Data` firmlinks) before calling `read_dir()`. `doctor` checks Full Disk Access non-invasively via `TCC.db`. |
| Nested `.app` bundles fail with `Operation not permitted` | Walks target caches for `.app` bundles carrying `com.apple.macl` or read-only permissions and marks them `[BLOCKED]` with actionable Finder / App Management guidance. |
| Running SwiftUI GUI + Rust CLI safely | Swift invokes the embedded `Contents/MacOS/macsweep` binary using `--id` and `--json`, reading `stdout` and `stderr` concurrently via `DispatchGroup` to prevent 64 KB pipe deadlocks. |
| macOS `MenuBarExtra` + window lifecycle quirks | Uses single-instance `Window`, `AppDelegate.applicationShouldHandleReopen` for Dock clicks, `applicationShouldTerminate` to guard active cleanups, `setFrameAutosaveName`, and respects `AppleActionOnDoubleClick` on compact unified toolbars. |
| Space jumping across Desktops | Keeps default `NSWindow.collectionBehavior` (no `.moveToActiveSpace`) so windows stay pinned to the Space where you placed them. |
| Code signing & hot-replace crashes | `scripts/bundle_app.sh` deletes the old bundle (`rm -rf`) to allocate a fresh inode and signs inner CLI + outer `.app` with Hardened Runtime using your local `Apple Development` certificate (falling back to ad-hoc). |

---

## Requirements

- **macOS 14.0+** (Apple Silicon or Intel)
- **Rust** (stable, edition 2021) — e.g., via `mise use -g rust` or `rustup`
- **Xcode / Swift 6+** (only needed to build `apps/MacSweepApp`)

---

## Quick Start

### 1. Build & Run the CLI

```bash
# Build release binary
cargo build --release

# Inspect APFS layout, df-vs-du gap, and top directories
./target/release/macsweep scan

# Check TCC / App Management permissions & workspace roots
./target/release/macsweep doctor

# Classify reclaimable storage (add --verbose or --json)
./target/release/macsweep audit

# Preview cleanup plan (dry-run by default)
./target/release/macsweep clean

# Execute only Quick Wins, moving items to macOS Trash
./target/release/macsweep clean --tier quick-win --apply --trash

# Track disk usage over time
./target/release/macsweep history
./target/release/macsweep diff
```

Optionally install onto your `PATH`:

```bash
cargo install --path crates/macsweep-cli
```

### 2. Launch the Interactive TUI

```bash
./target/release/macsweep ui
```

| Context | Keys |
| --- | --- |
| Global | `1` / `2` / `Tab` switch tabs · `t` toggle Trash vs. permanent · `q` quit |
| Audit & Clean | `j`/`k` move · `Space` toggle · `a` select safe · `w` Quick Wins · `c` clear · `f` filter tier · `x`/`Enter` clean · `o` Finder · `r` rescan |
| Storage Tree | `j`/`k` move · `Enter`/`l` open · `h`/`Backspace` back · `d` `/System/Volumes/Data` · `~` home · `o` Finder · `r` rescan |

### 3. Build & Bundle the Native SwiftUI App

```bash
./scripts/bundle_app.sh
open dist/MacSweep.app
```

To install permanently:

```bash
cp -R dist/MacSweep.app /Applications/
```

The script embeds `target/release/macsweep` inside `dist/MacSweep.app/Contents/MacOS/` and signs both binaries with your first `Apple Development:` certificate (override via `CODESIGN_IDENTITY="..."`).

**GUI shortcuts:** `⌘0` Open Dashboard · `⌘1` Overview · `⌘2` Audit & Clean · `⌘3` Permissions · `⌘R` Scan Now.

---

## Custom Rules

Add personal cleanup rules in `~/.config/macsweep/rules.toml`:

```toml
[[rules]]
id = "my_cache"
title = "Custom project cache"
category = "custom"
path = "~/my-project/.cache"
tier = "regenerable"       # quick-win | regenerable | review | system
action = "remove_dir"      # remove_dir | remove_children | trash
reason = "Rebuilds automatically"
regeneration_note = "Regenerated on next build."
```

Scan history and action logs are stored locally in `~/.local/state/macsweep/` (`last_snapshot.json`, `snapshots.jsonl`, `history.jsonl`).

---

## Testing & CI

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
swift build -c release --package-path apps/MacSweepApp
```

GitHub Actions (`.github/workflows/ci.yml`) runs these checks on `macos-latest` for every push and pull request.

---

## License

[MIT](LICENSE)

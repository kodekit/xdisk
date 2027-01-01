# xdisk – project memory

File recovery for macOS (universal: Intel + Apple Silicon; main target Tahoe 26.7.x on Intel). Greenfield, no dependencies beyond libc/serde.

## Layout
- `engine/` Rust CLI. Does all disk reading. `scan.rs` orchestrates; `fs/*.rs` parse file systems; `carve.rs` signatures + structure walks; `recover.rs`, `image.rs`, `snapshot.rs`.
- `app/` SwiftUI front end (SwiftPM, no xcodeproj). Runs the engine as a child process and reads JSON lines. `build.sh` makes the universal app and DMG.
- `tests/` end-to-end: `linux.py`, `macos.py`, `gui.sh` (screenshots). CI: `.github/workflows/ci.yml`.

## Rules that must hold
- The source is only ever opened read-only. Never add a write path to `source.rs`.
- No root helper, no kext, no daemon: `csupport.c` gets a read-only descriptor from `/usr/libexec/authopen`, passed to the engine as stdin (`--source fd:0`).
- Disk contents are hostile: use the `util.rs` accessors (out of range = 0), checked arithmetic, bounded loops. Parsers run under `catch_unwind`.
- Never call a file good without evidence. Chance = allocation overlap + header + zero check; recovered files are walked again.
- Recovery never overwrites, refuses the source disk, and sanitises names.
- No telemetry or network access.

## How each file system is recovered
- APFS: live tree, then older checkpoints, then checksum-valid stale B-tree leaves anywhere (deep). Nodes older than the volume's format time are a separate epoch, because inode numbers restart. Lost superblock: object-map nodes store their own address, which gives the container base.
- HFS+: strict record match in every catalog node, its slack, the journal, and stray leaves. CNIDs restart after a format, hence the same epoch split.
- exFAT: entry-set checksum with in-use bits restored. FAT: chains are erased, so assume the next free clusters. NTFS: MFT records keep their run lists.
- Carving reads free space as if live files were absent, which rejoins files split around them.

## Facts learned
- All Intel Macs that run Tahoe have a T2: internal raw recovery is impossible; hence Snapshots.
- macOS FAT driver sets attribute 0x28 on volume labels and writes lower-case 8.3 names without a long-name entry.
- HFS+ renames items deleted while open to `tempNNN` in a private folder; prefer the older name.
- Apple's `.doc` writer chains FAT sectors instead of marking them 0xFFFFFFFD.
- After a delete, macOS often overwrites the first freed blocks with its own metadata. Tests use `still_on_disk()` as the oracle.
- Runners `macos-26-intel` and `macos-26` exist; `tmutil localsnapshot` fails there, and authopen needs a person, so snapshots and real-disk permission prompts are only testable on a real Mac.
- `NSOpenPanel()` fails on the Intel runner image for any program (18 of 18 bare programs: "Advance to configuration phase semaphore timed out" after 60 s). `gui.sh` uses the real panel on ARM and `-RecoverTo FOLDER` on Intel. SwiftUI controls ignore System Events clicks, hence the CGEvent clicks.
- SwiftUI logs "reentrant operation in its NSTableView delegate" when the sidebar fills at launch; no visible effect seen.

## Working agreement
One branch per version, no pull requests, no migration code. Run the tests before pushing. Bump `engine/Cargo.toml` (the app takes its version from there) and add to `CHANGELOG.md`.

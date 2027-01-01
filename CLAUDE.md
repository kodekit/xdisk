# xdisk – project memory

File recovery for macOS (universal: Intel + Apple Silicon; main target Tahoe 26.7.x on Intel), engine also for Linux (static musl; Debian 13). Dependencies: libc, serde, and two pure-Rust decoders, `miniz_oxide` (zlib) and `ruzstd` (zstd). Nothing else without a strong reason.

## Layout
- `engine/` Rust CLI. Does all disk reading. `scan.rs` orchestrates; `fs/*.rs` parse file systems; `carve.rs` and `formats.rs` signatures + structure walks; `recover.rs`, `image.rs`; `snapshot.rs` (APFS snapshots, and recycle bins/snapshots of shares).
  - Sources: `storage.rs` opens everything named and assembles it (partitions, md, LVM); `raid.rs` geometry and rebuild; `detect.rs` works out arrays without metadata; `vdisk.rs` image formats; `ssh.rs` disks of a NAS; `pack.rs` decoders. All sit behind the `Dev` trait. Several volumes become one address space (`Source.pieces`).
- `app/` SwiftUI front end (SwiftPM, no xcodeproj). Runs the engine as a child process and reads JSON lines. `build.sh` makes the universal app and DMG.
- `tests/` end-to-end: `linux.py`, `macos.py`, `volumes.py`, `raid.py`, `storage.py`, `images.py`, `network.py`, `content.py`, `gui.sh` (screenshots). Each runs its sections in parallel; name a section to run it alone. CI: `.github/workflows/ci.yml`.

## Rules that must hold
- The source is only ever opened read-only. Never add a write path to `source.rs`.
- No root helper, no kext, no daemon: `csupport.c` gets a read-only descriptor from `/usr/libexec/authopen`, passed to the engine as stdin (`--source fd:0`). Several disks: one socket on stdin carries all descriptors (`in:0`, `in:1`).
- Disk contents are hostile: use the `util.rs` accessors (out of range = 0), checked arithmetic, bounded loops. Parsers run under `catch_unwind`.
- Never call a file good without evidence. Chance = allocation overlap + header + zero check; recovered files are walked again.
- Recovery never overwrites, refuses the source disk (also a share of the NAS being read), and sanitises names.
- No telemetry. The only connections are ssh to a host the user names; there only `dd if=` and listing commands run. The password goes through the environment to ssh's askpass, never to disk or arguments.

## How each file system is recovered
- APFS: live tree, then older checkpoints, then checksum-valid stale B-tree leaves anywhere (deep). Nodes older than the volume's format time are a separate epoch, because inode numbers restart. Lost superblock: object-map nodes store their own address, which gives the container base.
- HFS+: strict record match in every catalog node, its slack, the journal, and stray leaves. CNIDs restart after a format, hence the same epoch split.
- exFAT: entry-set checksum with in-use bits restored. FAT: chains are erased, so assume the next free clusters. NTFS: MFT records keep their run lists.
- ext: journal copies of inodes and directories; ext2/3 indirect blocks give files back even without the inode. XFS: log items, and the extent list left behind a reset inode. Btrfs: every stale leaf in the metadata chunks, plus log trees.
- RAID without metadata: votes from blocks that state their own position, parity and mirror tests, then trial files. "Sure" needs 8 or more files that open, at most 2% bad, a clear lead, and agreement with the file system's own counters or checksums (`fs::complete`): small files open under wrong layouts too. `raid.py chance` tries random arrays. Never widen that: a wrong layout looks plausible.
- Carving reads free space as if live files were absent, which rejoins files split around them.

## Facts learned
- All Intel Macs that run Tahoe have a T2: internal raw recovery is impossible; hence Snapshots.
- macOS FAT driver sets attribute 0x28 on volume labels and writes lower-case 8.3 names without a long-name entry.
- HFS+ renames items deleted while open to `tempNNN` in a private folder; prefer the older name.
- Apple's `.doc` writer chains FAT sectors instead of marking them 0xFFFFFFFD.
- After a delete, macOS often overwrites the first freed blocks with its own metadata. Tests use `still_on_disk()` as the oracle.
- Runners `macos-26-intel` and `macos-26` exist; `tmutil localsnapshot` fails there, and authopen needs a person, so snapshots and real-disk permission prompts are only testable on a real Mac.
- `NSOpenPanel()` fails on the Intel runner image for any program (18 of 18 bare programs: "Advance to configuration phase semaphore timed out" after 60 s). `gui.sh` uses the real panel on ARM and `-RecoverTo FOLDER` on Intel. SwiftUI controls ignore System Events clicks, hence the CGEvent clicks.
- AppKit takes stray command-line arguments for documents to open and then shows no window (8 of 8 launches on Intel), hence `NSTreatUnknownArgumentsAsOpen`.
- SwiftUI logs "reentrant operation in its NSTableView delegate" when the sidebar fills at launch; no visible effect seen.

- Current Linux kernels wipe names of deleted ext4 entries and the inode; the journal is the only source of both.
- An ext4 inode's checksum includes its number, so the number can be computed back; this is strong evidence for RAID detection.
- Linux counts the RAID 6 Q polynomial from the disk after Q, also in asymmetric layouts.
- Btrfs log trees hold synced writes that no file tree has yet. Several inode versions share one generation: take the longest.
- `mkfs.ext4` on a file discards its data unless `-E nodiscard`; `lvremove` may discard too.
- LVM and mdadm tests need the CI runner: the development container has no md, dm, cifs or nfs drivers.
- `smbd` signals its whole process group on exit; start it in its own session or it kills the CI runner.
- SwiftUI cannot be compiled on Linux. Push and read the `app` jobs.
- `smbd -F` also quits when its standard input ends.
- Python's recursive glob follows links and may never end; use `find`.
- A file in `tests/` must not share a name with a Python module (`types.py` broke everything).

## Not built, on purpose
ZFS, ReFS, Storage Spaces/LDM, Drobo, LUKS/BitLocker, iSCSI/NBD, WOF (CompactOS) files, parity rebuild for native Btrfs RAID 5/6.

## Working agreement
One branch per version, no pull requests, no migration code. Run the tests before pushing. Bump `engine/Cargo.toml` (the app takes its version from there) and add to `CHANGELOG.md`.

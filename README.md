# xdisk

Free file recovery for macOS, for Intel and Apple Silicon. It reads disks without ever
writing to them, tells you honestly what can be saved, and checks every file it recovers.

- **By name and folder** from APFS, HFS+, exFAT, FAT and NTFS, also after a quick format or when the partition is gone
- **By content** for about 45 file types when no name is left, each walked to its real end
- **From snapshots** for files deleted from the Mac's own disk
- **Imaging** of failing disks, with retries around bad sectors and resume
- Saved scans, previews, no account, no network access, no background service

Needs macOS 14 or later; made for macOS 26 (Tahoe). See the [guide](docs/GUIDE.md) for use and limits.

## Build

On a Mac with Xcode 16 or later and [Rust](https://rustup.rs):

```bash
app/build.sh
```

This makes `dist/xdisk.app` and `dist/xdisk-VERSION.dmg`. CI builds the same DMG for every push (Actions, artifact `xdisk-…`).

## Test

```bash
python3 tests/macos.py
```

```bash
sudo python3 tests/linux.py
```

They write real files to real volumes, delete them, and compare what comes back byte for byte.
Run `cargo build --release --manifest-path engine/Cargo.toml` first.

# xdisk

Free file recovery for macOS, for Intel and Apple Silicon, and a command line for Linux. It reads disks without ever
writing to them, tells you honestly what can be saved, and checks every file it recovers.

- **By name and folder** from APFS, HFS+, exFAT, FAT, NTFS, ext2/3/4, XFS and Btrfs, also after a quick format or when the partition is gone
- **By content** for about 80 file types when no name is left, each walked to its real end
- **RAID**: Linux md (Synology, QNAP and others), LVM and Btrfs arrays assemble themselves, also with disks missing. Arrays without any records are worked out from their contents: type, order, stripe size and start
- **Network**: a NAS's own disks over SSH; recycle bins and snapshots of SMB, NFS and AFP shares
- **Images**: raw, DMG, VMDK, VHD, VHDX, VDI, QCOW2, E01 and sparse bundles
- **From snapshots** for files deleted from the Mac's own disk
- **Imaging** of failing disks, with retries around bad sectors and resume
- Saved scans, previews, no account, no telemetry, no background service. The only connections are to a NAS you name

Needs macOS 14 or later; made for macOS 26 (Tahoe). See the [guide](docs/GUIDE.md) for use and limits.

## Build

On a Mac with Xcode 16 or later and [Rust](https://rustup.rs):

```bash
app/build.sh
```

This makes `dist/xdisk.app` and `dist/xdisk-VERSION.dmg`. CI builds the same DMG for every push (Actions, artifact `xdisk-…`), and a static Linux program (`xdisk-linux`) that runs on Debian 13 and any other x86-64 distribution.

## Test

```bash
python3 tests/macos.py
```

```bash
sudo python3 tests/linux.py
```

The others need root, and some of them the md, dm and network file system drivers of a full Linux kernel; CI runs them all:
`volumes.py` (ext, XFS, Btrfs), `raid.py`, `storage.py` (real mdadm and LVM), `images.py`, `network.py` (real SSH, Samba and NFS servers; adds a temporary user) and `content.py`.

They write real files to real volumes, delete them, and compare what comes back byte for byte.
Run `cargo build --release --manifest-path engine/Cargo.toml` first.

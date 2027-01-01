# Using xdisk

## First

Stop using the disk the files were on. Every write can destroy them. Recover to a **different** disk; xdisk refuses the same one.

## Install

Open the DMG and drag xdisk to Applications. The app is not notarized by Apple, so the first
start is blocked: open System Settings › Privacy & Security and choose **Open Anyway**.

If macOS refuses to let xdisk read a disk or snapshot, turn on xdisk under
System Settings › Privacy & Security › **Full Disk Access** and reopen it.

## Which way to go

| Files were on | Use |
|---|---|
| External disk, USB stick, memory card | **Deep Scan** (Quick Scan first if you are in a hurry) |
| This Mac's internal disk | Trash, then a backup, then **Snapshots** |
| A disk that clicks, hangs or reports errors | **Make an Image**, then scan the image |
| A disk image | Drop it on the window |

Internal disks of Macs with a T2 or Apple chip are always encrypted and erase deleted blocks
at once (TRIM). That covers every Intel Mac that runs macOS 26. Raw scanning cannot bring
files back from them, in this or any other app. Many external SSDs also TRIM.

## Reading the results

| Chance | Meaning |
|---|---|
| High | Space not reused, and the header or the whole structure is intact |
| Fair | Space not reused, but this type cannot be checked |
| Low | Partly reused, incomplete, or the contents do not fit the type |
| None | Reused or erased. Hidden unless you turn it on under Show |

After recovery each file is checked again: *verified*, *recovered* (no check exists for the
type) or *damaged*. `recovery-report.csv` in the recovery folder lists every file.

*Verified* means the file's structure is complete. It is strong evidence, not proof that every pixel is right.

## Limits

- Encrypted volumes (FileVault, APFS encrypted, BitLocker), RAID, Fusion, Btrfs, ReFS: not supported.
- ext4: files are found by content only, without names.
- NTFS-compressed files and files macOS compresses itself (mostly apps) are listed but cannot be recovered.
- Fragmented files without a file system record are rejoined only when the gaps are live files. Video that a camera wrote in interleaved pieces is not reassembled.
- On FAT, short names lose their first letter when deleted; it is shown as `_`.
- iPhones and Android phones are not supported.

## Command line

The engine inside the app works on its own:

```bash
/Applications/xdisk.app/Contents/MacOS/xdisk-engine help
```

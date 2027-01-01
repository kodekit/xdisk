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
| A disk image, or a virtual machine's disk | Drop it on the window |
| Several disks of a RAID | **RAID & Multiple Disks** |
| A NAS or a network share | **Network & NAS** |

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

- Not supported: ZFS, ReFS, Windows Storage Spaces and dynamic disks, Drobo, Fusion Drives, and encrypted volumes (FileVault, APFS encrypted, BitLocker, LUKS). On Linux, open LUKS with `cryptsetup open --readonly` and scan the result.
- ZFS is what TrueNAS uses, and QNAP's QuTS hero. Use its snapshots through the share. Synology (ext4 or Btrfs) and QNAP's QTS (ext4) build on Linux md and LVM, which are supported. This was tested on arrays of the same construction made with Linux's own tools, not on a NAS of either brand. QNAP changes LVM for its thin volumes and tiering; those may not assemble.
- Btrfs RAID 5/6 needs all its disks; the parity is not used for a missing one. (Synology does not use it: it puts Btrfs on an md array, which may miss disks.)
- ext4 erases a deleted file's block list, and newer Linux its name. xdisk takes both from the journal, so the sooner after the deletion, the more comes back with names. The rest is found by content.
- XFS keeps old block lists but not exact sizes. Where the log no longer has the size, the end is taken from the contents, or from the last byte that is not zero.
- Files that macOS or Windows itself compresses (mostly apps) are listed but cannot be recovered.
- Virtual disk snapshots (files that only hold changes) must be merged first.
- Plain text has no signature. It is found, but two text files in a row may come back as one.
- Fragmented files without a file system record are rejoined only when the gaps are live files. Video that a camera wrote in interleaved pieces is not reassembled.
- On FAT, short names lose their first letter when deleted; it is shown as `_`.
- iPhones and Android phones are not supported.

## RAID and several disks

Connect the disks to the Mac, or make an image of each first, which is safer if one is failing.
Choose all you have on the **RAID & Multiple Disks** page and press **Check**.

- Linux, Synology, QNAP and LVM arrays carry their own description. It is shown, and used.
- For hardware controllers and erased descriptions, xdisk compares the contents and lists the
  arrangements that fit best, with the number of sample files that open. Anything marked
  *uncertain* is a guess: try a Quick Scan, and if folders appear but files are broken, try the next one.
- If you know the settings, enter them by hand. Missing disks are set as *Missing*.

Never let a controller or NAS "initialise" or "rebuild" the array before the files are back.

## NAS and network shares

A share hands out files, never the disk below it. **No app can undelete through SMB or NFS itself.** So there are three ways:

1. **Find Deleted Files** on a mounted share looks through its recycle bins (Synology `#recycle`, QNAP `@Recycle`, Samba, Windows) and snapshot folders (`#snapshot`, `.snapshot`, `.zfs/snapshot` and others). These copies are whole. Try this first. Snapshot folders often have to be made visible in the NAS's settings.
2. **SSH** reads the NAS's disks directly, like a disk on your desk, only slower (at best about 400 GB an hour on gigabit). Turn on SSH in the NAS's settings and sign in with an administrator. Choose the volume (`vg1-volume_1`, `md2` or similar). Only `dd` runs on the NAS, as a reader; nothing is installed.
3. **Take the disks out** and use the RAID page. The fastest way for a large array, and the only one if the NAS is dead.

Until then, stop everything that writes to the NAS, and do not recover to a share of the same NAS; xdisk refuses it when the disks are read over SSH.

The first time, xdisk trusts the NAS's SSH key and remembers it, as `ssh` does; if it changes later, the connection is refused.
The password is kept in memory only. SSH keys work too.

## Linux

Download `xdisk-linux` from the CI run. It is one file without dependencies:

```bash
chmod +x xdisk-linux-x86_64
```

```bash
sudo ./xdisk-linux-x86_64 scan --source /dev/sdb --session scan.xdisk
```

```bash
sudo ./xdisk-linux-x86_64 recover --session scan.xdisk --source /dev/sdb --dest /mnt/other
```

Give `--source` once for each disk of an array. `help` lists everything else.

## Command line

The engine inside the app works on its own:

```bash
/Applications/xdisk.app/Contents/MacOS/xdisk-engine help
```

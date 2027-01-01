# Changelog

## 1.1.0
- File systems: ext2/3/4 (with journal), XFS (with log), Btrfs (one or several disks, compression, subvolumes, snapshots). NTFS-compressed files. NTFS with both boot sectors gone.
- RAID 0, 1, 4, 5, 6, 10 and spanned disks: Linux md, LVM2 including thin and deleted volumes, missing disks, and arrays without metadata found from their contents or set by hand. `image` can save the assembled array.
- Network: disks of a NAS or server over SSH; recycle bins and snapshots of mounted shares.
- Images: VMDK, VHD, VHDX, VDI, QCOW2, E01, sparse bundles.
- About 30 more file types by content, and plain text.
- App: pages for RAID and for network sources. Static engine for Linux.

## 1.0.0
First version: APFS, HFS+, exFAT, FAT and NTFS recovery, content scan, lost partitions, disk imaging, snapshot comparison, native app for Intel and Apple Silicon.

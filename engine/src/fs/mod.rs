//! Filesystem parsers. Each returns live files, recoverable deleted files and the
//! byte ranges currently in use.

pub mod apfs;
pub mod btrfs;
pub mod exfat;
pub mod ext;
pub mod fat;
pub mod hfs;
pub mod ntfs;
pub mod xfs;

use crate::model::FileRec;
use crate::source::{Rd, Source};
use crate::util::*;

#[derive(Default)]
pub struct Volume {
    pub kind: &'static str,
    pub label: String,
    pub base: u64,
    pub size: u64,
    pub files: Vec<FileRec>,
    /// Space in use according to the filesystem.
    pub alloc: Ranges,
    /// Human-readable caveats (encryption etc.).
    pub notes: Vec<String>,
    pub deep: Deep,
}

/// What a parser needs remembered to interpret stray metadata in the deep pass.
#[derive(Default)]
pub enum Deep {
    #[default]
    None,
    Fat(fat::Geo),
    Exfat(exfat::Geo),
    Ntfs(ntfs::Geo),
    Hfs(Box<hfs::Ctx>),
    Apfs(Box<apfs::Ctx>),
    Ext(Box<ext::Ctx>),
    Xfs(Box<xfs::Ctx>),
}

impl Volume {
    pub fn title(&self) -> String {
        if self.label.is_empty() { self.kind.to_string() } else { format!("{} ({})", self.label, self.kind) }
    }
}

/// Does a file's structure hold from end to end? None if its type cannot tell.
pub fn contents(src: &Source, f: &FileRec) -> Option<bool> {
    let rd = crate::model::FileRd::new(src, f);
    let n = rd.len();
    if n > 256 << 20 || f.blocked.is_some() {
        return None;
    }
    if !crate::carve::magic_ok(&f.ext, &rd.get(0, 4096.min(n) as usize))? {
        return Some(false);
    }
    let h = crate::carve::detect(&rd.get(0, 512.min(n) as usize)).and_then(|k| crate::carve::validate(k, &crate::source::Win::new(&rd, 0, n)));
    match h {
        // Whole, but another length: a different file, or something appended.
        Some(h) if h.complete && h.len.abs_diff(n) > 8 => None,
        h => Some(h.is_some_and(|h| h.complete)),
    }
}
/// Size that the volume starting at `base` claims to have, from its header alone.
pub fn claimed(src: &dyn crate::source::Rd, base: u64) -> Option<u64> {
    let b = src.get(base, 4096);
    let s = src.get(base + 65536, 4096);
    if btrfs::is_super(&s) {
        Some(le64(&s, 209))
    } else if has(&b, 3, b"NTFS    ") {
        le64(&b, 40).checked_mul(le16(&b, 11) as u64)
    } else if has(&b, 3, b"EXFAT   ") {
        le64(&b, 72).checked_shl(u8at(&b, 108) as u32)
    } else if has(&b, 32, b"NXSB") {
        le64(&b, 40).checked_mul(le32(&b, 36) as u64)
    } else if b.starts_with(b"XFSB") {
        be64(&b, 8).checked_mul(be32(&b, 4) as u64)
    } else if has(&b, 1024, b"H+") || has(&b, 1024, b"HX") {
        Some(be32(&b, 1064) as u64 * be32(&b, 1068) as u64)
    } else if ext::is_super(slice(&b, 1024, 1024)) {
        Some(le32(&b, 1028) as u64 * (1024u64 << le32(&b, 1048)))
    } else if has(&b, 510, b"\x55\xAA") && (has(&b, 82, b"FAT32") || has(&b, 54, b"FAT1")) {
        Some((le32(&b, 32) as u64).max(le16(&b, 19) as u64) * le16(&b, 11) as u64)
    } else {
        None
    }
}
/// Is this the beginning of a volume?
pub fn known(b: &[u8]) -> bool {
    has(b, 3, b"EXFAT   ") || has(b, 3, b"NTFS    ") || has(b, 32, b"NXSB") || has(b, 1024, b"H+") || has(b, 1024, b"HX") || b.starts_with(b"XFSB") || ext::is_super(slice(b, 1024, 1024))
}

/// Identify and parse the filesystem whose first byte is at `base`.
pub fn open(src: &Source, base: u64) -> Option<Volume> {
    let b = src.get(base, 4096);
    open_with(src, base, &b)
}

/// Same, with the boot sector supplied separately (backup copies).
pub fn open_with(src: &Source, base: u64, b: &[u8]) -> Option<Volume> {
    if has(b, 3, b"EXFAT   ") {
        exfat::open(src, base, b)
    } else if has(b, 3, b"NTFS    ") {
        ntfs::open(src, base, b)
    } else if has(b, 32, b"NXSB") {
        apfs::open(src, base, b)
    } else if has(b, 1024, b"H+") || has(b, 1024, b"HX") {
        hfs::open(src, base, &b[1024..])
    } else if ext::is_super(slice(b, 1024, 1024)) {
        ext::open(src, base, &b[1024..2048])
    } else if xfs::is_super(b) {
        xfs::open(src, base, b)
    } else if btrfs::is_super(b) || btrfs::is_super(&src.get(base + 65536, 4096)) {
        btrfs::open(src, base)
    } else if has(b, 510, b"\x55\xAA") {
        fat::open(src, base, b)
    } else {
        None
    }
}

/// Encryption or container formats we recognise but cannot read.
pub fn opaque(b: &[u8]) -> Option<&'static str> {
    if has(b, 3, b"-FVE-FS-") {
        Some("BitLocker-encrypted")
    } else if b.starts_with(b"LUKS\xBA\xBE") {
        Some("LUKS-encrypted")
    } else if has(b, 88, b"CS\x01\x00") {
        Some("CoreStorage (legacy FileVault or Fusion)")
    } else if has(b, 3, b"ReFS\0\0\0\0") {
        Some("ReFS, which xdisk cannot read by name; the deep scan can find files by content")
    } else if has(b, 4096, b"SPACEDB ") {
        Some("part of a Windows Storage Space, which xdisk cannot assemble")
    } else if has(b, 3072, b"PRIVHEAD") {
        Some("a Windows dynamic disk, which xdisk cannot assemble")
    } else if (128..256).any(|k| le64(b, k * 1024) == 0x00ba_b10c || be64(b, k * 1024) == 0x00ba_b10c) {
        Some("ZFS, which xdisk cannot read by name. If its server still runs, look at its snapshots")
    } else {
        None
    }
}

/// Give a file without a name an extension that fits its contents.
pub fn unnamed(src: &Source, f: &mut FileRec) {
    let rd = crate::model::FileRd::new(src, f);
    let n = rd.len();
    let head = rd.get(0, 512.min(n) as usize);
    let hit = crate::carve::detect(&head).and_then(|k| crate::carve::validate(k, &crate::source::Win::new(&rd, 0, n)));
    if let Some(h) = hit {
        f.name = format!("{}.{}", f.name, h.ext);
        f.ext = h.ext.into();
        f.cat = crate::model::category(h.ext).into();
    }
}

/// A file known only by its blocks: accept it if its contents check out completely.
pub fn carved(src: &Source, ex: Vec<crate::model::Extent>) -> Option<FileRec> {
    use crate::model::{Chance, FileRd, State};
    let n = ex.iter().map(|e| e.1).sum();
    let rd = FileRd::of(src, &ex, n);
    let k = crate::carve::detect(&rd.get(0, 512))?;
    let h = crate::carve::validate(k, &crate::source::Win::new(&rd, 0, n)).filter(|h| h.complete)?;
    let name = format!("{}-{:010x}.{}", h.ext, ex[0].0 / 512, h.ext);
    let mut f = FileRec::new(name, h.ext.to_uppercase(), h.len, h.time.unwrap_or(0), State::Carved, "Found by content", ex);
    f.chance = Chance::High;
    Some(f)
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

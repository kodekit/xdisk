//! Filesystem parsers. Each returns live files, recoverable deleted files and the
//! byte ranges currently in use.

pub mod apfs;
pub mod exfat;
pub mod fat;
pub mod hfs;
pub mod ntfs;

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
}

impl Volume {
    pub fn title(&self) -> String {
        if self.label.is_empty() { self.kind.to_string() } else { format!("{} ({})", self.label, self.kind) }
    }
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
    } else if has(b, 1080, b"\x53\xEF") {
        Some("Linux ext2/3/4: names are not supported, content signatures are still scanned")
    } else {
        None
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() { name.to_string() } else { format!("{dir}/{name}") }
}

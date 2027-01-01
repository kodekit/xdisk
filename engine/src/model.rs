use crate::source::{Rd, Source};
use crate::util::Ranges;
use std::cell::RefCell;
use serde::{Deserialize, Serialize};

pub const HOLE: u64 = u64::MAX;

/// Byte run: absolute source offset (or HOLE) and length.
pub type Extent = (u64, u64);

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Existing,
    Deleted,
    /// From a previous format, lost partition or orphaned metadata.
    Lost,
    /// Found by content signature only.
    Carved,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Chance {
    High,
    Medium,
    Low,
    None,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct FileRec {
    pub id: u64,
    pub name: String,
    pub path: String,
    pub size: u64,
    #[serde(default)]
    pub mtime: i64,
    pub ext: String,
    pub cat: String,
    pub state: State,
    pub chance: Chance,
    pub why: String,
    pub fs: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extents: Vec<Extent>,
    /// Small files stored inside metadata (hex), e.g. NTFS resident data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline: Option<String>,
    /// Set when contents need a transform we do not implement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// Contents that are stored compressed: how to make them from the extents.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pack: Vec<Piece>,
    /// For files that still exist elsewhere: where, below the session's folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// Bytes known to be missing from the map.
    #[serde(default, skip_serializing_if = "is_none")]
    pub gap: u64,
}
fn is_none(n: &u64) -> bool {
    *n == 0
}

/// A stretch of a file: codec (or `NOTHING` for zeros), where its stored form begins in
/// the joined extents and how long that is, its decoded length, and the part used
/// (skip, length).
pub type Piece = (u8, u64, u32, u32, u32, u64);
pub const NOTHING: u8 = 255;

impl FileRec {
    pub fn new(name: String, path: String, size: u64, mtime: i64, state: State, fs: &str, mut extents: Vec<Extent>) -> Self {
        trim(&mut extents, size);
        let ext = ext_of(&name);
        FileRec {
            id: 0,
            cat: category(&ext).into(),
            ext,
            name,
            path,
            size,
            mtime,
            state,
            chance: Chance::Medium,
            why: String::new(),
            fs: fs.into(),
            extents,
            inline: None,
            blocked: None,
            pack: vec![],
            at: None,
            gap: 0,
        }
    }
    pub fn mapped(&self) -> u64 {
        if let Some(s) = &self.inline {
            return s.len() as u64 / 2;
        }
        let n: u64 = if self.pack.is_empty() { self.extents.iter().map(|e| e.1).sum() } else { self.pack.iter().map(|p| p.5).sum() };
        n.min(self.size).saturating_sub(self.gap)
    }
    pub fn start(&self) -> Option<u64> {
        self.extents.iter().find(|e| e.0 != HOLE).map(|e| e.0)
    }
}

pub fn trim(ex: &mut Vec<Extent>, size: u64) {
    let mut left = size;
    ex.retain_mut(|e| {
        e.1 = e.1.min(left);
        left -= e.1;
        e.1 > 0
    });
}

pub fn ext_of(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((a, e)) if !a.is_empty() && !e.is_empty() && e.len() <= 12 && !e.contains(' ') => e.to_lowercase(),
        _ => String::new(),
    }
}

pub fn category(ext: &str) -> &'static str {
    match ext {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "heic" | "heif" | "avif" | "webp" | "psd" | "psb" | "cr2" | "cr3"
        | "nef" | "arw" | "dng" | "raf" | "rw2" | "orf" | "pef" | "svg" | "ai" | "ico" | "icns" | "jp2" | "jxl" => "photo",
        "mp4" | "mov" | "m4v" | "avi" | "mkv" | "webm" | "mts" | "m2ts" | "ts" | "3gp" | "mpg" | "mpeg" | "wmv" | "flv" | "asf" => "video",
        "mp3" | "m4a" | "wav" | "aif" | "aiff" | "flac" | "ogg" | "opus" | "aac" | "wma" | "caf" | "amr" | "mid" | "midi" => "audio",
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "odt" | "ods" | "odp" | "rtf" | "txt" | "md" | "csv" | "pages"
        | "numbers" | "key" | "epub" | "html" | "htm" | "xml" | "json" | "ole" | "eml" | "mbox" | "vcf" | "ics" | "ps" | "djvu" | "log" => "document",
        "zip" | "rar" | "7z" | "gz" | "bz2" | "xz" | "tar" | "dmg" | "iso" | "jar" | "apk" | "pkg" | "tgz" | "cab" | "deb" => "archive",
        _ => "other",
    }
}

/// Reader over a recovered file's logical contents.
pub struct FileRd<'a> {
    src: &'a Source,
    map: Vec<(u64, Extent)>,
    inline: Option<Vec<u8>>,
    len: u64,
    pack: Vec<(u64, Piece)>,
    /// The piece decoded last.
    last: RefCell<(usize, Vec<u8>)>,
}
impl<'a> FileRd<'a> {
    pub fn new(src: &'a Source, f: &FileRec) -> Self {
        let mut p = 0;
        let pack = f.pack.iter().map(|x| {
            p += x.5;
            (p - x.5, *x)
        }).collect();
        FileRd { inline: f.inline.as_deref().map(unhex), pack, ..Self::of(src, &f.extents, f.size) }
    }
    pub fn of(src: &'a Source, extents: &[Extent], len: u64) -> Self {
        let mut p = 0;
        let map = extents
            .iter()
            .map(|&e| {
                let r = (p, e);
                p += e.1;
                r
            })
            .collect();
        FileRd { src, map, inline: None, len, pack: vec![], last: RefCell::new((usize::MAX, vec![])) }
    }
    fn packed(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (mut done, mut bad) = (0usize, 0);
        let mut i = self.pack.partition_point(|m| m.0 <= off).saturating_sub(1);
        while done < buf.len() {
            let pos = off + done as u64;
            let Some(&(start, (codec, at, clen, ulen, skip, len))) = self.pack.get(i) else { break };
            if pos < start + len {
                let o = pos - start;
                let n = ((len - o) as usize).min(buf.len() - done);
                let out = &mut buf[done..done + n];
                match codec {
                    NOTHING => {}
                    crate::pack::PLAIN => bad += self.stored(at + skip as u64 + o, out),
                    _ => {
                        let mut c = self.last.borrow_mut();
                        if c.0 != i {
                            let mut raw = vec![0; (clen as usize).min(16 << 20)];
                            self.stored(at, &mut raw);
                            *c = (i, crate::pack::decode(codec, &raw, (ulen as usize).min(64 << 20)));
                        }
                        let from = (skip as u64 + o) as usize;
                        let have = c.1.len().saturating_sub(from).min(n);
                        out[..have].copy_from_slice(&c.1[from.min(c.1.len())..][..have]);
                        bad += (n - have) as u64;
                    }
                }
                done += n;
            }
            i += 1;
        }
        bad + (buf.len() - done) as u64
    }
}
impl Rd for FileRd<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        buf.fill(0);
        if let Some(d) = &self.inline {
            let s = (off as usize).min(d.len());
            let n = buf.len().min(d.len() - s);
            buf[..n].copy_from_slice(&d[s..s + n]);
            return (buf.len() - n) as u64;
        }
        if self.pack.is_empty() { self.stored(off, buf) } else { self.packed(off, buf) }
    }
}
impl FileRd<'_> {
    /// From the extents as they are on disk.
    fn stored(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (mut done, mut bad) = (0usize, 0);
        let mut i = self.map.partition_point(|m| m.0 <= off).saturating_sub(1);
        while done < buf.len() {
            let pos = off + done as u64;
            let Some(&(start, (phys, len))) = self.map.get(i) else { break };
            if pos < start + len {
                let skip = pos - start;
                let n = ((len - skip) as usize).min(buf.len() - done);
                if phys != HOLE {
                    bad += self.src.read(phys + skip, &mut buf[done..done + n]);
                }
                done += n;
            }
            i += 1;
        }
        bad + (buf.len() - done) as u64
    }
}

pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}
pub fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes().chunks_exact(2).filter_map(|c| std::str::from_utf8(c).ok().and_then(|c| u8::from_str_radix(c, 16).ok())).collect()
}

/// Estimate recoverability from evidence on disk, not just allocation status.
/// `alloc` is the space in use by the current filesystem.
pub fn assess(src: &Source, f: &mut FileRec, alloc: &Ranges) {
    (f.chance, f.why) = judge(src, f, alloc);
}
fn judge(src: &Source, f: &FileRec, alloc: &Ranges) -> (Chance, String) {
    let set = |c: Chance, w: String| (c, w);
    if let Some(b) = &f.blocked {
        return set(Chance::None, b.clone());
    }
    if f.size == 0 {
        return set(Chance::High, "Empty file".into());
    }
    let mapped = f.mapped();
    if mapped == 0 {
        return set(Chance::None, "The location of its data is no longer recorded".into());
    }
    if f.state == State::Existing {
        return match mapped < f.size {
            true => set(Chance::Low, format!("Only {}% of the data is mapped", pct(mapped, f.size))),
            false => set(Chance::High, "File still exists".into()),
        };
    }
    if f.inline.is_some() {
        return set(Chance::High, "Data is stored inside the file record".into());
    }
    let held: u64 = f.extents.iter().filter(|e| e.0 != HOLE).map(|e| e.1).sum();
    let over: u64 = f.extents.iter().filter(|e| e.0 != HOLE).map(|e| alloc.overlap(e.0, e.1)).sum();
    if held > 0 && over >= held {
        return set(Chance::None, "Its space has been reused by other files".into());
    }
    let rd = FileRd::new(src, f);
    let head = rd.get(0, 4096.min(f.size) as usize);
    let mid = rd.get(f.size / 2, 4096.min(f.size - f.size / 2) as usize);
    let z = crate::util::is_zero;
    if z(&head) && z(&mid) {
        return set(Chance::None, "Its blocks read as zeros (erased or TRIMmed)".into());
    }
    let known = crate::carve::magic_ok(&f.ext, &head);
    if known == Some(false) {
        return set(Chance::Low, format!("Contents do not look like .{}; probably overwritten", f.ext));
    }
    if over > 0 {
        return set(Chance::Low, format!("{}% of its space has been reused", pct(over, held).max(1)));
    }
    if mapped < f.size {
        return set(Chance::Low, format!("Only {}% of the data is mapped", pct(mapped, f.size)));
    }
    match known {
        Some(_) => set(Chance::High, "Space not reused and the file header is intact".into()),
        None => set(Chance::Medium, "Space not reused; this type has no signature to check".into()),
    }
}
fn pct(a: u64, b: u64) -> u64 {
    (a as u128 * 100 / b.max(1) as u128) as u64
}

//! Scan orchestration: partitions -> filesystem metadata -> deep pass.

use crate::carve;
use crate::fs::{self, apfs, exfat, ext, fat, hfs, ntfs, xfs, Deep, Volume};
use crate::model::*;
use crate::source::{clip, Rd, Source, Win};
use crate::storage::{partitions, Part};
use crate::util::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::io::{BufWriter, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub static STOP: AtomicBool = AtomicBool::new(false);
pub fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

pub fn emit(v: serde_json::Value) {
    let mut o = std::io::stdout().lock();
    // A closed pipe means the app went away: stop quietly.
    if writeln!(o, "{v}").and_then(|_| o.flush()).is_err() {
        STOP.store(true, Ordering::Relaxed);
    }
}

/// Parsers face hostile data; a bug in one must not end the scan.
pub fn guard<T>(f: impl FnOnce() -> Option<T>) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f)).ok().flatten()
}

#[derive(Serialize, Deserialize)]
pub struct Header {
    pub xdisk: u32,
    pub source: String,
    pub size: u64,
    pub print: String,
    /// Geometry of an array without metadata, as found or given for the scan.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raid: String,
    /// What each disk was, and a sample of it, to put the same disks together again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<(String, String)>,
    pub created: i64,
    pub complete: bool,
    pub deep: bool,
    pub scanned: u64,
    pub files: u64,
    pub notes: Vec<String>,
}

/// Identifies a disk by parts of its first sectors that mounting does not change.
pub fn fingerprint(s: &Source) -> String {
    let mut b = s.get(0, 1024);
    if has(&b, 32, b"NXSB") {
        b = b[72..88].to_vec(); // container UUID; the rest changes with every checkpoint
    } else {
        if has(&b, 3, b"EXFAT") {
            b[106..108].fill(0); // dirty flag
            b[112] = 0; // percent in use
        } else {
            (b[37], b[65]) = (0, 0); // FAT dirty flags
        }
        if !has(&b, 512, b"EFI PART") {
            b.truncate(512);
        }
    }
    format!("{:08x}", crc32(&b))
}

fn fetch_before(src: &Source, base: u64, buf: &[u8], abs: u64) -> Vec<u8> {
    let o = (abs - base) as usize;
    if o >= 512 { buf[o - 512..o].to_vec() } else { src.get(abs - 512, 512) }
}

/// One piece of the source, seen as a disk of its own.
pub struct View<'a> {
    pub src: &'a Source,
    pub at: u64,
    pub len: u64,
}
impl Rd for View<'_> {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (n, bad) = clip(self.len, off, buf);
        if n == 0 { bad } else { bad + self.src.read(self.at + off, &mut buf[..n]) }
    }
}

pub struct Scan<'a> {
    src: &'a Source,
    pub files: Vec<FileRec>,
    dropped: HashSet<u64>,
    keys: HashSet<(String, String, u64, Option<u64>)>,
    starts: HashMap<u64, u64>,
    carved: HashMap<u64, u64>,
    vols: Vec<Volume>,
    alloc: Ranges,
    pub notes: Vec<String>,
    quiet: bool,
    sent: Instant,
    batch: Vec<serde_json::Value>,
    tried: HashSet<(u64, u8)>,
}

impl<'a> Scan<'a> {
    pub fn new(src: &'a Source, quiet: bool) -> Self {
        Scan {
            src,
            files: vec![],
            dropped: HashSet::new(),
            keys: HashSet::new(),
            starts: HashMap::new(),
            carved: HashMap::new(),
            vols: vec![],
            alloc: Ranges::default(),
            notes: vec![],
            quiet,
            sent: Instant::now(),
            batch: vec![],
            tried: HashSet::new(),
        }
    }
    fn say(&self, v: serde_json::Value) {
        if !self.quiet {
            emit(v)
        }
    }
    pub fn note(&mut self, n: String) {
        if !self.notes.contains(&n) {
            self.say(json!({"t":"note","text":n}));
            self.notes.push(n);
        }
    }
    fn flush(&mut self) {
        let b = std::mem::take(&mut self.batch);
        if !b.is_empty() {
            self.say(json!({"t":"files","items":b}));
        }
    }
    fn add(&mut self, mut f: FileRec) {
        let start = f.start();
        if f.state != State::Carved {
            if !self.keys.insert((f.path.clone(), f.name.clone(), f.size, start)) {
                return;
            }
            assess(self.src, &mut f, &self.alloc);
        }
        f.id = self.files.len() as u64 + 1;
        if let Some(s) = start {
            if f.state == State::Carved {
                self.carved.insert(s, f.id);
            } else if !matches!(f.chance, Chance::None) && !f.why.starts_with("Contents") {
                // The same data found by signature is redundant once it has a name.
                self.starts.insert(s, f.id);
                if let Some(c) = self.carved.remove(&s) {
                    self.dropped.insert(c);
                    self.batch.retain(|b| b["id"] != c);
                    self.say(json!({"t":"drop","ids":[c]}));
                }
            }
        }
        if !self.quiet {
            self.batch.push(public(&f));
            if self.batch.len() >= 500 {
                self.flush();
            }
        }
        self.files.push(f);
    }
    fn volume(&mut self, mut v: Volume, lost: bool) {
        let title = v.title();
        self.say(json!({"t":"volume","kind":v.kind,"label":v.label,"base":v.base,"size":v.size,"lost":lost}));
        for n in std::mem::take(&mut v.notes) {
            self.note(n);
        }
        if !lost {
            self.alloc.extend(&v.alloc);
            self.alloc.seal();
        }
        for mut f in std::mem::take(&mut v.files) {
            if !f.fs.ends_with(')') {
                f.fs = title.clone();
            }
            if lost {
                f.state = State::Lost;
            }
            self.add(f);
        }
        v.alloc = Ranges::default();
        self.vols.push(v);
    }

    /// Partition table and filesystem metadata.
    pub fn quick(&mut self) {
        self.say(json!({"t":"phase","name":"Reading file systems"}));
        for n in &self.src.notes {
            self.note(n.clone());
        }
        let src = self.src;
        let mut parts = vec![];
        for p in &src.pieces {
            let view = View { src, at: p.at, len: p.len };
            parts.extend(partitions(&view).into_iter().map(|q| Part { start: p.at + q.start, len: q.len }));
            parts.push(Part { start: p.at, len: p.len });
        }
        for p in parts {
            if stopped() {
                break;
            }
            self.tried.insert((p.start, 0));
            if self.vols.iter().any(|v| v.base == p.start) {
                continue;
            }
            match guard(|| fs::open(self.src, p.start)) {
                Some(v) => self.volume(v, false),
                None => {
                    if let Some(w) = fs::opaque(&self.src.get(p.start, 256 << 10)) {
                        self.note(format!("Partition at {} MB is {w}.", p.start >> 20));
                    } else if let Some(t) = src.pieces.iter().find(|q| src.pieces.len() > 1 && (q.at, q.len) == (p.start, p.len)).map(|q| &q.title) {
                        // What an array or volume group left over is not worth a word.
                        let rest = t.starts_with("Disk ") && src.pieces.iter().any(|q| !q.title.starts_with("Disk "));
                        if !rest && !t.starts_with("Rest") && !t.ends_with("free space") {
                            self.note(format!("{t} has no readable file system; only the deep scan can help there."));
                        }
                    } else if p.len > 0 && p.start > 0 {
                        self.note(format!("Partition at {} MB has no readable file system; only the deep scan can help there.", p.start >> 20));
                    }
                }
            }
        }
        self.flush();
    }

    /// Read unallocated space once, collecting stray metadata and file signatures.
    /// Returns (bytes covered, finished).
    pub fn deep(&mut self, full: bool) -> (u64, bool) {
        self.say(json!({"t":"phase","name":"Deep scan"}));
        const CH: u64 = 4 << 20;
        let size = self.src.len();
        let skip = if full { Ranges::default() } else { self.alloc.clone() };
        let runs = skip.gaps(0, size, usize::MAX);
        let total: u64 = runs.iter().map(|r| r.1).sum();
        let src = self.src;
        let (tx, rx) = std::sync::mpsc::sync_channel::<(u64, Vec<u8>, u64)>(3);
        let t0 = Instant::now();
        let mut st = DeepState { until: 0, skip, zero: 0, apfs: vec![], votes: HashMap::new(), nx: HashSet::new(), passed: vec![] };
        let (mut done, mut pos) = (0u64, 0u64);
        std::thread::scope(|sc| {
            sc.spawn(move || {
                // Group nearby runs so a fragmented volume still reads sequentially.
                let mut i = 0;
                while i < runs.len() {
                    let a = runs[i].0;
                    let (mut b, mut live) = (a, 0);
                    while i < runs.len() && runs[i].0 - b < 256 << 10 && runs[i].0 < a + CH {
                        b = runs[i].0 + runs[i].1;
                        live += runs[i].1;
                        i += 1;
                    }
                    let mut p = a;
                    while p < b {
                        let n = CH.min(b - p);
                        let buf = src.get(p, n as usize);
                        let l = if b - a <= CH { live } else { n };
                        if stopped() || tx.send((p, buf, l)).is_err() {
                            return;
                        }
                        p += n;
                    }
                }
            });
            for (p, buf, l) in rx {
                self.chunk(p, &buf, &mut st);
                done += l;
                pos = p + buf.len() as u64;
                if self.sent.elapsed() > Duration::from_millis(250) {
                    self.sent = Instant::now();
                    self.flush();
                    let rate = done as f64 / t0.elapsed().as_secs_f64().max(0.001);
                    self.say(json!({"t":"progress","done":done.min(total),"total":total,"pos":pos,"rate":rate as u64,
                        "found":self.files.len()-self.dropped.len(),"bad":src.bad.load(Ordering::Relaxed),"zero":st.zero}));
                }
                if stopped() {
                    break;
                }
            }
        });
        let finished = !stopped();
        self.say(json!({"t":"phase","name":"Rebuilding deleted files"}));
        self.finish(&mut st);
        if total > 64 << 20 && st.zero as f64 > done as f64 * 0.95 {
            self.note(format!(
                "{}% of the scanned free space reads as zeros. That is normal for a new or erased disk, and for SSDs with TRIM: deleted data there is gone for any software.",
                (st.zero as u128 * 100 / done.max(1) as u128).min(100)
            ));
        }
        self.flush();
        (if finished { size } else { pos }, finished)
    }

    fn chunk(&mut self, base: u64, buf: &[u8], st: &mut DeepState) {
        let src = self.src;
        let fetch = |abs: u64, n: usize| -> Vec<u8> {
            let o = (abs - base) as usize;
            if o + n <= buf.len() { buf[o..o + n].to_vec() } else { src.get(abs, n) }
        };
        let mut o = 0;
        while o < buf.len() {
            let abs = base + o as u64;
            if let Some(e) = st.skip.end_of(abs) {
                o += (e - abs).div_ceil(512) as usize * 512;
                continue;
            }
            let s = &buf[o..(o + 512).min(buf.len())];
            o += 512;
            if s[..16.min(s.len())].iter().all(|&b| b == 0) && is_zero(s) {
                st.zero += s.len() as u64;
                continue;
            }
            self.metadata(abs, s, &fetch, st);
            if abs < st.until {
                // The file being stepped over may turn out to be split; look again later.
                let ext = |v: &&Volume| matches!(&v.deep, Deep::Ext(c) if c.by_maps() && abs >= v.base && (abs - v.base) % c.bs == 0);
                if st.passed.len() < 1_000_000 && self.vols.iter().any(|v| ext(&v)) {
                    st.passed.extend(carve::detect(s).map(|k| (abs, k)));
                }
                continue;
            }
            if let Some(k) = carve::detect(s) {
                self.carve(abs, k, st);
            } else if crate::formats::is_text(s) {
                // Text has no first bytes to go by: it starts where the sector before is
                // something else, or the end of another file.
                let prev = abs.saturating_sub(512);
                if abs == 0 || prev < st.until || st.skip.end_of(prev).is_some() || {
                    let p = fetch_before(src, base, buf, abs);
                    p.last() == Some(&0) || !crate::formats::is_text(&p)
                } {
                    self.carve(abs, "text", st);
                }
            }
        }
    }

    fn carve(&mut self, abs: u64, kind: &'static str, st: &mut DeepState) {
        let src = self.src;
        // Read as if live files were not there: a deleted file that was split around
        // them comes back as one piece.
        let end = self.vols.iter().filter(|v| abs >= v.base && abs < v.base + v.size).map(|v| v.base + v.size).min().unwrap_or(src.len());
        let gaps = st.skip.gaps(abs, end, 10_000);
        let Some(&first) = gaps.first() else { return };
        let try_it = |ex: &[Extent]| {
            let n = ex.iter().map(|e| e.1).sum();
            let rd = FileRd::of(src, ex, n);
            guard(|| carve::validate(kind, &Win::new(&rd, 0, n)))
        };
        let mut best = try_it(&[first]);
        let mut ex = vec![first];
        if kind != "text" && gaps.len() > 1 && best.as_ref().is_none_or(|h| !h.complete) {
            if let Some(h) = try_it(&gaps).filter(|h| h.complete) {
                best = Some(h);
                ex = gaps;
            }
        }
        let Some(h) = best else { return };
        if h.len < 128 || !h.complete && h.len < 4096 {
            return;
        }
        if h.complete && h.len > first.1 {
            // Continue inside the live gap map, after the last fragment.
            let mut left = h.len;
            for e in &ex {
                st.until = e.0 + e.1.min(left);
                left = left.saturating_sub(e.1);
                if left == 0 {
                    break;
                }
            }
        } else if h.complete {
            st.until = abs + h.len;
        }
        // Already recovered by name; it was walked only to step over its contents.
        if self.starts.contains_key(&abs) {
            return;
        }
        let mut name = match h.time {
            Some(t) => stamp(t),
            None => format!("{}-{:010x}", h.ext, abs / 512),
        };
        if !h.label.is_empty() {
            name = format!("{name} {}", h.label);
        }
        let mut f = FileRec::new(format!("{name}.{}", h.ext), h.ext.to_uppercase(), h.len, h.time.unwrap_or(0), State::Carved, "Found by content", ex);
        f.chance = if !h.complete { Chance::Low } else if kind == "text" { Chance::Medium } else { Chance::High };
        f.why = match f.extents.len() {
            n if n > 1 && h.complete => format!("{}; rejoined from {n} fragments", h.note),
            _ => h.note.into(),
        };
        self.add(f);
    }

    fn metadata(&mut self, abs: u64, s: &[u8], fetch: &dyn Fn(u64, usize) -> Vec<u8>, st: &mut DeepState) {
        let src = self.src;
        let mut found = Vec::new();
        for v in self.vols.iter_mut().filter(|v| abs >= v.base && abs < v.base + v.size) {
            match &mut v.deep {
                Deep::Fat(g) if fat::is_dir(s) || g.entries(s) => fat::orphan(src, g, abs, &mut found),
                Deep::Exfat(g) if exfat::maybe_dir(s) => {
                    guard(|| Some(exfat::orphan(src, g, abs, &mut found)));
                }
                Deep::Ntfs(g) if s.starts_with(b"FILE") => {
                    guard(|| Some(ntfs::stray(src, g, abs)));
                }
                Deep::Hfs(c) if hfs::is_leaf(s, usize::MAX) => {
                    let b = fetch(abs, c.node);
                    if hfs::is_leaf(&b, c.node) {
                        guard(|| Some(c.node(&b)));
                    }
                }
                Deep::Apfs(c) if (abs - v.base) % c.bs == 0 && apfs::is_fs_leaf(s) => {
                    let b = fetch(abs, c.bs as usize);
                    if apfs::checksum_ok(&b) {
                        guard(|| Some(c.node(abs, &b)));
                    }
                }
                Deep::Ext(c) if (abs - v.base) % c.bs == 0 && ext::is_dir(s) => {
                    let b = fetch(abs, c.bs as usize);
                    guard(|| Some(c.dir(&b)));
                }
                Deep::Ext(c) if (abs - v.base) % c.bs == 0 && c.maybe_map(s) => {
                    let b = fetch(abs, c.bs as usize);
                    c.map_block(abs, &b);
                }
                Deep::Xfs(c) if s.starts_with(b"IN") => c.stray(abs, s),
                Deep::Xfs(c) if (abs - v.base) % c.bs == 0 && xfs::is_dir(s) => {
                    let b = fetch(abs, c.dir_size());
                    guard(|| Some(c.stray_dir(&b)));
                }
                _ => continue,
            }
            for f in &mut found {
                f.fs = v.title();
            }
        }
        for f in found {
            self.add(f);
        }
        // APFS metadata outside any known container.
        let leaf = apfs::is_fs_leaf(s);
        if (leaf || apfs::is_omap_node(s)) && !self.vols.iter().any(|v| v.kind == "APFS" && abs >= v.base && abs < v.base + v.size) {
            let b = fetch(abs, 4096);
            if apfs::checksum_ok(&b) {
                if leaf && st.apfs.len() < 5_000_000 {
                    st.apfs.push(abs);
                } else if let Some(b) = le64(&b, 8).checked_mul(4096).and_then(|o| abs.checked_sub(o)) {
                    *st.votes.entry(b).or_default() += 1;
                }
            }
        }
        self.lost_volume(abs, s, st);
    }

    /// Boot sectors and superblocks of partitions that are no longer listed.
    fn lost_volume(&mut self, abs: u64, s: &[u8], st: &mut DeepState) {
        let sig = has(s, 510, b"\x55\xAA");
        let mut bases: Vec<Option<u64>> = vec![Some(abs)];
        let (kind, boot): (u8, Option<Vec<u8>>) = if sig && has(s, 3, b"NTFS    ") {
            bases.push(le64(s, 40).checked_mul(le16(s, 11) as u64).and_then(|n| abs.checked_sub(n)));
            (1, None)
        } else if sig && has(s, 3, b"EXFAT   ") {
            bases.push(1u64.checked_shl(u8at(s, 108) as u32).and_then(|n| abs.checked_sub(n.saturating_mul(12))));
            (2, None)
        } else if sig && (has(s, 82, b"FAT32   ") || has(s, 54, b"FAT1")) {
            bases.push(abs.checked_sub(6 * le16(s, 11) as u64));
            (3, None)
        } else if s.starts_with(b"H+\0\x04") || s.starts_with(b"HX\0\x05") {
            bases = vec![abs.checked_sub(1024), (be32(s, 40) as u64).checked_mul(be32(s, 44) as u64).and_then(|n| (abs + 1024).checked_sub(n))];
            (4, Some([&[0u8; 1024][..], s].concat()))
        } else if has(s, 32, b"NXSB") {
            let b = self.src.get(abs, 4096);
            if !apfs::checksum_ok(&b) || !st.nx.insert(b[72..88].to_vec()) {
                return;
            }
            bases = vec![apfs::base_of(self.src, abs, &b)];
            (5, Some(b))
        } else if s.starts_with(b"FILE") && le32(s, 44) == 0 && !self.vols.iter().any(|v| v.kind == "NTFS" && abs >= v.base && abs < v.base + v.size) {
            let Some((b, boot)) = guard(|| ntfs::boot_from(self.src, abs)) else { return };
            bases = vec![Some(b)];
            (9, Some(boot))
        } else if has(s, 64, b"_BHRfS_M") {
            bases = vec![abs.checked_sub(le64(s, 48))];
            (7, None)
        } else if xfs::is_super(s) {
            // Every allocation group starts with a copy; the first one counts.
            let step = (be32(s, 84) as u64).saturating_mul(be32(s, 4) as u64).max(1);
            if self.vols.iter().any(|v| v.kind == "XFS" && abs >= v.base && abs < v.base + v.size) {
                return;
            }
            bases = (0..be32(s, 88).min(64) as u64).rev().map(|k| abs.checked_sub(k.saturating_mul(step)).filter(|b| self.src.get(b + 2 * be16(s, 102) as u64, 12)[..4] == *b"XAGI" && self.src.get(b + 2 * be16(s, 102) as u64, 12)[8..] == [0; 4])).collect();
            (8, None)
        } else if ext::is_super(s) {
            bases = vec![ext::base_of(s, abs)];
            if bases[0].is_none_or(|b| self.vols.iter().any(|v| v.base == b && v.kind.starts_with("ext"))) {
                return;
            }
            (6, Some([&[0u8; 1024][..], &self.src.get(abs, 1024)].concat()))
        } else {
            return;
        };
        for b in bases.into_iter().flatten() {
            if !self.tried.insert((b, kind)) || self.tried.len() > 100_000 {
                continue;
            }
            let fam = |k: &str| k.as_bytes()[0];
            let boot = boot.as_deref().unwrap_or(s);
            if let Some(v) = guard(|| fs::open_with(self.src, b, boot)) {
                if !self.vols.iter().any(|x| x.base == v.base && fam(x.kind) == fam(v.kind) && x.size == v.size) {
                    self.volume(v, true);
                    return;
                }
            }
        }
    }

    fn finish(&mut self, st: &mut DeepState) {
        let (leaves, votes) = (std::mem::take(&mut st.apfs), std::mem::take(&mut st.votes));
        let src = self.src;
        let mut out: Vec<FileRec> = Vec::new();
        for v in &mut self.vols {
            let title = v.title();
            let r = match &mut v.deep {
                Deep::Ntfs(g) => guard(|| Some(ntfs::finish(g))),
                Deep::Hfs(c) => guard(|| Some(c.finish())),
                Deep::Apfs(c) => guard(|| Some(c.finish())),
                Deep::Ext(c) => guard(|| Some(c.finish(src))),
                Deep::Xfs(c) => guard(|| Some(c.finish(src))),
                _ => None,
            };
            out.extend(r.unwrap_or_default().into_iter().map(|mut f| {
                if !f.fs.ends_with(')') {
                    f.fs = title.clone();
                }
                f
            }));
        }
        // Rebuild a container whose superblock is gone: every object-map node votes
        // for where the container began.
        if let Some((&base, _)) = votes.iter().max_by_key(|v| *v.1) {
            let mut c = apfs::Ctx::lost(base, self.src.len() - base);
            for a in leaves.into_iter().filter(|a| *a >= base) {
                let b = self.src.get(a, 4096);
                guard(|| Some(c.node(a, &b)));
            }
            out.extend(guard(|| Some(c.finish())).unwrap_or_default());
        } else if !leaves.is_empty() {
            self.note("Traces of an old APFS volume were found, but not enough to place its files.".into());
        }
        // The quick pass saw less history. Where the full picture replaced one of its
        // entries, retire the old one.
        let key = |f: &FileRec| (f.path.clone(), f.name.clone(), f.size, f.start());
        let keys: HashSet<_> = out.iter().map(key).collect();
        let names: HashSet<_> = out.iter().map(|f| (&f.fs, &f.path, &f.name)).collect();
        let starts: HashSet<_> = out.iter().map(|f| (f.size, f.start())).collect();
        let old: Vec<u64> = self
            .files
            .iter()
            .filter(|f| matches!(f.state, State::Deleted | State::Lost) && (names.contains(&(&f.fs, &f.path, &f.name)) || f.name.starts_with("inode ") && starts.contains(&(f.size, f.start()))) && !keys.contains(&key(f)))
            .map(|f| f.id)
            .collect();
        if !old.is_empty() {
            self.flush();
            self.say(json!({"t":"drop","ids":old}));
            self.dropped.extend(old);
        }
        for f in out {
            self.add(f);
        }
        self.flush();
        let whole: Vec<FileRec> = self.vols.iter().filter_map(|v| if let Deep::Ext(c) = &v.deep { Some(c) } else { None }).flat_map(|c| guard(|| Some(c.from_maps(src))).unwrap_or_default()).collect();
        let none = whole.is_empty();
        self.replace(whole);
        if none {
            return;
        }
        for f in self.files.iter().filter(|f| f.state != State::Existing && f.chance == Chance::High && !self.dropped.contains(&f.id)) {
            let mut left = f.size;
            for e in &f.extents {
                if e.0 != HOLE {
                    st.skip.push(e.0, e.1.min(left));
                }
                left = left.saturating_sub(e.1);
            }
        }
        st.skip.seal();
        st.until = 0;
        for (abs, k) in std::mem::take(&mut st.passed) {
            if abs >= st.until && st.skip.end_of(abs).is_none() && !stopped() {
                self.carve(abs, k, st);
            }
        }
        self.replace(vec![]);
    }

    /// Complete files that supersede whatever was carved out of their blocks.
    fn replace(&mut self, whole: Vec<FileRec>) {
        let mut area = Ranges::default();
        // Parts of a file that is back under its own name are not files of their own.
        let named = self.files.iter().filter(|f| f.state != State::Carved && f.chance == Chance::High && !self.dropped.contains(&f.id));
        for f in whole.iter().chain(named) {
            f.extents.iter().filter(|e| e.0 != HOLE).for_each(|e| area.push(e.0, e.1));
        }
        area.seal();
        // Without a signature to prove the name right, only hide pieces of the same type.
        let mut same: HashMap<&str, Ranges> = HashMap::new();
        for f in self.files.iter().filter(|f| f.state != State::Carved && f.chance == Chance::Medium && !self.dropped.contains(&f.id)) {
            f.extents.iter().filter(|e| e.0 != HOLE).for_each(|e| same.entry(&f.ext).or_default().push(e.0, e.1));
        }
        same.values_mut().for_each(Ranges::seal);
        let old: Vec<u64> = self.files.iter().filter(|f| f.state == State::Carved && !self.dropped.contains(&f.id) && f.start().is_some_and(|s| area.end_of(s).is_some() || same.get(f.ext.as_str()).is_some_and(|r| r.end_of(s).is_some()))).map(|f| f.id).collect();
        if !old.is_empty() {
            self.flush();
            self.say(json!({"t":"drop","ids":old}));
            self.dropped.extend(old);
        }
        for f in whole {
            if f.start().is_none_or(|s| !self.starts.contains_key(&s)) {
                self.add(f);
            }
        }
        self.flush();
    }

    pub fn save(&self, path: &str, h: &mut Header) -> std::io::Result<()> {
        h.notes = self.notes.clone();
        h.files = (self.files.len() - self.dropped.len()) as u64;
        let tmp = format!("{path}.tmp");
        let mut w = BufWriter::new(std::fs::File::create(&tmp)?);
        serde_json::to_writer(&mut w, h)?;
        for f in self.files.iter().filter(|f| !self.dropped.contains(&f.id)) {
            w.write_all(b"\n")?;
            serde_json::to_writer(&mut w, f)?;
        }
        w.write_all(b"\n")?;
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        std::fs::rename(tmp, path)
    }
}

struct DeepState {
    until: u64,
    skip: Ranges,
    zero: u64,
    apfs: Vec<u64>,
    votes: HashMap<u64, u32>,
    nx: HashSet<Vec<u8>>,
    /// Signatures inside a file that was being stepped over.
    passed: Vec<(u64, &'static str)>,
}

/// What the app needs to list a file; block maps stay in the session.
pub fn public(f: &FileRec) -> serde_json::Value {
    json!({"id":f.id,"name":f.name,"path":f.path,"size":f.size,"mtime":f.mtime,"ext":f.ext,"cat":f.cat,
        "state":f.state,"chance":f.chance,"why":f.why,"fs":f.fs})
}

pub fn stamp(t: i64) -> String {
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&(t as libc::time_t), &mut tm);
        format!("{:04}-{:02}-{:02} {:02}.{:02}.{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}
pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

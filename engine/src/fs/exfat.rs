//! exFAT.
use super::fat::{load, push};
use super::*;
use crate::model::*;
use std::collections::HashSet;

pub struct Geo {
    pub size: u64,
    pub cl: u64,
    heap: u64,
    n: u32,
    fat: Vec<u32>,
    bitmap: Vec<u8>,
    seen: HashSet<u32>,
}
impl Geo {
    /// Clusters in use.
    pub fn taken(&self) -> u64 {
        self.bitmap.iter().map(|b| b.count_ones() as u64).sum()
    }
    fn off(&self, c: u32) -> u64 {
        self.heap + (c as u64 - 2) * self.cl
    }
    fn valid(&self, c: u32) -> bool {
        c >= 2 && c < self.n + 2
    }
    fn used(&self, c: u32) -> bool {
        u8at(&self.bitmap, (c as usize - 2) / 8) >> ((c - 2) % 8) & 1 == 1
    }
    fn run(&self, first: u32, size: u64) -> Vec<Extent> {
        if !self.valid(first) {
            return vec![];
        }
        let n = size.div_ceil(self.cl).min((self.n + 2 - first) as u64);
        vec![(self.off(first), n * self.cl)]
    }
    /// None when the chain ends early or is damaged.
    fn chain(&self, first: u32, size: u64) -> Option<Vec<Extent>> {
        let (mut v, mut c) = (Vec::new(), first);
        for _ in 0..size.div_ceil(self.cl).min(self.n as u64) {
            if !self.valid(c) {
                return None;
            }
            push(&mut v, self.off(c), self.cl);
            c = self.fat.get(c as usize).copied().unwrap_or(0);
        }
        Some(v)
    }
    fn data(&self, first: u32, size: u64, contiguous: bool) -> Vec<Extent> {
        if contiguous { self.run(first, size) } else { self.chain(first, size).unwrap_or_else(|| self.run(first, size)) }
    }
    pub fn cluster_at(&self, abs: u64) -> Option<u32> {
        let r = abs.checked_sub(self.heap)?;
        (r % self.cl == 0 && r / self.cl < self.n as u64).then(|| (r / self.cl) as u32 + 2)
    }
}

pub fn open(src: &Source, base: u64, b: &[u8]) -> Option<Volume> {
    let (bs, cs) = (u8at(b, 108) as u32, u8at(b, 109) as u32);
    if !(9..=12).contains(&bs) || bs + cs > 25 {
        return None;
    }
    let sec = 1u64 << bs;
    let n = le32(b, 92);
    let size = le64(b, 72).checked_mul(sec)?;
    let heap = le32(b, 88) as u64 * sec;
    if n == 0 || n > 0xFFFF_FFF5 || heap >= size || (n as u64) << (bs + cs) > size {
        return None;
    }
    let fb = (n as u64 + 2) * 4;
    if fb > le32(b, 84) as u64 * sec {
        return None;
    }
    let raw = src.get(base + le32(b, 80) as u64 * sec, fb as usize);
    if le32(&raw, 0) != 0xFFFF_FFF8 {
        return None;
    }
    let mut g = Geo {
        size,
        cl: sec << cs,
        heap: base + heap,
        n,
        fat: raw.chunks_exact(4).map(|c| le32(c, 0)).collect(),
        bitmap: vec![],
        seen: HashSet::new(),
    };
    let root = le32(b, 96);
    let mut ex = Vec::new();
    let mut c = root;
    while g.valid(c) && ex.len() < 4096 && g.seen.insert(c) {
        push(&mut ex, g.off(c), g.cl);
        c = g.fat.get(c as usize).copied().unwrap_or(0);
    }
    let rd = load(src, &ex);
    let mut label = String::new();
    for e in rd.chunks_exact(32) {
        match e[0] {
            0 => break,
            0x81 if e[1] & 1 == 0 => {
                let x = g.data(le32(e, 20), le64(e, 24).min(n as u64 / 8 + 1), false);
                g.bitmap = load(src, &x);
            }
            0x83 => label = utf16(slice(e, 2, (e[1] as usize).min(11) * 2), false),
            _ => {}
        }
    }
    let mut alloc = Ranges::default();
    alloc.push(base, heap);
    for c in 2..n + 2 {
        if g.used(c) {
            alloc.push(g.off(c), g.cl);
        }
    }
    alloc.seal();
    let mut files = Vec::new();
    walk(src, &mut g, rd, String::new(), State::Existing, &mut files);
    Some(Volume { kind: "exFAT", label, base, size, files, alloc, notes: vec![], deep: Deep::Exfat(g) })
}

struct Set {
    name: String,
    dir: bool,
    del: bool,
    first: u32,
    size: u64,
    contiguous: bool,
    mtime: i64,
}

/// Parse a file entry set. The checksum was computed while the in-use bits were
/// set, so restoring them lets deleted sets be verified as strictly as live ones.
fn entry_set(d: &[u8]) -> Option<(Set, usize)> {
    let t = u8at(d, 0);
    let n = u8at(d, 1) as usize;
    if t & 0x7F != 5 || !(2..=18).contains(&n) || d.len() < (n + 1) * 32 {
        return None;
    }
    let mut s = d[..(n + 1) * 32].to_vec();
    for e in s.chunks_exact_mut(32) {
        e[0] |= 0x80;
    }
    let sum = s.iter().enumerate().filter(|(i, _)| !matches!(i, 2 | 3)).fold(0u16, |a, (_, &b)| a.rotate_right(1).wrapping_add(b as u16));
    if sum != le16(&s, 2) || s[32] != 0xC0 {
        return None;
    }
    let st = &s[32..64];
    let name: Vec<u8> = s[64..].chunks_exact(32).filter(|e| e[0] == 0xC1).flat_map(|e| e[2..].to_vec()).collect();
    let off = match s[23] {
        o if o & 0x80 != 0 => Some((((o & 0x7f) << 1) as i8 >> 1) as i64 * 15),
        _ => None,
    };
    Some((
        Set {
            name: utf16(slice(&name, 0, st[3] as usize * 2), false),
            dir: le16(&s, 4) & 0x10 != 0,
            del: t & 0x80 == 0,
            first: le32(st, 20),
            size: le64(st, 24),
            contiguous: st[1] & 2 != 0,
            mtime: dos_time(le16(&s, 14), le16(&s, 12), off),
        },
        n + 1,
    ))
}

fn walk(src: &Source, g: &mut Geo, dir: Vec<u8>, path: String, state: State, out: &mut Vec<FileRec>) {
    let mut stack = vec![(dir, path, state, 0)];
    while let Some((d, path, state, depth)) = stack.pop() {
        let mut i = 0;
        while i + 32 <= d.len() {
            let Some((s, n)) = entry_set(&d[i..]) else {
                i += 32;
                continue;
            };
            i += n * 32;
            let st = if s.del && state == State::Existing { State::Deleted } else { state };
            if s.name.is_empty() || s.size > g.size {
                continue;
            }
            if s.dir {
                if depth > 64 || !g.valid(s.first) || g.seen.contains(&s.first) || st != State::Existing && g.used(s.first) {
                    continue;
                }
                let ex = g.data(s.first, s.size, s.contiguous);
                for e in &ex {
                    for k in 0..e.1 / g.cl {
                        let c = g.cluster_at(e.0 + k * g.cl);
                        g.seen.extend(c);
                    }
                }
                stack.push((load(src, &ex), join(&path, &s.name), st, depth + 1));
                continue;
            }
            if s.size > 0 && !g.valid(s.first) {
                continue;
            }
            let ex = g.data(s.first, s.size, s.contiguous);
            out.push(FileRec::new(s.name, path.clone(), s.size, s.mtime, st, "exFAT", ex));
        }
    }
}

pub fn maybe_dir(s: &[u8]) -> bool {
    matches!(u8at(s, 0) & 0x7F, 0x05 | 0x40 | 0x41) && matches!(u8at(s, 32) & 0x7F, 0x05 | 0x40 | 0x41)
}

/// Deep pass: a cluster that holds checksummed entry sets but is not reachable.
pub fn orphan(src: &Source, g: &mut Geo, abs: u64, out: &mut Vec<FileRec>) {
    let Some(c) = g.cluster_at(abs) else { return };
    if g.used(c) || g.seen.contains(&c) {
        return;
    }
    let d = src.get(abs, g.cl as usize);
    let before = out.len();
    walk(src, g, d, format!("Lost folders/Folder {c}"), State::Lost, out);
    if out.len() > before {
        g.seen.insert(c);
    }
}

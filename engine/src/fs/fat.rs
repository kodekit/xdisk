//! FAT12/16/32.
use super::*;
use crate::model::*;
use std::collections::HashSet;

pub struct Geo {
    pub size: u64,
    pub cl: u64,
    data: u64,
    n: u32,
    fat: Vec<u32>,
    pub seen: HashSet<u32>,
    label: String,
}

impl Geo {
    /// Clusters in use.
    pub fn taken(&self) -> u64 {
        self.fat.iter().skip(2).take(self.n as usize).filter(|e| **e != 0).count() as u64
    }
    fn off(&self, c: u32) -> u64 {
        self.data + (c as u64 - 2) * self.cl
    }
    fn valid(&self, c: u32) -> bool {
        c >= 2 && c < self.n + 2
    }
    fn free(&self, c: u32) -> bool {
        self.fat.get(c as usize).is_some_and(|&v| v == 0)
    }
    fn chain(&self, first: u32, max: u64) -> Vec<Extent> {
        let (mut v, mut c, mut n) = (Vec::new(), first, 0);
        while self.valid(c) && n < max && n <= self.n as u64 {
            push(&mut v, self.off(c), self.cl);
            c = self.fat.get(c as usize).copied().unwrap_or(0);
            n += 1;
        }
        v
    }
    /// A deleted chain is erased, so assume the writer took the next free clusters.
    fn guess(&self, first: u32, size: u64) -> Vec<Extent> {
        let mut need = size.div_ceil(self.cl);
        let mut v = Vec::new();
        if !self.valid(first) {
            return v;
        }
        if !self.free(first) {
            // First cluster reused: report the original contiguous location.
            push(&mut v, self.off(first), need.min((self.n + 2 - first) as u64) * self.cl);
            return v;
        }
        let mut c = first;
        while need > 0 && self.valid(c) {
            if self.free(c) {
                push(&mut v, self.off(c), self.cl);
                need -= 1;
            }
            c += 1;
        }
        v
    }
    /// A full folder cluster had a successor, but its link is erased. Take the next
    /// free clusters that hold nothing but directory entries.
    fn more(&mut self, src: &Source, first: u32, mut d: Vec<u8>) -> Vec<u8> {
        let (mut c, mut left) = (first + 1, (32u64 << 20) / self.cl);
        while left > 0 && self.valid(c) && !is_zero(&d[d.len() - 32..]) {
            if self.free(c) && !self.seen.contains(&c) {
                let b = src.get(self.off(c), self.cl as usize);
                if self.entries(&b) {
                    self.seen.insert(c);
                    d.extend(b);
                }
            }
            c += 1;
            left -= 1;
        }
        d
    }
    /// Does this block consist entirely of plausible directory entries?
    pub fn entries(&self, b: &[u8]) -> bool {
        if b.len() < 512 || b[0] == 0 || b[0] == b'.' {
            return false;
        }
        let (mut n, mut end) = (0, false);
        b.chunks_exact(32).all(|e| {
            if e[0] == 0 {
                end = true;
                return is_zero(e);
            }
            if end {
                return false;
            }
            if e[11] == 0x0F {
                return e[12] == 0 && e[26] == 0 && e[27] == 0;
            }
            n += 1;
            let first = (le16(e, 20) as u32) << 16 | le16(e, 26) as u32;
            e[11] & 0xC8 == 0 && short_name(e).is_some() && (first == 0 || self.valid(first)) && dos_time(le16(e, 24), 0, None) != 0
        }) && n > 0
    }
    pub fn cluster_at(&self, abs: u64) -> Option<u32> {
        let r = abs.checked_sub(self.data)?;
        (r % self.cl == 0 && r / self.cl < self.n as u64).then(|| (r / self.cl) as u32 + 2)
    }
}
pub fn push(v: &mut Vec<Extent>, off: u64, len: u64) {
    match v.last_mut() {
        Some(l) if l.0 != HOLE && l.0 + l.1 == off => l.1 += len,
        _ => v.push((off, len)),
    }
}

pub fn open(src: &Source, base: u64, b: &[u8]) -> Option<Volume> {
    let (bps, spc) = (le16(b, 11) as u64, u8at(b, 13) as u64);
    let (rsv, nfat, root) = (le16(b, 14) as u64, u8at(b, 16) as u64, le16(b, 17) as u64);
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || !spc.is_power_of_two() || rsv == 0 || !matches!(nfat, 1 | 2) {
        return None;
    }
    if !matches!(u8at(b, 21), 0xF0 | 0xF8..=0xFF) {
        return None;
    }
    let total = match le16(b, 19) {
        0 => le32(b, 32) as u64,
        n => n as u64,
    };
    let fsz = match le16(b, 22) {
        0 => le32(b, 36) as u64,
        n => n as u64,
    };
    let data = rsv + nfat * fsz + (root * 32).div_ceil(bps);
    if fsz == 0 || total <= data {
        return None;
    }
    let n = (total - data) / spc;
    let bits = match n {
        0 => return None,
        1..=4084 => 12,
        4085..=65524 => 16,
        65525..=0x0FFF_FFF5 => 32,
        _ => return None,
    };
    if bits == 32 && root != 0 {
        return None;
    }
    let want = (((n + 2) * bits).div_ceil(8)).min(fsz * bps) as usize;
    let raw = src.get(base + rsv * bps, want);
    if u8at(&raw, 0) != u8at(b, 21) {
        return None; // FAT[0] repeats the media byte
    }
    let fat: Vec<u32> = match bits {
        12 => (0..n as usize + 2).map(|i| (le16(&raw, i * 3 / 2) >> (i % 2 * 4) & 0xfff) as u32).collect(),
        16 => raw.chunks_exact(2).map(|c| le16(c, 0) as u32).collect(),
        _ => raw.chunks_exact(4).map(|c| le32(c, 0) & 0x0FFF_FFFF).collect(),
    };
    let mut g = Geo {
        size: total * bps,
        cl: spc * bps,
        data: base + data * bps,
        n: n as u32,
        fat,
        seen: HashSet::new(),
        label: String::new(),
    };
    let mut alloc = Ranges::default();
    alloc.push(base, data * bps);
    for c in 2..g.n + 2 {
        if !g.free(c) {
            alloc.push(g.off(c), g.cl);
        }
    }
    alloc.seal();
    let rootdir = if bits == 32 {
        let first = le32(b, 44);
        g.seen.insert(first);
        load(src, &g.chain(first, 65536))
    } else {
        src.get(base + (rsv + nfat * fsz) * bps, (root * 32) as usize)
    };
    for e in rootdir.chunks_exact(32) {
        if e[0] != 0xE5 && e[0] != 0 && e[11] != 0x0F && e[11] & 0x18 == 8 {
            g.label = String::from_utf8_lossy(&e[..11]).trim().to_string();
        }
    }
    let mut files = Vec::new();
    walk(src, &mut g, rootdir, String::new(), State::Existing, &mut files);
    Some(Volume {
        kind: match bits { 12 => "FAT12", 16 => "FAT16", _ => "FAT32" },
        label: g.label.clone(),
        base,
        size: g.size,
        files,
        alloc,
        notes: vec![],
        deep: Deep::Fat(g),
    })
}

pub fn load(src: &Source, ex: &[Extent]) -> Vec<u8> {
    let mut v = Vec::new();
    for e in ex {
        if v.len() > 64 << 20 {
            break;
        }
        v.extend(src.get(e.0, e.1.min(64 << 20) as usize));
    }
    v
}

fn walk(src: &Source, g: &mut Geo, dir: Vec<u8>, path: String, state: State, out: &mut Vec<FileRec>) {
    let mut stack = vec![(dir, path, state, 0)];
    while let Some((dir, path, state, depth)) = stack.pop() {
        // Long-name pieces precede their short entry, last piece first.
        let mut lfn: Vec<(u8, Vec<u8>)> = Vec::new();
        for e in dir.chunks_exact(32) {
            if e[0] == 0 {
                // Live directories end here; remnants may follow in old ones.
                if state == State::Existing {
                    break;
                }
                lfn.clear();
                continue;
            }
            let attr = e[11];
            if attr == 0x0F {
                if e[26] != 0 || e[27] != 0 {
                    lfn.clear();
                    continue;
                }
                if lfn.last().is_some_and(|l| l.0 != e[13]) {
                    lfn.clear();
                }
                lfn.push((e[13], [&e[1..11], &e[14..26], &e[28..32]].concat()));
                continue;
            }
            let parts = std::mem::take(&mut lfn);
            if attr & 0xC8 != 0 || e[0] == b'.' {
                continue;
            }
            let del = e[0] == 0xE5;
            let Some(short) = short_name(e) else { continue };
            let sum = |first: u8| e[..11].iter().enumerate().fold(0u8, |s, (i, &c)| s.rotate_right(1).wrapping_add(if i == 0 { first } else { c }));
            let want = parts.first().map(|p| p.0);
            let fits = match want {
                None => false,
                // The first byte is gone: solve for it and require a legal character.
                Some(w) if del => (0x21..=255).any(|c| sum(c) == w && !b"\"*+,./:;<=>?[\\]|".contains(&c)),
                Some(w) => sum(e[0]) == w,
            };
            let name = if fits {
                let raw: Vec<u8> = parts.iter().rev().flat_map(|p| p.1.iter().copied()).collect();
                let n = raw.chunks_exact(2).position(|c| c == [0, 0]).unwrap_or(raw.len() / 2);
                utf16(&raw[..n * 2], false)
            } else {
                short
            };
            let first = (le16(e, 20) as u32) << 16 | le16(e, 26) as u32;
            let size = le32(e, 28) as u64;
            let st = match state {
                State::Existing if del => State::Deleted,
                s => s,
            };
            let mtime = dos_time(le16(e, 24), le16(e, 22), None);
            if attr & 0x10 != 0 {
                if depth > 64 || !g.valid(first) || g.seen.contains(&first) {
                    continue;
                }
                let d = if st == State::Existing {
                    load(src, &g.chain(first, 65536))
                } else {
                    // Only trust a deleted folder whose cluster still holds itself.
                    if !g.free(first) {
                        continue;
                    }
                    let d = src.get(g.off(first), g.cl as usize);
                    if !is_dir(&d) {
                        continue;
                    }
                    g.more(src, first, d)
                };
                g.seen.insert(first);
                stack.push((d, join(&path, &name), st, depth + 1));
                continue;
            }
            if size > 0 && !g.valid(first) {
                continue;
            }
            let ex = if st == State::Existing { g.chain(first, size.div_ceil(g.cl)) } else { g.guess(first, size) };
            out.push(FileRec::new(name, path.clone(), size, mtime, st, "FAT", ex));
        }
    }
}

pub fn is_dir(d: &[u8]) -> bool {
    has(d, 0, b".          ") && u8at(d, 11) & 0x10 != 0 && has(d, 32, b"..         ") && u8at(d, 43) & 0x10 != 0
}

fn short_name(e: &[u8]) -> Option<String> {
    let bad = |c: &u8| *c < 0x20 || b"\"*+,./:;<=>?[\\]|".contains(c);
    if e[1..11].iter().any(bad) || e[11] & 0xC0 != 0 {
        return None;
    }
    let mut b = e[..11].to_vec();
    b[0] = match b[0] {
        0xE5 => b'_',
        5 => 0xE5,
        c => c,
    };
    let part = |s: &[u8], low: bool| {
        let t: String = s.iter().map(|&c| if c < 128 { c as char } else { '_' }).collect();
        let t = t.trim_end().to_string();
        if low { t.to_lowercase() } else { t }
    };
    let (a, x) = (part(&b[..8], e[12] & 8 != 0), part(&b[8..], e[12] & 16 != 0));
    Some(if x.is_empty() { a } else { format!("{a}.{x}") })
}

/// Deep pass: a directory cluster no live directory refers to.
pub fn orphan(src: &Source, g: &mut Geo, abs: u64, out: &mut Vec<FileRec>) {
    let Some(c) = g.cluster_at(abs) else { return };
    if !g.free(c) || !g.seen.insert(c) {
        return;
    }
    let d = src.get(abs, g.cl as usize);
    let d = match is_dir(&d) {
        true => g.more(src, c, d),
        false if g.entries(&d) => d,
        false => {
            g.seen.remove(&c);
            return;
        }
    };
    walk(src, g, d, format!("Lost folders/Folder {c}"), State::Lost, out);
}

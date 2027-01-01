//! XFS. Deleting a file resets its inode, but the old extent list usually stays in the
//! unused part of the inode, and the log still holds earlier versions with size and names.
use super::*;
use crate::model::*;
use std::collections::{BTreeMap, HashMap, HashSet};

const LIVE: u64 = u64::MAX;

#[derive(Clone)]
struct Inode {
    mode: u16,
    format: u8,
    size: u64,
    blocks: u64,
    mtime: i64,
    gen: u32,
    count: u64,
    /// Data fork: inline data, extent list or tree root.
    fork: Vec<u8>,
}

pub struct Ctx {
    base: u64,
    size: u64,
    pub bs: u64,
    agblocks: u64,
    agcount: u64,
    agblklog: u32,
    inopblog: u32,
    isz: usize,
    dirblk: u64,
    v5: bool,
    ftype: bool,
    wide: bool,
    bigtime: bool,
    /// (sequence, folder, name) by inode
    names: HashMap<u64, Vec<(u64, u64, String)>>,
    dirs: HashSet<u64>,
    /// Inodes in the current file system.
    known: Ranges,
    stray: Vec<(u64, Inode)>,
}

pub fn is_super(b: &[u8]) -> bool {
    b.starts_with(b"XFSB") && matches!(be32(b, 4), 512..=65536) && be32(b, 4).is_power_of_two() && be32(b, 84) > 0 && be32(b, 88) > 0
}
/// A directory data block with its header intact, in any version.
pub fn is_dir(b: &[u8]) -> bool {
    matches!(be32(b, 0), 0x58443242 | 0x58443244 | 0x58444233 | 0x58444433)
}

/// Integers in the log are in the byte order of the machine, here little-endian.
struct Num(bool);
impl Num {
    fn n16(&self, b: &[u8], o: usize) -> u16 {
        if self.0 { be16(b, o) } else { le16(b, o) }
    }
    fn n32(&self, b: &[u8], o: usize) -> u32 {
        if self.0 { be32(b, o) } else { le32(b, o) }
    }
    fn n64(&self, b: &[u8], o: usize) -> u64 {
        if self.0 { be64(b, o) } else { le64(b, o) }
    }
}

pub fn open(src: &Source, base: u64, sb: &[u8]) -> Option<Volume> {
    if !is_super(sb) {
        return None;
    }
    let (bs, ver) = (be32(sb, 4) as u64, be16(sb, 100) & 15);
    let isz = be16(sb, 104) as usize;
    let (dblocks, agblocks, agcount) = (be64(sb, 8), be32(sb, 84) as u64, be32(sb, 88) as u64);
    let (agblklog, inopblog, sect) = (u8at(sb, 124) as u32, u8at(sb, 123) as u32, be16(sb, 102) as u64);
    let v5 = ver == 5;
    let size = dblocks.checked_mul(bs)?;
    if !matches!(ver, 4 | 5) || !isz.is_power_of_two() || !(256..=2048).contains(&isz) || agblklog > 31 || agblocks > 1 << agblklog || inopblog > 8 || bs != (isz as u64) << inopblog {
        return None;
    }
    if dblocks > agblocks.checked_mul(agcount)? || size > 1 << 60 || !matches!(sect, 512..=32768) || u8at(sb, 192) > 8 || agcount > 1 << 20 {
        return None;
    }
    let incompat = if v5 { be32(sb, 216) } else { 0 };
    let mut c = Ctx {
        base,
        size,
        bs,
        agblocks,
        agcount,
        agblklog,
        inopblog,
        isz,
        dirblk: bs << u8at(sb, 192),
        v5,
        ftype: v5 && incompat & 1 != 0 || !v5 && be32(sb, 200) & 0x200 != 0,
        wide: incompat & 0x20 != 0,
        bigtime: incompat & 8 != 0,
        names: HashMap::new(),
        dirs: HashSet::new(),
        known: Ranges::default(),
        stray: vec![],
    };
    let mut notes = vec![];
    let (mut alloc, mut live, mut dead): (Ranges, BTreeMap<u64, Inode>, HashMap<u64, Inode>) = Default::default();
    let mut broken = 0;
    for ag in 0..agcount {
        let at = base + ag * agblocks * bs;
        let len = agblocks.min(dblocks.saturating_sub(ag * agblocks)) * bs;
        // Free space by block number; the rest is in use.
        let agf = src.get(at + sect, 128);
        let mut free = Ranges::default();
        if !agf.starts_with(b"XAGF") || !c.tree(src, ag, be32(&agf, 16) as u64, [0x41425442, 0x41423342], 8, &mut |r| free.push(at + be32(r, 0) as u64 * bs, be32(r, 4) as u64 * bs)) {
            broken += 1;
        }
        free.seal();
        free.gaps(at, at + len, usize::MAX).into_iter().for_each(|g| alloc.push(g.0, g.1));
        // Chunks of 64 inodes.
        let agi = src.get(at + 2 * sect, 64);
        let mut chunks = vec![];
        if !agi.starts_with(b"XAGI") || !c.tree(src, ag, be32(&agi, 20) as u64, [0x49414254, 0x49414233], 16, &mut |r| chunks.push((be32(r, 0) as u64, be16(r, 4), be64(r, 8)))) {
            broken += 1;
        }
        let sparse = incompat & 2 != 0;
        for (first, holes, free) in chunks {
            let abs = at + first * isz as u64;
            if abs + 64 * isz as u64 > at + len {
                continue;
            }
            c.known.push(abs, 64 * isz as u64);
            let buf = src.get(abs, 64 * isz);
            for (i, r) in buf.chunks_exact(isz).enumerate() {
                if sparse && holes >> (i / 4) & 1 == 1 || !r.starts_with(b"IN") {
                    continue;
                }
                let no = ag << (agblklog + inopblog) | (first + i as u64);
                let ino = c.inode(r, &Num(true));
                if free >> i & 1 == 0 && ino.mode != 0 { live.insert(no, ino) } else { dead.insert(no, ino) };
            }
        }
    }
    if live.is_empty() && dead.is_empty() {
        return None;
    }
    if broken > 0 {
        notes.push("Part of the volume's index is damaged. The deep scan also looks for files without it.".into());
    }
    alloc.seal();
    c.known.seal();

    let mut children: Vec<(u64, u64, String)> = vec![];
    c.dirs.insert(be64(sb, 56));
    for (&no, d) in live.iter().filter(|x| x.1.mode >> 12 == 4) {
        c.dirs.insert(no);
        c.dir(src, no, d, LIVE, &mut children);
    }
    let mut old = c.log(src, be64(sb, 48), be32(sb, 96) as u64, &live);

    let mut files = vec![];
    let mut once = HashSet::new();
    let root = be64(sb, 56);
    let up: HashMap<u64, (u64, String)> = children.iter().filter(|x| live.get(&x.1).is_some_and(|i| i.mode >> 12 == 4)).map(|x| (x.1, (x.0, x.2.clone()))).collect();
    for (dir, no, name) in children {
        let Some(i) = live.get(&no).filter(|i| i.mode >> 12 == 8) else { continue };
        if once.insert(no) {
            files.push(c.file(src, i, name, c.path(dir, LIVE, root, &up), State::Existing));
        }
    }
    // Deleted: the last version in the log if there is one, else what the inode retains.
    let mut done = HashSet::new();
    old.sort_by_key(|o| std::cmp::Reverse(o.0));
    for (seq, no, i) in &old {
        if i.mode >> 12 == 8 && i.size > 0 && done.insert((*no, i.gen)) {
            files.push(c.deleted(src, *no, i, *seq, root, &up, State::Deleted));
        }
    }
    let by_log: HashSet<u64> = done.iter().map(|d| d.0).collect();
    for (&no, i) in &dead {
        if by_log.contains(&no) {
            continue;
        }
        if let Some(i) = c.revive(i) {
            files.push(c.deleted(src, no, &i, LIVE - 1, root, &up, State::Deleted));
        } else if c.names.get(&no).is_some_and(|n| n.iter().any(|n| n.0 < LIVE)) && !c.dirs.contains(&no) {
            let i = Inode { size: 1, count: 0, format: 2, fork: vec![], ..i.clone() };
            files.push(c.deleted(src, no, &i, LIVE - 1, root, &up, State::Deleted));
        }
    }
    files.retain(|f| !(f.state != State::Existing && f.name.starts_with("inode ") && f.mapped() == 0));
    let label = String::from_utf8_lossy(slice(sb, 108, 12)).trim_end_matches('\0').to_string();
    Some(Volume { kind: "XFS", label, base, size, files, alloc, notes, deep: Deep::Xfs(Box::new(c)) })
}

impl Ctx {
    fn inode(&self, b: &[u8], n: &Num) -> Inode {
        let v3 = u8at(b, 4) == 3;
        let core = if v3 { 176 } else { 100 };
        let big = v3 && self.wide && n.n64(b, 120) & 16 != 0;
        let time = |o: usize| {
            if v3 && self.bigtime && n.n64(b, 120) & 8 != 0 {
                (n.n64(b, o) / 1_000_000_000) as i64 - (1 << 31)
            } else if n.0 {
                be32(b, o) as i32 as i64
            } else {
                le32(b, o) as i32 as i64
            }
        };
        let fork = u8at(b, 82) as usize * 8;
        let end = if fork > 0 { (core + fork).min(b.len()) } else { b.len() };
        Inode {
            mode: n.n16(b, 2),
            format: u8at(b, 5),
            size: n.n64(b, 56),
            blocks: n.n64(b, 64),
            mtime: time(40),
            gen: n.n32(b, 92),
            count: if big { n.n64(b, 24) } else { n.n32(b, 76) as u64 },
            fork: b.get(core..end).unwrap_or_default().to_vec(),
        }
    }
    /// Absolute offset of a file system block; None if it does not exist.
    fn block(&self, fsb: u64) -> Option<u64> {
        let (ag, b) = (fsb >> self.agblklog, fsb & ((1 << self.agblklog) - 1));
        let abs = ag * self.agblocks + b;
        (ag < self.agcount && b < self.agblocks && abs * self.bs < self.size).then_some(self.base + abs * self.bs)
    }
    /// Walk a per-group B-tree with `rec`-byte records; false if it is damaged.
    fn tree(&self, src: &Source, ag: u64, root: u64, magic: [u32; 2], rec: usize, f: &mut dyn FnMut(&[u8])) -> bool {
        let hdr = if self.v5 { 56 } else { 16 };
        let (mut todo, mut ok, mut seen) = (vec![(root, 9u16)], true, HashSet::new());
        while let Some((at, max)) = todo.pop() {
            if at == 0 || at >= self.agblocks || !seen.insert(at) {
                ok = false;
                continue;
            }
            let b = src.get(self.base + (ag * self.agblocks + at) * self.bs, self.bs as usize);
            let (level, n) = (be16(&b, 4), be16(&b, 6) as usize);
            if be32(&b, 0) != magic[self.v5 as usize] || level > max || hdr + n * rec > b.len() && level == 0 {
                ok = false;
                continue;
            }
            if level == 0 {
                b[hdr..hdr + n * rec].chunks_exact(rec).for_each(&mut *f);
            } else {
                let key = if rec == 16 { 4 } else { 8 };
                let cap = (b.len() - hdr) / (key + 4);
                todo.extend((0..n.min(cap)).rev().map(|i| (be32(&b, hdr + cap * key + i * 4) as u64, level - 1)));
            }
        }
        ok
    }
    /// Extent records: (file block, absolute offset or HOLE, blocks).
    fn records(&self, b: &[u8], out: &mut Vec<(u64, u64, u64)>) -> bool {
        for r in b.chunks_exact(16) {
            let (h, l) = (be64(r, 0), be64(r, 8));
            let (off, fsb, n) = (h >> 9 & ((1 << 54) - 1), (h & 0x1ff) << 43 | l >> 21, l & 0x1f_ffff);
            match self.block(fsb).filter(|a| n > 0 && a - self.base + n * self.bs <= self.size) {
                Some(a) => out.push((off, if h >> 63 == 1 { HOLE } else { a }, n)),
                None => return false,
            }
        }
        true
    }
    fn map(&self, src: &Source, i: &Inode) -> (Vec<(u64, u64, u64)>, bool) {
        let mut v = vec![];
        if i.format == 2 {
            let n = (i.count as usize).saturating_mul(16);
            let ok = n <= i.fork.len() && self.records(&i.fork[..n], &mut v);
            return (v, ok);
        }
        if i.format != 3 {
            return (v, i.format == 1);
        }
        // Tree root inside the inode, then long-form blocks.
        let (n, cap) = (be16(&i.fork, 2) as usize, i.fork.len().saturating_sub(4) / 16);
        let level = be16(&i.fork, 0);
        let (mut ok, mut seen) = (n > 0 && n <= cap && level < 9, HashSet::new());
        let mut todo: Vec<(u64, u16)> = (0..n.min(cap)).rev().map(|k| (be64(&i.fork, 4 + cap * 8 + k * 8), level.saturating_sub(1))).collect();
        let hdr = if self.v5 { 72 } else { 24 };
        while let Some((p, want)) = todo.pop() {
            let Some(a) = self.block(p).filter(|_| seen.insert(p) && v.len() < 4_000_000) else {
                ok = false;
                continue;
            };
            let b = src.get(a, self.bs as usize);
            let n = be16(&b, 6) as usize;
            if !matches!(be32(&b, 0), 0x424D4150 | 0x424D4133) || be16(&b, 4) != want {
                ok = false;
            } else if want == 0 {
                ok &= hdr + n * 16 <= b.len() && self.records(&b[hdr..hdr + n * 16], &mut v);
            } else {
                let cap = (b.len() - hdr) / 16;
                todo.extend((0..n.min(cap)).rev().map(|k| (be64(&b, hdr + cap * 8 + k * 8), want - 1)));
            }
        }
        v.sort_unstable();
        (v, ok)
    }
    /// An inode was reset, but the records of its former extents are still behind it.
    fn revive(&self, i: &Inode) -> Option<Inode> {
        let (mut v, mut n) = (vec![], 0);
        for r in i.fork.chunks_exact(16) {
            let at = v.len();
            if is_zero(r) || !self.records(r, &mut v) {
                v.truncate(at);
                break;
            }
            // Ascending, starting at the beginning, as a real list is.
            if v[at].0 != if at == 0 { 0 } else { v[at - 1].0 + v[at - 1].2 } && (at == 0 || v[at].0 < v[at - 1].0) {
                break;
            }
            n += 1;
        }
        let end = v.get(..n).and_then(|v| v.last()).map(|e| (e.0 + e.2) * self.bs)?;
        Some(Inode { mode: 0x8000, format: 2, size: end, count: n as u64, blocks: 0, ..i.clone() })
    }

    /// Entries of a directory, current or older.
    fn dir(&mut self, src: &Source, no: u64, d: &Inode, seq: u64, out: &mut Vec<(u64, u64, String)>) {
        if d.format == 1 {
            self.short(&d.fork[..(d.size as usize).min(d.fork.len())], no, seq, out);
            return;
        }
        let (map, _) = self.map(src, d);
        // Blocks beyond 32 GB of file offset are indexes.
        let limit = (32 << 30) / self.bs;
        for (off, a, n) in map.into_iter().filter(|e| e.1 != HOLE && e.0 < limit) {
            let per = self.dirblk / self.bs;
            let skip = (per - off % per) % per;
            for k in (skip..n.min(1 << 20)).step_by(per as usize) {
                let b = src.get(a + k * self.bs, self.dirblk as usize);
                if is_dir(&b) {
                    self.data(&b, no, seq, out);
                }
            }
        }
    }
    fn name(&mut self, no: u64, seq: u64, dir: u64, name: String) {
        let v = self.names.entry(no).or_default();
        if v.len() < 64 && !v.iter().any(|x| (x.0, x.1) == (seq, dir) && x.2 == name) {
            v.push((seq, dir, name));
        }
    }
    /// A small directory kept in its inode.
    fn short(&mut self, b: &[u8], no: u64, seq: u64, out: &mut Vec<(u64, u64, String)>) {
        let wide = u8at(b, 1) > 0;
        let n = u8at(b, if wide { 1 } else { 0 });
        let mut o = if wide { 10 } else { 6 };
        for _ in 0..n {
            let len = u8at(b, o) as usize;
            let (name, at) = (slice(b, o + 3, len), o + 3 + len + self.ftype as usize);
            let ino = if wide { be64(b, at) } else { be32(b, at) as u64 };
            o = at + if wide { 8 } else { 4 };
            if len == 0 || o > b.len() || name.iter().any(|c| matches!(c, 0 | b'/')) {
                break;
            }
            let name = String::from_utf8_lossy(name).into_owned();
            if seq == LIVE { out.push((no, ino, name)) } else { self.name(ino, seq, no, name) }
        }
    }
    /// A directory data block: live entries, and removed ones, of which only the upper
    /// half of the inode number is overwritten.
    fn data(&mut self, b: &[u8], no: u64, seq: u64, out: &mut Vec<(u64, u64, String)>) {
        let block = matches!(be32(b, 0), 0x58443242 | 0x58444233);
        let mut end = b.len();
        if block {
            end = end.saturating_sub(8 + (be32(b, end - 8) as usize).saturating_mul(8));
        }
        let entry = |o: usize| -> Option<(String, usize)> {
            let n = u8at(b, o + 8) as usize;
            let len = (11 + n + self.ftype as usize).div_ceil(8) * 8;
            let name = slice(b, o + 9, n);
            let fine = n > 0 && o + len <= end && be16(b, o + len - 2) as usize == o && !name.iter().any(|c| matches!(c, 0 | b'/')) && (!self.ftype || u8at(b, o + 9 + n) < 9);
            fine.then(|| (String::from_utf8_lossy(name).into_owned(), len))
        };
        let (mut o, mut found) = (if self.v5 { 64 } else { 16 }, vec![]);
        while o + 16 <= end {
            if be16(b, o) == 0xffff {
                let len = be16(b, o + 2) as usize;
                if len < 8 || len % 8 != 0 {
                    break;
                }
                // Former entries inside the free stretch. Joined ones keep their
                // number whole, except the first.
                let mut p = o;
                while p + 16 <= (o + len).min(end) {
                    match entry(p) {
                        Some((name, n)) if name != "." && name != ".." => {
                            let low = be32(b, p + 4) as u64;
                            let high = if be16(b, p) == 0xffff { no >> 32 } else { be32(b, p) as u64 };
                            found.push((high << 32 | low, seq.saturating_sub(1), name));
                            p += n;
                        }
                        _ => p += 8,
                    }
                }
                o += len;
            } else {
                let Some((name, n)) = entry(o) else { break };
                if name != "." && name != ".." {
                    if seq == LIVE { out.push((no, be64(b, o), name)) } else { found.push((be64(b, o), seq, name)) }
                }
                o += n;
            }
        }
        for (ino, s, name) in found {
            self.name(ino, s, no, name);
        }
    }

    /// Older versions of inodes from the log; also collects names from it.
    fn log(&mut self, src: &Source, start: u64, blocks: u64, live: &BTreeMap<u64, Inode>) -> Vec<(u64, u64, Inode)> {
        let Some(at) = self.block(start).filter(|_| start > 0) else { return vec![] };
        let size = (blocks * self.bs).min(2 << 30) as usize / 512 * 512;
        let raw = src.get(at, size);
        // Records by sequence number.
        let mut recs: Vec<(u64, usize)> = (0..size).step_by(512).filter(|o| be32(&raw, *o) == 0xFEEDBABE && matches!(be32(&raw, o + 8), 1 | 2) && be32(&raw, o + 12) <= 1 << 20).map(|o| (be64(&raw, o + 16), o)).collect();
        recs.sort_unstable();
        let mut old: HashMap<(u64, u32), (u64, Inode)> = HashMap::new();
        let mut dirs: Vec<(u64, u64, Inode)> = vec![];
        // Regions of an item may continue in the next record.
        let mut open: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut items: HashMap<u32, (Vec<Vec<u8>>, usize)> = HashMap::new();
        for (lsn, o) in recs {
            let heads = if be32(&raw, o + 8) == 2 { (be32(&raw, o + 320) as usize).div_ceil(32768).clamp(1, 32) } else { 1 };
            let len = (be32(&raw, o + 12) as usize).div_ceil(512) * 512;
            let get = |k: usize| slice(&raw, (o + k) % size, 512);
            let mut d = Vec::with_capacity(len);
            for k in 0..len / 512 {
                let mut s = get((heads + k) * 512).to_vec();
                // The first word of each sector was swapped for the cycle number.
                let (h, i) = (k / 64, k % 64);
                let saved = if h == 0 { slice(&raw, o + 44 + i * 4, 4).to_vec() } else { slice(get(h * 512), 4 + i * 4, 4).to_vec() };
                if s.len() == 512 && saved.len() == 4 && be32(&s, 0) as u64 == lsn >> 32 {
                    s[..4].copy_from_slice(&saved);
                }
                d.extend(s);
            }
            let big = be32(&raw, o + 300) != 1 && be32(&raw, o + 300) != 0;
            let n = Num(big);
            let mut p = 0;
            for _ in 0..be32(&raw, o + 40) {
                let (tid, len, flags) = (be32(&d, p), be32(&d, p + 4) as usize, u8at(&d, p + 9));
                let body = slice(&d, p + 12, len);
                if p + 12 + len > d.len() {
                    break;
                }
                p += 12 + len;
                if flags & 0x22 != 0 && len == 0 || flags & 1 != 0 {
                    continue;
                }
                let buf = open.entry(tid).or_default();
                buf.extend_from_slice(body);
                if flags & 4 != 0 || buf.len() > 4 << 20 {
                    continue; // goes on in the next record
                }
                let region = std::mem::take(buf);
                let it = items.entry(tid).or_default();
                let head = n.n16(&region, 0);
                if it.1 == 0 {
                    it.0.clear();
                    if (0x1236..0x1260).contains(&head) && n.n16(&region, 2) > 0 {
                        it.1 = n.n16(&region, 2) as usize;
                    } else {
                        continue;
                    }
                }
                it.0.push(region);
                it.1 -= 1;
                if it.1 == 0 {
                    let parts = std::mem::take(&mut it.0);
                    self.item(&parts, &n, lsn, live, &mut old, &mut dirs);
                }
            }
        }
        // Where directories used to be, their blocks may still be.
        for (seq, no, d) in dirs {
            self.dirs.insert(no);
            self.dir(src, no, &d, seq.min(LIVE - 2), &mut vec![]);
        }
        old.into_iter().map(|((no, _), (s, i))| (s, no, i)).collect()
    }
    fn item(&mut self, p: &[Vec<u8>], n: &Num, lsn: u64, live: &BTreeMap<u64, Inode>, old: &mut HashMap<(u64, u32), (u64, Inode)>, dirs: &mut Vec<(u64, u64, Inode)>) {
        let h = &p[0];
        match n.n16(h, 0) {
            0x123B if p.len() >= 2 => {
                let (fields, no) = (n.n32(h, 4), n.n64(h, 16));
                let mut i = self.inode(&p[1], n);
                if n.n16(&p[1], 0) != 0x494E || i.mode == 0 || live.get(&no).is_some_and(|l| l.gen == i.gen) && i.mode >> 12 != 4 {
                    return;
                }
                let has_fork = fields & 0xE != 0 && p.len() > 2;
                i.fork = if has_fork { p[2].clone() } else { vec![] };
                if i.format == 3 && has_fork {
                    // The root is logged compactly, as it is on disk only in its records.
                    i.fork = unroot(&p[2], self.v5, n);
                }
                if i.mode >> 12 == 4 {
                    if i.format == 1 && has_fork {
                        self.short(&i.fork[..(i.size as usize).min(i.fork.len())].to_vec(), no, lsn, &mut vec![]);
                        self.dirs.insert(no);
                    } else if has_fork && dirs.len() < 100_000 {
                        dirs.push((lsn, no, i));
                    }
                    return;
                }
                if i.mode >> 12 != 8 || i.size == 0 {
                    return;
                }
                let e = old.entry((no, i.gen)).or_insert_with(|| (lsn, i.clone()));
                if lsn >= e.0 {
                    // Not every change logs the extents again.
                    if !has_fork && !e.1.fork.is_empty() && e.1.count == i.count {
                        i.fork = std::mem::take(&mut e.1.fork);
                    }
                    if !i.fork.is_empty() || e.1.fork.is_empty() {
                        *e = (lsn, i);
                    }
                }
            }
            0x123C if n.n16(h, 4) & 2 == 0 => {
                // Changed 128-byte pieces of a buffer; runs of them are one region each.
                let (words, mut bit, mut k) = (n.n32(h, 16) as usize, 0usize, 1);
                let set = |b: usize| n.n32(h, 20 + b / 32 * 4) >> (b % 32) & 1 == 1;
                let mut b = vec![0u8; (words.min(64) * 32 * 128).min(1 << 18)];
                while bit < words.min(64) * 32 && k < p.len() {
                    if set(bit) {
                        let at = bit * 128;
                        let len = p[k].len().min(b.len().saturating_sub(at));
                        b[at..at + len].copy_from_slice(&p[k][..len]);
                        bit += p[k].len().div_ceil(128).max(1);
                        k += 1;
                    } else {
                        bit += 1;
                    }
                }
                let len = (n.n16(h, 6) as usize * 512).min(b.len());
                if self.v5 && is_dir(&b) && len as u64 == self.dirblk {
                    let owner = be64(&b, 40);
                    self.data(&b[..len], owner, lsn, &mut vec![]);
                }
            }
            _ => {}
        }
    }

    fn pick(&self, no: u64, seq: u64) -> Option<&(u64, u64, String)> {
        self.names.get(&no)?.iter().min_by_key(|n| n.0.abs_diff(seq))
    }
    fn path(&self, mut dir: u64, seq: u64, root: u64, up: &HashMap<u64, (u64, String)>) -> String {
        let mut v = vec![];
        while dir != root {
            let next = up.get(&dir).cloned().or_else(|| self.pick(dir, seq).map(|n| (n.1, n.2.clone())));
            match next.filter(|n| n.0 != dir && v.len() < 64) {
                Some((d, name)) => {
                    v.push(name);
                    dir = d;
                }
                None => {
                    v.push("Orphaned".into());
                    break;
                }
            }
        }
        v.reverse();
        v.join("/")
    }
    fn file(&self, src: &Source, i: &Inode, name: String, path: String, st: State) -> FileRec {
        let (map, ok) = self.map(src, i);
        let (mut ex, mut pos): (Vec<Extent>, u64) = (vec![], 0);
        for (off, a, n) in map {
            if off < pos {
                continue;
            }
            if off > pos {
                ex.push((HOLE, (off - pos) * self.bs));
            }
            ex.push((a, n * self.bs));
            pos = off + n;
        }
        if ok && pos * self.bs < i.size {
            ex.push((HOLE, i.size - pos * self.bs));
        }
        let mut f = FileRec::new(name, path, i.size, i.mtime, st, "XFS", ex);
        if i.format == 1 {
            f.inline = Some(hex(&i.fork[..(i.size as usize).min(i.fork.len())]));
        }
        f
    }
    #[allow(clippy::too_many_arguments)]
    fn deleted(&self, src: &Source, no: u64, i: &Inode, seq: u64, root: u64, up: &HashMap<u64, (u64, String)>, st: State) -> FileRec {
        let (name, path) = match self.pick(no, seq) {
            Some(n) => (n.2.clone(), self.path(n.1, n.0, root, up)),
            None => (format!("inode {no}"), "Orphaned".into()),
        };
        let mut f = self.file(src, i, name, path, st);
        if i.blocks == 0 && i.count > 0 {
            // Only whole blocks are known: let the contents tell the exact length.
            let rd = FileRd::new(src, &f);
            let hit = crate::carve::detect(&rd.get(0, 512)).and_then(|k| crate::scan::guard(|| crate::carve::validate(k, &crate::source::Win::new(&rd, 0, rd.len()))));
            let tail = rd.get(rd.len().saturating_sub(self.bs), self.bs.min(rd.len()) as usize);
            f.size = match hit {
                Some(h) if h.complete => h.len,
                // Text ends before the zeros that fill its last block.
                _ => f.size - tail.iter().rev().take_while(|b| **b == 0).count() as u64,
            };
            trim(&mut f.extents, f.size);
        }
        if f.name.starts_with("inode ") {
            unnamed(src, &mut f);
        }
        f
    }

    /// Deep pass: inodes and directories that the current index does not cover.
    pub fn stray(&mut self, abs: u64, s: &[u8]) {
        for r in s.chunks_exact(self.isz.min(512)) {
            if r.starts_with(b"IN") && u8at(r, 4) == 3 && self.isz <= 512 && self.known.end_of(abs).is_none() && self.stray.len() < 4_000_000 {
                let i = self.inode(r, &Num(true));
                let no = be64(r, 152);
                if i.mode >> 12 == 8 && i.size > 0 && i.size < self.size.saturating_mul(4) {
                    self.stray.push((no, i));
                } else if i.mode >> 12 == 4 && i.format == 1 {
                    self.short(&i.fork[..(i.size as usize).min(i.fork.len())].to_vec(), no, 0, &mut vec![]);
                } else if i.mode == 0 {
                    if let Some(i) = self.revive(&i) {
                        self.stray.push((no, i));
                    }
                }
            }
        }
    }
    pub fn stray_dir(&mut self, b: &[u8]) {
        if self.v5 {
            self.data(b, be64(b, 40), 0, &mut vec![]);
        }
    }
    pub fn dir_size(&self) -> usize {
        self.dirblk as usize
    }
    pub fn finish(&mut self, src: &Source) -> Vec<FileRec> {
        let none = HashMap::new();
        let list = std::mem::take(&mut self.stray);
        list.iter().map(|(no, i)| self.deleted(src, *no, i, 0, 128, &none, State::Lost)).filter(|f| f.mapped() > 0).collect()
    }
}

/// Logged tree roots have the long header; turn one into the form inodes use on disk.
fn unroot(b: &[u8], v5: bool, _: &Num) -> Vec<u8> {
    let hdr = if v5 { 72 } else { 24 };
    if b.len() <= hdr || !matches!(be32(b, 0), 0x424D4150 | 0x424D4133) {
        return b.to_vec();
    }
    [&b[4..8], &b[hdr..]].concat()
}

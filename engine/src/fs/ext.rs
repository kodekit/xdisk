//! ext2, ext3 and ext4. Deleting a file wipes the size and block map in its inode, so
//! the file is rebuilt from older copies of inode, directory and extent blocks that
//! are still in the journal.
use super::*;
use crate::model::*;
use std::collections::{BTreeMap, HashMap, HashSet};

const REG: u16 = 0x8000;
const DIR: u16 = 0x4000;
const LIVE: u64 = u64::MAX;

#[derive(Clone)]
struct Inode {
    mode: u16,
    size: u64,
    links: u16,
    dtime: u32,
    mtime: i64,
    gen: u32,
    flags: u32,
    /// The whole record, for the block map and inline data.
    raw: Vec<u8>,
}
impl Inode {
    fn parse(b: &[u8]) -> Inode {
        let mode = le16(b, 0);
        Inode {
            mode,
            size: le32(b, 4) as u64 | (le32(b, 108) as u64) << 32,
            links: le16(b, 26),
            dtime: le32(b, 20),
            mtime: le32(b, 16) as i32 as i64 + if le16(b, 128) >= 12 { ((le32(b, 136) & 3) as i64) << 32 } else { 0 },
            gen: le32(b, 100),
            flags: le32(b, 32),
            raw: b.to_vec(),
        }
    }
    fn kind(&self) -> u16 {
        self.mode & 0xF000
    }
    fn live(&self) -> bool {
        self.links > 0 && self.mode != 0
    }
    fn has_map(&self) -> bool {
        match self.flags & 0x80000 {
            0 => !is_zero(slice(&self.raw, 40, 60)),
            _ => le16(&self.raw, 40) == 0xF30A && le16(&self.raw, 42) > 0,
        }
    }
}

#[derive(Clone)]
struct Name {
    seq: u64,
    dir: u32,
    name: String,
    kind: u8,
}

pub struct Ctx {
    base: u64,
    pub bs: u64,
    blocks: u64,
    first: u64,
    inodes: u32,
    ipg: u32,
    isz: usize,
    /// First block of each group's inode table with the group number, sorted.
    tables: Vec<(u64, u32)>,
    seed: Option<u32>,
    /// Filesystem block -> copies in the journal, oldest first: (sequence, offset, escaped).
    journal: HashMap<u64, Vec<(u64, u64, bool)>>,
    names: HashMap<u32, Vec<Name>>,
    dirs: HashMap<u32, (u32, String)>,
    /// Deleted files to report: (inode number, version, sequence, from a former format).
    gone: Vec<(u32, Inode, u64, bool)>,
    /// Block lists (indirect blocks) met in free space; None on volumes with extents.
    maps: Option<HashMap<u64, Vec<u32>>>,
}

pub fn is_super(b: &[u8]) -> bool {
    le16(b, 56) == 0xEF53 && le32(b, 24) <= 6 && le32(b, 0) > 0 && le32(b, 4) > 0 && (8..=1 << 19).contains(&le32(b, 32)) && le32(b, 40) > 0 && le32(b, 76) <= 1
}
/// Where the volume of a superblock copy found at `abs` begins.
pub fn base_of(b: &[u8], abs: u64) -> Option<u64> {
    let bs = 1024u64 << le32(b, 24);
    match le16(b, 90) as u64 {
        0 => abs.checked_sub(1024),
        g => abs.checked_sub((g * le32(b, 32) as u64 + le32(b, 20) as u64) * bs),
    }
}
/// First block of a directory: starts with the "." and ".." entries.
pub fn is_dir(b: &[u8]) -> bool {
    le16(b, 4) == 12 && has(b, 6, b"\x01\x02.\0\0\0") && has(b, 18, b"\x02\x02..\0\0") && le32(b, 0) != 0 && le16(b, 16) >= 12
}

pub fn open(src: &Source, base: u64, sb: &[u8]) -> Option<Volume> {
    if !is_super(sb) {
        return None;
    }
    let (compat, incompat, ro) = (le32(sb, 92), le32(sb, 96), le32(sb, 100));
    let dynamic = le32(sb, 76) > 0;
    let bs = 1024u64 << le32(sb, 24);
    let wide = incompat & 0x80 != 0;
    let blocks = le32(sb, 4) as u64 | if wide { (le32(sb, 336) as u64) << 32 } else { 0 };
    let (first, bpg, ipg) = (le32(sb, 20) as u64, le32(sb, 32) as u64, le32(sb, 40));
    let isz = if dynamic { le16(sb, 88) as usize } else { 128 };
    let size = blocks.checked_mul(bs)?;
    if !isz.is_power_of_two() || !(128..=bs as usize).contains(&isz) || first > 1 || blocks <= first || size > 1 << 60 {
        return None;
    }
    if incompat & 0x8 != 0 {
        return None; // an external journal, not a file system
    }
    let groups = (blocks - first).div_ceil(bpg);
    if groups > 1 << 26 || le32(sb, 0) as u64 > groups * ipg as u64 {
        return None;
    }
    let gsz = if wide { (le16(sb, 254) as usize).clamp(32, 1024) } else { 32 };
    let mut notes = vec![];

    // Group descriptors. Every block of them has backups in groups 1 and powers of 3, 5, 7.
    let sparse = ro & 1 != 0 || compat & 0x200 != 0;
    let backup = |g: u64| -> bool {
        let pow = |mut n: u64, b: u64| {
            while n % b == 0 {
                n /= b;
            }
            n == 1
        };
        g <= 1 || !sparse || pow(g, 3) || pow(g, 5) || pow(g, 7)
    };
    let per = bs / gsz as u64;
    let fit = |b: u64| b > first && b < blocks;
    let (meta, first_meta) = (incompat & 0x10 != 0, le32(sb, 260) as u64);
    let itb = (ipg as u64 * isz as u64).div_ceil(bs);
    let mut desc: Vec<[u64; 5]> = Vec::with_capacity(groups as usize); // bitmap, table, flags, unused, -
    let mut broken = false;
    for k in 0..groups.div_ceil(per) {
        let want = per.min(groups - k * per) as usize;
        let parse = |b: &[u8]| -> Vec<[u64; 5]> {
            b.chunks_exact(gsz)
                .take(want)
                .map(|d| {
                    let hi = |o: usize| if gsz >= 64 { (le32(d, o) as u64) << 32 } else { 0 };
                    [le32(d, 0) as u64 | hi(32), le32(d, 8) as u64 | hi(40), le16(d, 18) as u64, le16(d, 28) as u64 | if gsz >= 64 { (le16(d, 50) as u64) << 16 } else { 0 }, 0]
                })
                .collect()
        };
        let sane = |v: &[[u64; 5]]| v.iter().all(|d| fit(d[0]) && fit(d[1]) && d[1] + itb <= blocks);
        let at: Vec<u64> = if meta && k >= first_meta {
            [0, 1, per - 1].iter().map(|i| k * per + i).filter(|g| *g < groups).map(|g| first + g * bpg + backup(g) as u64).collect()
        } else {
            (0..groups.min(400)).filter(|g| backup(*g)).map(|g| first + g * bpg + 1 + k).collect()
        };
        let mut got = None;
        for (i, b) in at.iter().enumerate() {
            let v = parse(&src.get(base + b * bs, bs as usize));
            if v.len() == want && sane(&v) {
                broken |= i > 0;
                got = Some(v);
                break;
            }
        }
        match got {
            Some(v) => desc.extend(v),
            None if k == 0 => return None,
            None => {
                broken = true;
                desc.extend(vec![[0; 5]; want]);
            }
        }
    }
    if broken {
        notes.push("Part of the volume's index was damaged; backup copies were used.".into());
    }
    let mut tables: Vec<(u64, u32)> = desc.iter().enumerate().filter(|d| d.1[1] != 0).map(|(g, d)| (d[1], g as u32)).collect();
    tables.sort_unstable();
    let seed = (ro & 0x400 != 0).then(|| if incompat & 0x2000 != 0 { le32(sb, 624) } else { crc32c(!0, slice(sb, 104, 16)) });
    let mut c = Ctx {
        base,
        bs,
        blocks,
        first,
        inodes: le32(sb, 0),
        ipg,
        isz,
        tables,
        seed,
        journal: HashMap::new(),
        names: HashMap::new(),
        dirs: HashMap::from([(2, (2, String::new()))]),
        gone: vec![],
        maps: (incompat & 0x40 == 0).then(HashMap::new),
    };

    // All inodes in use, and the deleted ones.
    let counted = ro & 0x410 != 0;
    let (mut live, mut dead): (BTreeMap<u32, Inode>, HashMap<u32, Inode>) = Default::default();
    let mut former = vec![];
    for (g, d) in desc.iter().enumerate().filter(|d| d.1[1] != 0) {
        let unused = match counted {
            true if d[2] & 1 != 0 => ipg,
            true => (d[3] as u32).min(ipg),
            false => 0,
        };
        let used = ipg - unused;
        // Beyond the used part lie inodes of a former format, until Linux zeroes them.
        let upto = if d[2] & 4 == 0 { ipg } else { used };
        let mut i = 0;
        while i < upto {
            let n = (upto - i).min((1 << 20) / isz as u32);
            let buf = src.get(base + d[1] * bs + i as u64 * isz as u64, n as usize * isz);
            for (k, r) in buf.chunks_exact(isz).enumerate().filter(|r| le16(r.1, 0) != 0) {
                let no = g as u32 * ipg + i + k as u32 + 1;
                let ino = Inode::parse(r);
                if i + k as u32 >= used {
                    if ino.live() && ino.kind() == REG && ino.has_map() && ino.size > 0 && c.sum_ok(no, r) {
                        former.push((no, ino, 0, true));
                    }
                } else if ino.live() {
                    live.insert(no, ino);
                } else {
                    dead.insert(no, ino);
                }
            }
            i += n;
        }
    }
    c.gone = former;

    // Live tree: every directory's entries, and removed names in their slack.
    let mut children: Vec<(u32, u32, String)> = vec![];
    let mut dir_blocks: HashMap<u64, u32> = HashMap::new();
    for (&no, d) in live.iter().filter(|x| x.1.kind() == DIR) {
        if d.flags & 0x10000000 != 0 {
            let data = c.inline(d);
            // Inline directories: parent inode number, then plain entries; what does not
            // fit into 60 bytes continues in an attribute.
            c.entries(slice(&data, 4, 56.min(data.len().saturating_sub(4))), no, LIVE, &mut children);
            c.entries(data.get(60..).unwrap_or_default(), no, LIVE, &mut children);
            continue;
        }
        for (b, n) in c.map(src, d, LIVE).0.into_iter().filter(|e| e.0 != HOLE).take(1 << 16) {
            for k in 0..(n / bs).min(1 << 16) {
                let at = b + k * bs;
                dir_blocks.insert((at - base) / bs, no);
                c.entries(&src.get(at, bs as usize), no, LIVE, &mut children);
            }
        }
    }
    for (dir, no, name) in &children {
        if live.get(no).is_some_and(|i| i.kind() == DIR) {
            c.dirs.entry(*no).or_insert((*dir, name.clone()));
        }
    }

    c.load_journal(src, live.get(&8), sb);
    c.mine(src, &live, &dead, &mut dir_blocks);

    let mut alloc = Ranges::default();
    let ratio = if ro & 0x200 != 0 { 1u64 << le32(sb, 28).saturating_sub(le32(sb, 24)).min(20) } else { 1 };
    for (g, d) in desc.iter().enumerate() {
        let at = first + g as u64 * bpg;
        if d[2] & 2 == 0 && d[0] != 0 {
            let bm = src.get(base + d[0] * bs, bs as usize);
            for (i, byte) in bm.iter().enumerate().take((bpg / ratio).div_ceil(8) as usize) {
                if *byte == 0xFF {
                    alloc.push(base + (at + i as u64 * 8 * ratio) * bs, 8 * ratio * bs);
                } else if *byte != 0 {
                    for bit in (0..8).filter(|b| byte >> b & 1 == 1) {
                        alloc.push(base + (at + (i as u64 * 8 + bit) * ratio) * bs, ratio * bs);
                    }
                }
            }
        }
        if d[1] != 0 {
            alloc.push(base + d[1] * bs, itb * bs);
        }
    }
    alloc.seal();

    let mut files = vec![];
    let mut once = HashSet::new();
    for (dir, no, name) in children {
        let Some(i) = live.get(&no).filter(|i| i.kind() == REG) else { continue };
        if once.insert(no) {
            files.push(c.file(src, i, name, c.path(dir, LIVE), State::Existing, LIVE));
        }
    }
    files.extend(c.report(src));
    let label = String::from_utf8_lossy(slice(sb, 120, 16)).trim_end_matches('\0').to_string();
    let kind = if incompat & 0x2C0 != 0 { "ext4" } else if compat & 4 != 0 { "ext3" } else { "ext2" };
    Some(Volume { kind, label, base, size, files, alloc, notes, deep: Deep::Ext(Box::new(c)) })
}

impl Ctx {
    /// Verify an inode's own checksum, when the volume keeps them.
    fn sum_ok(&self, no: u32, r: &[u8]) -> bool {
        let Some(seed) = self.seed else { return true };
        let mut b = r.to_vec();
        let wide = self.isz > 128 && le16(r, 128) >= 4;
        let want = le16(r, 124) as u32 | if wide { (le16(r, 130) as u32) << 16 } else { 0 };
        b[124..126].fill(0);
        if wide {
            b[130..132].fill(0);
        }
        let c = crc32c(crc32c(crc32c(seed, &no.to_le_bytes()), &r[100..104]), &b);
        want == if wide { c } else { c & 0xffff }
    }
    fn off(&self, block: u64) -> u64 {
        self.base + block * self.bs
    }
    /// A block as it was at journal sequence `seq` or the nearest later copy; None if
    /// only the current one exists.
    fn old(&self, src: &Source, block: u64, seq: u64, ok: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let v = self.journal.get(&block)?;
        let cut = v.partition_point(|x| x.0 <= seq);
        v[..cut].iter().rev().chain(&v[cut..]).map(|e| self.copy(src, e)).find(|b| ok(b))
    }
    fn copy(&self, src: &Source, e: &(u64, u64, bool)) -> Vec<u8> {
        let mut b = src.get(e.1, self.bs as usize);
        if e.2 {
            b[..4].copy_from_slice(&0xC03B3998u32.to_be_bytes());
        }
        b
    }
    fn read(&self, src: &Source, block: u64, seq: u64, ok: &dyn Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let now = || Some(src.get(self.off(block), self.bs as usize)).filter(|b| ok(b));
        if seq == LIVE { now() } else { self.old(src, block, seq, ok).or_else(now) }
    }

    /// Byte runs of an inode, and whether the whole map could be read.
    fn map(&self, src: &Source, i: &Inode, seq: u64) -> (Vec<Extent>, bool) {
        let mut v: Vec<(u64, u64, u64)> = vec![]; // logical block, physical block or HOLE, count
        let mut ok = true;
        let need = i.size.div_ceil(self.bs);
        if i.flags & 0x80000 != 0 {
            self.extents(src, slice(&i.raw, 40, 60), 6, seq, &mut v, &mut ok);
        } else {
            for k in 0..12 {
                v.push((k, le32(&i.raw, 40 + k as usize * 4) as u64, 1));
            }
            let per = self.bs / 4;
            let mut at = 12;
            for lvl in 1..=3u32 {
                if at < need {
                    self.indirect(src, le32(&i.raw, 84 + lvl as usize * 4) as u64, lvl, at, need, seq, &mut v, &mut ok);
                }
                at += per.pow(lvl);
            }
            v.iter_mut().filter(|e| e.1 == 0).for_each(|e| e.1 = HOLE);
        }
        v.sort_unstable();
        let (mut out, mut pos): (Vec<Extent>, u64) = (vec![], 0);
        for (l, p, n) in v {
            if l < pos || l >= need {
                continue;
            }
            if l > pos {
                out.push((HOLE, (l - pos) * self.bs));
            }
            let (p, n) = match p {
                HOLE => (HOLE, n.min(need - l)),
                p if p <= self.first || p + n > self.blocks => {
                    ok = false;
                    (HOLE, n.min(need - l))
                }
                p => (self.off(p), n.min(need - l)),
            };
            match out.last_mut() {
                Some(e) if e.0 == HOLE && p == HOLE || e.0 != HOLE && p != HOLE && e.0 + e.1 == p => e.1 += n * self.bs,
                _ => out.push((p, n * self.bs)),
            }
            pos = l + n;
        }
        if ok && pos < need {
            out.push((HOLE, (need - pos) * self.bs)); // a sparse tail
        }
        (out, ok)
    }
    fn extents(&self, src: &Source, b: &[u8], level: u16, seq: u64, v: &mut Vec<(u64, u64, u64)>, ok: &mut bool) {
        let (n, depth) = (le16(b, 2) as usize, le16(b, 6));
        if le16(b, 0) != 0xF30A || depth >= level || 12 + n * 12 > b.len() || v.len() > 4_000_000 {
            *ok = false;
            return;
        }
        for e in b[12..12 + n * 12].chunks_exact(12) {
            let l = le32(e, 0) as u64;
            if depth == 0 {
                let (len, p) = (le16(e, 4) as u64, le32(e, 8) as u64 | (le16(e, 6) as u64) << 32);
                // Lengths above 32768 mark space that was reserved but never written.
                v.push(if len > 32768 { (l, HOLE, len - 32768) } else { (l, p, len) });
            } else {
                let p = le32(e, 4) as u64 | (le16(e, 8) as u64) << 32;
                let good = |b: &[u8]| le16(b, 0) == 0xF30A && le16(b, 6) == depth - 1 && le16(b, 2) > 0 && le32(b, 12) as u64 == l;
                match (p < self.blocks).then(|| self.read(src, p, seq, &good)).flatten() {
                    Some(b) => self.extents(src, &b, depth, seq, v, ok),
                    None => *ok = false,
                }
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn indirect(&self, src: &Source, p: u64, lvl: u32, at: u64, need: u64, seq: u64, v: &mut Vec<(u64, u64, u64)>, ok: &mut bool) {
        if p == 0 {
            return;
        }
        let sane = |b: &[u8]| !is_zero(b) && b.chunks_exact(4).all(|c| (le32(c, 0) as u64) < self.blocks);
        let Some(b) = (p < self.blocks).then(|| self.read(src, p, seq, &sane)).flatten() else {
            *ok = false;
            return;
        };
        let span = (self.bs / 4).pow(lvl - 1);
        for (k, c) in b.chunks_exact(4).enumerate() {
            let (q, l) = (le32(c, 0) as u64, at + k as u64 * span);
            if l >= need || v.len() > 4_000_000 {
                break;
            }
            if lvl == 1 { v.push((l, q, 1)) } else { self.indirect(src, q, lvl - 1, l, need, seq, v, ok) }
        }
    }
    /// Data kept inside the inode: 60 bytes in the block map, the rest as an attribute.
    fn inline(&self, i: &Inode) -> Vec<u8> {
        let mut d = slice(&i.raw, 40, 60).to_vec();
        let at = 128 + le16(&i.raw, 128) as usize;
        if le32(&i.raw, at) == 0xEA020000 {
            let (t, mut o) = (slice(&i.raw, at + 4, self.isz.saturating_sub(at + 4)), 0);
            while u8at(t, o) != 0 {
                let n = u8at(t, o) as usize;
                if u8at(t, o + 1) == 7 && has(t, o + 16, b"data") && n == 4 {
                    d.extend_from_slice(slice(t, le16(t, o + 2) as usize, le32(t, o + 8) as usize));
                }
                o += (16 + n).div_ceil(4) * 4;
            }
        }
        d.truncate(i.size as usize);
        d
    }

    /// One directory block. Live entries go to `out` (for the current state) and to the
    /// name list; names in the slack between entries were removed.
    fn entries(&mut self, b: &[u8], dir: u32, seq: u64, out: &mut Vec<(u32, u32, String)>) {
        let mut o = 0;
        while o + 12 <= b.len() {
            let rec = match le16(b, o + 4) as usize {
                0 | 65535 if b.len() == 65536 => b.len() - o,
                n => n,
            };
            if rec < 12 || rec % 4 != 0 || o + rec > b.len() {
                break;
            }
            let used = match self.entry(b, o, o + rec) {
                Some((no, kind, name, n)) => {
                    if name != "." && name != ".." {
                        if seq == LIVE {
                            out.push((dir, no, name));
                        } else {
                            self.name(no, Name { seq, dir, name, kind });
                        }
                    }
                    n
                }
                None => 8 + if le32(b, o) == 0 { (u8at(b, o + 6) as usize).div_ceil(4) * 4 } else { 0 },
            };
            let mut p = o + used.max(8);
            while p + 12 <= o + rec {
                match self.entry(b, p, o + rec) {
                    Some((no, kind, name, n)) if name != "." && name != ".." => {
                        self.name(no, Name { seq: seq.saturating_sub(1), dir, name, kind });
                        p += n;
                    }
                    _ => p += 4,
                }
            }
            o += rec;
        }
    }
    fn entry(&self, b: &[u8], o: usize, end: usize) -> Option<(u32, u8, String, usize)> {
        let (no, rec, n, kind) = (le32(b, o), le16(b, o + 4) as usize, u8at(b, o + 6) as usize, u8at(b, o + 7));
        if no == 0 || no > self.inodes || n == 0 || rec < 8 + n || rec % 4 != 0 || kind > 7 || o + 8 + n > end {
            return None;
        }
        let name = slice(b, o + 8, n);
        if name.iter().any(|&c| c == 0 || c == b'/') {
            return None;
        }
        Some((no, kind, String::from_utf8_lossy(name).into_owned(), 8 + n.div_ceil(4) * 4))
    }
    fn name(&mut self, no: u32, n: Name) {
        let v = self.names.entry(no).or_default();
        if v.len() < 64 && !v.iter().any(|x| x.dir == n.dir && x.name == n.name && x.seq == n.seq) {
            v.push(n);
        }
    }

    fn load_journal(&mut self, src: &Source, ino: Option<&Inode>, sb: &[u8]) {
        let spare; // the superblock keeps a copy of the journal's block map
        let i = match ino {
            Some(i) if i.has_map() => i,
            _ => {
                let mut r = vec![0; 256];
                r[..2].copy_from_slice(&0x8180u16.to_le_bytes());
                r[40..100].copy_from_slice(&sb[268..328]);
                r[108..112].copy_from_slice(&sb[328..332]);
                r[4..8].copy_from_slice(&sb[332..336]);
                if le16(&r, 40) == 0xF30A {
                    r[32..36].copy_from_slice(&0x80000u32.to_le_bytes());
                }
                spare = Inode::parse(&r);
                &spare
            }
        };
        let (map, _) = self.map(src, i, LIVE);
        let at: Vec<u64> = map.iter().flat_map(|e| (0..e.1 / self.bs).map(|k| if e.0 == HOLE { 0 } else { e.0 + k * self.bs })).collect();
        let Some(&j0) = at.first() else { return };
        let s = src.get(j0, 1024);
        if be32(&s, 0) != 0xC03B3998 || !matches!(be32(&s, 4), 3 | 4) || be32(&s, 12) as u64 != self.bs {
            return;
        }
        let feat = if be32(&s, 4) == 4 { be32(&s, 40) } else { 0 };
        let (first, max) = ((be32(&s, 20) as usize).max(1), (be32(&s, 16) as usize).min(at.len()));
        let (v3, v2, wide) = (feat & 0x10 != 0, feat & 8 != 0, feat & 2 != 0);
        let tag = if v3 { 16 } else { 8 + wide as usize * 4 + v2 as usize * 2 };
        // Where descriptors of different age claim the same journal block, the newest
        // one wrote it last.
        let mut claims: HashMap<usize, (u64, u64, bool)> = HashMap::new();
        let mut heads: HashMap<usize, u64> = HashMap::new();
        for k in first..max {
            let h = src.get(at[k], 12);
            if be32(&h, 0) != 0xC03B3998 {
                continue;
            }
            let seq = be32(&h, 8) as u64;
            heads.insert(k, seq);
            if be32(&h, 4) != 1 {
                continue;
            }
            let b = src.get(at[k], self.bs as usize);
            let (mut o, mut j) = (12, k);
            while o + tag <= b.len() - if v2 || v3 { 4 } else { 0 } {
                let flags = if v3 { be32(&b, o + 4) } else { be16(&b, o + 6) as u32 };
                let hi = if v3 { be32(&b, o + 8) } else if wide { be32(&b, o + 8) } else { 0 };
                let block = be32(&b, o) as u64 | if wide { (hi as u64) << 32 } else { 0 };
                j = if j + 1 >= max { first } else { j + 1 };
                if block < self.blocks {
                    let c = claims.entry(j).or_insert((seq, block, flags & 1 != 0));
                    if c.0 < seq {
                        *c = (seq, block, flags & 1 != 0);
                    }
                }
                o += tag + if flags & 2 == 0 { 16 } else { 0 };
                if flags & 8 != 0 {
                    break;
                }
            }
        }
        for (j, (seq, block, esc)) in claims {
            if heads.get(&j).is_none_or(|h| esc && *h < seq) {
                self.journal.entry(block).or_default().push((seq, at[j], esc));
            }
        }
        self.journal.values_mut().for_each(|v| v.sort_unstable());
    }

    /// Go through the journal's copies of inode tables and directories.
    fn mine(&mut self, src: &Source, live: &BTreeMap<u32, Inode>, dead: &HashMap<u32, Inode>, dir_blocks: &mut HashMap<u64, u32>) {
        let per = (self.bs / self.isz as u64) as u32;
        let itb = (self.ipg as u64 * self.isz as u64).div_ceil(self.bs);
        let mut old: HashMap<(u32, u32), (u64, Inode)> = HashMap::new();
        let mut keys: Vec<u64> = self.journal.keys().copied().collect();
        keys.sort_unstable();
        for &block in &keys {
            let t = self.tables.partition_point(|t| t.0 <= block);
            let Some(&(start, g)) = t.checked_sub(1).map(|t| &self.tables[t]).filter(|t| block < t.0 + itb) else { continue };
            for e in &self.journal[&block] {
                let b = self.copy(src, e);
                for (k, r) in b.chunks_exact(self.isz).enumerate().filter(|r| le16(r.1, 0) != 0) {
                    let no = g * self.ipg + (block - start) as u32 * per + k as u32 + 1;
                    let i = Inode::parse(r);
                    if !i.live() || !matches!(i.kind(), REG | DIR) || live.get(&no).is_some_and(|l| l.gen == i.gen && l.kind() == i.kind()) {
                        continue;
                    }
                    let inline = i.flags & 0x10000000 != 0;
                    if (i.size == 0 || !inline && !i.has_map()) && i.kind() == REG && old.contains_key(&(no, i.gen)) || !self.sum_ok(no, r) {
                        continue;
                    }
                    let v = old.entry((no, i.gen)).or_insert_with(|| (e.0, i.clone()));
                    if e.0 > v.0 || v.1.size == 0 {
                        *v = (e.0, i);
                    }
                }
            }
        }
        // Old journals keep a deleted inode's map on disk in some cases (ext2).
        for (&no, i) in dead {
            if i.size > 0 && i.has_map() && matches!(i.kind(), REG | DIR) {
                old.entry((no, i.gen)).or_insert((LIVE - 1, i.clone()));
            }
        }
        for ((no, _), (seq, d)) in old.iter().filter(|x| x.1 .1.kind() == DIR) {
            if d.flags & 0x10000000 != 0 {
                let data = self.inline(d);
                // The first four bytes are the parent's number, not an entry.
                self.entries(slice(&data, 4, 56.min(data.len().saturating_sub(4))), *no, *seq, &mut vec![]);
                self.entries(data.get(60..).unwrap_or_default(), *no, *seq, &mut vec![]);
                continue;
            }
            for (b, n) in self.map(src, d, *seq).0.into_iter().filter(|e| e.0 != HOLE) {
                for k in 0..(n / self.bs).min(4096) {
                    let b = (b - self.base) / self.bs + k;
                    // The directory's last contents may still be in place.
                    let now = src.get(self.off(b), self.bs as usize);
                    if k > 0 || is_dir(&now) && le32(&now, 0) == *no {
                        self.entries(&now, *no, LIVE - 2, &mut vec![]);
                    }
                    dir_blocks.entry(b).or_insert(*no);
                }
            }
        }
        for &block in &keys {
            for e in self.journal[&block].clone() {
                let b = self.copy(src, &e);
                let owner = if is_dir(&b) { Some(le32(&b, 0)) } else { dir_blocks.get(&block).copied() };
                if let Some(d) = owner.filter(|_| b.len() >= 12 && le16(&b, 4) % 4 == 0) {
                    self.entries(&b, d, e.0, &mut vec![]);
                }
            }
        }
        let mut reused = HashSet::new();
        for ((no, _), (seq, i)) in old {
            reused.insert(no);
            if i.kind() == REG {
                self.gone.push((no, i, seq, false));
            }
        }
        // Names whose inode left no trace: list them, so nobody wonders.
        for (&no, i) in dead {
            if i.kind() == REG && i.dtime != 0 && !reused.contains(&no) && self.names.contains_key(&no) {
                self.gone.push((no, Inode { size: 1, raw: vec![0; self.isz], flags: 0, ..i.clone() }, LIVE - 1, false));
            }
        }
    }

    fn pick(&self, no: u32, seq: u64, dir: bool) -> Option<&Name> {
        self.names.get(&no)?.iter().filter(|n| n.kind == 0 || (n.kind == 2) == dir).min_by_key(|n| n.seq.abs_diff(seq))
    }
    fn path(&self, mut dir: u32, seq: u64) -> String {
        let mut v = vec![];
        while dir != 2 {
            let (up, name) = match self.dirs.get(&dir) {
                Some(d) => (d.0, d.1.clone()),
                None => match self.pick(dir, seq, true) {
                    Some(n) => (n.dir, n.name.clone()),
                    None => {
                        v.push("Orphaned".into());
                        break;
                    }
                },
            };
            if v.len() > 64 || up == dir {
                v.push("Orphaned".into());
                break;
            }
            v.push(name);
            dir = up;
        }
        v.reverse();
        v.join("/")
    }
    fn file(&self, src: &Source, i: &Inode, name: String, path: String, st: State, seq: u64) -> FileRec {
        let inline = i.flags & 0x10000000 != 0;
        let (ex, whole) = if inline || is_zero(slice(&i.raw, 40, 60)) && st != State::Existing { (vec![], true) } else { self.map(src, i, seq) };
        let mut f = FileRec::new(name, path, i.size, i.mtime, st, "ext", ex);
        if inline {
            f.inline = Some(hex(&self.inline(i)));
        } else if !whole {
            // Gaps of unknown origin are not sparse areas: count them as missing.
            while f.extents.last().is_some_and(|e| e.0 == HOLE) {
                f.extents.pop();
            }
        }
        if i.flags & 0x800 != 0 {
            f.blocked = Some("Encrypted by the file system (fscrypt): the contents need the key".into());
        }
        f
    }
    fn report(&self, src: &Source) -> Vec<FileRec> {
        let mut out = vec![];
        for (no, i, seq, former) in &self.gone {
            let st = if *former { State::Lost } else { State::Deleted };
            let (name, path) = match self.pick(*no, *seq, false) {
                Some(n) => (n.name.clone(), self.path(n.dir, n.seq)),
                None => (format!("inode {no}"), "Orphaned".into()),
            };
            let mut f = self.file(src, i, name, path, st, *seq);
            if f.name.starts_with("inode ") {
                unnamed(src, &mut f);
            }
            out.push(f);
        }
        out
    }
    pub fn by_maps(&self) -> bool {
        self.maps.is_some()
    }
    /// Deep pass: could this sector begin an indirect block?
    pub fn maybe_map(&self, s: &[u8]) -> bool {
        let (a, b) = (le32(s, 0) as u64, le32(s, 4) as u64);
        self.maps.is_some() && a > self.first && a < self.blocks && b < self.blocks && a != b
    }
    pub fn map_block(&mut self, abs: u64, b: &[u8]) {
        let v: Vec<u32> = b.chunks_exact(4).map(|c| le32(c, 0)).take_while(|&x| x != 0).collect();
        let runs = v.windows(2).filter(|w| w[1] == w[0].wrapping_add(1)).count();
        let sane = is_zero(&b[v.len() * 4..]) && v.iter().all(|&x| (x as u64) < self.blocks) && (v.len() < 4 || runs * 2 >= v.len());
        let at = (abs - self.base) / self.bs;
        if let Some(m) = self.maps.as_mut().filter(|m| sane && m.len() < 4_000_000) {
            m.insert(at, v);
        }
    }
    /// Newer kernels wipe the inode and the name, and ext2 has no journal. A file's own
    /// block lists survive, though: data blocks 0-11 come right before the first listed.
    pub fn from_maps(&self, src: &Source) -> Vec<FileRec> {
        let Some(maps) = &self.maps else { return vec![] };
        let parent = |v: &Vec<u32>| v.iter().all(|x| maps.contains_key(&(*x as u64)));
        fn leaves(maps: &HashMap<u64, Vec<u32>>, v: &[u32], depth: usize, out: &mut Vec<u32>) {
            for x in v {
                match maps.get(&(*x as u64)) {
                    Some(c) if depth < 3 => leaves(maps, c, depth + 1, out),
                    _ => out.push(*x),
                }
            }
        }
        let inner: HashSet<u64> = maps.values().filter(|v| parent(v)).flatten().map(|x| *x as u64).collect();
        let (mut heads, mut more): (Vec<&Vec<u32>>, Vec<Vec<u32>>) = (vec![], vec![]);
        for (k, v) in maps.iter().filter(|m| !inner.contains(m.0)) {
            if parent(v) {
                let mut l = vec![];
                leaves(maps, v, 0, &mut l);
                more.push(l);
            } else if !maps.contains_key(&(v[0] as u64)) && v[0] > 12 && *k != v[0] as u64 {
                heads.push(v);
            }
        }
        more.sort_unstable();
        let mut out = vec![];
        for h in heads {
            let mut list: Vec<u32> = (h[0] - 12..h[0]).chain(h.iter().copied()).collect();
            // A full first list continues in a tree of lists, normally just behind.
            while list.len() < 1 << 28 {
                let full = list.len() as u64 >= 12 + self.bs / 4;
                let last = *list.last().unwrap_or(&0);
                match more.get(more.partition_point(|m| m[0] <= last)).filter(|m| full && m[0] - last < 64) {
                    Some(m) => list.extend(m),
                    None => break,
                }
            }
            let mut ex: Vec<Extent> = vec![];
            for b in list {
                let o = self.off(b as u64);
                match ex.last_mut() {
                    Some(e) if e.0 + e.1 == o => e.1 += self.bs,
                    _ => ex.push((o, self.bs)),
                }
            }
            if let Some(mut f) = carved(src, ex) {
                f.why = "Rebuilt from the file's own block list; its name was wiped".into();
                out.push(f);
            }
        }
        out
    }
    /// Deep pass: a directory block outside the current directories.
    pub fn dir(&mut self, b: &[u8]) {
        self.entries(b, le32(b, 0), 0, &mut vec![]);
    }
    pub fn finish(&self, src: &Source) -> Vec<FileRec> {
        self.report(src)
    }
}

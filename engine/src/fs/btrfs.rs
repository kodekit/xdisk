//! Btrfs. Nothing is overwritten in place, so older copies of the trees stay around in
//! the metadata area. Every intact leaf found there contributes what it knew.
use super::*;
use crate::model::*;
use crate::pack;
use std::collections::{BTreeMap, HashMap, HashSet};

const EXTENT_TREE: u64 = 2;
const FS_TREE: u64 = 5;
const ROOT_DIR: u64 = 256;
const TREE_LOG: u64 = u64::MAX - 5;
const LIVE: u64 = u64::MAX;

fn is_root(id: u64) -> bool {
    id == FS_TREE || (256..u64::MAX - 255).contains(&id)
}

struct Chunk {
    len: u64,
    kind: u64,
    stripe: u64,
    sub: usize,
    /// (device, offset)
    at: Vec<(u64, u64)>,
}
struct Geo {
    fsid: [u8; 16],
    node: usize,
    crc: bool,
    devs: HashMap<u64, (u64, u64)>,
    chunks: BTreeMap<u64, Chunk>,
}

#[derive(Clone, Default)]
struct Inode {
    size: u64,
    bytes: u64,
    links: u32,
    mode: u32,
    mtime: i64,
}
#[derive(Clone)]
struct Ext {
    len: u64,
    codec: u8,
    /// Stored form on the volume (0 = zeros), its length, its decoded length, part used.
    at: u64,
    clen: u64,
    ulen: u64,
    skip: u64,
    inline: Option<Vec<u8>>,
}
/// Everything known about one inode, each fact with the generation it was seen in.
#[derive(Default)]
struct Facts {
    inode: Option<(u64, Inode)>,
    names: Vec<(u64, u64, String)>,
    ext: BTreeMap<u64, (u64, Ext)>,
}
type Key = (u64, u64);

pub fn is_super(b: &[u8]) -> bool {
    has(b, 64, b"_BHRfS_M") && le32(b, 148).is_power_of_two() && (4096..=65536).contains(&le32(b, 148))
}

/// The newest valid superblock copy of the member that starts at `base`.
fn superblock(src: &Source, base: u64) -> Option<Vec<u8>> {
    [64u64 << 10, 64 << 20, 256 << 30]
        .iter()
        .filter(|o| base + **o < src.len())
        .map(|o| (o, src.get(base + o, 4096)))
        .filter(|(o, b)| is_super(b) && le64(b, 48) == **o && (le16(b, 196) != 0 || !crc32c(!0, &b[32..]) == le32(b, 0)))
        .map(|x| x.1)
        .max_by_key(|b| le64(b, 72))
}

/// The superblock, where everything lies, and how many disks are not there.
fn geometry(src: &Source, base: u64) -> Option<(Vec<u8>, Geo, u64)> {
    let sb = superblock(src, base)?;
    let mut g = Geo { fsid: sb[32..48].try_into().ok()?, node: le32(&sb, 148) as usize, crc: le16(&sb, 196) == 0, devs: HashMap::new(), chunks: BTreeMap::new() };
    let meta: [u8; 16] = if le64(&sb, 188) & 0x400 != 0 { sb[571..587].try_into().ok()? } else { g.fsid };
    // Other members may be on the other disks given.
    let mut at = vec![base];
    for p in &src.pieces {
        at.push(p.at);
        at.extend(crate::storage::partitions(&crate::scan::View { src, at: p.at, len: p.len }).iter().map(|q| p.at + q.start));
    }
    at.sort_unstable();
    at.dedup();
    let mut first = base;
    for b in at {
        if let Some(s) = superblock(src, b).filter(|s| s[32..48] == g.fsid) {
            first = first.min(b);
            g.devs.insert(le64(&s, 201), (b, le64(&s, 209)));
        }
    }
    if first != base {
        return None; // listed with its first member
    }
    g.fsid = meta;
    let mut o = 811;
    let end = 811 + (le32(&sb, 160) as usize).min(2048);
    while o + 17 + 80 <= end {
        let n = g.chunk(le64(&sb, o + 9), &sb[o + 17..end]);
        o += 17 + n.max(80);
    }
    let mut chunk_leaves = vec![];
    g.walk(src, le64(&sb, 88), &mut HashSet::new(), &mut |_, b| chunk_leaves.push(b.to_vec()));
    for b in &chunk_leaves {
        for (_, t, off, d) in items(b) {
            if t == 228 {
                g.chunk(off, d);
            }
        }
    }
    let lacking = le64(&sb, 136).saturating_sub(g.devs.len() as u64);
    Some((sb, g, lacking))
}

/// Whether the data matches the checksums the volume keeps of it.
pub fn intact(src: &Source, base: u64) -> Option<bool> {
    let (sb, g, _) = geometry(src, base)?;
    let sector = le32(&sb, 144) as u64;
    if !g.crc || !(4096..=65536).contains(&sector) {
        return None;
    }
    let (mut root, mut sums) = (None, vec![]);
    let mut ok = g.walk(src, le64(&sb, 80), &mut HashSet::new(), &mut |_, b| {
        for (id, t, _, d) in items(b) {
            if id == 7 && t == 132 && d.len() >= 239 {
                root = Some(le64(d, 176));
            }
        }
    });
    // Every volume has this tree, so not finding it says something.
    let Some(root) = root else { return Some(false) };
    ok &= g.walk(src, root, &mut HashSet::new(), &mut |_, b| {
        for (_, _, at, d) in items(b).filter(|i| i.1 == 128) {
            // A few of each run are enough, and keep this small.
            let n = d.len() / 4;
            sums.extend((0..n).step_by((n / 16).max(1)).map(|i| (at.saturating_add(i as u64 * sector), le32(d, i * 4))));
        }
    });
    let step = (sums.len() / 1000).max(1);
    let (mut seen, mut good) = (0, 0);
    for (at, sum) in sums.into_iter().step_by(step) {
        seen += 1;
        good += (0..4).filter_map(|m| g.place(at, sector, m)).any(|v| {
            let b: Vec<u8> = v.iter().filter(|e| e.0 != HOLE).flat_map(|e| src.get(e.0, e.1 as usize)).collect();
            !crc32c(!0, &b) == sum
        }) as u32;
    }
    if !ok {
        return Some(false);
    }
    (seen >= 20).then_some(good * 100 >= seen * 97)
}

pub fn open(src: &Source, base: u64) -> Option<Volume> {
    let (sb, g, lacking) = geometry(src, base)?;
    let mut notes = vec![];
    if lacking > 0 {
        notes.push(format!("This Btrfs volume spans {} disks and {lacking} of them {} missing. Add all of its disks for a complete result.", le64(&sb, 136), if lacking == 1 { "is" } else { "are" }));
    }
    if g.chunks.values().any(|c| c.kind & 0x180 != 0) && lacking > 0 {
        notes.push("It uses RAID 5 or 6. Parts on a missing disk are not calculated from parity.".into());
    }

    // Current state: the root tree, then every file tree in it.
    let mut c = Ctx { facts: HashMap::new(), subvol: HashMap::new() };
    let mut seen = HashSet::new();
    let mut roots: BTreeMap<u64, u64> = BTreeMap::new();
    let mut leaves = vec![];
    let whole = g.walk(src, le64(&sb, 80), &mut seen, &mut |_, b| leaves.push(b.to_vec()));
    if !whole {
        notes.push("Part of the volume's index is damaged. What was left of it and older copies were used.".into());
    }
    for b in &leaves {
        for (id, t, _, d) in items(b) {
            if t == 132 && d.len() >= 239 && le32(d, 216) > 0 {
                roots.insert(id, le64(d, 176));
            }
        }
        c.subvols(b);
    }
    let mut files = vec![];
    let mut alloc = Ranges::default();
    if let Some(r) = roots.get(&EXTENT_TREE) {
        g.walk(src, *r, &mut seen, &mut |_, b| {
            for (id, t, off, _) in items(b) {
                let n = match t {
                    168 => off,
                    169 => g.node as u64,
                    _ => continue,
                };
                for m in 0..4 {
                    g.place(id, n, m).into_iter().flatten().filter(|e| e.0 != HOLE).for_each(|e| alloc.push(e.0, e.1));
                }
            }
        });
    }
    for d in g.devs.values() {
        alloc.push(d.0, 1 << 20);
    }
    alloc.seal();
    // Snapshots share most of their files; list each version once.
    let mut live: HashSet<Key> = HashSet::new();
    let mut listed: HashSet<(u64, u64, i64, Option<u64>)> = HashSet::new();
    for (&id, &at) in roots.iter().filter(|r| is_root(*r.0)) {
        let mut now = Ctx { facts: HashMap::new(), subvol: c.subvol.clone() };
        // Trees of snapshots share nodes with the original: visit them again.
        g.walk(src, at, &mut HashSet::new(), &mut |b, n| {
            seen.insert(b);
            now.leaf(n, id, LIVE);
        });
        live.extend(now.facts.keys().map(|k| (id, k.1)));
        for (k, f) in &now.facts {
            if let Some(r) = now.file(&g, *k, f, State::Existing).filter(|r| r.size == 0 || listed.insert((k.1, r.size, r.mtime, r.start()))) {
                files.push(r);
            }
        }
        // Folders of the present give older files their paths.
        for (k, f) in now.facts {
            if f.inode.as_ref().is_some_and(|i| i.1.mode >> 12 == 4) || k.1 == ROOT_DIR {
                c.facts.insert(k, f);
            }
        }
    }

    // Every older tree block still intact in the metadata area.
    let (mut block, mut logs) = (vec![], vec![]);
    let list: Vec<(u64, u64)> = g.chunks.iter().filter(|c| c.1.kind & 6 != 0).map(|c| (*c.0, c.1.len)).collect();
    for (start, len) in list {
        for o in (0..len / g.node as u64).map(|i| start + i * g.node as u64) {
            if seen.contains(&o) || !g.peek(src, o, &mut block) {
                continue;
            }
            let (owner, gen) = (le64(&block, 88), le64(&block, 80));
            if block[100] == 0 {
                if owner == 1 {
                    c.subvols(&block);
                } else if is_root(owner) {
                    c.leaf(&block, owner, gen);
                } else if owner == TREE_LOG && logs.len() < 200_000 {
                    logs.push((gen, block.clone()));
                }
            }
        }
    }
    // Writes that were synced one by one. The log does not say which file tree it is for.
    let mut home: HashMap<u64, u64> = HashMap::new();
    c.facts.keys().for_each(|k| _ = home.entry(k.1).and_modify(|r| *r = (*r).min(k.0)).or_insert(k.0));
    for (gen, b) in logs {
        if let Some(ino) = items(&b).map(|i| i.0).find(|i| *i > ROOT_DIR) {
            c.leaf(&b, home.get(&ino).copied().unwrap_or(FS_TREE), gen);
        }
    }
    for (k, f) in &c.facts {
        if !live.contains(k) {
            files.extend(c.file(&g, *k, f, State::Deleted));
        }
    }
    let label = String::from_utf8_lossy(slice(&sb, 299, 256)).trim_end_matches('\0').to_string();
    let size = g.devs.get(&le64(&sb, 201)).map_or(le64(&sb, 112), |d| d.1);
    Some(Volume { kind: "Btrfs", label, base, size, files, alloc, notes, deep: Deep::None })
}

/// Items of a leaf: (object, type, offset, data).
fn items(b: &[u8]) -> impl Iterator<Item = (u64, u8, u64, &[u8])> {
    let n = (le32(b, 96) as usize).min((b.len() - 101) / 25);
    (0..n).map(move |i| {
        let o = 101 + i * 25;
        (le64(b, o), u8at(b, o + 8), le64(b, o + 9), slice(b, 101usize.saturating_add(le32(b, o + 17) as usize), le32(b, o + 21) as usize))
    })
}

impl Geo {
    /// Take in a chunk item; returns its length.
    fn chunk(&mut self, logical: u64, d: &[u8]) -> usize {
        let n = le16(d, 44) as usize;
        let size = 48 + n * 32;
        if n == 0 || size > d.len() || le64(d, 16) == 0 || le64(d, 0) == 0 || logical.checked_add(le64(d, 0)).is_none() {
            return size;
        }
        let at = (0..n).map(|i| (le64(d, 48 + i * 32), le64(d, 56 + i * 32))).collect();
        self.chunks.insert(logical, Chunk { len: le64(d, 0), kind: le64(d, 24), stripe: le64(d, 16), sub: (le16(d, 46) as usize).max(1), at });
        size
    }
    /// Where a logical range lies, reading copy `mirror`; None if there is no such copy.
    /// A stretch on a missing device comes back as a hole.
    fn place(&self, mut log: u64, mut len: u64, mirror: usize) -> Option<Vec<Extent>> {
        let mut v: Vec<Extent> = vec![];
        while len > 0 {
            let (start, c) = self.chunks.range(..=log).next_back().filter(|(s, c)| log - **s < c.len)?;
            let o = log - start;
            let n = c.at.len();
            let (o_in, nr) = (o % c.stripe, o / c.stripe);
            let (dev, row) = match c.kind & 0x7F8 {
                0x8 => ((nr % n as u64) as usize, nr / n as u64),
                0x40 => {
                    let w = (n / c.sub).max(1) as u64;
                    ((nr % w) as usize * c.sub + mirror, nr / w)
                }
                k @ (0x80 | 0x100) => {
                    let w = (n as u64).checked_sub(if k == 0x80 { 1 } else { 2 }).filter(|w| *w > 0)?;
                    (((nr % w + nr / w) % n as u64) as usize, nr / w)
                }
                _ => (mirror, nr),
            };
            let copies = match c.kind & 0x7F8 {
                0x8 | 0x80 | 0x100 => 1,
                0x40 => c.sub,
                _ => n,
            };
            if mirror >= copies {
                return None;
            }
            let run = (c.stripe - o_in).min(len).min(c.len - o);
            let (d, off) = *c.at.get(dev)?;
            let p = match self.devs.get(&d) {
                Some((b, _)) => b.checked_add(off)?.checked_add(row.checked_mul(c.stripe)?)? + o_in,
                None => HOLE,
            };
            match v.last_mut() {
                Some(e) if e.0 == HOLE && p == HOLE || e.0 != HOLE && e.0 + e.1 == p => e.1 += run,
                _ => v.push((p, run)),
            }
            log += run;
            len -= run;
        }
        Some(v)
    }
    fn read(&self, src: &Source, at: u64, mirror: usize, buf: &mut Vec<u8>) -> bool {
        let Some(v) = self.place(at, self.node as u64, mirror) else { return false };
        buf.resize(self.node, 0);
        let mut o = 0;
        for (p, n) in v {
            if p == HOLE {
                return false;
            }
            src.read(p, &mut buf[o..o + n as usize]);
            o += n as usize;
        }
        le64(buf, 48) == at && buf[32..48] == self.fsid && (!self.crc || !crc32c(!0, &buf[32..]) == le32(buf, 0))
    }
    fn peek(&self, src: &Source, at: u64, buf: &mut Vec<u8>) -> bool {
        (0..4).any(|m| self.read(src, at, m, buf))
    }
    /// Visit the leaves below `at`; false if something could not be read.
    fn walk(&self, src: &Source, at: u64, seen: &mut HashSet<u64>, f: &mut dyn FnMut(u64, &[u8])) -> bool {
        let (mut todo, mut ok, mut b) = (vec![(at, 8u8)], true, vec![]);
        while let Some((at, level)) = todo.pop() {
            if !seen.insert(at) {
                continue;
            }
            if !self.peek(src, at, &mut b) || b[100] > level {
                ok = false;
                continue;
            }
            if b[100] == 0 {
                f(at, &b);
                continue;
            }
            let n = (le32(&b, 96) as usize).min((b.len() - 101) / 33);
            todo.extend((0..n).rev().map(|i| (le64(&b, 101 + i * 33 + 17), b[100] - 1)));
        }
        ok
    }
}

struct Ctx {
    facts: HashMap<Key, Facts>,
    /// Subvolume -> (parent, folder in the parent, name).
    subvol: HashMap<u64, (u64, u64, String)>,
}
impl Ctx {
    fn subvols(&mut self, b: &[u8]) {
        for (id, t, off, d) in items(b) {
            if t == 156 && d.len() > 18 {
                let name = String::from_utf8_lossy(slice(d, 18, le16(d, 16) as usize)).into_owned();
                self.subvol.entry(off).or_insert((id, le64(d, 0), name));
            }
        }
    }
    fn leaf(&mut self, b: &[u8], root: u64, gen: u64) {
        for (ino, t, off, d) in items(b) {
            match t {
                1 if d.len() >= 160 => {
                    let i = Inode { size: le64(d, 16), bytes: le64(d, 24), links: le32(d, 40), mode: le32(d, 52), mtime: le64(d, 136) as i64 };
                    let f = self.facts.entry((root, ino)).or_default();
                    // A file about to go has no links or has been cut short already.
                    let rank = |g: u64, i: &Inode| (i.links > 0, i.size > 0, g, i.size);
                    if f.inode.as_ref().is_none_or(|x| rank(x.0, &x.1) < rank(gen, &i)) {
                        f.inode = Some((gen, i));
                    }
                }
                12 | 13 => {
                    let f = self.facts.entry((root, ino)).or_default();
                    let mut o = 0;
                    while o + 10 < d.len() && f.names.len() < 64 {
                        let (parent, n, at) = if t == 12 { (off, le16(d, o + 8) as usize, o + 10) } else { (le64(d, o), le16(d, o + 16) as usize, o + 18) };
                        let name = String::from_utf8_lossy(slice(d, at, n)).into_owned();
                        if n == 0 || name.contains(['/', '\0']) {
                            break;
                        }
                        if !f.names.iter().any(|x| x.1 == parent && x.2 == name) {
                            f.names.push((gen, parent, name));
                        }
                        o = at + n;
                    }
                }
                108 if d.len() > 21 => {
                    let (kind, codec) = (d[20], d[16]);
                    if d[17] != 0 || kind > 2 || codec > 3 {
                        continue;
                    }
                    let e = if kind == 0 {
                        let n = le64(d, 8);
                        let v = pack::decode(codec, &d[21..], n.min(1 << 20) as usize);
                        Ext { len: n, codec: 0, at: 0, clen: 0, ulen: 0, skip: 0, inline: Some(v) }
                    } else {
                        // Reserved but unwritten space reads as zeros.
                        let at = if kind == 2 { 0 } else { le64(d, 21) };
                        Ext { len: le64(d, 45), codec, at, clen: le64(d, 29), ulen: le64(d, 8), skip: le64(d, 37), inline: None }
                    };
                    let f = self.facts.entry((root, ino)).or_default();
                    if f.ext.get(&off).is_none_or(|x| x.0 < gen) && f.ext.len() < 4_000_000 {
                        f.ext.insert(off, (gen, e));
                    }
                }
                _ => {}
            }
        }
    }
    fn path(&self, mut root: u64, mut dir: u64) -> String {
        let mut v = vec![];
        while v.len() < 64 {
            if dir == ROOT_DIR {
                match self.subvol.get(&root) {
                    Some((up, d, name)) if *up != root => {
                        v.push(name.clone());
                        (root, dir) = (*up, *d);
                    }
                    _ => {
                        if root != FS_TREE {
                            v.push(format!("subvolume {root}"));
                        }
                        break;
                    }
                }
                continue;
            }
            match self.facts.get(&(root, dir)).and_then(|f| f.names.iter().max_by_key(|n| n.0)) {
                Some(n) if n.1 != dir => {
                    v.push(n.2.clone());
                    dir = n.1;
                }
                _ => {
                    v.push("Orphaned".into());
                    break;
                }
            }
        }
        v.reverse();
        v.join("/")
    }
    fn file(&self, g: &Geo, (root, ino): Key, f: &Facts, st: State) -> Option<FileRec> {
        if ino < ROOT_DIR || ino > u64::MAX - 256 {
            return None;
        }
        let inode = f.inode.as_ref().map(|i| i.1.clone());
        let end = f.ext.iter().next_back().map_or(0, |e| e.0 + e.1 .1.len);
        // Without its inode, a named file still has the length of its extents.
        let i = match inode {
            Some(mut i) if i.mode >> 12 == 8 => {
                // Extents newer than the inode that reach further: the inode is out of date.
                let gen = f.inode.as_ref().map_or(0, |x| x.0);
                if st != State::Existing && f.ext.iter().next_back().is_some_and(|e| e.1 .0 > gen && e.1 .1.inline.is_none() && e.1 .1.at > 0) && end >= i.size + 4096 {
                    (i.size, i.bytes) = (end, 0);
                }
                i
            }
            Some(_) => return None,
            None if f.names.is_empty() || f.ext.is_empty() => return None,
            None => Inode { size: end, ..Default::default() },
        };
        let (name, path) = match f.names.iter().max_by_key(|n| n.0) {
            Some(n) => (n.2.clone(), self.path(root, n.1)),
            None => (format!("inode {ino}"), "Orphaned".into()),
        };
        let mut r = FileRec::new(name, path, i.size, i.mtime, st, "Btrfs", vec![]);
        if let (Some((_, (_, e))), 1) = (f.ext.iter().next(), f.ext.len()) {
            if let Some(d) = &e.inline {
                r.inline = Some(hex(&d[..d.len().min(i.size as usize)]));
                return Some(r);
            }
        }
        let (mut pos, mut raw, mut have) = (0u64, 0u64, 0u64);
        let add = |r: &mut FileRec, p: u64, n: u64| match r.extents.last_mut() {
            Some(e) if p != HOLE && e.0 != HOLE && e.0 + e.1 == p => e.1 += n,
            _ => r.extents.push((p, n)),
        };
        for (&off, (_, e)) in &f.ext {
            if off < pos || off >= i.size || e.len == 0 {
                continue;
            }
            if off > pos {
                r.pack.push((NOTHING, 0, 0, 0, 0, off - pos));
            }
            let len = e.len.min(i.size - off);
            if e.at == 0 {
                r.pack.push((NOTHING, 0, 0, 0, 0, len));
            } else {
                // Of a compressed extent everything stored is needed, otherwise the part used.
                let (at, n) = if e.codec == 0 { (e.at.saturating_add(e.skip), len) } else { (e.at, e.clen) };
                let good = |v: &Vec<Extent>| v.iter().all(|x| x.0 != HOLE);
                let v = (0..4).filter_map(|m| g.place(at, n, m)).find(good);
                match v.filter(|_| n <= 1 << 40 && e.clen < 1 << 32 && e.ulen < 1 << 32) {
                    Some(v) => {
                        v.into_iter().for_each(|x| add(&mut r, x.0, x.1));
                        r.pack.push((e.codec, raw, e.clen as u32, e.ulen as u32, if e.codec == 0 { 0 } else { e.skip as u32 }, len));
                        raw += n;
                    }
                    None => {
                        r.pack.push((NOTHING, 0, 0, 0, 0, len));
                        r.gap += len;
                    }
                }
                have += e.len;
            }
            pos = off + len;
        }
        if pos < i.size {
            r.pack.push((NOTHING, 0, 0, 0, 0, i.size - pos));
        }
        // The inode counts its bytes, which tells holes from extents nobody remembers.
        r.gap += i.bytes.saturating_sub(have).min(i.size.saturating_sub(r.gap));
        if !r.pack.iter().any(|p| !matches!(p.0, 0 | NOTHING)) {
            // Nothing compressed: the plain form is simpler and understood everywhere.
            let (mut ex, mut k, mut used): (Vec<Extent>, usize, u64) = (vec![], 0, 0);
            for p in std::mem::take(&mut r.pack) {
                let mut left = p.5;
                if p.0 == NOTHING {
                    ex.push((HOLE, left));
                }
                while p.0 == 0 && left > 0 {
                    let Some(e) = r.extents.get(k) else { break };
                    let n = (e.1 - used).min(left);
                    ex.push((e.0 + used, n));
                    (left, used) = (left - n, used + n);
                    if used == e.1 {
                        (k, used) = (k + 1, 0);
                    }
                }
            }
            r.extents = ex;
        }
        Some(r)
    }
}

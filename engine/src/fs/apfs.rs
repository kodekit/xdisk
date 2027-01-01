//! APFS (unencrypted volumes). APFS is copy-on-write: superseded filesystem-tree
//! nodes stay on disk until reused, each with a checksum and transaction id. The
//! live tree is walked first; the deep pass collects stale nodes and rebuilds the
//! files that the live tree no longer contains.
use super::*;
use crate::model::*;
use std::collections::{HashMap, HashSet};

pub fn checksum_ok(b: &[u8]) -> bool {
    if b.len() < 64 || is_zero(&b[..8]) {
        return false;
    }
    let (mut a, mut c) = (0u64, 0u64);
    const M: u64 = 0xFFFF_FFFF;
    for part in b[8..].chunks(4096) {
        for w in part.chunks_exact(4) {
            a += u32::from_le_bytes(w.try_into().unwrap()) as u64;
            c += a;
        }
        a %= M;
        c %= M;
    }
    let lo = M - (a + c) % M;
    let hi = M - (a + lo) % M;
    le64(b, 0) == hi << 32 | lo
}

/// Cheap pre-check for a filesystem-tree leaf node.
pub fn is_fs_leaf(b: &[u8]) -> bool {
    matches!(le16(b, 24), 2 | 3) && le32(b, 28) == 0x0E && le16(b, 34) == 0 && le16(b, 32) & 2 != 0
}
/// Object-map nodes are physical objects whose id is their own block number.
pub fn is_omap_node(b: &[u8]) -> bool {
    matches!(le32(b, 24), 0x4000_0002 | 0x4000_0003) && le32(b, 28) == 0x0B
}

/// (key, value) slices of a B-tree node.
fn entries(b: &[u8]) -> Vec<(&[u8], &[u8])> {
    let flags = le16(b, 32);
    let n = le32(b, 36) as usize;
    let (to, tl) = (56 + le16(b, 40) as usize, le16(b, 42) as usize);
    let keys = to + tl;
    let vend = b.len() - if flags & 1 != 0 { 40 } else { 0 };
    let fixed = flags & 4 != 0;
    let leaf = flags & 2 != 0;
    let step = if fixed { 4 } else { 8 };
    if n * step > tl {
        return vec![];
    }
    (0..n)
        .filter_map(|i| {
            let t = to + i * step;
            let (ko, kl, vo, vl) = if fixed {
                (le16(b, t), 16, le16(b, t + 2), if leaf { 16 } else { 8 })
            } else {
                (le16(b, t), le16(b, t + 2), le16(b, t + 4), le16(b, t + 6))
            };
            let k = slice(b, keys + ko as usize, kl as usize);
            let v = if vo == 0xFFFF { &[][..] } else { slice(b, vend.checked_sub(vo as usize)?, vl as usize) };
            (!k.is_empty()).then_some((k, v))
        })
        .collect()
}

#[derive(Clone)]
struct Ino {
    xid: u64,
    parent: u64,
    data: u64,
    modified: i64,
    links: i32,
    flags: u32,
    mode: u16,
    size: u64,
    name: String,
}
#[derive(Clone, Copy)]
struct Ext {
    xid: u64,
    pos: u64,
    len: u64,
    phys: u64,
}
#[derive(Default)]
struct Tables {
    inodes: HashMap<u64, Vec<Ino>>,
    names: HashMap<u64, (u64, u64, String)>,
    exts: HashMap<u64, Vec<Ext>>,
}

impl Tables {
    /// Returns the newest inode change time in the node, used to date it.
    fn leaf(&mut self, b: &[u8]) {
        let xid = le64(b, 16);
        for (k, v) in entries(b) {
            let id = le64(k, 0) & 0x0FFF_FFFF_FFFF_FFFF;
            match u8at(k, 7) >> 4 {
                3 if v.len() >= 92 => {
                    let (mut size, mut name) = (0, String::new());
                    let x = &v[92..];
                    let cnt = le16(x, 0) as usize;
                    let mut d = 4 + cnt * 4;
                    for i in 0..cnt.min(64) {
                        let (t, n) = (u8at(x, 4 + i * 4), le16(x, 6 + i * 4) as usize);
                        let f = slice(x, d, n);
                        match t {
                            4 => name = text(f),
                            8 => size = le64(f, 0),
                            _ => {}
                        }
                        d += n.div_ceil(8) * 8;
                    }
                    let ino = Ino {
                        xid,
                        parent: le64(v, 0),
                        data: le64(v, 8),
                        modified: (le64(v, 24) / 1_000_000_000) as i64,
                        links: le32(v, 56) as i32,
                        flags: le32(v, 68),
                        mode: le16(v, 80),
                        size,
                        name,
                    };
                    let l = self.inodes.entry(id).or_default();
                    if !l.iter().any(|i| i.xid == xid) {
                        l.push(ino);
                    }
                }
                8 if v.len() >= 16 => {
                    let e = Ext { xid, pos: le64(k, 8), len: le64(v, 0) & 0x00FF_FFFF_FFFF_FFFF, phys: le64(v, 8) };
                    if e.len > 0 {
                        self.exts.entry(id).or_default().push(e);
                    }
                }
                9 if v.len() >= 18 => {
                    // Hashed keys pack the length into 10 bits; others use a plain u16.
                    let l = le32(k, 8) as usize;
                    let name = if l & 0x3FF == k.len().wrapping_sub(12) { slice(k, 12, l & 0x3FF) } else { slice(k, 10, le16(k, 8) as usize) };
                    let (fid, name) = (le64(v, 0), text(name));
                    if !name.is_empty() && self.names.get(&fid).is_none_or(|n| n.0 <= xid) {
                        self.names.insert(fid, (xid, id, name));
                    }
                }
                _ => {}
            }
        }
    }
}
fn text(b: &[u8]) -> String {
    let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..n]).into_owned()
}
/// Newest inode change time (ns) in a leaf, or None when it holds no inodes.
fn node_time(b: &[u8]) -> Option<u64> {
    entries(b).iter().filter(|(k, v)| u8at(k, 7) >> 4 == 3 && v.len() >= 92).map(|(_, v)| le64(v, 32)).max()
}

struct Vol {
    title: String,
    born: u64,
    live: HashSet<u64>,
    dirs: HashMap<u64, (u64, String)>,
    /// Stale metadata: [this format, previous format, undated extents].
    stale: [Tables; 2],
    undated: Tables,
}

pub struct Ctx {
    pub base: u64,
    pub size: u64,
    pub bs: u64,
    /// Files, as counted by the volumes themselves.
    pub count: u64,
    vols: Vec<Vol>,
    owner: HashMap<u64, usize>,
    seen: HashSet<u64>,
}

impl Ctx {
    /// Context for a container whose superblock is gone.
    pub fn lost(base: u64, size: u64) -> Ctx {
        let v = Vol { title: "Lost APFS volume".into(), born: u64::MAX, live: HashSet::new(), dirs: HashMap::new(), stale: Default::default(), undated: Tables::default() };
        Ctx { base, size, bs: 4096, count: 0, vols: vec![v], owner: HashMap::new(), seen: HashSet::new() }
    }

    /// Deep pass: checksum-verified leaf node not in any live tree.
    pub fn node(&mut self, abs: u64, b: &[u8]) {
        if self.vols.is_empty() || !self.seen.insert(abs) {
            return;
        }
        let oid = le64(b, 8);
        // Node ids are unique container-wide, so a live node's id tells its volume.
        let i = match self.owner.get(&oid) {
            Some(&i) => i,
            None if self.vols.len() == 1 => 0,
            None => self.guess(b),
        };
        let v = &mut self.vols[i];
        match node_time(b) {
            Some(t) => v.stale[(t < v.born) as usize].leaf(b),
            None => v.undated.leaf(b),
        }
    }
    /// With several volumes, match a stale node by folders it shares with one.
    fn guess(&self, b: &[u8]) -> usize {
        let ids: Vec<(u64, String)> = entries(b)
            .iter()
            .filter(|(k, v)| u8at(k, 7) >> 4 == 3 && v.len() >= 92)
            .map(|(k, v)| (le64(k, 0) & 0x0FFF_FFFF_FFFF_FFFF, le64(v, 0)))
            .map(|(id, p)| (p, id.to_string()))
            .collect();
        (0..self.vols.len()).max_by_key(|&i| ids.iter().filter(|(p, _)| *p > 2 && self.vols[i].dirs.contains_key(p)).count()).unwrap_or(0)
    }

    pub fn finish(&self) -> Vec<FileRec> {
        let mut out = Vec::new();
        let geo = (self.base, self.bs, self.size);
        for v in &self.vols {
            let lost = v.born == u64::MAX;
            for old in 0..2 {
                let t = &v.stale[old];
                let und = &v.undated;
                let dirs: HashMap<u64, (u64, String)> = t
                    .inodes
                    .iter()
                    .filter_map(|(id, l)| {
                        let i = l.iter().filter(|i| i.mode & 0xF000 == 0x4000).max_by_key(|i| i.xid)?;
                        Some((*id, (i.parent, name_of(*id, i, &[t, und]))))
                    })
                    .collect();
                let live = HashMap::new();
                let base_dirs = if old == 0 { &v.dirs } else { &live };
                for (id, l) in &t.inodes {
                    if old == 0 && v.live.contains(id) {
                        continue;
                    }
                    // Deletion first parks a file in a private folder (id 3); use the version before that.
                    let Some(i) = l.iter().filter(|i| i.mode & 0xF000 == 0x8000).max_by_key(|i| (i.links > 0 && i.parent != 3, i.size > 0, i.xid)) else { continue };
                    let st = if old == 1 || lost { State::Lost } else { State::Deleted };
                    let mut all: Vec<Ext> = t.exts.get(&i.data).into_iter().chain(und.exts.get(&i.data)).flatten().copied().collect();
                    let ex = layout(&mut all, i, geo);
                    out.push(file(i, name_of(*id, i, &[t, und]), path(i.parent, &[base_dirs, &dirs]), st, &v.title, ex));
                }
            }
        }
        out
    }
}

fn name_of(id: u64, i: &Ino, t: &[&Tables]) -> String {
    if !i.name.is_empty() {
        return i.name.clone();
    }
    t.iter().find_map(|t| t.names.get(&id)).map(|n| n.2.clone()).unwrap_or_else(|| format!("file-{id}"))
}

fn path(mut p: u64, maps: &[&HashMap<u64, (u64, String)>]) -> String {
    let mut v = Vec::new();
    while p > 2 && v.len() < 64 {
        match maps.iter().find_map(|m| m.get(&p)) {
            Some((q, n)) => {
                v.push(n.as_str());
                p = *q;
            }
            None => {
                v.push("Orphaned");
                break;
            }
        }
    }
    v.reverse();
    v.join("/")
}

/// Assemble the extents that were valid when inode version `i` was written.
fn layout(all: &mut [Ext], i: &Ino, g: (u64, u64, u64)) -> Vec<Extent> {
    let (base, bs, size) = g;
    // Preferred per position: newest at or before the inode, else the oldest after it.
    all.sort_by_key(|e| (e.pos, e.xid > i.xid, e.xid.abs_diff(i.xid)));
    let (mut v, mut pos) = (Vec::new(), 0u64);
    while pos < i.size {
        let k = all.partition_point(|e| e.pos < pos);
        let Some(e) = all.get(k).filter(|e| e.pos == pos) else { break };
        if e.phys == 0 {
            v.push((HOLE, e.len));
        } else {
            match e.phys.checked_mul(bs).filter(|o| o.saturating_add(e.len) <= size) {
                Some(o) => super::fat::push(&mut v, base + o, e.len),
                None => break,
            }
        }
        pos = pos.saturating_add(e.len);
    }
    v
}

fn file(i: &Ino, name: String, path: String, st: State, title: &str, ex: Vec<Extent>) -> FileRec {
    let mut f = FileRec::new(name, path, i.size, i.modified, st, title, ex);
    if i.flags & 0x20 != 0 {
        f.blocked = Some("Transparently compressed file (usually app or system data): not supported".into());
    }
    f
}

/// Container start, given a superblock copy found at `abs` in the checkpoint ring.
pub fn base_of(src: &Source, abs: u64, sb: &[u8]) -> Option<u64> {
    let bs = le32(sb, 36) as u64;
    let omap = le64(sb, 160);
    (0..(le32(sb, 104) & 0x7fff_ffff).min(4096) as u64).chain([u64::MAX]).find_map(|i| {
        let back = if i == u64::MAX { 0 } else { le64(sb, 112).checked_add(i)?.checked_mul(bs)? };
        let base = abs.checked_sub(back)?;
        let at = base.checked_add(omap.checked_mul(bs)?)?;
        let h = src.get(at, 32);
        (le64(&h, 8) == omap && le16(&h, 24) == 0x0B).then_some(base)
    })
}

struct Pool<'a> {
    src: &'a Source,
    base: u64,
    bs: usize,
    size: u64,
}
impl Pool<'_> {
    fn block(&self, n: u64) -> Option<Vec<u8>> {
        let o = n.checked_mul(self.bs as u64).filter(|o| *o < self.size)?;
        let b = self.src.get(self.base + o, self.bs);
        checksum_ok(&b).then_some(b)
    }
    /// oid -> newest physical address.
    fn omap(&self, paddr: u64) -> HashMap<u64, (u64, u64)> {
        let mut m: HashMap<u64, (u64, u64)> = HashMap::new();
        let Some(o) = self.block(paddr) else { return m };
        let (mut st, mut seen) = (vec![le64(&o, 48)], HashSet::new());
        while let Some(p) = st.pop() {
            if !seen.insert(p) {
                continue;
            }
            let Some(b) = self.block(p) else { continue };
            for (k, v) in entries(&b) {
                if le16(&b, 32) & 2 == 0 {
                    st.push(le64(v, 0));
                } else if m.get(&le64(k, 0)).is_none_or(|x| x.0 <= le64(k, 8)) {
                    m.insert(le64(k, 0), (le64(k, 8), le64(v, 8)));
                }
            }
        }
        m
    }
}

/// Older checkpoints still in the ring often reach trees from before a deletion.
fn history(pool: &Pool, ctx: &mut Ctx, mut ring: Vec<Vec<u8>>) {
    ring.sort_by_key(|b| std::cmp::Reverse(le64(b, 16)));
    let (mut apsb, mut nodes) = (HashSet::new(), HashSet::new());
    for nx in ring {
        let top = pool.omap(le64(&nx, 160));
        for k in 0..(le32(&nx, 180) as usize).min(100) {
            let Some(&(_, p)) = top.get(&le64(&nx, 184 + k * 8)) else { continue };
            if !apsb.insert(p) {
                continue;
            }
            let Some(ap) = pool.block(p).filter(|b| has(b, 32, b"APSB") && le64(b, 264) & 1 == 1) else { continue };
            let omap = pool.omap(le64(&ap, 128));
            let physical = le32(&ap, 116) & 0x4000_0000 != 0;
            let mut st = vec![le64(&ap, 136)];
            while let Some(o) = st.pop() {
                let Some(p) = (if physical { Some(o) } else { omap.get(&o).map(|x| x.1) }) else { continue };
                if !nodes.insert(p) {
                    continue;
                }
                let Some(b) = pool.block(p).filter(|b| le32(b, 28) == 0x0E) else { continue };
                if le16(&b, 32) & 2 != 0 {
                    ctx.node(pool.base + p * pool.bs as u64, &b);
                } else {
                    st.extend(entries(&b).iter().map(|(_, v)| le64(v, 0)));
                }
            }
        }
    }
}

/// `sb` is any valid copy of the container superblock.
pub fn open(src: &Source, base: u64, sb: &[u8]) -> Option<Volume> {
    let bs = le32(sb, 36) as usize;
    if !bs.is_power_of_two() || !(4096..=65536).contains(&bs) {
        return None;
    }
    let size = le64(sb, 40).checked_mul(bs as u64)?;
    let pool = Pool { src, base, bs, size };
    // Newest valid superblock in the checkpoint ring.
    let (d0, dn) = (le64(sb, 112), (le32(sb, 104) & 0x7fff_ffff).min(1 << 16) as u64);
    let mut best = pool.block(0);
    let mut ring = Vec::new();
    if d0 >> 63 == 0 {
        for i in 0..dn {
            if let Some(b) = pool.block(d0 + i) {
                if has(&b, 32, b"NXSB") {
                    if best.as_ref().is_none_or(|x| le64(x, 16) < le64(&b, 16)) {
                        best = Some(b.clone());
                    }
                    ring.push(b);
                }
            }
        }
    }
    let nx = best?;
    let top = pool.omap(le64(&nx, 160));
    let mut out = Volume { kind: "APFS", base, size, ..Default::default() };
    let mut ctx = Ctx { base, size, bs: bs as u64, count: 0, vols: vec![], owner: HashMap::new(), seen: HashSet::new() };
    out.alloc.push(base, bs as u64);
    let (mut labels, mut files) = (Vec::new(), Vec::new());
    for k in 0..(le32(&nx, 180) as usize).min(100) {
        let oid = le64(&nx, 184 + k * 8);
        if oid == 0 {
            continue;
        }
        let Some(ap) = top.get(&oid).and_then(|p| pool.block(p.1)) else { continue };
        if !has(&ap, 32, b"APSB") {
            continue;
        }
        let name = text(slice(&ap, 704, 256));
        labels.push(name.clone());
        if le64(&ap, 264) & 1 == 0 {
            out.notes.push(format!(
                "APFS volume \u{201C}{name}\u{201D} is encrypted (FileVault or Apple T2 hardware). Its deleted files cannot be read from raw blocks; use Snapshots or a backup instead."
            ));
            continue;
        }
        ctx.count = ctx.count.saturating_add(le64(&ap, 184));
        let omap = pool.omap(le64(&ap, 128));
        let idx = ctx.vols.len();
        let root = le64(&ap, 136);
        let physical = le32(&ap, 116) & 0x4000_0000 != 0;
        let (mut t, mut st, mut seen) = (Tables::default(), vec![root], HashSet::new());
        ctx.owner.extend(omap.keys().map(|&o| (o, idx)));
        while let Some(o) = st.pop() {
            if !seen.insert(o) {
                continue;
            }
            let Some(p) = (if physical { Some(o) } else { omap.get(&o).map(|x| x.1) }) else { continue };
            let Some(b) = pool.block(p) else { continue };
            let abs = base + p * bs as u64;
            ctx.seen.insert(abs);
            out.alloc.push(abs, bs as u64);
            if le16(&b, 32) & 2 != 0 {
                t.leaf(&b);
            } else {
                st.extend(entries(&b).iter().map(|(_, v)| le64(v, 0)));
            }
        }
        let title = format!("{name} (APFS)");
        let mut dirs = HashMap::new();
        for (id, l) in &t.inodes {
            if l[0].mode & 0xF000 == 0x4000 {
                dirs.insert(*id, (l[0].parent, name_of(*id, &l[0], &[&t])));
            }
        }
        let geo = (base, bs as u64, size);
        for (id, l) in &t.inodes {
            let i = &l[0];
            if i.mode & 0xF000 == 0x8000 && i.parent != 3 {
                let ex = layout(&mut t.exts.get(&i.data).cloned().unwrap_or_default(), i, geo);
                files.push(file(i, name_of(*id, i, &[&t]), path(i.parent, &[&dirs]), State::Existing, &title, ex));
            }
        }
        for e in t.exts.values().flatten().filter(|e| e.phys != 0) {
            out.alloc.push(base + e.phys.saturating_mul(bs as u64), e.len);
        }
        ctx.vols.push(Vol { title, born: le64(&ap, 304), live: t.inodes.keys().copied().collect(), dirs, stale: Default::default(), undated: Tables::default() });
    }
    out.alloc.seal();
    if !ctx.vols.is_empty() {
        history(&pool, &mut ctx, ring);
        files.extend(ctx.finish());
    }
    out.label = labels.join(", ");
    out.files = files;
    out.deep = Deep::Apfs(Box::new(ctx));
    Some(out)
}

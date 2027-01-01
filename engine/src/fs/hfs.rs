//! HFS+ / HFSX. Deleted catalog records are recovered from node slack, unused
//! nodes, the journal, and (deep pass) stray leaf nodes anywhere on the volume.
use super::*;
use crate::model::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone)]
struct Cat {
    id: u32,
    parent: u32,
    name: String,
    folder: bool,
    created: u32,
    modified: u32,
    changed: u32,
    size: u64,
    blocks: u32,
    ex: [(u32, u32); 8],
    packed: bool,
}

type Over = HashMap<u32, Vec<(u32, [(u32, u32); 8])>>;

pub struct Ctx {
    pub base: u64,
    pub node: usize,
    bs: u64,
    total: u32,
    born: u32,
    live: HashSet<u32>,
    folders: HashMap<u32, (u32, String)>,
    stale: Vec<Cat>,
    over: Over,
    dedupe: HashSet<(u32, u32, u64, u32, String)>,
}

fn exts(b: &[u8], o: usize) -> [(u32, u32); 8] {
    std::array::from_fn(|i| (be32(b, o + i * 8), be32(b, o + i * 8 + 4)))
}

/// Strictly validated catalog record (key + data) at `o`.
fn record(n: &[u8], o: usize) -> Option<(Cat, usize)> {
    let kl = be16(n, o) as usize;
    let nl = be16(n, o + 6) as usize;
    if nl == 0 || nl > 255 || kl != 6 + nl * 2 {
        return None;
    }
    let d = o + 2 + kl;
    let t = be16(n, d);
    let len = match t {
        1 => 88,
        2 => 248,
        _ => return None,
    };
    if d + len > n.len() {
        return None;
    }
    let (id, parent) = (be32(n, d + 8), be32(n, o + 2));
    let created = be32(n, d + 12);
    if parent == 0 || id < 2 || id == parent || created == 0 || t == 2 && (be32(n, d + 4) != 0 || id < 16 || be32(n, d + 84) != 0) {
        return None;
    }
    let name = utf16(&n[o + 8..o + 8 + nl * 2], true);
    if name.contains('\u{FFFD}') {
        return None;
    }
    Some((
        Cat {
            id,
            parent,
            name: name.replace('\0', "\u{2400}"),
            folder: t == 1,
            created,
            modified: be32(n, d + 16),
            changed: be32(n, d + 20),
            size: if t == 2 { be64(n, d + 88) } else { 0 },
            blocks: be32(n, d + 100),
            ex: if t == 2 { exts(n, d + 104) } else { [(0, 0); 8] },
            packed: u8at(n, d + 41) & 0x20 != 0,
        },
        d + len - o,
    ))
}

fn overflow(n: &[u8], o: usize) -> Option<(u32, u32, [(u32, u32); 8])> {
    // Key: length 10, fork type 0 (data), pad, file id, start block.
    (be16(n, o) == 10 && be16(n, o + 2) == 0 && o + 76 <= n.len() && be32(n, o + 4) >= 16).then(|| (be32(n, o + 4), be32(n, o + 8), exts(n, o + 12)))
}

pub fn is_leaf(n: &[u8], size: usize) -> bool {
    u8at(n, 8) == 0xFF && u8at(n, 9) == 1 && le16(n, 12) == 0 && matches!(be16(n, 10) as usize, 1..=1024) && {
        let first = be16(n, 14);
        (first == 10 || (8..=516).contains(&first) && first % 2 == 0) && (n.len() < size || be16(n, size - 2) == 14)
    }
}

impl Ctx {
    fn fork(&self, size: u64, blocks: u32, ex: &[(u32, u32); 8], id: u32, over: &Over) -> Vec<Extent> {
        let (mut v, mut got) = (Vec::new(), 0u32);
        let mut add = |ex: &[(u32, u32); 8], got: &mut u32| {
            for &(s, c) in ex.iter().take_while(|e| e.1 > 0) {
                if s as u64 + c as u64 > self.total as u64 {
                    return false;
                }
                super::fat::push(&mut v, self.base + s as u64 * self.bs, c as u64 * self.bs);
                *got = got.saturating_add(c);
            }
            true
        };
        if add(ex, &mut got) {
            while got < blocks {
                match over.get(&id).and_then(|l| l.iter().find(|x| x.0 == got && x.1[0].1 > 0)) {
                    Some(x) if add(&x.1, &mut got) => {}
                    _ => break,
                }
            }
        }
        trim(&mut v, size);
        v
    }
    fn path(&self, mut p: u32, extra: &HashMap<u32, (u32, String)>) -> String {
        let mut v = Vec::new();
        while p != 2 && v.len() < 64 {
            match self.folders.get(&p).or_else(|| extra.get(&p)) {
                Some((q, n)) => {
                    v.push(n.clone());
                    p = *q;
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
    fn rec(&self, c: &Cat, state: State, over: &Over, extra: &HashMap<u32, (u32, String)>) -> FileRec {
        let ex = self.fork(c.size, c.blocks, &c.ex, c.id, over);
        let mut f = FileRec::new(c.name.replace('/', ":"), self.path(c.parent, extra), c.size, c.modified as i64 - 2_082_844_800, state, "HFS+", ex);
        if c.packed {
            f.blocked = Some("Transparently compressed file (usually app or system data): not supported".into());
        }
        f
    }
    /// Harvest every valid record in a node, including slack space.
    pub fn node(&mut self, n: &[u8]) {
        let mut o = 14;
        let ovf = be16(n, 14) == 10;
        while o + 90 <= n.len() {
            if ovf {
                if let Some((id, start, ex)) = overflow(n, o) {
                    let l = self.over.entry(id).or_default();
                    if l.len() < 65536 && !l.iter().any(|x| x.0 == start && x.1 == ex) {
                        l.push((start, ex));
                    }
                    o += 76;
                    continue;
                }
            } else if let Some((c, len)) = record(n, o) {
                // Skip anything the live catalog still knows, unless it predates this format.
                let old = c.changed < self.born;
                if (old || !self.live.contains(&c.id)) && self.stale.len() < 20_000_000 {
                    let k = (c.id, c.modified, c.size, c.ex[0].0, c.name.clone());
                    if self.dedupe.insert(k) {
                        self.stale.push(c);
                    }
                }
                o += len;
                continue;
            }
            o += 2;
        }
    }
    pub fn finish(&mut self) -> Vec<FileRec> {
        let stale = std::mem::take(&mut self.stale);
        let mut dirs: [HashMap<u32, (u32, String)>; 2] = Default::default();
        // Newest useful version of each file, separately for data predating the format.
        let mut best: HashMap<(u32, u32, bool), &Cat> = HashMap::new();
        // Files deleted while open are first renamed tempNNN in a private folder.
        // That copy is only a fallback for the record under the real name.
        let parked = |c: &Cat| c.name.strip_prefix("temp").is_some_and(|n| n.parse() == Ok(c.id));
        for c in &stale {
            let old = c.changed < self.born;
            if c.folder {
                let d = &mut dirs[old as usize];
                if !parked(c) || !d.contains_key(&c.id) {
                    d.insert(c.id, (c.parent, c.name.clone()));
                }
                continue;
            }
            let rank = |c: &Cat| (!parked(c), c.size > 0, c.modified, c.changed, c.size);
            best.entry((c.id, c.created, old)).and_modify(|b| if rank(c) > rank(b) { *b = c }).or_insert(c);
        }
        let over = std::mem::take(&mut self.over);
        best.iter().map(|(k, c)| self.rec(c, if k.2 { State::Lost } else { State::Deleted }, &over, &dirs[k.2 as usize])).collect()
    }
}

fn load(src: &Source, ex: &[Extent], cap: u64) -> Vec<u8> {
    let mut v = Vec::new();
    for e in ex {
        let n = e.1.min(cap.saturating_sub(v.len() as u64));
        v.extend(src.get(e.0, n as usize));
    }
    v
}

pub fn open(src: &Source, base: u64, h: &[u8]) -> Option<Volume> {
    let bs = be32(h, 40) as u64;
    let total = be32(h, 44);
    if !bs.is_power_of_two() || !(512..=1 << 20).contains(&bs) || total == 0 || !matches!(be16(h, 2), 4 | 5) {
        return None;
    }
    let size = bs * total as u64;
    let mut ctx = Ctx {
        base,
        node: 8192,
        bs,
        total,
        born: 0,
        live: HashSet::new(),
        folders: HashMap::new(),
        stale: vec![],
        over: HashMap::new(),
        dedupe: HashSet::new(),
    };
    let none = Over::new();
    let fork = |c: &Ctx, o: usize, id, ov: &Over| c.fork(be64(h, o), be32(h, o + 12), &exts(h, o + 16), id, ov);
    // Extents-overflow tree first: other forks may continue there.
    let mut over = Over::new();
    let et = load(src, &fork(&ctx, 192, 3, &none), 1 << 30);
    leaves(&et, |n, offs| {
        for &o in offs {
            if let Some((id, s, ex)) = overflow(n, o) {
                over.entry(id).or_default().push((s, ex));
            }
        }
    })?;
    let cat_ex = fork(&ctx, 272, 4, &over);
    let cat = load(src, &cat_ex, 4 << 30);
    ctx.node = be16(&cat, 32) as usize;
    let mut live = Vec::new();
    leaves(&cat, |n, offs| {
        for &o in offs {
            if let Some((c, _)) = record(n, o) {
                live.push(c);
            }
        }
    })?;
    let mut label = String::new();
    for c in &live {
        ctx.live.insert(c.id);
        if c.folder {
            if c.id == 2 {
                label = c.name.clone();
                ctx.born = c.created;
            }
            ctx.folders.insert(c.id, (c.parent, c.name.clone()));
        }
    }
    let empty = HashMap::new();
    let mut files: Vec<FileRec> = live.iter().filter(|c| !c.folder).map(|c| ctx.rec(c, State::Existing, &over, &empty)).collect();
    drop(live);
    // Slack and unused nodes of the catalog, then the journal.
    for n in cat.chunks_exact(ctx.node) {
        ctx.node(n);
    }
    let mut alloc = Ranges::default();
    for (i, b) in load(src, &fork(&ctx, 112, 6, &over), 1 << 30).iter().enumerate() {
        for k in 0..8 {
            if b >> (7 - k) & 1 == 1 && ((i * 8 + k) as u32) < total {
                alloc.push(base + (i * 8 + k) as u64 * bs, bs);
            }
        }
    }
    alloc.seal();
    if be32(h, 4) & 0x2000 != 0 {
        let j = src.get(base + be32(h, 12) as u64 * bs, 64);
        let (off, len) = (be64(&j, 36), be64(&j, 44));
        if be32(&j, 0) & 1 != 0 && off < size && len <= size {
            scan_nodes(src, &mut ctx, base + off, len.min(1 << 30));
        }
    }
    // Journal/slack finds are reported now; the deep pass adds to the same pool.
    let keep = (ctx.stale.clone(), ctx.over.clone());
    files.extend(ctx.finish());
    (ctx.stale, ctx.over) = keep;
    let kind = if h.starts_with(b"HX") { "HFSX" } else { "HFS+" };
    Some(Volume { kind, label, base, size, files, alloc, notes: vec![], deep: Deep::Hfs(Box::new(ctx)) })
}

fn scan_nodes(src: &Source, ctx: &mut Ctx, off: u64, len: u64) {
    let ns = ctx.node;
    let mut p = 0;
    while p < len {
        let b = src.get(off + p, ((1 << 20) + ns).min((len - p) as usize));
        for o in (0..b.len().min(1 << 20)).step_by(512) {
            if o + ns <= b.len() && is_leaf(&b[o..], ns) {
                ctx.node(&b[o..o + ns]);
            }
        }
        p += 1 << 20;
    }
}

/// Visit the linked list of leaf nodes. None if the tree header is invalid.
fn leaves(t: &[u8], mut f: impl FnMut(&[u8], &[usize])) -> Option<()> {
    let ns = be16(t, 32) as usize;
    if u8at(t, 8) != 1 || !ns.is_power_of_two() || !(512..=32768).contains(&ns) {
        return None;
    }
    let mut n = be32(t, 24) as usize;
    let mut left = t.len() / ns;
    while n != 0 && left > 0 {
        let b = slice(t, n.checked_mul(ns)?, ns);
        if b.is_empty() || b[8] != 0xFF {
            break;
        }
        let offs: Vec<usize> = (1..=be16(b, 10) as usize).take(ns / 4).map(|i| be16(b, ns.saturating_sub(i * 2)) as usize).collect();
        f(b, &offs);
        n = be32(b, 0) as usize;
        left -= 1;
    }
    Some(())
}

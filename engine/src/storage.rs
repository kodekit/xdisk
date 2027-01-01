//! Puts storage together before scanning: Linux md RAID, LVM2 and thin pools, nested in
//! any order, as NAS boxes do. The result is one address space for the scanner.

use crate::raid::{Geom, Raid, Spec};
use crate::source::{Cached, Dev, Disk, FileDev, Map, Piece, Rd, Source};
use crate::util::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

/// A device under examination: a disk, or something assembled from disks.
#[derive(Clone)]
struct Node {
    dev: Disk,
    title: String,
    /// Regions that belong to an array or volume group.
    used: Ranges,
    /// Assembled, as opposed to a physical disk or image.
    made: bool,
}

/// One device or image, by path or `fd:N`. Images are unpacked on the fly.
pub fn device(spec: &str) -> io::Result<Disk> {
    if spec.starts_with("ssh://") {
        let (d, file) = crate::ssh::open(spec)?;
        return if file { crate::vdisk::open(d, None) } else { Ok(d) };
    }
    let path = std::path::Path::new(spec);
    if path.is_dir() {
        if let Some(d) = crate::vdisk::bundle(path) {
            return Ok(d);
        }
    }
    let d = FileDev::open(spec)?;
    if d.is_raw() {
        return Ok(Arc::new(d));
    }
    crate::vdisk::open(Arc::new(d), (!spec.starts_with("fd:") && !spec.starts_with("in:")).then_some(path))
}

/// Everything named on the command line, assembled.
/// `raid` describes an array without metadata; empty means find out.
pub fn open(specs: &[String], raid: &str) -> io::Result<Source> {
    open_as(specs, raid, &[])
}
/// A few blocks from all over a disk; enough to tell the members of an array apart.
fn sample(d: &Disk) -> String {
    let step = d.len() / 64 / 4096 * 4096;
    format!("{:08x}", (0..64).fold(!0, |c, i| crc32_update(c, &d.get(i * step, 4096))))
}
/// `order` holds the samples of an earlier scan: the disks are put back in that order.
pub fn open_as(specs: &[String], raid: &str, order: &[(String, String)]) -> io::Result<Source> {
    let mut disks = specs.iter().map(|s| device(s)).collect::<io::Result<Vec<_>>>()?;
    let mut inputs: Vec<(u64, String)> = vec![];
    if disks.len() > 1 {
        inputs = disks.iter().map(|d| (d.len(), sample(d))).collect();
        if order.len() == disks.len() {
            let mut left: Vec<usize> = (0..disks.len()).collect();
            let found: Vec<usize> = order.iter().filter_map(|o| left.iter().position(|i| inputs[*i].1 == o.1).map(|p| left.remove(p))).collect();
            if found.len() == disks.len() {
                disks = found.iter().map(|i| disks[*i].clone()).collect();
                inputs = found.iter().map(|i| inputs[*i].clone()).collect();
            }
        }
    }
    let mut s = assemble(specs, disks, raid)?;
    s.inputs = inputs;
    Ok(s)
}
fn assemble(specs: &[String], disks: Vec<Disk>, raid: &str) -> io::Result<Source> {
    let bad = |e: String| io::Error::new(io::ErrorKind::InvalidInput, e);
    if specs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "--source is required"));
    }
    if !raid.is_empty() && raid != "none" {
        let s: Spec = raid.parse().map_err(bad)?;
        if s.build(&disks).is_none() {
            return Err(bad("The RAID settings do not fit the disks given.".into()));
        }
        let mut src = compose(disks, Some(&s));
        src.raid = raid.into();
        return Ok(src);
    }
    let mut src = compose(disks.clone(), None);
    src.raid = raid.into();
    if raid == "none" || disks.len() < 2 || src.pieces.iter().any(|p| !p.title.starts_with("Disk ")) {
        return Ok(src);
    }
    // Several disks, none of which says what it belongs to.
    let phase = |s: &str| crate::scan::emit(serde_json::json!({"t":"phase","name":s}));
    match crate::detect::run(&disks, &phase).first() {
        Some(f) if f.sure => {
            let mut s = compose(disks, Some(&f.spec));
            s.raid = f.spec.to_string();
            s.notes.insert(0, format!("No array information was left. The disks were put together from their contents: {} ({} of {} sampled blocks and {} test files agree).", f.spec.title(), f.agree, f.of, f.files));
            Ok(s)
        }
        f => {
            let mut s = src;
            s.raid = "none".into();
            s.notes.push(match f {
                Some(f) => format!("The disks may form an array ({}), but the evidence is thin, so they were scanned one by one. Choose the RAID settings yourself to scan them together.", f.spec.title()),
                None => "The disks show no sign of belonging together and were scanned one by one.".into(),
            });
            Ok(s)
        }
    }
}

struct Region {
    node: usize,
    off: u64,
    len: u64,
}

pub struct Part {
    pub start: u64,
    pub len: u64,
}

/// Partition table of `src`; offsets are relative to it.
pub fn partitions(src: &dyn Rd) -> Vec<Part> {
    let size = src.len();
    let mut v: Vec<Part> = Vec::new();
    for ss in [512u64, 4096] {
        for at in [ss, (size / ss).saturating_sub(1) * ss] {
            let h = src.get(at, 512);
            let (n, es) = (le32(&h, 80) as usize, le32(&h, 84) as usize);
            if !h.starts_with(b"EFI PART") || !(1..=1024).contains(&n) || !(128..=4096).contains(&es) {
                continue;
            }
            let t = src.get(le64(&h, 72).saturating_mul(ss), n * es);
            for e in t.chunks_exact(es).filter(|e| !is_zero(&e[..16])) {
                let (a, b) = (le64(e, 32), le64(e, 40));
                if a > 0 && b >= a && b < size / ss {
                    v.push(Part { start: a * ss, len: (b - a + 1) * ss });
                }
            }
            if !v.is_empty() {
                return v;
            }
        }
    }
    let m = src.get(0, 512);
    if !has(&m, 510, b"\x55\xAA") || has(&m, 3, b"NTFS") || has(&m, 3, b"EXFAT") {
        return v;
    }
    let entry = |b: &[u8], i: usize| (u8at(b, 446 + i * 16 + 4), le32(b, 446 + i * 16 + 8) as u64 * 512, le32(b, 446 + i * 16 + 12) as u64 * 512);
    for i in 0..4 {
        let (t, s, n) = entry(&m, i);
        if t == 0 || n == 0 || s == 0 || s >= size {
            continue;
        }
        if matches!(t, 5 | 0xF | 0x85) {
            let mut at = s;
            for _ in 0..64 {
                let b = src.get(at, 512);
                let ((t1, s1, n1), (t2, s2, _)) = (entry(&b, 0), entry(&b, 1));
                if !has(&b, 510, b"\x55\xAA") {
                    break;
                }
                if t1 != 0 && at + s1 < size {
                    v.push(Part { start: at + s1, len: n1 });
                }
                if t2 == 0 || s2 == 0 {
                    break;
                }
                at = s + s2;
            }
        } else {
            v.push(Part { start: s, len: n });
        }
    }
    v
}

/// Examine the disks, assemble what belongs together, and lay everything out.
/// With nothing to assemble a single disk comes back unchanged.
pub fn compose(disks: Vec<Disk>, raid: Option<&Spec>) -> Source {
    let single = disks.len() == 1;
    let mut nodes: Vec<Node> = disks.iter().map(|d| Node { dev: d.clone(), title: String::new(), used: Ranges::default(), made: false }).collect();
    if let Some((s, r)) = raid.and_then(|s| Some((s, s.build(&disks)?))) {
        for d in s.order.iter().flatten() {
            nodes[*d].used.push(0, disks[*d].len());
        }
        nodes.push(Node { dev: Arc::new(r), title: s.title(), used: Ranges::default(), made: true });
    }
    let mut notes = vec![];
    let (mut seen_md, mut seen_vg) = (HashSet::new(), HashSet::new());
    // Arrays may hold volume groups and the other way round; go on until nothing is new.
    for _ in 0..6 {
        let mut regions = vec![];
        for (i, n) in nodes.iter().enumerate() {
            let size = n.dev.len();
            regions.push(Region { node: i, off: 0, len: size });
            for p in partitions(&*n.dev) {
                if p.start < size {
                    regions.push(Region { node: i, off: p.start, len: p.len.min(size - p.start) });
                }
            }
        }
        let before = nodes.len();
        md(&mut nodes, &regions, &mut seen_md, &mut notes);
        lvm(&mut nodes, &regions, &mut seen_vg, &mut notes);
        if nodes.len() == before {
            break;
        }
    }
    let assembled = nodes.iter().any(|n| n.made);
    if !assembled && single {
        let mut s = Source::new(nodes.remove(0).dev);
        s.notes = notes;
        return s;
    }
    let (mut map, mut pieces) = (Map::default(), vec![]);
    // Assembled volumes first: that is what people are after.
    let mut order: Vec<(usize, &Node)> = nodes.iter().enumerate().collect();
    order.sort_by_key(|n| !n.1.made);
    for (k, n) in order {
        let mut used = n.used.clone();
        used.seal();
        let whole = used.overlap(0, n.dev.len()) == 0;
        for (o, l) in used.gaps(0, n.dev.len(), 4096) {
            // Slivers around arrays hold partition tables and array metadata only.
            if !whole && l < 8 << 20 {
                continue;
            }
            let at = map.len();
            map.push(Some(n.dev.clone()), o, l);
            pieces.push(Piece { at, len: l, title: if n.made { n.title.clone() } else if single { "Rest of the disk".into() } else { format!("Disk {}", k + 1) } });
        }
    }
    let mut s = Source::new(Arc::new(map));
    s.pieces = pieces;
    s.notes = notes;
    s
}

// ---------------------------------------------------------------- Linux md

struct Member {
    region: usize,
    set: [u8; 16],
    name: String,
    geom: Geom,
    /// Data area inside the region, in bytes.
    off: u64,
    len: u64,
    total: Option<u64>,
    role: usize,
    events: u64,
    /// Still being filled when it was last seen.
    partial: bool,
    reshape: bool,
}

fn md1(b: &[u8], at: u64, region: usize, rlen: u64) -> Option<Member> {
    if le32(b, 0) != 0xa92b4efc || le32(b, 4) != 1 || le64(b, 144).checked_mul(512)? != at {
        return None;
    }
    let max = le32(b, 220) as usize;
    let bytes = 256 + max * 2;
    if max > 1920 || b.len() < bytes {
        return None;
    }
    let mut sum: u64 = b[..bytes].chunks(4).map(|c| if c.len() == 4 { le32(c, 0) as u64 } else { le16(c, 0) as u64 }).sum();
    sum -= le32(b, 216) as u64;
    if ((sum & 0xffff_ffff) + (sum >> 32)) as u32 != le32(b, 216) {
        return None;
    }
    let feat = le32(b, 8);
    let role = le16(b, 256 + le32(b, 160) as usize * 2);
    let (off, size) = (le64(b, 128).checked_mul(512)?, le64(b, 80).checked_mul(512)?);
    let level = le32(b, 72) as i32;
    let name = String::from_utf8_lossy(slice(b, 32, 32)).trim_end_matches('\0').to_string();
    Some(Member {
        region,
        set: b[16..32].try_into().ok()?,
        name: name.rsplit(':').next().unwrap_or_default().to_string(),
        geom: Geom { level, layout: if level == 0 && feat & 4096 == 0 { 2 } else { le32(b, 76) }, chunk: le32(b, 88) as u64 * 512, disks: le32(b, 92) as usize },
        off,
        // `size` is what the array uses per member; RAID 0 and linear use all there is.
        len: if size > 0 { size } else { le64(b, 136).checked_mul(512)? }.min(rlen.saturating_sub(off)),
        total: None,
        role: role as usize,
        events: le64(b, 200),
        partial: feat & 2 != 0,
        reshape: feat & 4 != 0,
    })
}

fn md0(b: &[u8], region: usize, sb_at: u64) -> Option<Member> {
    // Written in the byte order of the box: small NAS devices are often big-endian.
    let big = be32(b, 0) == 0xa92b4efc;
    let w = |i: usize| if big { be32(b, i * 4) } else { le32(b, i * 4) };
    if w(0) != 0xa92b4efc || w(1) != 0 {
        return None;
    }
    let mut set = [0u8; 16];
    for (k, i) in [5, 13, 14, 15].into_iter().enumerate() {
        set[k * 4..k * 4 + 4].copy_from_slice(&w(i).to_le_bytes());
    }
    let (disk, state) = (w(995) as usize, w(996));
    let size = w(8) as u64 * 1024;
    Some(Member {
        region,
        set,
        name: format!("md{}", w(11)),
        geom: Geom { level: w(7) as i32, layout: w(64), chunk: w(65) as u64, disks: w(10) as usize },
        off: 0,
        len: if size > 0 && w(7) as i32 > 0 { size.min(sb_at) } else { sb_at },
        total: None,
        role: if state & 1 != 0 || state & 6 != 6 { 0xfffe } else { disk },
        events: if big { (w(39) as u64) << 32 | w(40) as u64 } else { (w(40) as u64) << 32 | w(39) as u64 },
        partial: false,
        reshape: w(2) > 90,
    })
}

fn level_name(g: &Geom) -> String {
    match g.level {
        -1 => "Linear array".into(),
        n => format!("RAID {n}"),
    }
}

fn md(nodes: &mut Vec<Node>, regions: &[Region], seen: &mut HashSet<[u8; 16]>, notes: &mut Vec<String>) {
    let mut sets: BTreeMap<[u8; 16], Vec<Member>> = BTreeMap::new();
    for (i, r) in regions.iter().enumerate() {
        if r.len < 1 << 20 {
            continue;
        }
        let dev = &nodes[r.node].dev;
        for at in [4096, 0, (r.len / 512 - 16) / 8 * 4096] {
            if let Some(m) = md1(&dev.get(r.off + at, 4096), at, i, r.len) {
                sets.entry(m.set).or_default().push(m);
            }
        }
        let at = r.len / 65536 * 65536 - 65536;
        if let Some(m) = md0(&dev.get(r.off + at, 4096), i, at) {
            sets.entry(m.set).or_default().push(m);
        }
    }
    for (set, mut v) in sets {
        // A superblock near the end of the last partition is also near the end of the
        // disk; the partition's view of it is the right one.
        v.sort_by_key(|m| (m.role, regions[m.region].node, regions[m.region].len));
        v.dedup_by_key(|m| (m.role, regions[m.region].node));
        if !seen.insert(set) {
            continue;
        }
        for m in &v {
            let r = &regions[m.region];
            nodes[r.node].used.push(r.off, r.len);
        }
        v.sort_by_key(|m| std::cmp::Reverse(m.events));
        let (g, name, total) = (v[0].geom, v[0].name.clone(), v[0].total);
        let what = format!("{} \u{201C}{name}\u{201D}", level_name(&g));
        if !g.valid() {
            notes.push(format!("A Linux array was found (level {}, {} disks), but this kind is not supported.", g.level, g.disks));
            continue;
        }
        if v[0].reshape {
            notes.push(format!("{what} was being reshaped. Only one half of it would read correctly, so it was left alone. Finish the reshape on the NAS, or scan the disks separately."));
            continue;
        }
        let top = v[0].events;
        let mut slot: Vec<Option<&Member>> = vec![None; g.disks];
        let (mut stale, mut used_stale) = (vec![], vec![]);
        for m in v.iter().filter(|m| m.role < g.disks && m.geom == g) {
            if m.events + 1 >= top && !m.partial {
                slot[m.role].get_or_insert(m);
            } else {
                stale.push(m);
            }
        }
        let missing = |s: &[Option<&Member>]| s.iter().filter(|x| x.is_none()).count();
        // Out-of-date members only if the array cannot be read without them.
        for m in stale.iter() {
            if missing(&slot) <= g.spare() {
                break;
            }
            if slot[m.role].is_none() {
                slot[m.role] = Some(m);
                used_stale.push(m.role + 1);
            }
        }
        let gone: Vec<usize> = (0..g.disks).filter(|&i| slot[i].is_none()).map(|i| i + 1).collect();
        let list = |v: &[usize]| v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
        if gone.len() == g.disks {
            continue;
        }
        let mut text = format!("{what}: {} of {} disks", g.disks - gone.len(), g.disks);
        let mut old = String::new();
        if !used_stale.is_empty() {
            old = format!(" Disk {} dropped out earlier and holds older data.", list(&used_stale));
        }
        let take = |f: &dyn Fn(&Member) -> u64| slot.iter().map(|s| s.map_or(0, f)).collect::<Vec<_>>();
        let sizes = take(&|m| m.len);
        let members = slot.iter().map(|s| s.map(|m| Map::slice(&nodes[regions[m.region].node].dev, regions[m.region].off + m.off, m.len))).collect();
        if let Some(r) = Raid::new(g, members, sizes, total) {
            let (word, it) = if gone.len() > 1 { ("Disks", "are") } else { ("Disk", "is") };
            if !r.whole() {
                text += &format!(". {word} {} {it} missing and the rest cannot make up for that. Files will have gaps; add the missing disk if you can.", list(&gone));
            } else if !gone.is_empty() {
                text += &format!(". {word} {} {it} missing; the contents are worked out from the others.", list(&gone));
            }
            notes.push(text + &old);
            nodes.push(Node { dev: Arc::new(r), title: format!("{} {name}", level_name(&g)), used: Ranges::default(), made: true });
        }
    }
}

// ---------------------------------------------------------------- LVM2

enum Val {
    Num(i64),
    Str(String),
    List(Vec<Val>),
    Sec(HashMap<String, Val>),
}
impl Val {
    fn get(&self, k: &str) -> Option<&Val> {
        match self {
            Val::Sec(m) => m.get(k),
            _ => None,
        }
    }
    fn num(&self, k: &str) -> Option<u64> {
        match self.get(k)? {
            Val::Num(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }
    fn str(&self, k: &str) -> Option<&str> {
        match self.get(k)? {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }
    fn list(&self, k: &str) -> &[Val] {
        match self.get(k) {
            Some(Val::List(v)) => v,
            _ => &[],
        }
    }
    fn sections(&self, k: &str) -> Vec<(&String, &Val)> {
        match self.get(k) {
            Some(Val::Sec(m)) => m.iter().collect(),
            _ => vec![],
        }
    }
    fn has(&self, k: &str, s: &str) -> bool {
        self.list(k).iter().any(|v| matches!(v, Val::Str(x) if x == s))
    }
}

struct Lex<'a>(&'a [u8]);
impl Lex<'_> {
    fn peek(&mut self) -> u8 {
        loop {
            match self.0.first() {
                Some(b'#') => {
                    let n = self.0.iter().position(|&c| c == b'\n').unwrap_or(self.0.len());
                    self.0 = &self.0[n..];
                }
                Some(c) if c.is_ascii_whitespace() => self.0 = &self.0[1..],
                Some(&c) => return c,
                None => return 0,
            }
        }
    }
    fn eat(&mut self, c: u8) -> Option<()> {
        (self.peek() == c && c != 0).then(|| self.0 = &self.0[1..])
    }
    fn word(&mut self) -> Option<String> {
        self.peek();
        let n = self.0.iter().position(|c| !c.is_ascii_alphanumeric() && !b"_.+-".contains(c)).unwrap_or(self.0.len());
        let w = String::from_utf8_lossy(&self.0[..n]).into_owned();
        self.0 = &self.0[n..];
        (n > 0).then_some(w)
    }
    fn value(&mut self) -> Option<Val> {
        match self.peek() {
            b'"' => {
                let (mut s, mut i) = (vec![], 1);
                loop {
                    match *self.0.get(i)? {
                        b'"' => break,
                        b'\\' => {
                            i += 1;
                            s.push(*self.0.get(i)?);
                        }
                        c => s.push(c),
                    }
                    i += 1;
                }
                self.0 = &self.0[i + 1..];
                Some(Val::Str(String::from_utf8_lossy(&s).into_owned()))
            }
            b'[' => {
                self.eat(b'[');
                let mut v = vec![];
                while self.peek() != b']' {
                    v.push(self.value()?);
                    if self.eat(b',').is_none() {
                        break;
                    }
                }
                self.eat(b']')?;
                Some(Val::List(v))
            }
            _ => {
                let w = self.word()?;
                Some(w.parse().map(Val::Num).unwrap_or(Val::Str(w)))
            }
        }
    }
    /// The entries of a section up to its closing brace (or the end at the top level).
    fn body(&mut self, depth: usize) -> Option<HashMap<String, Val>> {
        let mut m = HashMap::new();
        while !matches!(self.peek(), b'}' | 0) && depth < 12 {
            let k = self.word()?;
            let v = if self.eat(b'{').is_some() {
                let b = self.body(depth + 1)?;
                self.eat(b'}')?;
                Val::Sec(b)
            } else {
                self.eat(b'=')?;
                self.value()?
            };
            m.insert(k, v);
        }
        Some(m)
    }
}

/// A volume group description: its name and contents.
fn vg_text(t: &[u8]) -> Option<(String, Val)> {
    let end = t.iter().position(|&c| c == 0).unwrap_or(t.len());
    let mut l = Lex(&t[..end]);
    let m = l.body(0)?;
    m.into_iter().find(|(_, v)| v.str("id").is_some() && v.num("extent_size").is_some())
}

struct Pv {
    node: usize,
    off: u64,
}

fn lvm(nodes: &mut Vec<Node>, regions: &[Region], seen: &mut HashSet<String>, notes: &mut Vec<String>) {
    let mut pvs: HashMap<String, Pv> = HashMap::new();
    // Newest description and every older one still readable, by group id.
    let mut texts: BTreeMap<String, BTreeMap<u64, (String, Val)>> = BTreeMap::new();
    for r in regions {
        let dev = nodes[r.node].dev.clone();
        let head = dev.get(r.off, 2048);
        let Some(l) = (0..4).map(|i| &head[i * 512..(i + 1) * 512]).find(|s| s.starts_with(b"LABELONE") && has(s, 24, b"LVM2 001")) else { continue };
        let h = le32(l, 20) as usize;
        let id = String::from_utf8_lossy(slice(l, h, 32)).into_owned();
        pvs.insert(id, Pv { node: r.node, off: r.off });
        nodes[r.node].used.push(r.off, r.len);
        let mut o = h + 40;
        let mut next = || {
            let e = (le64(l, o), le64(l, o + 8));
            o += 16;
            e
        };
        while next().0 != 0 {}
        loop {
            let (at, size) = next();
            if at == 0 || size < 1024 || size > 256 << 20 {
                break;
            }
            let area = dev.get(r.off.saturating_add(at), size as usize);
            if !has(&area, 4, b"\x20LVM2\x20x[5A%r0N*>") {
                continue;
            }
            // The area is a ring of texts starting on sector boundaries.
            let ring = [&area[512..], &area[512..]].concat();
            let n = area.len() - 512;
            for s in (0..n).step_by(512) {
                let c = ring[s];
                let line = &ring[s..(s + 200).min(ring.len())];
                if !(c.is_ascii_alphanumeric() || b"_.+".contains(&c)) || find(line, b" {\nid = ").is_none() {
                    continue;
                }
                if let Some((name, v)) = vg_text(&ring[s..s + n]) {
                    let key = v.str("id").unwrap_or_default().to_string();
                    texts.entry(key).or_default().insert(v.num("seqno").unwrap_or(0), (name, v));
                }
            }
        }
    }
    for (id, mut versions) in texts {
        if !seen.insert(id) {
            continue;
        }
        let Some((_, (vg, v))) = versions.pop_last() else { continue };
        let g = Group::new(nodes, &pvs, &vg, &v, notes);
        let lvs = v.sections("logical_volumes");
        let mut names: Vec<_> = lvs.iter().filter(|(_, l)| l.has("status", "VISIBLE")).collect();
        names.sort_by_key(|x| x.0);
        let mut made: Vec<(Disk, String)> = vec![];
        for (n, _) in &names {
            if let Some(d) = g.volume(n, 0, notes) {
                made.push((d, format!("LVM {vg}/{n}")));
            }
        }
        // Volumes that older descriptions list and the newest does not were removed.
        let mut ids: HashSet<String> = lvs.iter().filter_map(|(_, l)| l.str("id").map(String::from)).collect();
        for (_, (_, old)) in versions.iter().rev() {
            let gone = Group::new(nodes, &pvs, &vg, old, &mut vec![]);
            for (n, l) in old.sections("logical_volumes") {
                if l.has("status", "VISIBLE") && ids.insert(l.str("id").unwrap_or_default().into()) {
                    if let Some(d) = gone.volume(n, 0, &mut vec![]) {
                        notes.push(format!("The deleted LVM volume \u{201C}{n}\u{201D} was found in older records of group \u{201C}{vg}\u{201D}."));
                        made.push((d, format!("LVM {vg}/{n} (deleted)")));
                    }
                }
            }
        }
        if let Some(d) = g.free() {
            made.push((d, format!("LVM {vg}, free space")));
        }
        drop(g);
        nodes.extend(made.into_iter().map(|(dev, title)| Node { dev, title, used: Ranges::default(), made: true }));
    }
}

struct Group<'a> {
    v: &'a Val,
    extent: u64,
    /// By name in the text: device, first extent's offset, number of extents.
    pv: HashMap<String, (Option<Disk>, u64, u64)>,
}
impl<'a> Group<'a> {
    fn new(nodes: &[Node], pvs: &HashMap<String, Pv>, vg: &str, v: &'a Val, notes: &mut Vec<String>) -> Group<'a> {
        let mut pv = HashMap::new();
        let mut lost = 0;
        for (n, p) in v.sections("physical_volumes") {
            let id: String = p.str("id").unwrap_or_default().chars().filter(|c| *c != '-').collect();
            let start = p.num("pe_start").unwrap_or(0).saturating_mul(512);
            let hit = pvs.get(&id);
            lost += hit.is_none() as u32;
            pv.insert(n.clone(), (hit.map(|h| nodes[h.node].dev.clone()), hit.map_or(0, |h| h.off).saturating_add(start), p.num("pe_count").unwrap_or(0)));
        }
        if lost > 0 {
            notes.push(format!("LVM group \u{201C}{vg}\u{201D}: {lost} of {} disks or arrays are missing. Volumes that kept no second copy or parity will have gaps.", pv.len()));
        }
        Group { v, extent: v.num("extent_size").unwrap_or(0).saturating_mul(512).clamp(512, 1 << 40), pv }
    }
    fn lv(&self, name: &str) -> Option<&'a Val> {
        self.v.get("logical_volumes")?.get(name)
    }
    /// A stripe or mirror leg: a stretch of a disk or of another volume.
    fn leg(&self, name: &Val, start: u64, len: u64, depth: usize, notes: &mut Vec<String>) -> Option<Disk> {
        let Val::Str(n) = name else { return None };
        let mut m = Map::default();
        match self.pv.get(n) {
            Some((d, off, _)) => m.push(d.clone(), off.checked_add(start.checked_mul(self.extent)?)?, len),
            None => m.push(self.volume(n, depth + 1, notes), start.checked_mul(self.extent)?, len),
        }
        Some(Arc::new(m))
    }
    fn volume(&self, name: &str, depth: usize, notes: &mut Vec<String>) -> Option<Disk> {
        if depth > 8 {
            return None;
        }
        let lv = self.lv(name)?;
        let Val::Sec(m) = lv else { return None };
        let mut segs: Vec<&Val> = m.iter().filter(|(k, _)| k.starts_with("segment") && *k != "segment_count").map(|x| x.1).collect();
        segs.sort_by_key(|s| s.num("start_extent").unwrap_or(0));
        let mut out = Map::default();
        for s in segs {
            let n = s.num("extent_count")?;
            let len = n.checked_mul(self.extent)?;
            let kind = s.str("type").unwrap_or("striped");
            let chunk = s.num("stripe_size").unwrap_or(0).saturating_mul(512);
            let pair = |k: &str| s.list(k).chunks_exact(2).map(|c| (&c[0], if let Val::Num(n) = c[1] { n.max(0) as u64 } else { 0 })).collect::<Vec<_>>();
            let dev: Disk = match kind {
                "striped" => {
                    let st = pair("stripes");
                    if st.len() == 1 {
                        self.leg(st[0].0, st[0].1, len, depth, notes)?
                    } else {
                        let per = len / st.len().max(1) as u64;
                        let legs: Vec<_> = st.iter().map(|x| self.leg(x.0, x.1, per, depth, notes)).collect();
                        let k = legs.len();
                        Arc::new(Raid::new(Geom { level: 0, layout: 2, chunk, disks: k }, legs, vec![per; k], None)?)
                    }
                }
                "mirror" => {
                    let legs: Vec<_> = pair("mirrors").iter().map(|x| self.leg(x.0, x.1, len, depth, notes)).collect();
                    let k = legs.len();
                    Arc::new(Raid::new(Geom { level: 1, layout: 0, chunk: 0, disks: k }, legs, vec![len; k], None)?)
                }
                k if k.starts_with("raid") => {
                    let legs: Vec<_> = match s.get("raids") {
                        Some(_) => s.list("raids").chunks_exact(2).map(|c| &c[1]).collect::<Vec<_>>(),
                        None => s.list("raid0_lvs").iter().collect(),
                    };
                    let (level, layout) = match k {
                        "raid0" | "raid0_meta" => (0, 2),
                        "raid1" => (1, 0),
                        "raid4" => (5, 4),
                        "raid5" | "raid5_ls" => (5, 2),
                        "raid5_la" => (5, 0),
                        "raid5_ra" => (5, 1),
                        "raid5_rs" => (5, 3),
                        "raid5_n" => (5, 5),
                        "raid6" | "raid6_zr" => (6, 8),
                        "raid6_nr" => (6, 9),
                        "raid6_nc" => (6, 10),
                        "raid6_n_6" => (6, 5),
                        "raid6_la_6" => (6, 16),
                        "raid6_ra_6" => (6, 17),
                        "raid6_ls_6" => (6, 18),
                        "raid6_rs_6" => (6, 19),
                        "raid10" | "raid10_near" => (10, 0x102),
                        _ => {
                            notes.push(format!("LVM volume \u{201C}{name}\u{201D} uses {k}, which is not supported."));
                            return None;
                        }
                    };
                    let g = Geom { level, layout, chunk, disks: legs.len() };
                    let data = match level {
                        1 => 1,
                        10 => legs.len() as u64 / 2,
                        _ => legs.len().saturating_sub(g.parity()) as u64,
                    };
                    let per = len / data.max(1);
                    let d: Vec<_> = legs.iter().map(|x| self.leg(x, 0, per, depth, notes)).collect();
                    let k = d.len();
                    Arc::new(Raid::new(g, d, vec![per; k], None)?)
                }
                "thin" => {
                    let pool = self.lv(s.str("thin_pool")?)?;
                    let seg = pool.get("segment1")?;
                    let meta = self.volume(seg.str("metadata")?, depth + 1, notes)?;
                    let data = self.volume(seg.str("pool")?, depth + 1, notes)?;
                    let t = thin(&meta, &data, s.num("device_id")?, seg.num("chunk_size")?.checked_mul(512)?, len);
                    if t.is_none() {
                        notes.push(format!("The thin volume \u{201C}{name}\u{201D} could not be read: its pool's metadata is damaged."));
                    }
                    t?
                }
                "thin-pool" => return None, // its volumes are listed on their own
                "error" | "zero" => {
                    let mut m = Map::default();
                    m.push(None, 0, len);
                    Arc::new(m)
                }
                "snapshot" => return None,
                "cache" | "writecache" => {
                    // The origin is complete except for writes still held in the cache.
                    notes.push(format!("LVM volume \u{201C}{name}\u{201D} had a cache. It is read without it, so the latest changes may be missing."));
                    self.volume(s.str("origin")?, depth + 1, notes)?
                }
                _ => {
                    notes.push(format!("LVM volume \u{201C}{name}\u{201D} uses {kind}, which is not supported."));
                    return None;
                }
            };
            out.push(Some(dev), 0, len);
        }
        (out.len() > 0).then(|| Arc::new(out) as Disk)
    }
    /// Extents no volume uses: deleted volumes lived there.
    fn free(&self) -> Option<Disk> {
        let mut used: HashMap<&String, Ranges> = HashMap::new();
        for (_, lv) in self.v.sections("logical_volumes") {
            let Val::Sec(m) = lv else { continue };
            for s in m.values().filter(|s| s.get("extent_count").is_some()) {
                let st = s.list("stripes");
                let n = s.num("extent_count").unwrap_or(0) / (st.len() / 2).max(1) as u64;
                for c in st.chunks_exact(2) {
                    if let (Val::Str(p), Val::Num(a)) = (&c[0], &c[1]) {
                        used.entry(p).or_default().push(*a as u64, n);
                    }
                }
            }
        }
        let mut out = Map::default();
        let mut pv: Vec<_> = self.pv.iter().collect();
        pv.sort_by_key(|p| p.0);
        for (n, (d, off, count)) in pv {
            let mut u = used.remove(n).unwrap_or_default();
            u.seal();
            for (a, l) in u.gaps(0, *count, 4096) {
                if d.is_some() {
                    out.push(d.clone(), off.checked_add(a.checked_mul(self.extent)?)?, l.checked_mul(self.extent)?);
                }
            }
        }
        (out.len() > 0).then(|| Arc::new(out) as Disk)
    }
}

/// A thin volume: its chunks are placed by a two-level B-tree in the pool metadata.
fn thin(meta: &Disk, data: &Disk, id: u64, chunk: u64, len: u64) -> Option<Disk> {
    let sb = meta.get(0, 4096);
    if le64(&sb, 32) != 27022010 || chunk == 0 {
        return None;
    }
    let meta = Cached::new(meta.clone(), 256);
    let mut root = None;
    walk(&meta, le64(&sb, 320), 0, &mut |k, v| {
        if k == id {
            root = Some(v);
        }
    });
    let mut at: Vec<(u64, u64)> = vec![];
    walk(&meta, root?, 0, &mut |k, v| at.push((k, v >> 24)));
    at.sort_unstable();
    at.dedup_by_key(|x| x.0);
    let zero: Disk = Arc::new(Zero);
    let mut m = Map::default();
    for (k, b) in at {
        let o = k.checked_mul(chunk)?;
        if o < m.len() || o >= len {
            continue;
        }
        m.push(Some(zero.clone()), 0, o - m.len()); // never written
        m.push(Some(data.clone()), b.checked_mul(chunk)?, chunk.min(len - o));
    }
    m.push(Some(zero), 0, len - m.len().min(len));
    Some(Arc::new(m))
}
struct Zero;
impl Dev for Zero {}
impl Rd for Zero {
    fn len(&self) -> u64 {
        u64::MAX
    }
    fn read(&self, _: u64, b: &mut [u8]) -> u64 {
        b.fill(0);
        0
    }
}
fn walk(meta: &Disk, at: u64, depth: usize, f: &mut dyn FnMut(u64, u64)) {
    let b = meta.get(at.saturating_mul(4096), 4096);
    let (flags, n, max) = (le32(&b, 4), le32(&b, 16) as usize, le32(&b, 20) as usize);
    if le64(&b, 8) != at || depth > 8 || n > max || max > 252 || !matches!(flags, 1 | 2) {
        return;
    }
    for i in 0..n {
        let (k, v) = (le64(&b, 32 + i * 8), le64(&b, 32 + (max + i) * 8));
        if flags == 1 { walk(meta, v, depth + 1, f) } else { f(k, v) }
    }
}

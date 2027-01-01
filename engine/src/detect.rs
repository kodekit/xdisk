//! Finds out how disks without array metadata belong together: level, stripe size,
//! layout, order, start and a missing member.
//!
//! Many blocks on a volume record their own position: MFT records, FAT sectors, XFS,
//! Btrfs and APFS metadata, ext4 inodes (through their checksum). In the right geometry
//! address minus recorded position is the same number everywhere; in a wrong one it
//! scatters. So every block votes, and the geometry most of them agree on wins.

use crate::fs::{self, apfs, ext};
use crate::raid::{Geom, Spec};
use crate::source::{Cached, Disk, Rd, Source};
use crate::util::*;
use std::collections::HashMap;

/// A block found at `off` of `disk` that claims to be at `claim` (up to a constant).
#[derive(Clone, Copy)]
struct Vote {
    disk: usize,
    off: u64,
    claim: u64,
    kind: u8,
    /// Another disk says the same at the same place: a mirror, or parity over zeros.
    twin: bool,
}
pub struct Found {
    pub spec: Spec,
    /// Blocks that agree, and how many were looked at.
    pub agree: u32,
    pub of: u32,
    /// Agreement of the best different geometry.
    pub next: u32,
    /// Files whose contents checked out in a trial.
    pub files: usize,
    pub bad: usize,
    /// Files listed by the volumes this layout gives.
    pub all: usize,
    /// Whether that is about as many as the file system says it holds, if it says.
    pub whole: Option<bool>,
    pub sure: bool,
}

const WIN: usize = 1 << 20;

/// Look at the start of each disk and then at samples all over it.
fn sample(d: &Disk) -> Vec<(u64, Vec<u8>)> {
    let len = d.len();
    let mut at: Vec<u64> = (0..(len / WIN as u64 + 1).min(48)).collect();
    let step = (len / WIN as u64 / 400).max(1);
    at.extend((48..len / WIN as u64 + 1).step_by(step as usize));
    at.into_iter().map(|w| w * WIN as u64).filter(|o| *o < len).map(|o| (o, d.get(o, (len - o).min(WIN as u64) as usize))).filter(|w| !is_zero(&w.1)).collect()
}

/// ext4 inodes carry a checksum that covers their number, and CRC can be run backwards.
struct Ext {
    seed: u32,
    isz: usize,
    ipg: u32,
    inodes: u32,
    bs: u64,
    tables: HashMap<u32, u64>,
}
impl Ext {
    fn find(s: &[(u64, Vec<u8>)], out: &mut Vec<Ext>) {
        for (_, w) in s {
            for o in (0..w.len().saturating_sub(4096)).step_by(1024) {
                let b = &w[o..];
                if !ext::is_super(&b[..1024]) || le32(b, 100) & 0x400 == 0 || u8at(b, 88) == 0 && le16(b, 88) == 0 {
                    continue;
                }
                let bs = 1024u64 << le32(b, 24);
                let seed = if le32(b, 96) & 0x2000 != 0 { le32(b, 624) } else { crc32c(!0, &b[104..120]) };
                let gsz = if le32(b, 96) & 0x80 != 0 { (le16(b, 254) as usize).clamp(32, 1024) } else { 32 };
                let at = if bs == 1024 { o + 1024 } else { (o as u64 / bs * bs + bs) as usize };
                let i = match out.iter().position(|e| e.seed == seed) {
                    Some(i) => i,
                    None if out.len() < 8 => {
                        out.push(Ext { seed, isz: le16(b, 88) as usize, ipg: le32(b, 40), inodes: le32(b, 0), bs, tables: HashMap::new() });
                        out.len() - 1
                    }
                    None => continue,
                };
                // Group descriptors name their group through their checksum too.
                for (g, d) in w.get(at..).unwrap_or_default().chunks_exact(gsz).take(1 << 16).enumerate() {
                    let c = crc32c(crc32c(seed, &(g as u32).to_le_bytes()), &[&d[..30], &[0, 0], &d[32..]].concat());
                    if c & 0xffff != le16(d, 30) as u32 {
                        break;
                    }
                    out[i].tables.insert(g as u32, le32(d, 8) as u64 | if gsz >= 64 { (le32(d, 40) as u64) << 32 } else { 0 });
                }
            }
        }
        out.retain(|e| e.isz.is_power_of_two() && (256..=4096).contains(&e.isz) && e.ipg > 0 && !e.tables.is_empty());
    }
    /// Inode number, and where that inode belongs on the volume.
    fn claim(&self, r: &[u8], back: &[[u32; 256]; 2]) -> Option<(u32, u64)> {
        if le16(r, 0) == 0 || !matches!(le16(r, 0) >> 12, 4 | 8 | 10) || le16(r, 128) < 4 || le16(r, 128) > 256 {
            return None;
        }
        let want = le16(r, 124) as u32 | (le16(r, 130) as u32) << 16;
        let mut b = r.to_vec();
        b[124..126].fill(0);
        b[130..132].fill(0);
        // Undo the record and the generation, leaving crc(seed, number).
        let undo = |mut c: u32, b: &[u8]| {
            for &x in b.iter().rev() {
                let i = (c >> 24) as usize;
                c = (c ^ back[0][i]) << 8 | back[1][i] ^ x as u32;
            }
            c
        };
        let c = undo(undo(want, &b), &r[100..104]);
        // crc(seed, n) = c, and undoing four zero bytes gives seed ^ n.
        let no = undo(c, &[0; 4]) ^ self.seed;
        if no == 0 || no > self.inodes {
            return None;
        }
        let (g, i) = ((no - 1) / self.ipg, (no - 1) % self.ipg);
        Some((no, self.tables.get(&g)? * self.bs + i as u64 * self.isz as u64))
    }
}
/// For undoing CRC-32C: by top byte, the table entry and its index.
fn back() -> [[u32; 256]; 2] {
    let mut t = [[0; 256]; 2];
    for i in 0..=255u8 {
        let e = crc32c(i as u32, &[0]);
        t[0][(e >> 24) as usize] = e;
        t[1][(e >> 24) as usize] = i as u32;
    }
    t
}

/// What one disk has to say. Directories need both halves, which may be on different
/// disks: inodes name the block, blocks name the inode.
#[derive(Default)]
struct Said {
    votes: Vec<Vote>,
    dir_at: Vec<(u8, u32, u64)>,
    dir_is: Vec<(u32, u64)>,
}
fn votes(disk: usize, s: &[(u64, Vec<u8>)], exts: &[Ext], said: &mut Said) {
    let back = back();
    let Said { votes: out, dir_at, dir_is } = said;
    for (base, w) in s {
        let mut add = |o: usize, claim: u64, kind: u8| out.push(Vote { disk, off: base + o as u64, claim, kind, twin: false });
        for o in (0..w.len().saturating_sub(511)).step_by(512) {
            let b = &w[o..];
            let magic = be32(b, 0);
            if magic == 0 && is_zero(&b[..64]) {
                continue;
            }
            match magic {
                0x46494C45 if le32(b, 28) >= 1024 && le32(b, 28) <= 4096 && le16(b, 4) >= 42 => add(o, le32(b, 44) as u64 * le32(b, 28) as u64, 1),
                // XFS version 5: directory data, then the two forms of B-tree blocks
                0x58444233 | 0x58444433 => add(o, be64(b, 8).saturating_mul(512), 3),
                0x41423342 | 0x41423343 | 0x49414233 | 0x46494233 | 0x524D4233 | 0x52334643 => add(o, be64(b, 16).saturating_mul(512), 3),
                0x424D4133 => add(o, be64(b, 24).saturating_mul(512), 3),
                _ => {}
            }
            let first = le32(b, 0);
            if (2..0x0FFF_FFF0).contains(&first) && le32(b, 4) == first + 1 && (0..128).filter(|i| le32(b, i * 4) == first + *i as u32).count() > 110 {
                add(o, (first as u64 - 1) * 4, 2);
            }
            if ext::is_dir(b) {
                dir_is.push((le32(b, 0), base + o as u64));
            }
            if b.len() >= 1024 && ext::is_super(&b[..1024]) && le16(b, 90) > 0 {
                let seed = if le32(b, 96) & 0x2000 != 0 { le32(b, 624) } else { crc32c(!0, &b[104..120]) };
                let kind = exts.iter().position(|e| e.seed == seed).map_or(15, |k| 16 + k as u8);
                let claim = (le16(b, 90) as u64 * le32(b, 32) as u64 + le32(b, 20) as u64) * (1024u64 << le32(b, 24));
                for _ in 0..8 {
                    add(o, claim, kind); // rare, but spread over the whole volume
                }
            }
            if o % 4096 == 0 && b.len() >= 4096 {
                let b = &b[..4096];
                if le32(b, 24) & 0x4000_0000 != 0 && apfs::checksum_ok(b) {
                    add(o, le64(b, 8).saturating_mul(4096), 4);
                }
                // Btrfs tree block: magic-free, but its CRC covers the whole node
                if le64(b, 48) % 4096 == 0 && le64(b, 48) > 0 && u8at(b, 100) < 8 && u8at(b, 63) == 0 && !is_zero(&b[32..48]) {
                    if let Some(n) = [16384, 4096, 32768, 65536].into_iter().find(|n| o + n <= w.len() && !crc32c(!0, &w[o + 32..o + n]) == le32(b, 0)) {
                        add(o, le64(&w[o..o + n], 48), 5);
                    }
                }
            }
            for (k, e) in exts.iter().enumerate() {
                for i in (0..512).step_by(e.isz).filter(|i| (o + i) % e.isz == 0 && o + i + e.isz <= w.len()) {
                    let r = &w[o + i..o + i + e.isz];
                    if let Some((no, c)) = e.claim(r, &back) {
                        add(o + i, c, 16 + k as u8);
                        if le16(r, 0) >> 12 == 4 && le16(r, 40) == 0xF30A && le16(r, 46) == 0 && le16(r, 42) > 0 {
                            dir_at.push((16 + k as u8, no, (le32(r, 60) as u64 | (le16(r, 58) as u64) << 32) * e.bs));
                        }
                    }
                }
            }
        }
    }
}

/// Levels worth trying, from comparing the disks with each other.
struct Redundancy {
    xor: bool,
    all_same: bool,
    /// Disks that have an identical partner.
    twins: usize,
}
fn redundancy(s: &[Disk], off: u64) -> Redundancy {
    let len = s.iter().map(|d| d.len()).min().unwrap_or(0).saturating_sub(off);
    let (mut seen, mut xor, mut same) = (0u32, 0u32, 0u32);
    let n = s.len();
    // For each pair of disks: blocks compared, and blocks that were equal.
    let mut pair = vec![(0u32, 0u32); n * n];
    for i in 0..4000u64 {
        let o = off + if i < 2000 { i * 65536 } else { (len as u128 * (i - 2000) as u128 / 2000) as u64 / 4096 * 4096 };
        if o + 4096 > off + len || seen >= 600 {
            continue;
        }
        let b: Vec<Vec<u8>> = s.iter().map(|d| d.get(o, 4096)).collect();
        // Two blocks with contents at least, or the comparison proves nothing.
        let full = b.iter().filter(|b| !is_zero(b)).count();
        if full < 2 {
            continue;
        }
        seen += 1;
        let mut x = b[0].clone();
        b[1..].iter().for_each(|c| x.iter_mut().zip(c).for_each(|(a, b)| *a ^= b));
        xor += is_zero(&x) as u32;
        same += b.windows(2).all(|w| w[0] == w[1]) as u32;
        for i in 0..n {
            for j in (0..n).filter(|j| *j != i && !(is_zero(&b[i]) && is_zero(&b[*j]))) {
                pair[i * n + j].0 += 1;
                pair[i * n + j].1 += (b[i] == b[j]) as u32;
            }
        }
    }
    let most = |k: u32, of: u32| of >= 4 && k as f64 >= of as f64 * 0.95;
    let twins = (0..n).filter(|i| (0..n).any(|j| most(pair[i * n + j].1, pair[i * n + j].0))).count();
    Redundancy { xor: most(xor, seen) && n > 2, all_same: most(same, seen), twins }
}

fn geoms(n: usize, r: &Redundancy, missing: usize) -> Vec<Geom> {
    let total = n + missing;
    let mut v = vec![];
    let mut add = |level: i32, layouts: &[u32]| {
        for l in layouts {
            for c in 0..11 {
                let g = Geom { level, layout: *l, chunk: 4096 << c, disks: total };
                if g.valid() && missing <= g.spare() {
                    v.push(g);
                }
            }
        }
    };
    if missing == 0 {
        match r {
            Redundancy { all_same: true, .. } => v.push(Geom { level: 1, layout: 0, chunk: 0, disks: n }),
            Redundancy { twins, .. } if n > 2 && *twins == n => add(10, &[0x102]),
            Redundancy { xor: true, .. } => add(5, &[0, 1, 2, 3, 4, 5]),
            _ => {
                add(0, &[2]);
                add(6, &[2, 0, 1, 3, 5, 8, 9, 10, 16, 17, 18, 19]);
            }
        }
    } else if !r.all_same && !r.xor {
        add(5, &[2, 0, 1, 3, 5]);
        add(6, &[2, 0, 1, 3, 5, 8, 9, 10, 16, 17, 18, 19]);
        if r.twins + 1 >= n && n > 2 {
            add(10, &[0x102]);
        }
    }
    v
}

/// The best assignments of disks to positions for one geometry: (votes, order).
fn fit(g: &Geom, n: usize, votes: &[Vote], off: u64) -> Vec<(u32, Vec<Option<usize>>)> {
    let table = g.table();
    let mut h: HashMap<(u8, i64), Vec<u32>> = HashMap::new();
    for v in votes.iter().filter(|v| v.off >= off && (!v.twin || g.level == 10)) {
        for slot in 0..g.disks {
            if let Some(a) = g.address(&table, slot, v.off - off) {
                let c = a.wrapping_sub(v.claim) as i64;
                h.entry((v.kind, c)).or_insert_with(|| vec![0; n * g.disks])[v.disk * g.disks + slot] += 1;
            }
        }
    }
    // A volume may be in several pieces (MFT fragments, Btrfs chunks). Assignments are
    // proposed by the strongest constants and judged by all of them.
    let strength = |m: &Vec<u32>| (0..n).map(|d| *m[d * g.disks..][..g.disks].iter().max().unwrap_or(&0)).sum::<u32>();
    let mut top: Vec<(u32, &(u8, i64))> = h.iter().map(|(k, m)| (strength(m), k)).collect();
    top.sort_unstable_by(|a, b| b.cmp(a));
    let judge = |o: &[Option<usize>]| -> u32 {
        // Only constants many disks share: a disk on its own agrees with anything.
        top.iter().take(64).map(|t| {
            let m = &h[t.1];
            let v: Vec<u32> = o.iter().enumerate().filter_map(|(s, d)| d.map(|d| m[d * g.disks + s])).collect();
            if v.iter().filter(|x| **x > 0).count() * 2 > n.min(3) { v.iter().sum() } else { 0 }
        }).sum()
    };
    let mut orders: Vec<Vec<Option<usize>>> = top.iter().take(12).map(|t| assign(&h[t.1], n, g.disks)).collect();
    if g.disks <= 6 {
        // Few enough to judge them all; evidence from a small area leaves ties.
        orders = vec![vec![None; g.disks]];
        for d in 0..n {
            orders = orders.iter().flat_map(|o| (0..g.disks).filter(|s| o[*s].is_none()).map(|s| {
                let mut o = o.clone();
                o[s] = Some(d);
                o
            }).collect::<Vec<_>>()).collect();
        }
    }
    let mut v: Vec<(u32, Vec<Option<usize>>)> = orders.into_iter().map(|o| (judge(&o), o)).collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    v.dedup();
    let cut = v.first().map_or(0, |x| x.0) * 6 / 10;
    v.retain(|x| x.0 > cut);
    v.truncate(24);
    v
}
/// Maximum-weight assignment by dynamic programming over sets of used positions.
fn assign(m: &[u32], n: usize, slots: usize) -> Vec<Option<usize>> {
    let full = 1usize << slots;
    let mut best = vec![vec![None::<(u32, u8)>; full]; n + 1];
    best[0][0] = Some((0, 0));
    for d in 0..n {
        for set in 0..full {
            let Some((w, _)) = best[d][set] else { continue };
            for s in (0..slots).filter(|s| set >> s & 1 == 0) {
                let (to, v) = (set | 1 << s, w + m[d * slots + s]);
                if best[d + 1][to].is_none_or(|x| x.0 < v) {
                    best[d + 1][to] = Some((v, s as u8));
                }
            }
        }
    }
    let mut set = (0..full).filter(|s| best[n][*s].is_some()).max_by_key(|s| best[n][*s].map(|x| x.0)).unwrap_or(0);
    let mut order = vec![None; slots];
    for d in (0..n).rev() {
        let Some((_, s)) = best[d + 1][set] else { break };
        order[s as usize] = Some(d);
        set &= !(1 << s);
    }
    order
}

/// With redundancy to spare, leaving out one more disk must not change a thing.
fn consistent(spec: &Spec, disks: &[Disk]) -> bool {
    let gone = spec.order.iter().filter(|d| d.is_none()).count();
    if spec.g.level != 6 || gone > 1 {
        return true;
    }
    let (mut seen, mut same) = (0, 0);
    let (g, table) = (spec.g, spec.g.table());
    let Some(a) = spec.build(disks) else { return false };
    for leave in (0..g.disks).filter(|d| spec.order[*d].is_some()) {
        let mut less = spec.clone();
        less.order[leave] = None;
        let Some(b) = less.build(disks) else { return false };
        // Only what the disk left out would have held says anything.
        for row in 0..(a.len() / g.chunk).min((32 << 20) / g.chunk) {
            let Some(o) = g.address(&table, leave, row * g.chunk) else { continue };
            let x = a.get(o, 4096);
            if !is_zero(&x) {
                seen += 1;
                same += (b.get(o, 4096) == x) as u32;
            }
            if seen >= 60 * (leave as u32 + 1) {
                break;
            }
        }
    }
    seen < 10 || same * 10 >= seen * 9
}

/// Assemble and read for real: files whose contents hold together, and files broken.
#[derive(Default, Clone, Copy)]
struct Trial {
    good: usize,
    bad: usize,
    all: usize,
    whole: Option<bool>,
}
fn trial(spec: &Spec, disks: &[Disk]) -> Trial {
    let mut t = Trial::default();
    let Some(r) = spec.build(disks) else { return t };
    let src = Source::new(std::sync::Arc::new(r));
    let mut at = vec![0];
    at.extend(crate::storage::partitions(&src).iter().map(|p| p.start));
    for b in at {
        let Some(v) = crate::scan::guard(|| fs::open(&src, b)) else { continue };
        let (mut g, mut n) = (0, 0);
        // In an order that jumps all over the volume (7919 is prime).
        let count = v.files.len();
        let jump = if count % 7919 == 0 { 1 } else { 7919 };
        for f in (0..count.min(6000)).map(|i| &v.files[i * jump % count]).filter(|f| f.size > 0) {
            match crate::scan::guard(|| fs::contents(&src, f)) {
                Some(true) => g += 1,
                Some(false) if f.state == crate::model::State::Existing => n += 1,
                _ => {}
            }
            if g + n >= 400 || n >= 6 && n * 4 > g {
                break;
            }
        }
        t.good += g;
        t.bad += n;
        let here = v.files.iter().filter(|f| f.state == crate::model::State::Existing).count();
        t.all += here;
        if let Some(w) = fs::complete(&src, &v, here) {
            t.whole = Some(w && t.whole != Some(false));
        }
    }
    t
}

/// Disks joined end to end: each disk's constant is where it begins.
fn linear(disks: &[Disk], votes: &[Vote]) -> Option<Found> {
    let mut best: HashMap<(u8, usize), HashMap<i64, u32>> = HashMap::new();
    for v in votes {
        *best.entry((v.kind, v.disk)).or_default().entry(v.claim.wrapping_sub(v.off) as i64).or_default() += 1;
    }
    let kinds: std::collections::BTreeSet<u8> = votes.iter().map(|v| v.kind).collect();
    for k in kinds {
        let mut at: Vec<(i64, usize, u32)> = (0..disks.len()).filter_map(|d| best.get(&(k, d))?.iter().max_by_key(|x| *x.1).map(|x| (*x.0, d, *x.1))).collect();
        at.sort_unstable();
        if at.len() == disks.len() && at.windows(2).all(|w| (w[1].0 - w[0].0) as u64 == disks[w[0].1].len()) {
            let agree = at.iter().map(|a| a.2).sum();
            // Nothing is out of place on such a disk but for old copies. A few blocks that
            // happen to fit are a coincidence.
            let all = votes.iter().filter(|v| v.kind == k).count();
            if agree < 20 || (agree as usize) * 2 < all {
                continue;
            }
            let spec = Spec { g: Geom { level: -1, layout: 0, chunk: 0, disks: at.len() }, order: at.iter().map(|a| Some(a.1)).collect(), offset: 0 };
            return Some(Found { spec, agree, of: votes.len() as u32, next: 0, files: 0, bad: 0, all: 0, whole: None, sure: true });
        }
    }
    None
}

pub fn run(disks: &[Disk], say: &dyn Fn(&str)) -> Vec<Found> {
    let disks = &disks.iter().map(|d| Cached::new(d.clone(), 128)).collect::<Vec<_>>()[..];
    let n = disks.len();
    if !(2..=12).contains(&n) {
        return vec![];
    }
    // Disks that each hold a complete volume of their own are no array, unless they are
    // copies of each other.
    let own = disks.iter().filter(|d| {
        let mut at = vec![0];
        at.extend(crate::storage::partitions(&***d).iter().map(|p| p.start));
        at.iter().any(|b| fs::claimed(&***d, *b).is_some_and(|n| n > 0 && b + n <= d.len()))
    }).count();
    if own >= 2 && !redundancy(disks, 0).all_same {
        return vec![];
    }
    say("Sampling the disks");
    let mut all: Vec<Vote> = vec![];
    let samples: Vec<_> = std::thread::scope(|s| disks.iter().map(|d| s.spawn(move || sample(d))).collect::<Vec<_>>().into_iter().map(|h| h.join().unwrap_or_default()).collect());
    let mut exts = vec![];
    samples.iter().for_each(|s| Ext::find(s, &mut exts));
    let parts: Vec<Said> = std::thread::scope(|s| {
        let exts = &exts;
        let h: Vec<_> = samples.iter().enumerate().map(|(i, w)| s.spawn(move || {
            let mut v = Said::default();
            votes(i, w, exts, &mut v);
            v
        })).collect();
        h.into_iter().map(|h| h.join().unwrap_or_default()).collect()
    });
    let mut dirs: HashMap<u32, Vec<(usize, u64)>> = HashMap::new();
    for (d, p) in parts.iter().enumerate() {
        p.dir_is.iter().for_each(|x| dirs.entry(x.0).or_default().push((d, x.1)));
    }
    for (kind, no, claim) in parts.iter().flat_map(|p| &p.dir_at) {
        // More than one block of that name: old copies, or parity.
        if let Some([(disk, off)]) = dirs.get(no).map(Vec::as_slice) {
            all.extend([Vote { disk: *disk, off: *off, claim: *claim, kind: *kind, twin: false }; 4]);
        }
    }
    for p in parts.into_iter().map(|p| p.votes) {
        // Keep it even between disks, and quick.
        let k = p.len().div_ceil(40_000 / n).max(1);
        all.extend(p.into_iter().step_by(k));
    }
    drop(samples);
    let mut same: HashMap<(u8, u64, u64), usize> = HashMap::new();
    all.iter().for_each(|v| *same.entry((v.kind, v.claim, v.off)).or_default() |= 1 << v.disk);
    all.iter_mut().for_each(|v| v.twin = same[&(v.kind, v.claim, v.off)].count_ones() > 1);
    if let Some(f) = linear(disks, &all) {
        return vec![f];
    }

    say("Comparing arrangements");
    let t0 = std::time::Instant::now();
    let mut offsets = vec![0u64];
    offsets.extend([1u64, 2, 4, 8, 16, 32, 64, 128, 132].map(|m| m << 20)); // Linux md data areas
    offsets.extend([65536, 32256, 8192, 4096 * 64]);
    let mut out: Vec<Found> = vec![];
    offsets.extend(crate::storage::partitions(&*disks[0]).iter().map(|p| p.start));
    let mut seen = std::collections::HashSet::new();
    for off in offsets.into_iter().filter(|o| seen.insert(*o)) {
        let r = redundancy(disks, off);
        if r.all_same && out.is_empty() {
            let spec = Spec { g: Geom { level: 1, layout: 0, chunk: 0, disks: n }, order: (0..n).map(Some).collect(), offset: 0 };
            return vec![Found { spec, agree: 0, of: 0, next: 0, files: 0, bad: 0, all: 0, whole: None, sure: true }];
        }
        let mut list = geoms(n, &r, 0);
        list.extend(geoms(n, &r, 1));
        list.extend(geoms(n, &r, 2));
        let fits: Vec<(Geom, u32, Vec<Option<usize>>)> = std::thread::scope(|s| {
            let k = threads();
            let (list, all) = (&list, &all);
            let h: Vec<_> = (0..k).map(|t| s.spawn(move || list.iter().skip(t).step_by(k).flat_map(|g| fit(g, n, all, off).into_iter().map(|(v, o)| (*g, v, o))).collect::<Vec<_>>())).collect();
            h.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
        });
        let top = fits.iter().map(|f| f.1).max().unwrap_or(0);
        let mut now: Vec<Found> = fits.into_iter().filter(|f| f.1 >= 4 && f.1 * if f.0.parity() > 0 { 5 } else { 2 } >= top).map(|(g, agree, order)| Found { spec: Spec { g, order, offset: off }, agree, of: all.len() as u32, next: 0, files: 0, bad: 0, all: 0, whole: None, sure: false }).collect();
        now.sort_by_key(|f| std::cmp::Reverse(f.agree));
        // An array that only lacks its parity disk reads the same without it.
        now.retain(|f| f.spec.g.parity() == 0 || (0..f.spec.g.disks).all(|d| f.spec.order[d].is_some() || f.spec.g.table().iter().any(|r| r[d].is_some())));
        now.truncate(600);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let list = &now;
        let res: Vec<(usize, Trial)> = std::thread::scope(|s| {
            let h: Vec<_> = (0..threads()).map(|_| s.spawn(|| {
                let mut v = vec![];
                while t0.elapsed().as_secs() < 90 {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(f) = list.get(i) else { break };
                    v.push((i, if consistent(&f.spec, disks) { trial(&f.spec, disks) } else { Trial::default() }));
                }
                v
            })).collect();
            h.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
        });
        for (i, r) in res {
            (now[i].files, now[i].bad, now[i].all, now[i].whole) = (r.good, r.bad, r.all, r.whole);
        }
        if std::env::var_os("XDISK_DEBUG").is_some() {
            eprintln!("offset {off}: {} candidates, {:.1} s", now.len(), t0.elapsed().as_secs_f32());
            now.iter().filter(|f| f.files > 0).take(12).for_each(|f| eprintln!("  {} agree {} files {} bad {} all {} whole {:?}", f.spec, f.agree, f.files, f.bad, f.all, f.whole));
        }
        out.extend(now);
        rank(&mut out);
        if out.first().is_some_and(proven) || t0.elapsed().as_secs() > 120 {
            break;
        }
    }
    if !out.first().is_some_and(proven) {
        // Too little records its position, or a better arrangement may exist. Try every order and see whether files come out.
        say("Trying every order");
        out.extend(blind(disks));
        rank(&mut out);
    }
    out.truncate(12);
    // Two names may describe the same array.
    let top = out.first().and_then(|f| f.spec.build(disks));
    let mut i = 0;
    out.retain(|f| {
        i += 1;
        i == 1 || !top.as_ref().zip(f.spec.build(disks)).is_some_and(|(a, b)| equal(a, &b))
    });
    rank(&mut out);
    out.truncate(5);
    out
}

fn threads() -> usize {
    std::thread::available_parallelism().map_or(4, |n| n.get())
}
/// Whether two arrangements give the same contents, by samples all over them.
fn equal(a: &crate::raid::Raid, b: &crate::raid::Raid) -> bool {
    let n = a.len();
    n == b.len() && (0..2000u64).all(|i| {
        let o = if i < 1000 { i * 4096 } else { (n as u128 * (i - 1000) as u128 / 1000) as u64 / 4096 * 4096 };
        a.get(o, 4096) == b.get(o, 4096)
    })
}

/// Good enough to stop looking. Small files open under wrong layouts too, wherever their
/// stripe happens to be in place, so a number of files alone is not.
fn proven(f: &Found) -> bool {
    f.sure && (f.whole == Some(true) || f.agree as u64 * 10 > f.next as u64 * 13)
}
fn rank(v: &mut Vec<Found>) {
    // The same layout may have come up twice.
    let mut seen = std::collections::HashMap::new();
    for f in v.iter() {
        let a: &mut u32 = seen.entry(f.spec.to_string()).or_default();
        *a = (*a).max(f.agree);
    }
    v.retain_mut(|f| seen.remove(&f.spec.to_string()).map(|a| f.agree = a).is_some());
    let gaps = |f: &Found| f.spec.order.iter().filter(|d| d.is_none()).count();
    // How much of the volume a layout makes readable, going by the files tried.
    let points = |f: &Found| (f.all.max(f.files) * f.files / (f.files + f.bad).max(1)) as i64 - 20 * f.bad as i64;
    v.sort_by_key(|f| (std::cmp::Reverse(points(f)), std::cmp::Reverse(f.agree), gaps(f)));
    let next = v.get(1).map_or((0, 0), |f| (f.agree, points(f)));
    if let Some(f) = v.first_mut() {
        f.next = next.0;
        // Files that open are the proof. A tie between two geometries is not.
        let clear = points(f) * 10 > next.1.max(0) * 11 || f.agree as u64 * 10 > next.0 as u64 * 13;
        // The volume's own counters or checksums must agree; without any, the positions must.
        let fits = f.whole.unwrap_or(f.agree >= 20 && f.agree as u64 * 10 > next.0 as u64 * 13);
        f.sure = f.files >= 8 && f.bad * 50 <= f.files && clear && fits;
    }
}

fn blind(disks: &[Disk]) -> Vec<Found> {
    let t0 = std::time::Instant::now();
    let r = redundancy(disks, 0);
    let mut out = every_order(disks, geoms(disks.len(), &r, 0), 0, t0);
    if !out.iter().any(|f| f.files >= 8 && f.bad == 0 && f.whole != Some(false)) {
        out.extend(every_order(disks, geoms(disks.len(), &r, 1), 1, t0));
    }
    if disks.len() <= 3 && !out.iter().any(|f| f.files >= 8 && f.bad == 0 && f.whole != Some(false)) {
        out.extend(every_order(disks, geoms(disks.len(), &r, 2), 2, t0));
    }
    out
}
fn every_order(disks: &[Disk], geoms: Vec<Geom>, missing: usize, t0: std::time::Instant) -> Vec<Found> {
    let (here, n) = (disks.len(), disks.len() + missing);
    let mut orders: Vec<Vec<usize>> = vec![vec![]];
    for _ in 0..n {
        orders = orders.iter().flat_map(|o| (0..n).filter(|i| !o.contains(i)).map(|i| [&o[..], &[i]].concat()).collect::<Vec<_>>()).collect();
        if orders.len() > 5040 {
            return vec![];
        }
    }
    // Missing disks are all alike.
    orders.retain(|o| o.iter().filter(|d| **d >= here).is_sorted());
    // The member with the partition table or boot sector comes first in most layouts.
    let starts: Vec<usize> = (0..here).filter(|d| has(&disks[*d].get(0, 2048), 510, b"\x55\xAA") || fs::known(&disks[*d].get(0, 4096))).collect();
    let mut out: Vec<Found> = vec![];
    for g in geoms {
        for o in &orders {
            if t0.elapsed().as_secs() > 60 {
                break;
            }
            let first = g.row(0).data[0];
            if starts.len() == 1 && o[first] != starts[0] && o[first] < here {
                continue;
            }
            let spec = Spec { g, order: o.iter().map(|d| (*d < here).then_some(*d)).collect(), offset: 0 };
            let t = trial(&spec, disks);
            if t.good > 0 {
                out.push(Found { spec, agree: 0, of: 0, next: 0, files: t.good, bad: t.bad, all: t.all, whole: t.whole, sure: false });
            }
        }
    }
    out
}

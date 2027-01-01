//! Striped, mirrored and parity arrays, read without the operating system's help.
//! Missing members and unreadable sectors are rebuilt from redundancy.

use crate::source::{clip, Dev, Disk, Rd};

/// Sum and product tables of GF(256) with the RAID-6 polynomial 0x11d.
struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}
const fn gf() -> Gf {
    let (mut exp, mut log) = ([0u8; 512], [0u8; 256]);
    let (mut x, mut i) = (1u16, 0);
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    Gf { exp, log }
}
static GF: Gf = gf();
fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 { 0 } else { GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize] }
}
fn inv(a: u8) -> u8 {
    GF.exp[255 - GF.log[a as usize] as usize]
}
fn pow2(n: usize) -> u8 {
    GF.exp[n % 255]
}
fn xor(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}
fn mul_xor(a: &mut [u8], b: &[u8], k: u8) {
    let mut t = [0u8; 256];
    for (i, v) in t.iter_mut().enumerate() {
        *v = mul(i as u8, k);
    }
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= t[*y as usize];
    }
}

/// Array geometry. `level` and `layout` use the numbering of Linux md; level -1 is
/// a plain concatenation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Geom {
    pub level: i32,
    pub layout: u32,
    pub chunk: u64,
    pub disks: usize,
}

pub struct Row {
    /// Parity member, for levels 4, 5 and 6.
    pub p: Option<usize>,
    pub q: Option<usize>,
    /// Member holding data chunk `i` of the row.
    pub data: Vec<usize>,
}

const LAYOUT5: [&str; 6] = ["la", "ra", "ls", "rs", "first", "last"];
const LAYOUT6: [&str; 9] = ["la", "ra", "ls", "rs", "first", "last", "zr", "nr", "nc"];

/// An array described in words: `raid5,ls,64K,0/1/-/2,+1M`. The order lists the given
/// disks by position, `-` being one that is missing; `+` is where data begins.
#[derive(Clone, Debug, PartialEq)]
pub struct Spec {
    pub g: Geom,
    pub order: Vec<Option<usize>>,
    pub offset: u64,
}
pub fn size_text(n: u64) -> String {
    match n {
        n if n > 0 && n % (1 << 20) == 0 => format!("{}M", n >> 20),
        n if n > 0 && n % 1024 == 0 => format!("{}K", n >> 10),
        n => n.to_string(),
    }
}
fn size(s: &str) -> Option<u64> {
    let (n, k) = match s.to_ascii_uppercase().strip_suffix(['K', 'M', 'G']) {
        Some(n) => (n.to_string(), match s.as_bytes()[s.len() - 1].to_ascii_uppercase() {
            b'K' => 10,
            b'M' => 20,
            _ => 30,
        }),
        None => (s.to_string(), 0),
    };
    n.parse::<u64>().ok()?.checked_mul(1 << k)
}
impl std::fmt::Display for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let g = &self.g;
        let layout = match (g.level, g.layout) {
            (5, n) => LAYOUT5[n as usize % 6].to_string(),
            (6, n @ 0..=5) => LAYOUT6[n as usize].to_string(),
            (6, n @ 8..=10) => LAYOUT6[n as usize - 2].to_string(),
            (6, n) => format!("{}6", LAYOUT5[(n as usize - 16) % 6]),
            (10, n) => format!("{}{}", if n & 255 > 1 { "n" } else if n >> 16 & 1 == 1 { "o" } else { "f" }, g.copies()),
            _ => "-".into(),
        };
        let order: Vec<String> = self.order.iter().map(|d| d.map_or("-".into(), |d| d.to_string())).collect();
        let level = if g.level < 0 { "linear".into() } else { format!("raid{}", g.level) };
        write!(f, "{level},{layout},{},{}", size_text(g.chunk), order.join("/"))?;
        if self.offset > 0 { write!(f, ",+{}", size_text(self.offset)) } else { Ok(()) }
    }
}
impl std::str::FromStr for Spec {
    type Err = String;
    fn from_str(s: &str) -> Result<Spec, String> {
        let bad = |w: &str| format!("RAID settings: {w}. Example: raid5,ls,64K,0/1/-/2");
        let p: Vec<&str> = s.split(',').map(str::trim).collect();
        if p.len() < 4 {
            return Err(bad("level, layout, stripe size and disk order are needed"));
        }
        let level = match p[0] {
            "linear" => -1,
            l => l.strip_prefix("raid").and_then(|n| n.parse().ok()).ok_or_else(|| bad("unknown level"))?,
        };
        let find = |t: &[&str], w: &str| t.iter().position(|x| *x == w).map(|i| i as u32);
        let layout = match level {
            5 => find(&LAYOUT5, p[1]),
            6 => match p[1].strip_suffix('6') {
                Some(l) => find(&LAYOUT5[..5], l).map(|i| i + 16),
                None => find(&LAYOUT6, p[1]).map(|i| if i > 5 { i + 2 } else { i }),
            },
            10 => p[1].get(1..).and_then(|n| n.parse::<u32>().ok()).filter(|n| (2..=16).contains(n)).and_then(|n| match &p[1][..1] {
                "n" => Some(0x100 | n),
                "f" => Some(n << 8 | 1),
                "o" => Some(0x10000 | n << 8 | 1),
                _ => None,
            }),
            0 => Some(2),
            _ => Some(0),
        }
        .ok_or_else(|| bad("unknown layout"))?;
        let order = p[3].split('/').map(|d| if d == "-" { Ok(None) } else { d.parse().map(Some).map_err(|_| bad("unreadable disk order")) }).collect::<Result<Vec<_>, _>>()?;
        let offset = match p.get(4) {
            Some(o) => size(o.trim_start_matches('+')).ok_or_else(|| bad("unreadable start offset"))?,
            None => 0,
        };
        let g = Geom { level, layout, chunk: size(p[2]).ok_or_else(|| bad("unreadable stripe size"))?, disks: order.len() };
        let mut used: Vec<usize> = order.iter().flatten().copied().collect();
        let n = used.len();
        used.sort_unstable();
        used.dedup();
        if !g.valid() || used.len() != n {
            return Err(bad("these values do not fit together"));
        }
        Ok(Spec { g, order, offset })
    }
}
impl Spec {
    pub fn build(&self, disks: &[Disk]) -> Option<Raid> {
        if self.order.iter().flatten().any(|d| *d >= disks.len()) {
            return None;
        }
        let m: Vec<Option<Disk>> = self.order.iter().map(|d| d.map(|d| crate::source::Map::slice(&disks[d], self.offset, u64::MAX))).collect();
        let sizes = m.iter().map(|d| d.as_ref().map_or(0, |d| d.len())).collect();
        Raid::new(self.g, m, sizes, None)
    }
    pub fn title(&self) -> String {
        let n = self.order.iter().filter(|d| d.is_none()).count();
        let name = if self.g.level < 0 { "Disks joined end to end".into() } else { format!("RAID {}, {} stripes", self.g.level, size_text(self.g.chunk)) };
        let name = if self.g.level == 1 { "RAID 1 mirror".into() } else { name };
        if n > 0 { format!("{name}, {n} disk{} missing", if n == 1 { "" } else { "s" }) } else { name }
    }
}

impl Geom {
    pub fn parity(&self) -> usize {
        match self.level {
            4 | 5 => 1,
            6 => 2,
            _ => 0,
        }
    }
    /// How many members may be absent without losing data (at best, for RAID 10).
    pub fn spare(&self) -> usize {
        match self.level {
            1 => self.disks - 1,
            10 => self.copies() - 1,
            _ => self.parity(),
        }
    }
    fn copies(&self) -> usize {
        (((self.layout & 255) * (self.layout >> 8 & 255)) as usize).max(1)
    }
    pub fn valid(&self) -> bool {
        let n = self.disks;
        let min = match self.level {
            -1 | 0 | 1 => 1,
            4 | 5 => 2,
            6 => 4,
            10 => 2,
            _ => return false,
        };
        let layout = match self.level {
            5 => self.layout <= 5,
            6 => matches!(self.layout, 0..=5 | 8..=10 | 16..=20),
            10 => {
                let near = (self.layout & 255) as usize;
                self.copies() <= n && self.copies() > 1 && self.layout >> 17 == 0 && (near == self.copies() || n % near == 0)
            }
            _ => true,
        };
        (min..=256).contains(&n) && layout && (matches!(self.level, -1 | 1) || self.chunk >= 512 && self.chunk % 512 == 0 && self.chunk <= 1 << 30)
    }
    /// Member order of stripe row `s`.
    pub fn row(&self, s: u64) -> Row {
        let n = self.disks;
        let all = |skip: &[usize]| (0..n).filter(|i| !skip.contains(i)).collect::<Vec<_>>();
        let (p, q, data) = match self.level {
            4 => (Some(n - 1), None, all(&[n - 1])),
            5 => {
                let back = n - 1 - (s % n as u64) as usize;
                let fwd = (s % n as u64) as usize;
                let p = [back, fwd, back, fwd, 0, n - 1][self.layout.min(5) as usize];
                let data = if matches!(self.layout, 2 | 3) { (0..n - 1).map(|i| (p + 1 + i) % n).collect() } else { all(&[p]) };
                (Some(p), None, data)
            }
            6 if self.layout >= 16 => {
                // RAID 5 on all but the last member, which holds Q.
                let r = Geom { level: 5, layout: self.layout - 16, disks: n - 1, ..*self }.row(s);
                (r.p, Some(n - 1), r.data)
            }
            6 => {
                let m = (s % n as u64) as usize;
                let (p, q) = match self.layout {
                    0 | 2 => (n - 1 - m, (n - m) % n),
                    1 | 3 => (m, (m + 1) % n),
                    4 => (0, 1),
                    5 => (n - 2, n - 1),
                    8 => (m, (m + 1) % n),
                    9 => {
                        let p = n - 1 - ((s + 1) % n as u64) as usize;
                        (p, (p + 1) % n)
                    }
                    _ => {
                        let p = n - 1 - m;
                        (p, (p + n - 1) % n)
                    }
                };
                let data = match self.layout {
                    2 | 3 => (0..n - 2).map(|i| (p + 2 + i) % n).collect(),
                    10 => (0..n - 2).map(|i| (p + 1 + i) % n).collect(),
                    _ => all(&[p, q]),
                };
                (Some(p), Some(q), data)
            }
            _ => (None, None, all(&[])),
        };
        Row { p, q, data }
    }
    /// Exponent of a member's chunk in the Q polynomial.
    fn power(&self, r: &Row, disk: usize) -> usize {
        let (p, q) = (r.p.unwrap_or(usize::MAX), r.q.unwrap_or(0));
        if self.level == 6 && matches!(self.layout, 8..=10) {
            return disk; // DDF counts every member, parity included
        }
        (0..self.disks).map(|i| (q + 1 + i) % self.disks).filter(|&i| i != p && i != q).position(|i| i == disk).unwrap_or(0)
    }
    /// For each member position, which data chunk of the row it holds, by row number
    /// modulo the table's length. None is parity.
    pub fn table(&self) -> Vec<Vec<Option<u64>>> {
        let period = if self.level == 6 && self.layout >= 16 { self.disks - 1 } else { self.disks };
        let period = if matches!(self.level, 0 | 4) { 1 } else { period };
        (0..period as u64).map(|s| {
            let r = self.row(s);
            (0..self.disks).map(|d| r.data.iter().position(|&x| x == d).map(|i| i as u64)).collect()
        }).collect()
    }
    /// Array address of byte `off` of the member in position `slot`; None for parity.
    pub fn address(&self, t: &[Vec<Option<u64>>], slot: usize, off: u64) -> Option<u64> {
        match self.level {
            1 => Some(off),
            10 => {
                let near = (self.layout & 255) as u64;
                let n = off / self.chunk * self.disks as u64 + slot as u64;
                Some(n / near * self.chunk + off % self.chunk)
            }
            _ => {
                let s = off / self.chunk;
                let i = t[(s % t.len() as u64) as usize][slot]?;
                Some((s * (self.disks - self.parity()) as u64 + i) * self.chunk + off % self.chunk)
            }
        }
    }
}

pub struct Raid {
    pub g: Geom,
    members: Vec<Option<Disk>>,
    /// Data bytes used on each member.
    sizes: Vec<u64>,
    /// RAID 0 over unequal disks: (array start, array end, member start, members).
    zones: Vec<(u64, u64, u64, Vec<usize>)>,
    len: u64,
}

impl Raid {
    /// `members` start at their first data byte. `per` is the data size per member
    /// for levels that need equal members; `total` overrides the array size.
    pub fn new(g: Geom, members: Vec<Option<Disk>>, sizes: Vec<u64>, total: Option<u64>) -> Option<Raid> {
        if !g.valid() || members.len() != g.disks || sizes.len() != g.disks {
            return None;
        }
        let min = sizes.iter().copied().filter(|&s| s > 0).min()?;
        let mut zones = vec![];
        let len = match g.level {
            -1 => sizes.iter().sum(),
            1 => min,
            0 => {
                let sz: Vec<u64> = sizes.iter().map(|s| if *s == 0 { min } else { *s } / g.chunk * g.chunk).collect();
                let (mut at, mut from) = (0u64, 0u64);
                while let Some(next) = sz.iter().copied().filter(|&s| s > from).min() {
                    let who: Vec<usize> = (0..g.disks).filter(|&i| sz[i] > from).collect();
                    let n = (next - from).checked_mul(who.len() as u64)?;
                    zones.push((at, at + n, from, who));
                    at += n;
                    from = next;
                }
                at
            }
            10 => {
                let (near, far) = ((g.layout & 255) as u64, (g.layout >> 8 & 255) as u64);
                let per = min / g.chunk / far; // rows in one far section
                let per = if g.layout >> 16 & 1 == 1 { min / g.chunk / far * far / far } else { per };
                per.checked_mul(g.disks as u64)? / near * g.chunk
            }
            _ => (min / g.chunk).checked_mul((g.disks - g.parity()) as u64)? * g.chunk,
        };
        let len = total.map_or(len, |t| t.min(len));
        (len > 0).then_some(Raid { g, members, sizes, zones, len })
    }

    fn member(&self, d: usize, off: u64, buf: &mut [u8]) -> u64 {
        match &self.members[d] {
            Some(m) => m.read(off, buf),
            None => {
                buf.fill(0);
                buf.len() as u64
            }
        }
    }

    /// One chunk-bounded read from a parity array.
    fn stripe(&self, r: &Row, d: usize, off: u64, buf: &mut [u8]) -> u64 {
        let bad = self.member(d, off, buf);
        if bad == 0 {
            return 0;
        }
        // Rebuild sector by sector once disks are only partly unreadable, so two
        // disks with bad spots in different places still yield everything.
        let mut t = vec![0; buf.len()];
        if (self.members[d].is_none() || buf.len() <= 4096) && self.rebuild(r, d, off, &mut t) {
            buf.copy_from_slice(&t);
            return 0;
        }
        if buf.len() > 4096 {
            return buf.chunks_mut(4096).enumerate().map(|(i, c)| self.stripe(r, d, off + i as u64 * 4096, c)).sum();
        }
        bad
    }

    fn rebuild(&self, r: &Row, d: usize, off: u64, out: &mut [u8]) -> bool {
        let n = out.len();
        let mut ok: Vec<(usize, Vec<u8>)> = vec![];
        let mut gone = vec![];
        for &i in r.data.iter().filter(|&&i| i != d) {
            let mut b = vec![0; n];
            if self.member(i, off, &mut b) == 0 { ok.push((i, b)) } else { gone.push(i) }
        }
        let read = |i: Option<usize>| {
            let mut b = vec![0; n];
            i.filter(|&i| self.member(i, off, &mut b) == 0).map(|_| b)
        };
        let p = read(r.p);
        if gone.is_empty() {
            if let Some(p) = &p {
                out.copy_from_slice(p);
                ok.iter().for_each(|b| xor(out, &b.1));
                return true;
            }
        }
        let Some(mut q) = (if r.q.is_some() && gone.len() <= 1 { read(r.q) } else { None }) else { return false };
        for (i, b) in &ok {
            mul_xor(&mut q, b, pow2(self.g.power(r, *i)));
        }
        let gd = pow2(self.g.power(r, d));
        out.fill(0);
        match (gone.first(), p) {
            (None, _) => mul_xor(out, &q, inv(gd)),
            (Some(&e), Some(mut p)) => {
                // D + E = P, gd*D + ge*E = Q  =>  D = (Q + ge*P) / (gd + ge)
                ok.iter().for_each(|b| xor(&mut p, &b.1));
                let ge = pow2(self.g.power(r, e));
                mul_xor(&mut q, &p, ge);
                mul_xor(out, &q, inv(gd ^ ge));
            }
            _ => return false,
        }
        true
    }

    /// Any copy will do; prefer one without errors.
    fn mirror(&self, copies: &[(usize, u64)], buf: &mut [u8]) -> u64 {
        let mut best = u64::MAX;
        for &(d, o) in copies.iter().filter(|c| self.members[c.0].is_some()) {
            let mut t = vec![0; buf.len()];
            let bad = self.member(d, o, &mut t);
            if bad < best {
                buf.copy_from_slice(&t);
                best = bad;
            }
            if bad == 0 {
                return 0;
            }
        }
        if best > 0 && best != u64::MAX && buf.len() > 4096 {
            return buf.chunks_mut(4096).enumerate().map(|(i, c)| self.mirror(&copies.iter().map(|x| (x.0, x.1 + i as u64 * 4096)).collect::<Vec<_>>(), c)).sum();
        }
        if best == u64::MAX {
            buf.fill(0);
            return buf.len() as u64;
        }
        best
    }
}

impl Dev for Raid {
    fn sector(&self) -> usize {
        self.members.iter().flatten().map(|d| d.sector()).max().unwrap_or(512)
    }
}
impl Rd for Raid {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (avail, mut bad) = clip(self.len, off, buf);
        let g = &self.g;
        let mut done = 0;
        while done < avail {
            let pos = off + done as u64;
            let left = avail - done;
            let n;
            match g.level {
                1 => {
                    n = left.min(1 << 20);
                    let c: Vec<_> = (0..g.disks).map(|i| (i, pos)).collect();
                    bad += self.mirror(&c, &mut buf[done..done + n]);
                }
                -1 => {
                    let (mut i, mut o) = (0, pos);
                    while o >= self.sizes[i] {
                        o -= self.sizes[i];
                        i += 1;
                    }
                    n = left.min((self.sizes[i] - o) as usize);
                    bad += self.member(i, o, &mut buf[done..done + n]);
                }
                _ => {
                    let (c, o) = (pos / g.chunk, pos % g.chunk);
                    n = left.min((g.chunk - o) as usize);
                    let b = &mut buf[done..done + n];
                    bad += match g.level {
                        0 => {
                            let z = &self.zones[self.zones.partition_point(|z| z.1 <= pos)];
                            let c = (pos - z.0) / g.chunk;
                            // Linux before 3.14 chose the disk by absolute position (layout 1).
                            let pick = if g.layout == 1 { pos / g.chunk } else { c };
                            self.member(z.3[(pick % z.3.len() as u64) as usize], z.2 + c / z.3.len() as u64 * g.chunk + o, b)
                        }
                        10 => self.mirror(&self.ten(c).into_iter().map(|(d, r)| (d, r * g.chunk + o)).collect::<Vec<_>>(), b),
                        _ => {
                            let w = (g.disks - g.parity()) as u64;
                            let r = g.row(c / w);
                            self.stripe(&r, r.data[(c % w) as usize], c / w * g.chunk + o, b)
                        }
                    };
                }
            }
            done += n;
        }
        bad
    }
}
impl Raid {
    /// Is there a source for every byte, going by which members are present?
    pub fn whole(&self) -> bool {
        let gone = self.members.iter().filter(|m| m.is_none()).count();
        match self.g.level {
            10 => (0..self.g.disks as u64).all(|c| self.ten(c).iter().any(|m| self.members[m.0].is_some())),
            _ => gone <= self.g.spare(),
        }
    }
    /// Where the copies of data chunk `c` of a RAID 10 live: (member, chunk row).
    fn ten(&self, c: u64) -> Vec<(usize, u64)> {
        let (near, far, offset) = ((self.g.layout & 255) as u64, (self.g.layout >> 8 & 255) as u64, self.g.layout >> 16 & 1 == 1);
        let n = self.g.disks as u64;
        let min = self.sizes.iter().copied().filter(|&s| s > 0).min().unwrap_or(0);
        let section = min / self.g.chunk / far;
        let (row, first) = (c * near / n, c * near % n);
        let mut v = vec![];
        for f in 0..far {
            for k in 0..near {
                // A copy set may wrap onto the next row.
                let s = first + k;
                let (d, r) = (s % n, row + s / n);
                let d = (d + f * near) % n;
                v.push((d as usize, if offset { r * far + f } else { r + f * section }));
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    struct Mem(Vec<u8>);
    impl Dev for Mem {}
    impl Rd for Mem {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read(&self, o: u64, b: &mut [u8]) -> u64 {
            let (a, m) = clip(self.len(), o, b);
            b[..a].copy_from_slice(&self.0[o as usize..o as usize + a]);
            m
        }
    }
    #[test]
    fn spec_text() {
        for t in ["raid5,ls,64K,0/1/-/2", "raid6,nr,1M,0/1/2/3/4,+1M", "raid6,la6,4K,3/1/2/0", "raid10,f2,512K,1/0/2", "raid10,o2,512K,1/0/2", "raid10,n2,512K,1/0/2/3", "raid1,-,0,0/1", "raid0,-,512,0/1", "linear,-,0,1/0"] {
            assert_eq!(t.parse::<Spec>().unwrap().to_string(), t);
        }
        for t in ["", "raid5", "raid5,ls,64K,0/0/1", "raid5,ls,0,0/1/2", "raid7,ls,64K,0/1/2", "raid6,ls,64K,0/1/2", "raid5,ls,64K,x/1"] {
            assert!(t.parse::<Spec>().is_err(), "{t}");
        }
    }
    /// Build an array by the same row map, drop every allowed set of members, read back.
    #[test]
    fn rebuild_every_loss() {
        let (chunk, rows, n) = (512usize, 12usize, 5usize);
        for (level, layouts) in [(5, vec![0, 1, 2, 3, 4, 5]), (6, vec![0, 1, 2, 3, 4, 5, 8, 9, 10, 16, 17, 18, 19, 20]), (4, vec![0])] {
            for layout in layouts {
                let g = Geom { level, layout, chunk: chunk as u64, disks: n };
                let w = n - g.parity();
                let data: Vec<u8> = (0..w * rows * chunk).map(|i| (i * 7 + i / 251 * 13 + 5) as u8).collect();
                let mut m = vec![vec![0u8; rows * chunk]; n];
                for s in 0..rows {
                    let r = g.row(s as u64);
                    let mut all = r.data.clone();
                    all.extend(r.p);
                    all.extend(r.q);
                    all.sort_unstable();
                    assert_eq!(all, (0..n).collect::<Vec<_>>(), "{g:?} row {s}");
                    let (mut p, mut q) = (vec![0; chunk], vec![0; chunk]);
                    for (i, &d) in r.data.iter().enumerate() {
                        let c = &data[(s * w + i) * chunk..][..chunk];
                        m[d][s * chunk..][..chunk].copy_from_slice(c);
                        xor(&mut p, c);
                        mul_xor(&mut q, c, pow2(g.power(&r, d)));
                        assert_eq!(g.address(&g.table(), d, (s * chunk) as u64 + 3), Some(((s * w + i) * chunk) as u64 + 3));
                    }
                    m[r.p.unwrap()][s * chunk..][..chunk].copy_from_slice(&p);
                    if let Some(x) = r.q {
                        m[x][s * chunk..][..chunk].copy_from_slice(&q);
                    }
                }
                for a in 0..n {
                    for b in a..n {
                        if a != b && level != 6 {
                            continue;
                        }
                        let mem = m.iter().enumerate().map(|(i, v)| (i != a && i != b).then(|| Arc::new(Mem(v.clone())) as Disk)).collect();
                        let r = Raid::new(g, mem, vec![(rows * chunk) as u64; n], None).unwrap();
                        let mut out = vec![0; data.len()];
                        assert_eq!(r.read(0, &mut out), 0, "{g:?} without {a},{b}");
                        assert!(out == data, "{g:?} without {a},{b}");
                    }
                }
            }
        }
    }
}

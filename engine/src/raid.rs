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
    /// Array address of byte `off` of member `disk`; None for parity.
    pub fn address(&self, disk: usize, off: u64) -> Option<u64> {
        match self.level {
            1 => Some(off),
            0 | 4 | 5 | 6 => {
                let (s, o) = (off / self.chunk, off % self.chunk);
                let w = (self.disks - self.parity()) as u64;
                let i = if self.level == 0 { disk } else { self.row(s).data.iter().position(|&d| d == disk)? };
                Some((s * w + i as u64) * self.chunk + o)
            }
            10 if self.layout >> 8 == 1 => {
                // near copies
                let near = (self.layout & 255) as u64;
                let slot = off / self.chunk * self.disks as u64 + disk as u64;
                Some(slot / near * self.chunk + off % self.chunk)
            }
            _ => None,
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
                        assert_eq!(g.address(d, (s * chunk) as u64 + 3), Some(((s * w + i) * chunk) as u64 + 3));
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

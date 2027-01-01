//! Bounds-safe byte accessors (out-of-range reads yield 0) and small helpers.
//! Everything read from a disk is untrusted, so nothing here may panic.

macro_rules! getter {
    ($name:ident, $t:ty, $n:expr, $from:ident) => {
        pub fn $name(b: &[u8], o: usize) -> $t {
            match o.checked_add($n).and_then(|e| b.get(o..e)) {
                Some(s) => <$t>::$from(s.try_into().unwrap()),
                None => 0,
            }
        }
    };
}
getter!(le16, u16, 2, from_le_bytes);
getter!(le32, u32, 4, from_le_bytes);
getter!(le64, u64, 8, from_le_bytes);
getter!(be16, u16, 2, from_be_bytes);
getter!(be32, u32, 4, from_be_bytes);
getter!(be64, u64, 8, from_be_bytes);

pub fn u8at(b: &[u8], o: usize) -> u8 {
    b.get(o).copied().unwrap_or(0)
}

pub fn slice(b: &[u8], o: usize, n: usize) -> &[u8] {
    o.checked_add(n).and_then(|e| b.get(o..e)).unwrap_or(&[])
}

pub fn has(b: &[u8], o: usize, pat: &[u8]) -> bool {
    slice(b, o, pat.len()) == pat
}

pub fn is_zero(b: &[u8]) -> bool {
    let (a, m, z) = unsafe { b.align_to::<u64>() };
    a.iter().all(|&x| x == 0) && m.iter().all(|&x| x == 0) && z.iter().all(|&x| x == 0)
}

pub fn utf16(b: &[u8], big: bool) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) })
        .collect();
    String::from_utf16_lossy(&u)
}

pub fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.is_empty() || h.len() < n.len() {
        return None;
    }
    let first = n[0];
    let last = h.len() - n.len();
    let mut i = 0;
    while i <= last {
        match h[i..=last].iter().position(|&c| c == first) {
            None => return None,
            Some(p) => {
                i += p;
                if &h[i..i + n.len()] == n {
                    return Some(i);
                }
                i += 1;
            }
        }
    }
    None
}

const fn crc_table(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { poly ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table(0xEDB88320);

pub fn crc32_update(mut c: u32, b: &[u8]) -> u32 {
    for &x in b {
        c = CRC[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c
}
pub fn crc32(b: &[u8]) -> u32 {
    !crc32_update(!0, b)
}

/// CRC-32C (Castagnoli), without the final inversion.
pub fn crc32c(mut c: u32, b: &[u8]) -> u32 {
    static T: [u32; 256] = crc_table(0x82F63B78);
    for &x in b {
        c = T[((c ^ x as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
pub fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

/// DOS date/time. `utc_off` is minutes east of UTC; None means local time.
pub fn dos_time(date: u16, time: u16, utc_off: Option<i64>) -> i64 {
    let (y, m, d) = (1980 + (date >> 9) as i64, ((date >> 5) & 15) as i64, (date & 31) as i64);
    if !(1..=12).contains(&m) || d == 0 {
        return 0;
    }
    let (hh, mm, ss) = ((time >> 11) as i64, ((time >> 5) & 63) as i64, ((time & 31) * 2) as i64);
    match utc_off {
        Some(o) => days(y, m, d) * 86400 + hh * 3600 + mm * 60 + ss - o * 60,
        None => unsafe {
            let mut tm: libc::tm = std::mem::zeroed();
            tm.tm_year = (y - 1900) as i32;
            tm.tm_mon = (m - 1) as i32;
            tm.tm_mday = d as i32;
            tm.tm_hour = hh as i32;
            tm.tm_min = mm as i32;
            tm.tm_sec = ss as i32;
            tm.tm_isdst = -1;
            libc::mktime(&mut tm) as i64
        },
    }
}

/// Sorted, merged set of byte ranges.
#[derive(Default, Clone, Debug)]
pub struct Ranges {
    v: Vec<(u64, u64)>,
}
impl Ranges {
    pub fn push(&mut self, off: u64, len: u64) {
        if len > 0 {
            let end = off.saturating_add(len);
            if let Some(l) = self.v.last_mut() {
                if l.1 == off {
                    l.1 = end;
                    return;
                }
            }
            self.v.push((off, end));
        }
    }
    /// Must be called after pushing and before querying.
    pub fn seal(&mut self) {
        self.v.sort_unstable();
        let mut out: Vec<(u64, u64)> = Vec::with_capacity(self.v.len());
        for &(s, e) in &self.v {
            match out.last_mut() {
                Some(l) if s <= l.1 => l.1 = l.1.max(e),
                _ => out.push((s, e)),
            }
        }
        self.v = out;
    }
    pub fn extend(&mut self, o: &Ranges) {
        self.v.extend_from_slice(&o.v);
    }
    /// End of the range containing `p`, if any.
    pub fn end_of(&self, p: u64) -> Option<u64> {
        let i = self.v.partition_point(|r| r.0 <= p);
        i.checked_sub(1).map(|i| self.v[i].1).filter(|&e| e > p)
    }
    /// Gaps between ranges from `p` up to `end`, as (offset, length).
    pub fn gaps(&self, mut p: u64, end: u64, max: usize) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut i = self.v.partition_point(|r| r.1 <= p);
        while p < end && out.len() < max {
            let (s, e) = self.v.get(i).copied().unwrap_or((end, end));
            if s > p {
                out.push((p, s.min(end) - p));
            }
            p = e.max(p);
            i += 1;
        }
        out
    }
    pub fn overlap(&self, off: u64, len: u64) -> u64 {
        let end = off.saturating_add(len);
        let mut i = self.v.partition_point(|r| r.1 <= off);
        let mut n = 0;
        while let Some(&(s, e)) = self.v.get(i) {
            if s >= end {
                break;
            }
            n += e.min(end) - s.max(off);
            i += 1;
        }
        n
    }
    /// (start, length)
    pub fn list(&self) -> Vec<(u64, u64)> {
        self.v.iter().map(|r| (r.0, r.1 - r.0)).collect()
    }
    pub fn total(&self) -> u64 {
        self.v.iter().map(|r| r.1 - r.0).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        let mut r = Ranges::default();
        r.push(100, 50);
        r.push(10, 20);
        r.push(140, 20);
        r.seal();
        assert_eq!(r.total(), 80);
        assert_eq!(r.overlap(0, 1000), 80);
        assert_eq!(r.overlap(25, 80), 10);
        assert_eq!(r.end_of(145), Some(160));
        assert_eq!(r.end_of(160), None);
        assert_eq!(r.end_of(5), None);
        assert_eq!(r.gaps(0, 200, 9), vec![(0, 10), (30, 70), (160, 40)]);
        assert_eq!(r.gaps(105, 120, 9), vec![]);
    }
    #[test]
    fn misc() {
        assert_eq!(crc32(b"123456789"), 0xCBF43926);
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(2024, 2, 29), 19782);
        assert_eq!(find(b"aabab", b"bab"), Some(2));
        assert_eq!(le32(&[1], 0), 0);
        assert!(slice(&[1, 2], usize::MAX, 4).is_empty());
    }
}

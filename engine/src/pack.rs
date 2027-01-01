//! Decoders for file contents that a file system stores compressed.
use crate::util::*;

pub const PLAIN: u8 = 0;
pub const ZLIB: u8 = 1;
pub const LZO: u8 = 2;
pub const ZSTD: u8 = 3;
pub const LZNT1: u8 = 4;

/// Decode `b` into at most `n` bytes. What could not be decoded is missing at the end.
pub fn decode(codec: u8, b: &[u8], n: usize) -> Vec<u8> {
    let mut v = match codec {
        PLAIN => b.to_vec(),
        ZLIB => zlib(b, n),
        LZO => btrfs_lzo(b, n),
        ZSTD => zstd(b, n),
        LZNT1 => lznt1(b, n),
        _ => vec![],
    };
    v.truncate(n);
    v
}

pub fn zlib(b: &[u8], n: usize) -> Vec<u8> {
    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(b, n).unwrap_or_else(|e| e.output)
}
pub fn deflate(b: &[u8], n: usize) -> Vec<u8> {
    miniz_oxide::inflate::decompress_to_vec_with_limit(b, n).unwrap_or_else(|e| e.output)
}
pub fn zstd(b: &[u8], n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut out = vec![];
    if let Ok(d) = ruzstd::decoding::StreamingDecoder::new(b) {
        let _ = d.take(n as u64).read_to_end(&mut out);
    }
    out
}

/// Btrfs cuts data into pages, each an LZO block with its length in front.
fn btrfs_lzo(b: &[u8], n: usize) -> Vec<u8> {
    let (mut out, mut p) = (Vec::with_capacity(n.min(1 << 20)), 4);
    let total = (le32(b, 0) as usize).min(b.len());
    while p + 4 <= total && out.len() < n {
        // A length never straddles a page.
        if 4096 - p % 4096 < 4 {
            p = p.div_ceil(4096) * 4096;
        }
        let len = le32(b, p) as usize;
        let at = out.len();
        if len == 0 || lzo(slice(b, p + 4, len), &mut out, 1 << 16).is_none() {
            out.truncate(at);
            break;
        }
        p += 4 + len;
    }
    out
}

/// LZO1X.
fn lzo(b: &[u8], out: &mut Vec<u8>, max: usize) -> Option<()> {
    let base = out.len();
    let mut i = 0;
    let more = |i: &mut usize, bias: usize| -> Option<usize> {
        let mut n = bias;
        while *b.get(*i)? == 0 {
            n += 255;
            *i += 1;
        }
        n += b[*i] as usize;
        *i += 1;
        Some(n)
    };
    // How many literals the last instruction copied, capped at 4.
    let mut state = 0usize;
    let first = *b.first()? as usize;
    let mut lit = 0;
    if first > 17 {
        i = 1;
        lit = first - 17;
        state = lit.min(4);
    }
    loop {
        if lit > 0 {
            out.extend_from_slice(b.get(i..i + lit)?);
            i += lit;
        }
        if out.len() - base > max {
            return None;
        }
        let t = *b.get(i)? as usize;
        i += 1;
        let (len, dist, tail);
        if t < 16 {
            if state == 0 {
                lit = if t == 0 { more(&mut i, 18)? } else { t + 3 };
                state = 4;
                continue;
            }
            let h = *b.get(i)? as usize;
            i += 1;
            (len, dist) = if state == 4 { (3, (h << 2) + (t >> 2) + 2049) } else { (2, (h << 2) + (t >> 2) + 1) };
            tail = t & 3;
        } else if t >= 64 {
            let h = *b.get(i)? as usize;
            i += 1;
            (len, dist) = ((t >> 5) + 1, (h << 3) + (t >> 2 & 7) + 1);
            tail = t & 3;
        } else {
            let (mask, bias) = if t >= 32 { (31, 33) } else { (7, 9) };
            len = if t & mask == 0 { more(&mut i, bias)? } else { (t & mask) + 2 };
            let d = le16(b, i) as usize;
            if i + 2 > b.len() {
                return None;
            }
            i += 2;
            tail = d & 3;
            dist = if t >= 32 { (d >> 2) + 1 } else {
                let d = (d >> 2) + ((t & 8) << 11);
                if d == 0 {
                    return Some(()); // end marker
                }
                d + 16384
            };
        }
        let from = out.len().checked_sub(dist).filter(|f| *f >= base)?;
        for k in 0..len {
            out.push(out[from + k]);
        }
        lit = tail;
        state = tail;
    }
}

/// NTFS: 4 KB chunks of literals and back references.
fn lznt1(b: &[u8], n: usize) -> Vec<u8> {
    let (mut out, mut p) = (Vec::with_capacity(n.min(1 << 20)), 0);
    while out.len() < n {
        let h = le16(b, p) as usize;
        let len = (h & 0xfff) + 1;
        if h == 0 || p + 2 + len > b.len() {
            break;
        }
        let c = &b[p + 2..p + 2 + len];
        p += 2 + len;
        let start = out.len();
        if h & 0x8000 == 0 {
            out.extend_from_slice(c);
        } else {
            let mut i = 0;
            while i < c.len() {
                let flags = c[i];
                i += 1;
                for bit in 0..8 {
                    if i >= c.len() {
                        break;
                    }
                    if flags >> bit & 1 == 0 {
                        out.push(c[i]);
                        i += 1;
                        continue;
                    }
                    let t = le16(c, i) as usize;
                    i += 2;
                    // The split between distance and length moves with the position.
                    let at = out.len() - start;
                    let mut shift = 12;
                    while shift > 4 && at > 1 << (16 - shift) {
                        shift -= 1;
                    }
                    let (dist, count) = ((t >> shift) + 1, (t & ((1 << shift) - 1)) + 3);
                    if dist > at {
                        return out;
                    }
                    for _ in 0..count {
                        out.push(out[out.len() - dist]);
                    }
                }
            }
        }
        // Every chunk stands for 4 KB, the last one of a unit excepted.
        if out.len() - start < 4096 && p + 2 < b.len() && le16(b, p) != 0 {
            out.resize(start + 4096, 0);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lznt1_example() {
        // The worked example of the published format description.
        let b = [0x38, 0xb0, 0x88, 0x46, 0x23, 0x20, 0x00, 0x20, 0x47, 0x20, 0x41, 0x00, 0x10, 0xa2, 0x47, 0x01, 0xa0, 0x45, 0x20, 0x44, 0x00, 0x08, 0x45, 0x01, 0x50, 0x79, 0x00, 0xc0, 0x45, 0x20, 0x05, 0x24, 0x13, 0x88, 0x05, 0xb4, 0x02, 0x4a, 0x44, 0xef, 0x03, 0x58, 0x02, 0x8c, 0x09, 0x16, 0x01, 0x48, 0x45, 0x00, 0xbe, 0x00, 0x9e, 0x00, 0x04, 0x01, 0x18, 0x90, 0x00];
        assert_eq!(decode(LZNT1, &b, 4096), b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\0");
    }
}

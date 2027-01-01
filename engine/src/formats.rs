//! More content types for the signature scan: archives, programs, fonts, Windows and
//! Outlook files, and plain text, which has no signature at all.
use crate::carve::Hit;
use crate::source::Win;
use crate::util::*;
use miniz_oxide::inflate::core::{decompress, inflate_flags::TINFL_FLAG_HAS_MORE_INPUT, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

const OK: &str = "Complete file structure verified";
const SIZE: &str = "Size and layout match the file's own header";
const CUT: &str = "Structure breaks off; file is probably fragmented or partly overwritten";
pub const TEXT: &str = "Plain text: has no signature, so its first and last part cannot be checked";

fn hit(ext: &'static str, len: u64, complete: bool, note: &'static str) -> Option<Hit> {
    (len > 0).then(|| Hit { ext, len, complete, note, time: None, label: String::new() })
}
/// For formats that state their own length.
fn sized(ext: &'static str, len: u64, w: &Win) -> Option<Hit> {
    hit(ext, len.min(w.len()), len <= w.len(), if len <= w.len() { SIZE } else { CUT })
}

pub fn detect(s: &[u8]) -> Option<&'static str> {
    Some(match s[0] {
        0x1F if s[1] == 0x8B && s[2] == 8 && s[3] & 0xE0 == 0 && matches!(s[8], 0 | 2 | 4) && (s[9] <= 13 || s[9] == 255) => "gz",
        b'B' if s.starts_with(b"BZh") && matches!(s[3], b'1'..=b'9') && s[4..10] == *b"1AY&SY" => "bz2",
        0xFD if s.starts_with(b"\xFD7zXZ\0") => "xz",
        b'M' if s[1] == b'Z' && has(s, le32(s, 60) as usize, b"PE\0\0") => "pe",
        b'M' if s.starts_with(b"MThd\0\0\0\x06") => "mid",
        b'M' if s.starts_with(b"MSCF\0\0\0\0") => "cab",
        0x7F if s.starts_with(b"\x7fELF") && matches!(s[4], 1 | 2) && s[5] == 1 => "elf",
        0xCF | 0xCE if s[1..4] == [0xFA, 0xED, 0xFE] => "macho",
        0xCA if s.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) && (1..8).contains(&be32(s, 4)) => "macho",
        0 if s.starts_with(&[0, 1, 0, 0]) && font_head(s) => "ttf",
        b't' if s.starts_with(b"true") && font_head(s) => "ttf",
        b'O' if s.starts_with(b"OTTO") && font_head(s) => "ttf",
        b't' if s.starts_with(b"ttcf\0") => "ttc",
        b'w' if (s.starts_with(b"wOFF") || s.starts_with(b"wOF2")) && be16(s, 14) == 0 => "woff",
        0x30 if s.starts_with(b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C") => "asf",
        b'E' if s.starts_with(b"ElfFile\0") => "evtx",
        b'r' if s.starts_with(b"regf") => "regf",
        b'!' if s.starts_with(b"!BDN") && matches!(s[8..10], [b'S', b'M'] | [b'A', b'B']) => "pst",
        b'!' if s.starts_with(b"!<arch>\n") => "ar",
        b'F' if s.starts_with(b"FLV\x01") && be32(s, 5) == 9 => "flv",
        b'c' if s.starts_with(b"caff\0\x01\0\0desc") => "caf",
        b'#' if s.starts_with(b"#!AMR") => "amr",
        b'A' if s.starts_with(b"AT&TFORM") => "djvu",
        b'g' if s.starts_with(b"glTF\x02\0\0\0") => "glb",
        0 if s.starts_with(b"\0\0\0\x0cjP  \r\n\x87\n") || s.starts_with(b"\0\0\0\x0cJXL \r\n\x87\n") => "jp2",
        0x47 if s.len() > 376 && s[188] == 0x47 && s[376] == 0x47 => "ts",
        _ if has(s, 257, b"ustar") && tar_sum(s) => "tar",
        _ => return None,
    })
}

pub fn validate(kind: &str, w: &Win) -> Option<Hit> {
    match kind {
        "gz" => gz(w),
        "bz2" => bz2(w),
        "xz" => xz(w),
        "tar" => tar(w),
        "pe" => pe(w),
        "elf" => elf(w),
        "macho" => macho(w),
        "ttf" => ttf(w, 0).and_then(|(ext, len, ok)| hit(ext, len, ok, if ok { OK } else { CUT })),
        "ttc" => {
            let n = be32(&w.at(8, 4), 0).min(64) as usize;
            let t = w.at(12, n * 4);
            let all = (0..n).map(|i| ttf(w, be32(&t, i * 4) as u64)).collect::<Option<Vec<_>>>()?;
            let ok = all.iter().all(|f| f.2);
            hit("ttc", all.iter().map(|f| f.1).max()?, ok, if ok { OK } else { CUT })
        }
        "woff" => {
            let h = w.at(0, 16);
            sized(if h[3] == b'2' { "woff2" } else { "woff" }, be32(&h, 8) as u64, w)
        }
        "mid" => {
            let (n, mut p) = (be16(&w.at(10, 2), 0), 14);
            for _ in 0..n {
                let h = w.at(p, 8);
                if !h.starts_with(b"MTrk") {
                    return hit("mid", p, false, CUT);
                }
                p += 8 + be32(&h, 4) as u64;
            }
            sized("mid", p, w).filter(|_| n > 0)
        }
        "cab" => sized("cab", le32(&w.at(8, 4), 0) as u64, w),
        "glb" => sized("glb", le32(&w.at(8, 4), 0) as u64, w),
        "djvu" => sized("djvu", be32(&w.at(8, 4), 0) as u64 + 12, w),
        "asf" => asf(w),
        "evtx" => {
            let n = le16(&w.at(42, 2), 0) as u64;
            let good = (0..n).take_while(|i| w.at(4096 + i * 65536, 8) == b"ElfChnk\0").count() as u64;
            hit("evtx", 4096 + good * 65536, good == n, if good == n { OK } else { CUT }).filter(|_| good > 0)
        }
        "regf" => {
            let h = w.at(0, 512);
            let sum = (0..127).fold(0, |x, i| x ^ le32(&h, i * 4));
            let len = le32(&h, 40) as u64;
            let (mut p, end) = (4096, 4096 + len);
            while p < end {
                let b = w.at(p, 12);
                let n = le32(&b, 8) as u64;
                if !b.starts_with(b"hbin") || n == 0 || n % 4096 != 0 {
                    return hit("hiv", p, false, CUT);
                }
                p += n;
            }
            (sum == le32(&h, 508) && len > 0).then_some(())?;
            hit("hiv", p, true, OK)
        }
        "pst" => {
            let h = w.at(0, 512);
            let len = if le16(&h, 10) >= 23 { le64(&h, 184) } else { le32(&h, 168) as u64 };
            sized("pst", len, w).filter(|_| len > 1024)
        }
        "ar" => {
            let (mut p, mut deb) = (8, false);
            loop {
                let h = w.at(p, 60);
                if h.len() < 60 || h[58..] != *b"`\n" {
                    break;
                }
                deb |= p == 8 && h.starts_with(b"debian-binary");
                let n: u64 = std::str::from_utf8(&h[48..58]).ok()?.trim().parse().ok()?;
                p += 60 + n + (n & 1);
            }
            sized(if deb { "deb" } else { "a" }, p, w).filter(|_| p > 68)
        }
        "flv" => {
            // Each tag is followed by its own length.
            let mut p = 13;
            loop {
                let h = w.at(p, 11);
                let n = be32(&h, 0) as u64 & 0xff_ffff;
                if !matches!(u8at(&h, 0) & 0x1f, 8 | 9 | 18) || be32(&w.at(p + 11 + n, 4), 0) as u64 != n + 11 {
                    break;
                }
                p += n + 15;
            }
            hit("flv", p, true, "Continuous video stream found").filter(|_| p > 4096)
        }
        "caf" => {
            let mut p = 8u64;
            loop {
                let h = w.at(p, 12);
                let n = be64(&h, 4);
                if h.len() < 12 || !h[..4].iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ') || n > 1 << 40 {
                    break;
                }
                p += 12 + n;
            }
            sized("caf", p, w)
        }
        "amr" => {
            let wide = w.at(0, 9) == b"#!AMR-WB\n";
            let sizes: [u64; 16] = if wide { [18, 24, 33, 37, 41, 47, 51, 59, 61, 6, 0, 0, 0, 0, 1, 1] } else { [13, 14, 16, 18, 20, 21, 27, 32, 6, 0, 0, 0, 0, 0, 0, 1] };
            let mut p = if wide { 9 } else { 6 };
            while let Some(b) = w.at(p, 1).first().filter(|b| **b & 0x83 == 0 && sizes[(**b >> 3 & 15) as usize] > 0) {
                p += sizes[(b >> 3 & 15) as usize];
                if *b == 0 && is_zero(&w.at(p, 64)) {
                    break;
                }
            }
            hit("amr", p.min(w.len()), true, "Continuous audio stream found").filter(|_| p > 320)
        }
        "jp2" => {
            let (mut p, mut last) = (0u64, false);
            let xl = w.at(4, 4) == b"JXL ";
            while !last {
                let h = w.at(p, 16);
                if h.len() < 8 || !h[4..8].iter().all(|c| c.is_ascii_graphic() || *c == b' ') {
                    break;
                }
                let n = match be32(&h, 0) as u64 {
                    1 => be64(&h, 8),
                    0 => {
                        // Runs to the end of the file; the codestream has an end marker.
                        last = true;
                        w.find(b"\xff\xd9", p, p + (1 << 30)).map(|e| e + 2 - p)?
                    }
                    n => n,
                };
                if n < 8 || n > 1 << 40 {
                    break;
                }
                p += n;
            }
            sized(if xl { "jxl" } else { "jp2" }, p, w).filter(|_| p > 64)
        }
        "ts" => {
            let mut p = 0;
            'o: loop {
                let b = w.at(p, 188 * 348);
                for c in b.chunks_exact(188) {
                    if c[0] != 0x47 {
                        break 'o;
                    }
                    p += 188;
                }
                if b.len() < 188 * 348 {
                    break;
                }
            }
            hit("ts", p, true, "Continuous transport stream found").filter(|_| p >= 188 * 1000)
        }
        "text" => text(w),
        _ => None,
    }
}

fn gz(w: &Win) -> Option<Hit> {
    let (mut p, mut members, mut label) = (0u64, 0, String::new());
    loop {
        let h = w.at(p, 4096);
        if members > 0 && !(h.starts_with(&[0x1f, 0x8b, 8]) && u8at(&h, 3) & 0xe0 == 0) {
            return hit("gz", p, true, "Unpacks without errors").map(|x| Hit { label, ..x });
        }
        let (flags, mut o) = (u8at(&h, 3), 10);
        if flags & 4 != 0 {
            o += 2 + le16(&h, o) as usize;
        }
        for f in [8, 16] {
            if flags & f != 0 {
                let n = h.get(o..)?.iter().position(|c| *c == 0)?;
                if f == 8 && members == 0 {
                    label = String::from_utf8_lossy(&h[o..o + n]).replace('/', "_");
                }
                o += n + 1;
            }
        }
        if flags & 2 != 0 {
            o += 2;
        }
        p += o as u64;
        let (mut d, mut out, mut at) = (Box::<DecompressorOxide>::default(), vec![0u8; 32768], 0usize);
        let (mut crc, mut total) = (!0u32, 0u64);
        loop {
            let b = w.at(p, 65536);
            let (st, used, made) = decompress(&mut d, &b, &mut out, at, if b.is_empty() { 0 } else { TINFL_FLAG_HAS_MORE_INPUT });
            crc = crc32_update(crc, &out[at..at + made]);
            total += made as u64;
            p += used as u64;
            at = (at + made) % out.len();
            match st {
                TINFLStatus::Done => break,
                TINFLStatus::HasMoreOutput => {}
                TINFLStatus::NeedsMoreInput if used + made > 0 => {}
                _ => return hit("gz", p, false, CUT).filter(|_| total > 65536),
            }
        }
        let t = w.at(p, 8);
        if le32(&t, 0) != !crc || le32(&t, 4) != total as u32 {
            return hit("gz", p, false, CUT);
        }
        p += 8;
        members += 1;
    }
}

fn bz2(w: &Win) -> Option<Hit> {
    // The end mark can start at any bit; the checksum and up to 7 bits follow it.
    const END: u64 = 0x1772_4538_5090;
    let (mut p, mut acc) = (4u64, 0u64);
    loop {
        let b = w.at(p, 65536);
        if b.is_empty() {
            return hit("bz2", w.len(), false, CUT);
        }
        for (i, c) in b.iter().enumerate() {
            acc = acc << 8 | *c as u64;
            if (0..8).any(|s| acc >> s & 0xffff_ffff_ffff == END) {
                let len = p + i as u64 + 1 + 4;
                // Several streams can follow one another.
                if w.at(len, 10).starts_with(b"BZh") && w.at(len + 4, 6) == b"1AY&SY" {
                    acc = 0;
                    break;
                }
                return sized("bz2", len, w);
            }
        }
        p += b.len() as u64;
    }
}

fn xz(w: &Win) -> Option<Hit> {
    let flags = w.at(6, 2);
    let mut p = 12;
    while let Some(z) = w.find(b"YZ", p, w.len()) {
        let f = w.at(z - 10, 10);
        if f.len() == 10 && f[8..] == flags && crc32(&f[4..]) == le32(&f, 0) && (z + 2) % 4 == 0 {
            return hit("xz", z + 2, true, OK);
        }
        p = z + 1;
    }
    hit("xz", w.len(), false, CUT)
}

fn tar_sum(s: &[u8]) -> bool {
    let want = s.get(148..156).map(|f| f.iter().filter(|c| matches!(c, b'0'..=b'7')).fold(0u32, |v, c| v << 3 | (c - b'0') as u32));
    s.len() >= 512 && want == Some(s[..512].iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { *b as u32 }).sum())
}
fn tar(w: &Win) -> Option<Hit> {
    let mut p = 0;
    loop {
        let h = w.at(p, 512);
        if h.len() == 512 && is_zero(&h) {
            // Two blocks of zeros, then padding to a multiple of 10 KB as most writers do.
            let end = p + 1024;
            let full = end.next_multiple_of(10240);
            return sized("tar", if is_zero(&w.at(end, (full - end) as usize)) && full <= w.len() { full } else { end }, w).map(|h| Hit { note: OK, ..h });
        }
        if !has(&h, 257, b"ustar") || !tar_sum(&h) {
            return hit("tar", p, false, CUT);
        }
        let n = if h[124] & 0x80 != 0 { be64(&h, 128) } else { h[124..136].iter().filter(|c| matches!(c, b'0'..=b'7')).fold(0u64, |v, c| v << 3 | (c - b'0') as u64) };
        p = p.checked_add(512 + n.min(1 << 50).next_multiple_of(512))?;
    }
}

fn pe(w: &Win) -> Option<Hit> {
    let at = le32(&w.at(60, 4), 0) as u64;
    let h = w.at(at, 24);
    let (n, opt, flags) = (le16(&h, 6) as usize, le16(&h, 20) as usize, le16(&h, 22));
    let o = w.at(at + 24, opt);
    let dirs = if le16(&o, 0) == 0x20b { 112 } else { 96 };
    let t = w.at(at + 24 + opt as u64, n * 40);
    if n == 0 || n > 96 || t.len() < n * 40 {
        return None;
    }
    let mut end = t.chunks_exact(40).map(|s| le32(s, 20) as u64 + le32(s, 16) as u64).max()?;
    // A digital signature follows the sections.
    let (sig, len) = (le32(&o, dirs + 32) as u64, le32(&o, dirs + 36) as u64);
    if sig >= end && sig < end + 65536 {
        end = sig + len;
    }
    sized(if flags & 0x2000 != 0 { "dll" } else { "exe" }, end, w)
}
fn elf(w: &Win) -> Option<Hit> {
    let h = w.at(0, 64);
    let big = h[4] == 2;
    let (ph, sh, pn, sz, n) = if big { (le64(&h, 32), le64(&h, 40), le16(&h, 56) as u64, le16(&h, 58) as u64, le16(&h, 60) as u64) } else { (le32(&h, 28) as u64, le32(&h, 32) as u64, le16(&h, 44) as u64, le16(&h, 46) as u64, le16(&h, 48) as u64) };
    let (psz, mut end) = (if big { 56 } else { 32 }, 64);
    let mut runs = false;
    for i in 0..pn {
        let p = w.at(ph.checked_add(i * psz)?, psz as usize);
        runs |= le32(&p, 0) == 3; // asks for a loader: a program, not a library
        end = end.max(if big { le64(&p, 8).saturating_add(le64(&p, 32)) } else { le32(&p, 4) as u64 + le32(&p, 16) as u64 });
    }
    if sh > 0 {
        end = end.max(sh.checked_add(n * sz)?);
        for i in 0..n {
            let s = w.at(sh + i * sz, 64);
            if le32(&s, 4) != 8 {
                end = end.max(if big { le64(&s, 24).saturating_add(le64(&s, 32)) } else { le32(&s, 16) as u64 + le32(&s, 20) as u64 });
            }
        }
    }
    (end < 1 << 40 && le16(&h, 16) < 5).then_some(())?;
    sized(if le16(&h, 16) == 3 && !runs { "so" } else { "elf" }, end, w)
}
fn macho(w: &Win) -> Option<Hit> {
    let h = w.at(0, 8 + 8 * 20);
    if h[0] == 0xCA {
        let end = (0..be32(&h, 4) as usize).map(|i| be32(&h, 16 + i * 20) as u64 + be32(&h, 20 + i * 20) as u64).max()?;
        let first = w.at(be32(&h, 16) as u64, 4);
        return (le32(&first, 0) | 1 == 0xFEEDFACF).then(|| sized("macho", end, w))?;
    }
    let big = h[0] == 0xCF;
    let c = w.at(if big { 32 } else { 28 }, le32(&h, 20).min(1 << 20) as usize);
    let (mut p, mut end) = (0, 0u64);
    for _ in 0..le32(&h, 16).min(10_000) {
        let n = le32(&c, p + 4) as usize;
        match le32(&c, p) {
            0x19 => end = end.max(le64(&c, p + 40).saturating_add(le64(&c, p + 48))),
            1 => end = end.max(le32(&c, p + 32) as u64 + le32(&c, p + 36) as u64),
            _ => {}
        }
        if n < 8 {
            return None;
        }
        p += n;
    }
    (end > 0 && end < 1 << 40).then(|| sized("macho", end, w))?
}

fn font_head(s: &[u8]) -> bool {
    let n = be16(s, 4);
    (4..64).contains(&n) && be16(s, 6) == 16 << n.ilog2() && s.get(12..16).is_some_and(|t| t.iter().all(|c| c.is_ascii_graphic() || *c == b' '))
}
/// Extension, length, and whether the tables' checksums hold.
fn ttf(w: &Win, at: u64) -> Option<(&'static str, u64, bool)> {
    let h = w.at(at, 12);
    let t = w.at(at + 12, be16(&h, 4) as usize * 16);
    if !font_head(&w.at(at, 512)) {
        return None;
    }
    let (mut end, mut ok) = (0, true);
    for r in t.chunks_exact(16) {
        let (sum, off, len) = (be32(r, 4), be32(r, 8) as u64, be32(r, 12) as u64);
        end = end.max(off + len);
        if off + len > w.len() {
            return Some(("ttf", w.len(), false));
        }
        if &r[..4] != b"head" && len < 64 << 20 {
            let b = w.at(off, len as usize);
            ok &= sum == b.chunks(4).fold(0u32, |s, c| s.wrapping_add(c.iter().enumerate().map(|(i, b)| (*b as u32) << (24 - 8 * i)).sum()));
        }
    }
    // Tables are padded to four bytes, usually also the last one.
    let pad = end.next_multiple_of(4);
    let end = if pad <= w.len() && is_zero(&w.at(end, (pad - end) as usize)) { pad } else { end };
    Some((if h.starts_with(b"OTTO") { "otf" } else { "ttf" }, end, ok))
}

fn asf(w: &Win) -> Option<Hit> {
    let (mut p, mut video, mut data) = (0u64, false, false);
    loop {
        let h = w.at(p, 24);
        let n = le64(&h, 16);
        let id = le32(&h, 0);
        // Header, data, and the index objects that may follow.
        if h.len() < 24 || n < 24 || n > 1 << 40 || !matches!(id, 0x75B22630 | 0x75B22636 | 0x33000890 | 0xD6E229D3 | 0xFEB103F8 | 0x3CB73FD0) {
            break;
        }
        if p == 0 {
            video = find(&w.at(0, n.min(1 << 20) as usize), b"\xC0\xEF\x19\xBC\x4D\x5B\xCF\x11").is_some();
        }
        data |= id == 0x75B22636;
        p += n;
    }
    let h = sized(if video { "wmv" } else { "wma" }, p, w)?;
    Some(Hit { complete: h.complete && data, ..h })
}

// ---------------------------------------------------------------- text

fn plain(c: u8) -> bool {
    c >= 32 && c != 127 || matches!(c, 9 | 10 | 12 | 13 | 27)
}
/// A sector that is nothing but text, or ends with the last of it.
pub fn is_text(s: &[u8]) -> bool {
    if s.starts_with(b"\xff\xfe") {
        let n = s[2..].chunks_exact(2).take_while(|c| le16(c, 0) != 0).count();
        return n > 8 && s[2..2 + n * 2].chunks_exact(2).filter(|c| c[1] == 0 && plain(c[0])).count() * 2 > n;
    }
    let n = s.iter().position(|c| *c == 0).unwrap_or(s.len());
    n >= 16 && s[..n].iter().all(|c| plain(*c)) && is_zero(&s[n..]) && {
        let ascii = s[..n].iter().filter(|c| **c < 128).count();
        // Cut at the sector's end a character may be incomplete.
        (ascii * 10 > n * 3 || n > 64) && std::str::from_utf8(&s[..n]).map_or_else(|e| e.error_len().is_none(), |_| true)
    }
}
fn text(w: &Win) -> Option<Hit> {
    let head = w.at(0, 4096);
    let wide = head.starts_with(b"\xff\xfe");
    let (mut p, mut clean) = (0u64, false);
    'o: while p < (256 << 20).min(w.len()) {
        let b = w.at(p, 65536);
        if wide {
            for c in b.chunks_exact(2) {
                if c[0] == 0 && c[1] == 0 {
                    clean = true;
                    break 'o;
                }
                p += 2;
            }
        } else {
            let n = b.iter().position(|c| !plain(*c)).unwrap_or(b.len());
            match std::str::from_utf8(&b[..n]) {
                Err(e) if e.error_len().is_some() || e.valid_up_to() + 4 < n => {
                    p += e.valid_up_to() as u64;
                    break;
                }
                // A character across the edge of the buffer is read again whole.
                Err(e) if n == b.len() && e.valid_up_to() > 0 => p += e.valid_up_to() as u64,
                _ => p += n as u64,
            }
            if n < b.len() {
                clean = b[n] == 0;
                break;
            }
        }
        if b.len() < 2 {
            break;
        }
    }
    // The rest of the last sector is zeros behind a file's true end.
    clean = clean && is_zero(&w.at(p, (p.next_multiple_of(512) - p) as usize)) || p % 512 == 0 || p == w.len();
    let l: String = String::from_utf8_lossy(&head[..head.len().min(600)]).trim_start_matches('\u{feff}').trim_start().to_lowercase();
    let first: Vec<&str> = l.lines().take(4).collect();
    let commas = |c: char| first.len() > 2 && first[0].matches(c).count() > 1 && first[..3].iter().all(|x| x.matches(c).count() == first[0].matches(c).count());
    let starts = |v: &[&str]| v.iter().any(|x| l.starts_with(x));
    let ext = match () {
        _ if l.contains("<svg") && starts(&["<"]) => "svg",
        _ if starts(&["<!doctype html", "<html"]) => "html",
        _ if starts(&["<?xml"]) => "xml",
        _ if starts(&["begin:vcard"]) => "vcf",
        _ if starts(&["begin:vcalendar"]) => "ics",
        _ if starts(&["return-path:", "received:", "delivered-to:", "from: ", "mime-version:", "message-id:"]) => "eml",
        _ if starts(&["from "]) && l.contains("\nreceived:") => "mbox",
        _ if starts(&["%!ps"]) => "ps",
        _ if starts(&["#!"]) => "sh",
        _ if starts(&["{\"", "{\n", "{\r\n", "[{", "[\n"]) => "json",
        _ if commas(',') || commas(';') || commas('\t') => "csv",
        _ => "txt",
    };
    hit(ext, p, clean, if clean { TEXT } else { CUT }).filter(|_| p >= 128)
}

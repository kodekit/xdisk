//! Signature detection plus structural validation. A header match alone is never
//! enough: every format is walked to find its true length and to tell complete
//! files from truncated or fragmented ones.

use crate::source::Win;
use crate::util::*;

pub struct Hit {
    pub ext: &'static str,
    pub len: u64,
    pub complete: bool,
    pub note: &'static str,
    /// Embedded capture/creation time and camera, when the format records them.
    pub time: Option<i64>,
    pub label: String,
}
fn hit(ext: &'static str, len: u64, complete: bool, note: &'static str) -> Option<Hit> {
    (len > 0).then(|| Hit { ext, len, complete, note, time: None, label: String::new() })
}

const OK: &str = "Complete file structure verified";
const CUT: &str = "Structure breaks off; file is probably fragmented or partly overwritten";
const G: u64 = 1 << 30;

/// Cheap header test, called for every 512-byte sector.
#[inline]
pub fn detect(s: &[u8]) -> Option<&'static str> {
    if s.len() < 16 {
        return None;
    }
    let k = match s[0] {
        0xFF if s[1] == 0xD8 && s[2] == 0xFF && matches!(s[3], 0xC0 | 0xC2 | 0xC4 | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE) => "jpg",
        0xFF if matches!(s[1], 0xFB | 0xFA | 0xF3 | 0xF2) && mp3_frame(s).is_some() => "mp3",
        0x89 if s.starts_with(b"\x89PNG\r\n\x1a\n") => "png",
        b'G' if s.starts_with(b"GIF87a") || s.starts_with(b"GIF89a") => "gif",
        b'B' if s[1] == b'M' && le32(s, 6) == 0 && matches!(le32(s, 14), 12 | 40 | 52 | 56 | 64 | 108 | 124) => "bmp",
        b'I' if s.starts_with(b"II*\0") || s.starts_with(b"IIU\0") || s.starts_with(b"IIRO") || s.starts_with(b"IIRS") => "tif",
        b'M' if s.starts_with(b"MM\0*") => "tif",
        b'I' if s.starts_with(b"ID3") && s[3] < 5 && s[6..10].iter().all(|b| b & 0x80 == 0) => "mp3",
        b'F' if s.starts_with(b"FUJIFILMCCD-RAW ") => "raf",
        b'F' if s.starts_with(b"FORM") && (has(s, 8, b"AIFF") || has(s, 8, b"AIFC")) => "aiff",
        b'8' if s.starts_with(b"8BPS\0") => "psd",
        b'R' if s.starts_with(b"RIFF") && [&b"WAVE"[..], b"AVI ", b"WEBP"].iter().any(|t| has(s, 8, t)) => "riff",
        b'R' if s.starts_with(b"Rar!\x1a\x07") => "rar",
        b'f' if s.starts_with(b"fLaC") => "flac",
        b'O' if s.starts_with(b"OggS\0\x02") => "ogg",
        b'%' if s.starts_with(b"%PDF-") => "pdf",
        b'P' if s.starts_with(b"PK\x03\x04") => "zip",
        b'7' if s.starts_with(b"7z\xBC\xAF\x27\x1C") => "7z",
        b'S' if s.starts_with(b"SQLite format 3\0") => "sqlite",
        0xD0 if s.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") => "ole",
        b'{' if s.starts_with(b"{\\rtf1") => "rtf",
        0x1A if s.starts_with(b"\x1A\x45\xDF\xA3") => "mkv",
        0 if s.starts_with(b"\0\0\x01\xBA") => "mpg",
        _ if s[4] == b'f' && has(s, 4, b"ftyp") && le32(s, 0) != 0 => "mp4",
        0 if has(s, 4, b"moov") || (has(s, 4, b"wide") && has(s, 12, b"mdat")) => "mp4",
        _ if s[4] == 0x47 && s.len() > 392 && s[196] == 0x47 && s[388] == 0x47 => "mts",
        _ => return crate::formats::detect(s),
    };
    Some(k)
}

/// Does `head` fit what extension `ext` should contain? None = cannot tell.
pub fn magic_ok(ext: &str, head: &[u8]) -> Option<bool> {
    let fam: &[&str] = match ext {
        "jpg" | "jpeg" => &["jpg"],
        "png" => &["png", "jpg"],
        "gif" => &["gif"],
        "bmp" => &["bmp"],
        "tif" | "tiff" | "cr2" | "nef" | "arw" | "dng" | "rw2" | "orf" | "pef" => &["tif"],
        "raf" => &["raf"],
        "psd" | "psb" => &["psd"],
        "heic" | "heif" => &["mp4", "jpg"],
        "avif" | "cr3" | "mp4" | "m4v" | "m4a" | "mov" | "3gp" => &["mp4"],
        "wav" | "avi" | "webp" => &["riff"],
        "aif" | "aiff" => &["aiff"],
        "flac" => &["flac"],
        "ogg" | "opus" => &["ogg"],
        "mkv" | "webm" => &["mkv"],
        "pdf" => &["pdf"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub" | "jar" | "apk" => &["zip"],
        "rar" => &["rar"],
        "7z" => &["7z"],
        "sqlite" => &["sqlite"],
        "doc" | "xls" | "ppt" => &["ole", "rtf"],
        "rtf" => &["rtf"],
        "mts" | "m2ts" => &["mts"],
        "ts" => &["ts", "mts"],
        "gz" | "tgz" | "svgz" => &["gz"],
        "bz2" | "tbz" | "tbz2" => &["bz2"],
        "xz" | "txz" => &["xz"],
        "tar" => &["tar"],
        "exe" | "dll" | "sys" | "ocx" => &["pe"],
        "ttf" | "otf" => &["ttf"],
        "ttc" => &["ttc", "ttf"],
        "woff" | "woff2" => &["woff"],
        "wmv" | "wma" | "asf" => &["asf"],
        "flv" => &["flv"],
        "caf" => &["caf"],
        "amr" => &["amr"],
        "mid" | "midi" => &["mid"],
        "djvu" => &["djvu"],
        "glb" => &["glb"],
        "jp2" | "jxl" => &["jp2"],
        "evtx" => &["evtx"],
        "pst" | "ost" => &["pst"],
        "deb" => &["ar"],
        _ => return None,
    };
    Some(detect(head).is_some_and(|k| fam.contains(&k)))
}

/// Walk the file that starts at offset 0 of `w`.
pub fn validate(kind: &str, w: &Win) -> Option<Hit> {
    match kind {
        "jpg" => jpg(w),
        "png" => png(w),
        "gif" => gif(w),
        "bmp" => bmp(w),
        "tif" => tif(w),
        "raf" => raf(w),
        "psd" => psd(w),
        "mp4" => mp4(w),
        "riff" => riff(w),
        "aiff" => aiff(w),
        "flac" => flac(w),
        "ogg" => ogg(w),
        "mp3" => mp3(w),
        "mkv" => mkv(w),
        "mts" => mts(w),
        "mpg" => mpg(w),
        "pdf" => pdf(w),
        "zip" => zip(w),
        "rar" => rar(w),
        "7z" => sevenz(w),
        "sqlite" => sqlite(w),
        "ole" => ole(w),
        "rtf" => rtf(w),
        _ => crate::formats::validate(kind, w),
    }
}

// ---------------------------------------------------------------- images

fn jpg(w: &Win) -> Option<Hit> {
    let (mut p, mut sof) = (2u64, false);
    let (mut time, mut label) = (None, String::new());
    let done = |p: u64, ok: bool, time, label| {
        hit("jpg", p.min(w.len()), ok, if ok { OK } else { CUT }).map(|h| Hit { time, label, ..h })
    };
    loop {
        let h = w.at(p, 4);
        if u8at(&h, 0) != 0xFF {
            return if sof { done(p, false, time, label) } else { None };
        }
        let m = u8at(&h, 1);
        match m {
            0xFF => {
                p += 1;
                continue;
            }
            0xD9 => return if sof { done(p + 2, true, time, label) } else { None },
            0xC0..=0xCF | 0xDA..=0xEF | 0xFE => {}
            _ => return if sof { done(p, false, time, label) } else { None },
        }
        let n = be16(&h, 2) as u64;
        if n < 2 {
            return if sof { done(p, false, time, label) } else { None };
        }
        if matches!(m, 0xC0..=0xCF) && !matches!(m, 0xC4 | 0xC8 | 0xCC) {
            let s = w.at(p + 4, 6);
            if be16(&s, 3) == 0 || !matches!(u8at(&s, 5), 1..=4) {
                return None;
            }
            sof = true;
        }
        if m == 0xE1 && time.is_none() && n > 16 {
            let e = w.at(p + 4, n as usize - 2);
            if e.starts_with(b"Exif\0\0") {
                (time, label) = exif(&e[6..]);
            }
        }
        p += 2 + n;
        if m != 0xDA {
            continue;
        }
        if !sof {
            return None;
        }
        // Entropy-coded data: only stuffed bytes and in-order restart markers are legal.
        let mut rst: Option<u8> = None;
        'scan: loop {
            let b = w.at(p, 65536);
            if b.len() < 2 {
                return done(p + b.len() as u64, false, time, label);
            }
            let mut i = 0;
            while i + 1 < b.len() {
                if b[i] != 0xFF {
                    i += 1;
                    continue;
                }
                match b[i + 1] {
                    0x00 => i += 2,
                    0xFF => i += 1,
                    r @ 0xD0..=0xD7 => {
                        if rst.is_some_and(|q| (q + 1) % 8 != r - 0xD0) {
                            return done(p + i as u64, false, time, label);
                        }
                        rst = Some(r - 0xD0);
                        i += 2;
                    }
                    _ => {
                        p += i as u64;
                        break 'scan;
                    }
                }
            }
            p += i as u64;
        }
    }
}

/// Capture time and camera model from a TIFF/EXIF block.
fn exif(t: &[u8]) -> (Option<i64>, String) {
    let big = t.starts_with(b"MM");
    let r16 = |o| if big { be16(t, o) } else { le16(t, o) };
    let r32 = |o| if big { be32(t, o) } else { le32(t, o) } as usize;
    let text = |e: usize| {
        let n = r32(e + 4).min(64);
        let s = slice(t, if n <= 4 { e + 8 } else { r32(e + 8) }, n);
        s.iter().take_while(|&&c| c != 0).filter(|c| (32..127).contains(*c)).map(|&c| c as char).collect::<String>().trim().to_string()
    };
    let (mut model, mut date, mut sub) = (String::new(), String::new(), 0);
    let mut ifd = r32(4);
    for _ in 0..2 {
        for i in 0..r16(ifd).min(200) as usize {
            let e = ifd.saturating_add(2 + i * 12);
            match r16(e) {
                0x0110 => model = text(e),
                0x0132 if date.is_empty() => date = text(e),
                0x9003 => date = text(e),
                0x8769 => sub = r32(e + 8),
                _ => {}
            }
        }
        if sub == 0 {
            break;
        }
        ifd = sub;
    }
    let n: Vec<i64> = date.split([':', ' ']).filter_map(|x| x.parse().ok()).collect();
    let time = (n.len() == 6 && (1980..2100).contains(&n[0]) && (1..=12).contains(&n[1]) && (1..=31).contains(&n[2]))
        .then(|| dos_time((((n[0] - 1980) << 9) | (n[1] << 5) | n[2]) as u16, (((n[3] & 31) << 11) | ((n[4] & 63) << 5) | ((n[5] / 2) & 31)) as u16, None));
    (time, model)
}

fn png(w: &Win) -> Option<Hit> {
    let mut p = 8u64;
    loop {
        let h = w.at(p, 8);
        let (n, t) = (be32(&h, 0) as u64, slice(&h, 4, 4));
        if p == 8 && (t != b"IHDR" || n != 13) {
            return None;
        }
        if t.is_empty() || n > i32::MAX as u64 || !t.iter().all(u8::is_ascii_alphabetic) {
            return hit("png", p, false, CUT);
        }
        let (mut c, mut q, end) = (!0u32, p + 4, p + 8 + n);
        while q < end {
            let b = w.at(q, (end - q).min(65536) as usize);
            if b.is_empty() {
                return hit("png", w.len(), false, CUT);
            }
            c = crc32_update(c, &b);
            q += b.len() as u64;
        }
        if !c != be32(&w.at(end, 4), 0) {
            return if p == 8 { None } else { hit("png", p, false, CUT) };
        }
        p = end + 4;
        if t == b"IEND" {
            return hit("png", p, true, OK);
        }
    }
}

fn gif(w: &Win) -> Option<Hit> {
    let h = w.at(0, 13);
    if le16(&h, 6) == 0 || le16(&h, 8) == 0 {
        return None;
    }
    let table = |f: u8| if f & 0x80 != 0 { 3u64 << ((f & 7) + 1) } else { 0 };
    let mut p = 13 + table(u8at(&h, 10));
    let mut frames = 0;
    let skip = |mut p: u64| loop {
        let n = *w.at(p, 1).first()? as u64;
        p += 1 + n;
        if n == 0 {
            return Some(p);
        }
    };
    loop {
        let b = w.at(p, 10);
        let next = match b.first() {
            Some(0x3B) if frames > 0 => return hit("gif", p + 1, true, OK),
            Some(0x21) => skip(p + 2),
            Some(0x2C) => {
                frames += 1;
                skip(p + 11 + table(u8at(&b, 9)))
            }
            _ => None,
        };
        match next {
            Some(n) => p = n,
            None => return if frames > 0 { hit("gif", p.min(w.len()), false, CUT) } else { None },
        }
    }
}

fn bmp(w: &Win) -> Option<Hit> {
    let h = w.at(0, 54);
    let (size, data) = (le32(&h, 2) as u64, le32(&h, 10) as u64);
    let (wd, ht, planes, bpp) = if le32(&h, 14) == 12 {
        (le16(&h, 18) as u64, le16(&h, 20) as u64, le16(&h, 22), le16(&h, 24))
    } else {
        (le32(&h, 18) as u64, (le32(&h, 22) as i32).unsigned_abs() as u64, le16(&h, 26), le16(&h, 28))
    };
    if planes != 1 || !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32) || wd == 0 || ht == 0 || wd > 65535 || ht > 65535 || data < 26 {
        return None;
    }
    let raw = data + (wd * bpp as u64).div_ceil(32) * 4 * ht;
    let uncompressed = le32(&h, 14) == 12 || matches!(le32(&h, 30), 0 | 3);
    let len = if uncompressed { raw.max(if size <= raw + 4096 { size } else { 0 }) } else { size };
    (len > data && len <= w.len()).then_some(())?;
    hit("bmp", len, true, "Size matches the image header")
}

/// TIFF and TIFF-based camera RAW: the end is the furthest byte any tag references.
fn tif(w: &Win) -> Option<Hit> {
    let h = w.at(0, 16);
    let big = h.first() == Some(&b'M');
    let r16 = |b: &[u8], o| if big { be16(b, o) } else { le16(b, o) };
    let r32 = |b: &[u8], o| if big { be32(b, o) } else { le32(b, o) };
    let mut ext = match () {
        _ if has(&h, 8, b"CR\x02") => "cr2",
        _ if h.starts_with(b"IIU\0") => "rw2",
        _ if h.starts_with(b"IIR") => "orf",
        _ => "tif",
    };
    let (mut end, mut pixels, mut seen) = (8u64, false, Vec::new());
    let mut queue = vec![r32(&h, 4) as u64];
    let (mut time, mut label) = (None, String::new());
    while let Some(ifd) = queue.pop() {
        if ifd < 8 || ifd >= w.len() || seen.contains(&ifd) || seen.len() > 64 {
            continue;
        }
        seen.push(ifd);
        let n = r16(&w.at(ifd, 2), 0) as usize;
        if n == 0 || n > 1000 {
            if seen.len() == 1 {
                return None;
            }
            continue;
        }
        let t = w.at(ifd + 2, n * 12 + 4);
        end = end.max(ifd + 2 + t.len() as u64);
        let (mut off, mut cnt) = (Vec::new(), Vec::new());
        let (mut joff, mut jlen) = (0u64, 0u64);
        for e in t.chunks_exact(12) {
            let (tag, typ, c) = (r16(e, 0), r16(e, 2), r32(e, 4) as u64);
            let sz = match typ {
                1 | 2 | 6 | 7 => 1u64,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ if seen.len() == 1 => return None,
                _ => continue,
            };
            let bytes = c * sz;
            let at = if bytes <= 4 { ifd + 2 } else { r32(e, 8) as u64 };
            if bytes > 4 && at + bytes <= w.len() {
                end = end.max(at + bytes);
            }
            let vals = || -> Vec<u64> {
                let c = c.min(200_000) as usize;
                let b = if bytes <= 4 { e[8..].to_vec() } else { w.at(at, c * sz as usize) };
                match sz {
                    2 => b.chunks_exact(2).take(c).map(|x| r16(x, 0) as u64).collect(),
                    4 => b.chunks_exact(4).take(c).map(|x| r32(x, 0) as u64).collect(),
                    _ => Vec::new(),
                }
            };
            match tag {
                273 | 324 => off = vals(),
                279 | 325 => cnt = vals(),
                280 if ext == "rw2" => off = vals(),
                330 | 34665 => queue.extend(vals()),
                513 => joff = r32(e, 8) as u64,
                514 => jlen = r32(e, 8) as u64,
                50706 => ext = "dng",
                271 if ext == "tif" => {
                    let m = w.at(if bytes <= 4 { ifd + 2 } else { at }, c.min(20) as usize).to_ascii_uppercase();
                    ext = match () {
                        _ if m.starts_with(b"NIKON") => "nef",
                        _ if m.starts_with(b"SONY") => "arw",
                        _ if m.starts_with(b"PENTAX") => "pef",
                        _ => "tif",
                    };
                }
                _ => {}
            }
        }
        for (o, c) in off.iter().zip(&cnt) {
            pixels = true;
            end = end.max(o + c);
        }
        end = end.max(joff + jlen);
        queue.push(r32(&t, n * 12) as u64);
    }
    if !pixels && ext == "tif" {
        return None;
    }
    if h.starts_with(b"II*\0") || big {
        (time, label) = exif(&w.at(0, 65536)).clone();
    }
    let ok = end <= w.len() && ext != "rw2";
    let note = if ok { "Size computed from the image directory" } else { CUT };
    hit(ext, end.min(w.len()), ok, note).map(|x| Hit { time: time.take(), label, ..x })
}

fn raf(w: &Win) -> Option<Hit> {
    let h = w.at(0, 108);
    let end = [84, 92, 100].iter().map(|&o| be32(&h, o) as u64 + be32(&h, o + 4) as u64).max()?;
    (end > 108 && end <= w.len()).then_some(())?;
    hit("raf", end, true, "Size computed from the file header")
}

fn psd(w: &Win) -> Option<Hit> {
    let h = w.at(0, 26);
    let (ver, ch, ht, wd, depth) = (be16(&h, 4), be16(&h, 12) as u64, be32(&h, 14) as u64, be32(&h, 18) as u64, be16(&h, 22) as u64);
    if !matches!(ver, 1 | 2) || !(1..=56).contains(&ch) || !matches!(depth, 1 | 8 | 16 | 32) || ht == 0 || wd == 0 || ht.max(wd) > 300_000 {
        return None;
    }
    let ext = if ver == 2 { "psb" } else { "psd" };
    let mut p = 26;
    for i in 0..3 {
        let b = w.at(p, 8);
        p = p.checked_add(if ver == 2 && i == 2 { be64(&b, 0).checked_add(8)? } else { be32(&b, 0) as u64 + 4 })?;
    }
    let comp = w.at(p, 2);
    let rows = ht * ch;
    let len = match be16(&comp, 0) {
        _ if comp.len() < 2 => return hit(ext, w.len(), false, CUT),
        0 => p + 2 + (wd * depth).div_ceil(8) * rows,
        1 => {
            let (sz, mut sum, mut q, mut left) = (if ver == 2 { 4 } else { 2 }, 0u64, p + 2, rows);
            while left > 0 {
                let b = w.at(q, (left * sz).min(65536) as usize);
                if b.len() < sz as usize {
                    return hit(ext, w.len(), false, CUT);
                }
                sum += b.chunks_exact(sz as usize).map(|c| if sz == 4 { be32(c, 0) as u64 } else { be16(c, 0) as u64 }).sum::<u64>();
                left -= b.len() as u64 / sz;
                q += b.len() as u64 / sz * sz;
            }
            q + sum
        }
        _ => return hit(ext, p, false, CUT),
    };
    hit(ext, len.min(w.len()), len <= w.len(), if len <= w.len() { OK } else { CUT })
}

// ---------------------------------------------------------------- audio / video

/// ISO base media: MP4, MOV, M4A, HEIC, AVIF, CR3.
fn mp4(w: &Win) -> Option<Hit> {
    let (mut p, mut ext) = (0u64, "mov");
    let (mut moov, mut mdat, mut meta, mut time, mut broken) = (false, false, false, None, false);
    while p < w.len() {
        let h = w.at(p, 16);
        let t = slice(&h, 4, 4);
        let known = [
            &b"ftyp"[..], b"moov", b"mdat", b"free", b"skip", b"wide", b"meta", b"uuid", b"moof", b"mfra", b"sidx", b"styp", b"pnot",
            b"udta", b"pdin", b"emsg", b"prft", b"ssix", b"PICT",
        ]
        .contains(&t);
        // Each top-level box is unique except for these; a second ftyp is the next file.
        if !known || (t == b"ftyp" && p > 0) || (t == b"moov" && moov) {
            broken = !(moov && mdat || meta);
            break;
        }
        let mut n = be32(&h, 0) as u64;
        if n == 1 {
            n = be64(&h, 8);
        }
        if n < 8 {
            broken = true;
            break;
        }
        match t {
            b"ftyp" => {
                if n > 1024 {
                    return None;
                }
                ext = match slice(&h, 8, 4) {
                    b"qt  " => "mov",
                    b"heic" | b"heix" | b"mif1" | b"msf1" | b"hevc" | b"heim" | b"heis" => "heic",
                    b"avif" | b"avis" => "avif",
                    b"crx " => "cr3",
                    b"M4A " | b"M4B " => "m4a",
                    b"M4V " => "m4v",
                    b if b.starts_with(b"3g") => "3gp",
                    _ => "mp4",
                }
            }
            b"moov" => {
                moov = true;
                let b = w.at(p + 8, 64);
                if has(&b, 4, b"mvhd") {
                    let v = if u8at(&b, 8) == 1 { be64(&b, 12) as i64 } else { be32(&b, 12) as i64 };
                    time = Some(v - 2_082_844_800).filter(|t| (315_532_800..4_102_444_800).contains(t));
                }
            }
            b"mdat" => mdat = true,
            b"meta" => meta = true,
            _ => {}
        }
        p = p.checked_add(n)?;
        if p > w.len() {
            broken = true;
            p = w.len();
        }
    }
    if !(moov || mdat || meta) {
        return None;
    }
    let ok = !broken && (moov && mdat || meta);
    let note = if ok {
        OK
    } else if !moov && !meta {
        "Video index (moov) is missing; file is probably fragmented"
    } else {
        CUT
    };
    hit(ext, p, ok, note).map(|h| Hit { time, ..h })
}

fn riff(w: &Win) -> Option<Hit> {
    let h = w.at(0, 12);
    let ext = match slice(&h, 8, 4) {
        b"WAVE" => "wav",
        b"AVI " => "avi",
        _ => "webp",
    };
    let end = le32(&h, 4) as u64 + 8;
    if end < 20 {
        return None;
    }
    // Walk the chunks; they must tile the container exactly.
    let mut p = 12;
    while p + 8 <= end.min(w.len()) {
        let c = w.at(p, 8);
        if !slice(&c, 0, 4).iter().all(|b| (32..127).contains(b)) {
            return if p == 12 { None } else { hit(ext, p, false, CUT) };
        }
        let n = le32(&c, 4) as u64;
        p += 8 + n + (n & 1);
    }
    if p > end + 1 || end > w.len() {
        return hit(ext, end.min(w.len()), false, CUT);
    }
    let mut len = end;
    while ext == "avi" {
        // OpenDML files continue in further RIFF/AVIX segments.
        let c = w.at(len, 12);
        if !(c.starts_with(b"RIFF") && has(&c, 8, b"AVIX")) {
            break;
        }
        len += le32(&c, 4) as u64 + 8;
    }
    let ok = len <= w.len();
    hit(ext, len.min(w.len()), ok, if ok { OK } else { CUT })
}

fn aiff(w: &Win) -> Option<Hit> {
    let end = be32(&w.at(0, 8), 4) as u64 + 8;
    let (mut p, mut comm) = (12, false);
    while p + 8 <= end.min(w.len()) {
        let c = w.at(p, 8);
        comm |= c.starts_with(b"COMM");
        if !slice(&c, 0, 4).iter().all(|b| (32..127).contains(b)) {
            return if p == 12 { None } else { hit("aiff", p, false, CUT) };
        }
        let n = be32(&c, 4) as u64;
        p += 8 + n + (n & 1);
    }
    let ok = comm && p <= end + 1 && end <= w.len();
    hit("aiff", end.min(w.len()), ok, if ok { OK } else { CUT })
}

fn flac(w: &Win) -> Option<Hit> {
    let s = w.at(0, 42);
    if u8at(&s, 4) & 0x7f != 0 || be32(&s, 4) & 0xff_ffff != 34 {
        return None;
    }
    let max_frame = match be32(&s, 14) & 0xff_ffff {
        0 => 65536 * 4,
        n => n as u64,
    };
    let total = be64(&s, 18) & 0xF_FFFF_FFFF;
    let maxb = be16(&s, 10) as u64;
    let minb = be16(&s, 8) as u64;
    let mut p = 4;
    loop {
        let h = w.at(p, 4);
        if h.len() < 4 {
            return None;
        }
        p += 4 + (be32(&h, 0) & 0xff_ffff) as u64;
        if h[0] & 0x80 != 0 {
            break;
        }
    }
    // Hop between frame headers, each protected by a CRC-8.
    let (mut last, mut next_no) = (p, None::<u64>);
    loop {
        let b = w.at(last, (max_frame + 32) as usize);
        let from = if next_no.is_none() { 0 } else { 8 };
        let f = (from..b.len().saturating_sub(16)).find_map(|i| flac_frame(&b[i..]).filter(|&n| next_no.is_none_or(|x| n == x || n == x * maxb)).map(|n| (i, n)));
        match (f, next_no) {
            (None, None) => return None,
            (None, Some(n)) => {
                // `n` frames were found. Trailing slack is harmless to decoders.
                let ok = total == 0 || minb != maxb || n * maxb >= total;
                // The last frame ends where its CRC-16 works out; slack after it is zero.
                let least = (be32(&s, 11) & 0xff_ffff) as usize;
                let (mut c, mut first, mut best) = (0u16, None, None);
                for (i, &x) in b.iter().enumerate().take(max_frame as usize) {
                    c = crc16(c, x);
                    if c == 0 && i + 1 >= least.max(8) {
                        first = first.or(Some(i + 1));
                        let slack = slice(&b, i + 1, (512 - (last as usize + i + 1) % 512) % 512);
                        if best.is_none() && x != 0 && is_zero(slack) {
                            best = Some(i + 1);
                        }
                    }
                }
                let tail = best.or(first).unwrap_or(b.len()) as u64;
                return hit("flac", last + tail.min(max_frame), ok, if ok { "All audio frames present" } else { CUT });
            }
            (Some((i, _)), n) => {
                last += i as u64;
                next_no = Some(n.map_or(1, |x| x + 1));
            }
        }
    }
}
fn crc16(mut c: u16, x: u8) -> u16 {
    c ^= (x as u16) << 8;
    for _ in 0..8 {
        c = if c & 0x8000 != 0 { c << 1 ^ 0x8005 } else { c << 1 };
    }
    c
}
/// Frame (or sample) number if `b` starts with a valid FLAC frame header.
fn flac_frame(b: &[u8]) -> Option<u64> {
    if u8at(b, 0) != 0xFF || !matches!(u8at(b, 1), 0xF8 | 0xF9) || u8at(b, 3) & 1 != 0 {
        return None;
    }
    let lead = u8at(b, 4);
    let extra = match lead.leading_ones() {
        0 => 0,
        n @ 2..=7 => n as usize - 1,
        _ => return None,
    };
    let mut num = if extra == 0 { lead as u64 } else { (lead as u64) & ((1 << (6 - extra.min(6))) - 1) };
    for i in 0..extra {
        num = num << 6 | (u8at(b, 5 + i) & 0x3f) as u64;
    }
    let mut n = 5 + extra;
    n += match u8at(b, 2) >> 4 {
        6 => 1,
        7 => 2,
        _ => 0,
    };
    n += match u8at(b, 2) & 15 {
        12 => 1,
        13 | 14 => 2,
        _ => 0,
    };
    let mut c = 0u8;
    for &x in slice(b, 0, n) {
        c ^= x;
        for _ in 0..8 {
            c = if c & 0x80 != 0 { c << 1 ^ 7 } else { c << 1 };
        }
    }
    (b.len() > n && c == b[n]).then_some(num)
}

fn ogg(w: &Win) -> Option<Hit> {
    let (mut p, mut eos) = (0, false);
    let mut open: Vec<u32> = Vec::new();
    loop {
        let h = w.at(p, 27 + 255);
        if !h.starts_with(b"OggS\0") {
            break;
        }
        let (flags, serial, n) = (u8at(&h, 5), le32(&h, 14), u8at(&h, 26) as usize);
        if flags & 2 != 0 {
            if eos {
                break; // next file
            }
            open.push(serial);
        } else if !open.contains(&serial) && !eos {
            break;
        }
        p += 27 + n as u64 + slice(&h, 27, n).iter().map(|&x| x as u64).sum::<u64>();
        if flags & 4 != 0 {
            open.retain(|&s| s != serial);
            eos = open.is_empty();
            if eos {
                break;
            }
        }
    }
    let ok = eos && p <= w.len();
    hit("ogg", p.min(w.len()), ok, if ok { OK } else { CUT })
}

/// Length of an MPEG audio Layer III frame.
fn mp3_frame(b: &[u8]) -> Option<u64> {
    if u8at(b, 0) != 0xFF || u8at(b, 1) & 0xE6 != 0xE2 {
        return None;
    }
    let (ver, br, sr, pad) = (b[1] >> 3 & 3, u8at(b, 2) >> 4, u8at(b, 2) >> 2 & 3, (u8at(b, 2) >> 1 & 1) as u64);
    if ver == 1 || sr == 3 || br == 0 || br == 15 {
        return None;
    }
    let kb = if ver == 3 {
        [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320][br as usize]
    } else {
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160][br as usize]
    };
    let hz = [44100, 48000, 32000][sr as usize] >> [2, 0, 1, 0][ver as usize];
    Some(if ver == 3 { 144_000 } else { 72_000 } * kb / hz + pad)
}
fn mp3(w: &Win) -> Option<Hit> {
    let h = w.at(0, 10);
    let mut p = 0;
    if h.starts_with(b"ID3") {
        p = 10 + h[6..10].iter().fold(0u64, |a, &b| a << 7 | b as u64) + if h[5] & 0x10 != 0 { 10 } else { 0 };
        let pad = w.at(p, 4096); // tolerate padding after the tag
        p += pad.iter().take_while(|&&b| b == 0).count() as u64;
    }
    let mut frames = 0;
    while let Some(n) = mp3_frame(&w.at(p, 4)) {
        if p + n > w.len() {
            break;
        }
        p += n;
        frames += 1;
    }
    if frames < 20 {
        return None;
    }
    if w.at(p, 3) == b"TAG" {
        p += 128;
    }
    hit("mp3", p.min(w.len()), true, "Continuous audio frames found")
}

fn vint(b: &[u8], o: usize, keep: bool) -> Option<(u64, usize)> {
    let f = u8at(b, o);
    let n = f.leading_zeros() as usize + 1;
    if f == 0 || o + n > b.len() {
        return None;
    }
    let mut v = if keep { f as u64 } else { f as u64 & ((1u64 << (8 - n)) - 1) };
    for i in 1..n {
        v = v << 8 | b[o + i] as u64;
    }
    if !keep && v == (1u64 << (7 * n)) - 1 {
        v = u64::MAX;
    }
    Some((v, n))
}
fn mkv(w: &Win) -> Option<Hit> {
    let h = w.at(0, 256);
    let (n, k) = vint(&h, 4, false)?;
    if n > 200 {
        return None;
    }
    let ext = if find(slice(&h, 0, 4 + k + n as usize), b"webm").is_some() { "webm" } else { "mkv" };
    let mut p = 4 + k as u64 + n;
    let s = w.at(p, 12);
    if !s.starts_with(b"\x18\x53\x80\x67") {
        return None;
    }
    let (size, k) = vint(&s, 4, false)?;
    p += 4 + k as u64;
    let end = if size == u64::MAX { w.len() } else { p.checked_add(size)? };
    // Verify the chain of level-1 elements.
    while p < end.min(w.len()) {
        let b = w.at(p, 16);
        let Some((id, a)) = vint(&b, 0, true) else { break };
        let known = matches!(id, 0x114D9B74 | 0x1549A966 | 0x1654AE6B | 0x1F43B675 | 0x1C53BB6B | 0x1941A469 | 0x1043A770 | 0x1254C367 | 0xEC | 0xBF);
        let Some((n, c)) = vint(&b, a, false).filter(|x| known && x.0 != u64::MAX) else { break };
        p = p.saturating_add((a + c) as u64 + n);
    }
    let ok = p == end || size == u64::MAX && p < w.len();
    hit(ext, p.min(w.len()), ok, if ok { OK } else { CUT })
}

fn mts(w: &Win) -> Option<Hit> {
    let mut p = 0;
    'o: loop {
        let b = w.at(p, 192 * 341);
        let full = b.len() / 192;
        for c in b.chunks_exact(192) {
            if c[4] != 0x47 {
                break 'o;
            }
            p += 192;
        }
        if full < 341 {
            break;
        }
    }
    if p < 192 * 1000 {
        return None;
    }
    hit("mts", p, true, "Continuous transport stream found")
}

fn mpg(w: &Win) -> Option<Hit> {
    let (mut p, mut packs, mut ended) = (0u64, 0, false);
    loop {
        let h = w.at(p, 14);
        if !h.starts_with(&[0, 0, 1]) {
            break;
        }
        p += match u8at(&h, 3) {
            0xBA => {
                packs += 1;
                if u8at(&h, 4) >> 6 == 1 { 14 + (u8at(&h, 13) & 7) as u64 } else { 12 }
            }
            0xB9 => {
                p += 4;
                ended = true;
                break;
            }
            0xBB..=0xEF => 6 + be16(&h, 4) as u64,
            _ => break,
        };
    }
    if packs < 16 {
        return None;
    }
    hit("mpg", p.min(w.len()), true, if ended { OK } else { "Continuous program stream found; no end marker" })
}

// ---------------------------------------------------------------- documents / archives

fn pdf(w: &Win) -> Option<Hit> {
    let lim = w.len().min(G);
    let (mut p, mut end) = (5, None);
    while let Some(e) = w.find(b"%%EOF", p, lim) {
        // The text between must not contain the start of another PDF.
        if w.find(b"%PDF-", p, e).is_some() {
            break;
        }
        let t = w.at(e + 5, 64);
        let eol = match t {
            _ if t.starts_with(b"\r\n") => 2,
            _ if t.starts_with(b"\n") || t.starts_with(b"\r") => 1,
            _ => 0,
        };
        end = Some((e, e + 5 + eol));
        p = e + 5;
        // Linearized and incrementally saved PDFs carry on after an %%EOF.
        let s: Vec<u8> = t.iter().copied().skip_while(u8::is_ascii_whitespace).collect();
        let digits = s.iter().take_while(|c| c.is_ascii_digit()).count();
        if !(s.starts_with(b"xref") || digits > 0 && s.get(digits) == Some(&b' ') || s.first() == Some(&b'%')) {
            break;
        }
    }
    let Some((e, len)) = end else {
        return hit("pdf", w.len().min(50 << 20), false, "End of PDF not found; file is probably fragmented");
    };
    // The cross-reference pointer must land on a cross-reference table.
    let from = e.saturating_sub(64);
    let tail = w.at(from, (e - from) as usize);
    let ok = find(&tail, b"startxref").is_some_and(|i| {
        let n: u64 = tail[i + 9..].iter().skip_while(|c| c.is_ascii_whitespace()).take_while(|c| c.is_ascii_digit()).fold(0, |a: u64, c| a.wrapping_mul(10).wrapping_add((c - b'0') as u64));
        let x = w.at(n, 24);
        let x: Vec<u8> = x.into_iter().skip_while(u8::is_ascii_whitespace).collect();
        x.starts_with(b"xref") || (x.first().is_some_and(u8::is_ascii_digit) && find(&x, b" obj").is_some())
    });
    hit("pdf", len, ok, if ok { OK } else { CUT })
}

fn zip(w: &Win) -> Option<Hit> {
    let (mut p, mut ext, mut n, mut central) = (0u64, "zip", 0u32, false);
    let cut = |p: u64, ext, n| if n > 0 { hit(ext, p.min(w.len()), false, CUT) } else { None };
    loop {
        let h = w.at(p, 46);
        match slice(&h, 0, 4) {
            b"PK\x03\x04" if !central => {
                let (flags, mut size) = (le16(&h, 6), le32(&h, 18) as u64);
                let (nl, xl) = (le16(&h, 26) as usize, le16(&h, 28) as usize);
                if u8at(&h, 4) > 63 || nl == 0 || nl > 4096 {
                    return cut(p, ext, n);
                }
                let nx = w.at(p + 30, nl + xl);
                let name = slice(&nx, 0, nl);
                if n == 0 && name == b"mimetype" {
                    let m = w.at(p + 30 + (nl + xl) as u64, 64);
                    ext = match () {
                        _ if m.starts_with(b"application/epub") => "epub",
                        _ if m.starts_with(b"application/vnd.oasis.opendocument.text") => "odt",
                        _ if m.starts_with(b"application/vnd.oasis.opendocument.spreadsheet") => "ods",
                        _ if m.starts_with(b"application/vnd.oasis.opendocument.presentation") => "odp",
                        _ => "zip",
                    };
                }
                if ext == "zip" {
                    ext = match () {
                        _ if name.starts_with(b"word/") => "docx",
                        _ if name.starts_with(b"xl/") => "xlsx",
                        _ if name.starts_with(b"ppt/") => "pptx",
                        _ if name.starts_with(b"Index/Slide") => "key",
                        _ if name == b"AndroidManifest.xml" => "apk",
                        _ if n == 0 && name.starts_with(b"META-INF/") => "jar",
                        _ => "zip",
                    };
                }
                if size == 0xffff_ffff {
                    let mut x = nl;
                    while x + 4 <= nx.len() {
                        let l = le16(&nx, x + 2) as usize;
                        if le16(&nx, x) == 1 && l >= 16 {
                            size = le64(&nx, x + 12);
                        }
                        x += 4 + l;
                    }
                }
                let data = p + 30 + (nl + xl) as u64;
                n += 1;
                p = if flags & 8 != 0 && size == 0 {
                    // Streamed entry: a descriptor whose size field matches ends it.
                    let mut q = data;
                    loop {
                        let Some(d) = w.find(b"PK\x07\x08", q, data + 4 * G) else { return cut(data, ext, n) };
                        if le32(&w.at(d, 12), 8) as u64 == (d - data) & 0xffff_ffff {
                            break d + if w.at(d + 16, 2) == b"PK" { 16 } else { 24 };
                        }
                        q = d + 4;
                    }
                } else {
                    let e = data.checked_add(size)?;
                    // Optional descriptor after a sized entry.
                    if flags & 8 != 0 && w.at(e, 4) == b"PK\x07\x08" {
                        e + if w.at(e + 16, 2) == b"PK" { 16 } else { 24 }
                    } else {
                        e
                    }
                };
            }
            b"PK\x01\x02" if n > 0 => {
                central = true;
                p += 46 + le16(&h, 28) as u64 + le16(&h, 30) as u64 + le16(&h, 32) as u64;
            }
            b"PK\x06\x06" if central => p = p.checked_add(12)?.checked_add(le64(&h, 4))?,
            b"PK\x06\x07" if central => p += 20,
            b"PK\x05\x06" if central => {
                let end = p + 22 + le16(&h, 20) as u64;
                return hit(ext, end.min(w.len()), end <= w.len(), OK);
            }
            b"PK\x06\x08" if n > 0 => p += 8 + le32(&h, 4) as u64, // archive extra data
            _ => return cut(p, ext, n),
        }
    }
}

fn rar(w: &Win) -> Option<Hit> {
    let h = w.at(0, 8);
    let v5 = u8at(&h, 6) == 1 && u8at(&h, 7) == 0;
    if !v5 && u8at(&h, 6) != 0 {
        return None;
    }
    let (mut p, mut n) = (if v5 { 8 } else { 7 }, 0);
    let vi = |b: &[u8], o: &mut usize| {
        let (mut v, mut s) = (0u64, 0);
        while s < 63 {
            let c = u8at(b, *o);
            *o += 1;
            v |= ((c & 0x7f) as u64) << s;
            s += 7;
            if c & 0x80 == 0 {
                break;
            }
        }
        v
    };
    loop {
        let b = w.at(p, 64);
        let (typ, size) = if v5 {
            let mut o = 4;
            let hs = vi(&b, &mut o);
            let start = o;
            let (t, f) = (vi(&b, &mut o), vi(&b, &mut o));
            if f & 1 != 0 {
                vi(&b, &mut o);
            }
            let d = if f & 2 != 0 { vi(&b, &mut o) } else { 0 };
            if !(1..=5).contains(&t) || hs == 0 || hs > 1 << 21 || crc32(&w.at(p + 4, start - 4 + hs as usize)) != le32(&b, 0) {
                break;
            }
            (if t == 5 { 0x7b } else { 0 }, (start as u64 + hs).checked_add(d)?)
        } else {
            let (t, f, hs) = (u8at(&b, 2), le16(&b, 3), le16(&b, 5) as u64);
            if !(0x72..=0x7b).contains(&t) || hs < 7 {
                break;
            }
            let mut d = if f & 0x8000 != 0 || t == 0x74 { le32(&b, 7) as u64 } else { 0 };
            if t == 0x74 && f & 0x100 != 0 {
                d += (le32(&b, 32) as u64) << 32;
            }
            (t, hs.checked_add(d)?)
        };
        p = p.checked_add(size)?;
        n += 1;
        if p > w.len() {
            break;
        }
        if typ == 0x7b {
            return hit("rar", p, true, OK);
        }
    }
    if n < 2 {
        return None;
    }
    hit("rar", p.min(w.len()), false, CUT)
}

fn sevenz(w: &Win) -> Option<Hit> {
    let h = w.at(0, 32);
    if h.len() < 32 || crc32(&h[12..32]) != le32(&h, 8) {
        return None;
    }
    let (o, n) = (le64(&h, 12), le64(&h, 20));
    let end = o.checked_add(n)?.checked_add(32)?;
    let ok = end <= w.len() && n < 64 << 20 && crc32(&w.at(32 + o, n as usize)) == le32(&h, 28);
    hit("7z", end.min(w.len()), ok, if ok { OK } else { CUT })
}

fn sqlite(w: &Win) -> Option<Hit> {
    let h = w.at(0, 100);
    let ps = match be16(&h, 16) {
        1 => 65536,
        n if n >= 512 && n.is_power_of_two() => n as u64,
        _ => return None,
    };
    if u8at(&h, 21) != 64 || u8at(&h, 22) != 32 || u8at(&h, 23) != 32 {
        return None;
    }
    let n = be32(&h, 28) as u64;
    let valid = n > 0 && be32(&h, 24) == be32(&h, 92);
    let len = ps * n.max(1);
    let ok = valid && len <= w.len() && matches!(u8at(&w.at(100, 1), 0), 2 | 5 | 10 | 13);
    hit("sqlite", len.min(w.len()), ok, if ok { "Size matches the database header" } else { CUT })
}

fn ole(w: &Win) -> Option<Hit> {
    let h = w.at(0, 512);
    let shift = le16(&h, 30);
    if !matches!(shift, 9 | 12) || le16(&h, 28) != 0xFFFE {
        return None;
    }
    let (ss, per) = (1u64 << shift, (1usize << shift) / 4);
    let nfat = le32(&h, 44) as usize;
    if nfat == 0 || nfat > 1 << 18 {
        return None;
    }
    let mut fats: Vec<u32> = (0..109.min(nfat)).map(|i| le32(&h, 76 + i * 4)).collect();
    let mut dif = le32(&h, 68);
    while fats.len() < nfat && dif < 0xFFFF_FFFA {
        let b = w.at((dif as u64 + 1) * ss, ss as usize);
        if b.len() < ss as usize {
            break;
        }
        fats.extend((0..per - 1).map(|i| le32(&b, i * 4)).take(nfat - fats.len()));
        dif = le32(&b, (per - 1) * 4);
    }
    // File length = one past the highest sector in use.
    let (mut top, mut ok) = (None, fats.len() == nfat);
    for (i, &f) in fats.iter().enumerate().rev() {
        let b = w.at((f as u64 + 1) * ss, ss as usize);
        // The FAT accounts for its own sectors; some writers chain them instead of
        // using the reserved marker, but they are never listed as free.
        let me = f as usize;
        if me / per == i && le32(&b, me % per * 4) == 0xFFFF_FFFF {
            ok = false;
        }
        if top.is_none() {
            top = (0..b.len() / 4).rev().find(|&k| le32(&b, k * 4) != 0xFFFF_FFFF).map(|k| (i * per + k) as u64);
        }
    }
    let len = (top? + 2) * ss;
    let dir = w.at((le32(&h, 48) as u64 + 1) * ss, 4096);
    let wide = |s: &str| s.bytes().flat_map(|b| [b, 0]).collect::<Vec<u8>>();
    let ext = match () {
        _ if find(&dir, &wide("WordDocument")).is_some() => "doc",
        _ if find(&dir, &wide("Workbook")).is_some() => "xls",
        _ if find(&dir, &wide("PowerPoint Document")).is_some() => "ppt",
        _ if find(&dir, &wide("Root Entry")).is_some() => "ole",
        _ => return None,
    };
    ok &= len <= w.len();
    hit(ext, len.min(w.len()), ok, if ok { OK } else { CUT })
}

fn rtf(w: &Win) -> Option<Hit> {
    let (mut p, mut depth, mut esc) = (0u64, 0i64, false);
    while p < w.len().min(G) {
        for (i, &c) in w.at(p, 65536).iter().enumerate() {
            match c {
                _ if esc => esc = false,
                b'\\' => esc = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return hit("rtf", p + i as u64 + 1, true, OK);
                    }
                }
                0 => return hit("rtf", p + i as u64, false, CUT),
                _ => {}
            }
        }
        p += 65536;
    }
    None
}

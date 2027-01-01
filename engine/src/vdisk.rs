//! Disk images in the formats of virtual machines and forensic tools, and sparse
//! bundles, read as the disk they stand for.
use crate::pack;
use crate::source::{clip, Cached, Dev, Disk, FileDev, Map, Rd};
use crate::util::*;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const ABSENT: u64 = u64::MAX;
const MAX_UNITS: u64 = 64 << 20;

/// A disk cut into equal units, each stored somewhere in the file, or not at all.
struct Units {
    dev: Disk,
    len: u64,
    unit: u64,
    /// Offset (or ABSENT) and stored length, 0 meaning uncompressed.
    at: Vec<(u64, u32)>,
    codec: Codec,
    /// Bytes in front of compressed data.
    skip: u64,
}
#[derive(Clone, Copy, PartialEq)]
enum Codec {
    Zlib,
    Deflate,
    Zstd,
}
impl Dev for Units {}
impl Rd for Units {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (avail, mut bad) = clip(self.len, off, buf);
        let mut done = 0;
        while done < avail {
            let pos = off + done as u64;
            let (k, o) = ((pos / self.unit) as usize, pos % self.unit);
            let n = ((self.unit - o) as usize).min(avail - done);
            let b = &mut buf[done..done + n];
            match self.at.get(k).copied().unwrap_or((ABSENT, 0)) {
                (ABSENT, _) => b.fill(0),
                (at, 0) => bad += self.dev.read(at + o, b),
                (at, clen) => {
                    let mut raw = vec![0; clen as usize];
                    self.dev.read(at + self.skip, &mut raw);
                    let n = self.unit as usize;
                    let v = match self.codec {
                        Codec::Zlib => pack::zlib(&raw, n),
                        Codec::Deflate => pack::deflate(&raw, n),
                        Codec::Zstd => pack::zstd(&raw, n),
                    };
                    let have = v.len().saturating_sub(o as usize).min(b.len());
                    b[..have].copy_from_slice(&v[(o as usize).min(v.len())..][..have]);
                    b[have..].fill(0);
                    // The last unit may be shorter than the rest.
                    bad += (b.len() - have) as u64;
                }
            }
            done += n;
        }
        bad
    }
}

fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, s)
}
fn units(dev: &Disk, len: u64, unit: u64) -> io::Result<u64> {
    if !(512..=1 << 30).contains(&unit) || len == 0 || len.div_ceil(unit) > MAX_UNITS || len > 1 << 60 {
        return Err(bad("The image's header is damaged."));
    }
    let _ = dev;
    Ok(len.div_ceil(unit))
}
const DIFF: &str = "This image only holds the changes to another one (a snapshot). Merge it in the program that made it, then scan the result.";

/// If `dev` is a container of a known kind, the disk inside it.
pub fn open(dev: Disk, path: Option<&Path>) -> io::Result<Disk> {
    let h = dev.get(0, 1024);
    let size = dev.len();
    let plain = |at: Vec<(u64, u32)>, len, unit| -> io::Result<Disk> { Ok(Arc::new(Units { dev: dev.clone(), len, unit, at, codec: Codec::Zlib, skip: 0 })) };
    if le32(&h, 0x40) == 0xbeda107f {
        let (kind, table, data, len, unit, extra) = (le32(&h, 0x4c), le32(&h, 0x154) as u64, le32(&h, 0x158) as u64, le64(&h, 0x170), le32(&h, 0x178) as u64, le32(&h, 0x17c) as u64);
        if kind > 2 {
            return Err(bad(DIFF));
        }
        let t = dev.get(table, units(&dev, len, unit)? as usize * 4);
        return plain(t.chunks(4).map(|c| (if le32(c, 0) >= 0xffff_fffe { ABSENT } else { data + le32(c, 0) as u64 * (unit + extra) + extra }, 0)).collect(), len, unit);
    }
    let foot = dev.get(size.saturating_sub(512), 512);
    let vhd = [&foot, &h].into_iter().find(|b| b.starts_with(b"conectix"));
    if let Some(f) = vhd {
        let len = be64(f, 48);
        match be32(f, 60) {
            2 if len + 512 == size => return Ok(Map::slice(&dev, 0, len)),
            3 => {
                let d = dev.get(be64(f, 16), 1024);
                if !d.starts_with(b"cxsparse") {
                    return Err(bad("The VHD image's header is damaged."));
                }
                let (table, unit) = (be64(&d, 16), be32(&d, 32) as u64);
                let n = units(&dev, len, unit)?;
                let map = (unit / 512).div_ceil(8).div_ceil(512) * 512;
                let t = dev.get(table, n as usize * 4);
                return plain(t.chunks(4).map(|c| (if be32(c, 0) == u32::MAX { ABSENT } else { be32(c, 0) as u64 * 512 + map }, 0)).collect(), len, unit);
            }
            4 => return Err(bad(DIFF)),
            _ => {}
        }
    }
    if h.starts_with(b"vhdxfile") {
        return vhdx(dev);
    }
    if h.starts_with(b"KDMV") {
        return vmdk(dev);
    }
    if h.starts_with(b"COWD") {
        return Err(bad("This is an ESX snapshot file (COWD). Merge the snapshot first, then scan the result."));
    }
    if h.starts_with(b"# Disk DescriptorFile") {
        return descriptor(&dev, path.ok_or_else(|| bad("Open this VMDK by its path, so that its parts can be found."))?);
    }
    if h.starts_with(b"QFI\xfb") {
        return qcow2(dev);
    }
    if h.starts_with(b"EVF\x09\x0d\x0a\xff\0") {
        return ewf(dev, path);
    }
    if h.starts_with(b"encrcdsa") || foot.ends_with(b"encrcdsa") {
        return Err(bad("This image is encrypted. Open it in Finder with its password and scan the disk that appears."));
    }
    Ok(dev)
}

fn vhdx(dev: Disk) -> io::Result<Disk> {
    let damaged = || bad("The VHDX image's header is damaged.");
    let guid = |b: &[u8]| (le32(b, 0), le16(b, 4));
    let reg = [192u64 << 10, 256 << 10].iter().map(|o| dev.get(*o, 65536)).find(|r| r.starts_with(b"regi")).ok_or_else(damaged)?;
    let region = |id| (0..(le32(&reg, 8) as usize).min(2047)).map(|i| slice(&reg, 16 + i * 32, 32)).find(|e| guid(e) == id).map(|e| le64(e, 16));
    let bat = region((0x2DC27766, 0xF623)).ok_or_else(damaged)?;
    let meta = region((0x8B7CA206, 0x4790)).ok_or_else(damaged)?;
    let m = dev.get(meta, 65536);
    let item = |id| (0..(le16(&m, 10) as usize).min(2047)).map(|i| slice(&m, 32 + i * 32, 32)).find(|e| guid(e) == id).map(|e| dev.get(meta + le32(e, 16) as u64, 16));
    let (par, len, sec) = (item((0xCAA16737, 0xFA36)), item((0x2FA54224, 0xCD1B)), item((0x8141BF1D, 0xA96F)));
    let (Some(par), Some(len), Some(sec)) = (par, len, sec) else { return Err(damaged()) };
    if le32(&par, 4) & 2 != 0 {
        return Err(bad(DIFF));
    }
    // A log that was not applied would leave the tables out of date.
    let head = [64u64 << 10, 128 << 10].iter().map(|o| dev.get(*o, 4096)).filter(|h| h.starts_with(b"head")).max_by_key(|h| le64(h, 8)).ok_or_else(damaged)?;
    if !is_zero(&head[48..64]) {
        eprintln!("warning: the VHDX was not closed cleanly");
    }
    let (unit, len, sec) = (le32(&par, 0) as u64, le64(&len, 0), le32(&sec, 0) as u64);
    let n = units(&dev, len, unit)?;
    let ratio = (sec << 23) / unit;
    if ratio == 0 {
        return Err(damaged());
    }
    let t = dev.get(bat, (n + n / ratio + 1) as usize * 8);
    let at = (0..n).map(|i| {
        let e = le64(&t, (i + i / ratio) as usize * 8);
        (if e & 7 >= 6 { e >> 20 << 20 } else { ABSENT }, 0)
    });
    Ok(Arc::new(Units { len, unit, at: at.collect(), codec: Codec::Zlib, skip: 0, dev }))
}

fn vmdk(dev: Disk) -> io::Result<Disk> {
    let mut h = dev.get(0, 512);
    if le64(&h, 56) == u64::MAX {
        h = dev.get(dev.len().saturating_sub(1024), 512); // written as a stream
    }
    if !h.starts_with(b"KDMV") {
        return Err(bad("The VMDK image is incomplete: its end is missing."));
    }
    let (flags, len, unit) = (le32(&h, 8), le64(&h, 12).saturating_mul(512), le64(&h, 20).saturating_mul(512));
    let n = units(&dev, len, unit)?;
    let text = dev.get(le64(&h, 28).saturating_mul(512), (le64(&h, 36).min(64) * 512) as usize);
    if find(&text, b"parentCID=").is_some_and(|i| !text[i + 10..].starts_with(b"ffffffff")) {
        return Err(bad(DIFF));
    }
    let per = (le32(&h, 44) as u64).clamp(1, 1 << 20);
    let dir = dev.get(le64(&h, 56).saturating_mul(512), n.div_ceil(per) as usize * 4);
    let squeezed = flags & 1 << 16 != 0;
    let mut at = Vec::with_capacity(n as usize);
    for d in dir.chunks(4) {
        let t = if le32(d, 0) == 0 { vec![0; per as usize * 4] } else { dev.get(le32(d, 0) as u64 * 512, per as usize * 4) };
        for e in t.chunks(4).map(|c| le32(c, 0) as u64) {
            at.push(match e {
                0 => (ABSENT, 0),
                1 if flags & 4 != 0 => (ABSENT, 0),
                e if squeezed => (e * 512, le32(&dev.get(e * 512 + 8, 4), 0).clamp(1, 2 * unit as u32)),
                e => (e * 512, 0),
            });
        }
    }
    let u = Arc::new(Units { len, unit, at, codec: Codec::Zlib, skip: 12, dev });
    Ok(if squeezed { Cached::new(u, 128) } else { u })
}

/// A text file that lists the parts of a VMware disk.
fn descriptor(dev: &Disk, path: &Path) -> io::Result<Disk> {
    let t = dev.get(0, dev.len().min(1 << 20) as usize);
    let t = String::from_utf8_lossy(&t).into_owned();
    if t.lines().any(|l| l.strip_prefix("parentCID=").is_some_and(|p| !p.trim().eq_ignore_ascii_case("ffffffff"))) {
        return Err(bad(DIFF));
    }
    let mut m = Map::default();
    for l in t.lines().filter(|l| l.starts_with("RW ") || l.starts_with("RDONLY ") || l.starts_with("NOACCESS ")) {
        let w: Vec<&str> = l.split_whitespace().collect();
        let len = w.get(1).and_then(|n| n.parse::<u64>().ok()).and_then(|n| n.checked_mul(512)).ok_or_else(|| bad("The VMDK description is damaged."))?;
        let kind = w.get(2).copied().unwrap_or_default();
        if kind == "ZERO" {
            m.push(None, 0, len);
            continue;
        }
        let name = l.split('"').nth(1).ok_or_else(|| bad("The VMDK description is damaged."))?;
        // Only ever files next to the description.
        let file = path.with_file_name(Path::new(name).file_name().unwrap_or_default());
        let part: Disk = Arc::new(FileDev::open(&file.to_string_lossy())?);
        match kind {
            "SPARSE" => m.push(Some(vmdk(part)?), 0, len),
            "FLAT" | "VMFS" => {
                let skip = l.rsplit('"').next().and_then(|n| n.trim().parse::<u64>().ok()).unwrap_or(0);
                m.push(Some(part), skip.saturating_mul(512), len);
            }
            _ => return Err(bad(&format!("VMDK parts of type {kind} are not supported."))),
        }
    }
    if m.len() == 0 {
        return Err(bad("The VMDK description lists no parts."));
    }
    Ok(Arc::new(m))
}

fn qcow2(dev: Disk) -> io::Result<Disk> {
    let h = dev.get(0, 512);
    let (ver, bits, len) = (be32(&h, 4), be32(&h, 20), be64(&h, 24));
    let inc = if ver >= 3 { be64(&h, 72) } else { 0 };
    if !matches!(ver, 2 | 3) || !(9..=21).contains(&bits) {
        return Err(bad("This version of the QCOW format is not supported."));
    }
    if be64(&h, 8) != 0 {
        return Err(bad(DIFF));
    }
    if be32(&h, 32) != 0 || inc & !0b1011 != 0 {
        return Err(bad("This QCOW2 image is encrypted or uses features that are not supported."));
    }
    let codec = if inc & 8 != 0 && h[104] == 1 { Codec::Zstd } else { Codec::Deflate };
    let unit = 1u64 << bits;
    let n = units(&dev, len, unit)?;
    let per = unit / 8;
    let l1 = dev.get(be64(&h, 40), n.div_ceil(per) as usize * 8);
    let (mut at, mut squeezed) = (Vec::with_capacity(n as usize), false);
    for e in l1.chunks(8) {
        let p = be64(e, 0) & 0x00ff_ffff_ffff_fe00;
        let t = if p == 0 { vec![0; unit as usize] } else { dev.get(p, unit as usize) };
        for e in t.chunks(8).map(|c| be64(c, 0)) {
            at.push(if e >> 62 & 1 == 1 {
                squeezed = true;
                let x = 62 - (bits - 8);
                let off = e & ((1 << x) - 1);
                let sectors = (e >> x & ((1 << (bits - 8)) - 1)) + 1;
                (off, (sectors * 512 - off % 512) as u32)
            } else if e & 1 == 1 && ver >= 3 || e & 0x00ff_ffff_ffff_fe00 == 0 {
                (ABSENT, 0)
            } else {
                (e & 0x00ff_ffff_ffff_fe00, 0)
            });
        }
    }
    let u = Arc::new(Units { len, unit, at, codec, skip: 0, dev });
    Ok(if squeezed { Cached::new(u, 128) } else { u })
}

/// EnCase images, possibly in several files: .E01, .E02 ... .E99, .EAA ...
fn ewf(first: Disk, path: Option<&Path>) -> io::Result<Disk> {
    let damaged = || bad("The E01 image is damaged.");
    let (mut joined, mut at) = (Map::default(), vec![]);
    let (mut unit, mut len, mut total) = (0u64, 0u64, 0u64);
    let (mut part, mut no, mut last) = (Some(first), 1usize, false);
    while let Some(d) = part.take() {
        let base = joined.len();
        let (mut p, mut end) = (13u64, 0u64);
        for _ in 0..1 << 20 {
            let s = d.get(p, 76);
            let (next, size) = (le64(&s, 16), le64(&s, 24));
            let kind = s[..16].split(|c| *c == 0).next().unwrap_or_default();
            match kind {
                b"volume" | b"disk" => {
                    let v = d.get(p + 76, 94);
                    unit = le32(&v, 8) as u64 * le32(&v, 12) as u64;
                    len = le64(&v, 16).saturating_mul(le32(&v, 12) as u64);
                    total = units(&d, len, unit)?;
                }
                b"sectors" => end = p + size,
                b"table" => {
                    let h = d.get(p + 76, 24);
                    let n = le32(&h, 0) as u64;
                    if at.len() as u64 + n > total.max(1) {
                        return Err(damaged());
                    }
                    let (off, t) = (le64(&h, 8), d.get(p + 100, n as usize * 4));
                    // Offsets have 31 bits; older writers let them overflow past 2 GB.
                    let v: Vec<(u64, bool)> = t.chunks(4).map(|c| (off + (le32(c, 0) & 0x7fff_ffff) as u64, le32(c, 0) >> 31 == 1)).collect();
                    for (i, (o, z)) in v.iter().enumerate() {
                        let stop = v.get(i + 1).map_or(end, |x| x.0);
                        at.push((base + o, if *z { stop.checked_sub(*o).filter(|n| *n > 0 && *n < 64 << 20).ok_or_else(damaged)? as u32 } else { 0 }));
                    }
                }
                b"done" => last = true,
                _ => {}
            }
            if next <= p || kind == b"done" || kind == b"next" {
                break;
            }
            p = next;
        }
        joined.push(Some(d.clone()), 0, d.len());
        if last {
            break;
        }
        no += 1;
        let Some(path) = path else { return Err(bad("Open this E01 image by its path, so that its other parts can be found.")) };
        let e = path.extension().unwrap_or_default().to_string_lossy();
        let (lead, low) = (e.chars().next().unwrap_or('E'), e.starts_with('e'));
        let mut ext = if no < 100 { format!("{lead}{no:02}") } else {
            let k = no - 100;
            format!("{}{}{}", (lead as u8 + (k / 676) as u8) as char, (b'A' + (k / 26 % 26) as u8) as char, (b'A' + (k % 26) as u8) as char)
        };
        if low {
            ext = ext.to_lowercase();
        }
        let f: PathBuf = path.with_extension(&ext);
        part = Some(Arc::new(FileDev::open(&f.to_string_lossy()).map_err(|_| bad(&format!("A part of the E01 image is missing: {}", f.display())))?));
    }
    if unit == 0 || (at.len() as u64) < total {
        return Err(damaged());
    }
    Ok(Cached::new(Arc::new(Units { dev: Arc::new(joined), len, unit, at, codec: Codec::Zlib, skip: 0 }), 128))
}

/// A sparse bundle, as Time Machine keeps on network drives: a folder of numbered bands.
struct Bands {
    dir: PathBuf,
    len: u64,
    unit: u64,
}
impl Dev for Bands {}
impl Rd for Bands {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        use std::os::unix::fs::FileExt;
        let (avail, mut bad) = clip(self.len, off, buf);
        let mut done = 0;
        while done < avail {
            let pos = off + done as u64;
            let (k, o) = (pos / self.unit, pos % self.unit);
            let n = ((self.unit - o) as usize).min(avail - done);
            let b = &mut buf[done..done + n];
            b.fill(0);
            match std::fs::File::open(self.dir.join(format!("{k:x}"))) {
                Ok(f) => {
                    // A band ends early where nothing was written after it.
                    let have = f.metadata().map_or(0, |m| m.len()).saturating_sub(o).min(n as u64) as usize;
                    if f.read_exact_at(&mut b[..have], o).is_err() {
                        bad += have as u64;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => bad += n as u64,
            }
            done += n;
        }
        bad
    }
}
pub fn bundle(dir: &Path) -> Option<Disk> {
    let t = std::fs::read_to_string(dir.join("Info.plist")).ok()?;
    let num = |k: &str| -> Option<u64> {
        let r = &t[t.find(&format!("<key>{k}</key>"))?..];
        r[r.find("<integer>")? + 9..r.find("</integer>")?].trim().parse().ok()
    };
    let (len, unit) = (num("size")?, num("band-size")?);
    let bands = dir.join("bands");
    (bands.is_dir() && unit >= 4096 && len > 0).then(|| Cached::new(Arc::new(Bands { dir: bands, len, unit }), 256))
}

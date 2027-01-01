//! NTFS: works from MFT records, which survive deletion with full run lists.
use super::*;
use crate::model::*;
use std::collections::HashMap;

pub struct Geo {
    pub base: u64,
    pub size: u64,
    cl: u64,
    rec: usize,
    mft: Ranges,
    /// Stray records found in the deep pass, by record number.
    stray: HashMap<u64, Rec>,
}

impl Geo {
    /// Whether the file table holds records all the way through.
    pub fn intact(&self, src: &Source) -> Option<bool> {
        let (mut seen, mut good) = (0, 0);
        let total = self.mft.total() / self.rec as u64;
        for (at, len) in self.mft.list() {
            let n = len / self.rec as u64;
            let take = (n as u128 * 600 / total.max(1) as u128).max(1) as u64;
            for i in 0..take.min(n) {
                let b = src.get(at + n * i / take.min(n) * self.rec as u64, 16);
                seen += 1;
                good += (b.starts_with(b"FILE") || b.starts_with(b"BAAD") || is_zero(&b)) as u32;
            }
        }
        (seen >= 20).then_some(good * 100 >= seen * 97)
    }
}

#[derive(Default, Clone)]
struct Rec {
    used: bool,
    dir: bool,
    seq: u16,
    name: String,
    space: u8,
    parent: u64,
    pseq: u16,
    mtime: i64,
    size: Option<u64>,
    runs: Vec<(u64, Vec<Extent>)>,
    inline: Option<Vec<u8>>,
    flags: u16,
    /// Compression unit in clusters, as a power of two.
    unit: u8,
    wof: bool,
}

/// Apply the update-sequence fixups; false if the record is torn.
fn fixup(r: &mut [u8]) -> bool {
    let (o, n) = (le16(r, 4) as usize, le16(r, 6) as usize);
    if !r.starts_with(b"FILE") || n < 2 || (n - 1) * 512 != r.len() || o + n * 2 > 512 {
        return false;
    }
    let tag = le16(r, o);
    for i in 1..n {
        let e = i * 512 - 2;
        if le16(r, e) != tag {
            return false;
        }
        r[e] = r[o + i * 2];
        r[e + 1] = r[o + i * 2 + 1];
    }
    true
}

fn runlist(b: &[u8], g: (u64, u64, u64)) -> Vec<Extent> {
    let (base, cl, size) = g;
    let (mut v, mut o, mut lcn) = (Vec::new(), 0, 0i64);
    while u8at(b, o) != 0 {
        let (ln, on) = ((b[o] & 15) as usize, (b[o] >> 4) as usize);
        if ln == 0 || ln > 8 || on > 8 || o + 1 + ln + on > b.len() {
            break;
        }
        let num = |s: &[u8]| {
            let neg = s.last().is_some_and(|x| x & 0x80 != 0);
            s.iter().rev().fold(if neg { -1i64 } else { 0 }, |a, &x| a << 8 | x as i64)
        };
        let n = num(&b[o + 1..o + 1 + ln]);
        if n <= 0 || n as u64 > size / cl + 1 {
            break;
        }
        let len = n as u64 * cl;
        if on == 0 {
            v.push((HOLE, len));
        } else {
            lcn = lcn.wrapping_add(num(&b[o + 1 + ln..o + 1 + ln + on]));
            if lcn < 0 || (lcn as u64).saturating_mul(cl).saturating_add(len) > size + cl {
                break;
            }
            v.push((base + lcn as u64 * cl, len));
        }
        o += 1 + ln + on;
    }
    v
}

fn parse(r: &[u8], g: (u64, u64, u64)) -> Rec {
    let mut f = Rec { used: le16(r, 22) & 1 != 0, dir: le16(r, 22) & 2 != 0, seq: le16(r, 16), space: 255, ..Default::default() };
    let nt = |t: u64| (t / 10_000_000) as i64 - 11_644_473_600;
    let mut o = le16(r, 20) as usize;
    while o + 16 <= r.len() {
        let (t, n) = (le32(r, o), le32(r, o + 4) as usize);
        if t == 0xFFFF_FFFF || n < 16 || o + n > r.len() {
            break;
        }
        let a = &r[o..o + n];
        let res = a[8] == 0;
        let v = slice(a, le16(a, 20) as usize, le32(a, 16) as usize);
        match t {
            0x10 if res => f.mtime = nt(le64(v, 8)),
            0x30 if res && v.len() >= 66 => {
                let sp = v[65];
                // Prefer Win32 names over the DOS 8.3 alias.
                if f.space == 255 || f.space == 2 {
                    f.name = utf16(slice(v, 66, v[64] as usize * 2), false);
                    f.space = sp;
                    f.parent = le64(v, 0) & 0xFFFF_FFFF_FFFF;
                    f.pseq = le16(v, 6);
                }
            }
            0x80 if a[9] == 17 => f.wof |= utf16(slice(a, le16(a, 10) as usize, 34), false) == "WofCompressedData",
            0x80 if a[9] == 0 => {
                f.flags |= le16(a, 12);
                if res {
                    f.size = Some(v.len() as u64);
                    f.inline = Some(v.to_vec());
                } else {
                    let low = le64(a, 16);
                    if low == 0 {
                        f.size = Some(le64(a, 48));
                        f.unit = a[34];
                    }
                    f.runs.push((low, runlist(slice(a, le16(a, 32) as usize, n.saturating_sub(le16(a, 32) as usize)), g)));
                }
            }
            _ => {}
        }
        o += n;
    }
    f
}

pub fn open(src: &Source, base: u64, b: &[u8]) -> Option<Volume> {
    let bps = le16(b, 11) as u64;
    let spc = match u8at(b, 13) {
        n if n > 128 => 1u64 << (256 - n as u32).min(20),
        n => n as u64,
    };
    if !matches!(bps, 512 | 1024 | 2048 | 4096) || !spc.is_power_of_two() {
        return None;
    }
    let cl = bps * spc;
    let size = le64(b, 40).checked_mul(bps)?;
    let rec = match u8at(b, 64) as i8 {
        n if n < 0 => 1usize << (-(n as i32)).min(16),
        n => n as usize * cl as usize,
    };
    if !matches!(rec, 1024 | 2048 | 4096) || size == 0 {
        return None;
    }
    let g = (base, cl, size);
    let at = base.checked_add(le64(b, 48).checked_mul(cl)?)?;
    let mut r0 = src.get(at, rec);
    if !fixup(&mut r0) {
        r0 = src.get(base + le64(b, 56).checked_mul(cl)?, rec);
        if !fixup(&mut r0) {
            return None;
        }
    }
    let mut mft = parse(&r0, g).runs.into_iter().flat_map(|r| r.1).collect::<Vec<_>>();
    let mut recs: HashMap<u64, Rec> = HashMap::new();
    let mut ext: Vec<(u64, Rec)> = Vec::new();
    let (mut no, mut i) = (0u64, 0);
    while i < mft.len() {
        let (off, len) = mft[i];
        i += 1;
        let mut p = 0;
        while p < len && off != HOLE {
            let n = (len - p).min(1 << 20) as usize;
            let mut buf = src.get(off + p, n);
            for r in buf.chunks_exact_mut(rec) {
                let k = no;
                no += 1;
                if !fixup(r) {
                    continue;
                }
                let f = parse(r, g);
                let owner = le64(r, 32);
                if owner == 0 {
                    recs.insert(k, f);
                } else if owner & 0xFFFF_FFFF_FFFF == 0 {
                    // A fragmented MFT maps its tail from extension records.
                    mft.extend(f.runs.into_iter().filter(|r| r.0 > 0 && f.used).flat_map(|r| r.1));
                } else {
                    ext.push((owner & 0xFFFF_FFFF_FFFF, f));
                }
            }
            p += n as u64;
        }
    }
    for (b, e) in ext {
        if let Some(r) = recs.get_mut(&b) {
            if r.used == e.used {
                r.runs.extend(e.runs);
                r.size = r.size.or(e.size);
                r.flags |= e.flags;
                if r.name.is_empty() {
                    (r.name, r.parent, r.pseq) = (e.name, e.parent, e.pseq);
                }
            }
        }
    }
    let mut alloc = Ranges::default();
    if let Some(bm) = recs.get(&6) {
        let mut runs = bm.runs.clone();
        runs.sort_by_key(|r| r.0);
        let mut lcn = 0u64;
        for e in runs.into_iter().flat_map(|r| r.1) {
            for byte in if e.0 == HOLE { vec![0; e.1 as usize] } else { src.get(e.0, e.1.min(256 << 20) as usize) } {
                for bit in 0..8 {
                    if byte >> bit & 1 == 1 && lcn * cl < size {
                        alloc.push(base + lcn * cl, cl);
                    }
                    lcn += 1;
                }
            }
        }
    }
    alloc.seal();
    let label = recs.get(&3).and_then(|_| volume_label(src, &mft, rec)).unwrap_or_default();
    let files = emit(&recs, State::Deleted, size, cl);
    let mut m = Ranges::default();
    mft.iter().filter(|e| e.0 != HOLE).for_each(|e| m.push(e.0, e.1));
    m.seal();
    Some(Volume {
        kind: "NTFS",
        label,
        base,
        size,
        files,
        alloc,
        notes: vec![],
        deep: Deep::Ntfs(Geo { base, size, cl, rec, mft: m, stray: HashMap::new() }),
    })
}

/// The record of the MFT itself, met at `abs`: work out the boot sector from it.
pub fn boot_from(src: &Source, abs: u64) -> Option<(u64, Vec<u8>)> {
    let rec = le32(&src.get(abs, 512), 28) as usize;
    if !matches!(rec, 1024 | 2048 | 4096) {
        return None;
    }
    // Name, first cluster, clusters mapped, bytes allocated, bytes used
    let data = |at: u64| -> Option<(String, u64, u64, u64, u64)> {
        let mut r = src.get(at, rec);
        if !fixup(&mut r) {
            return None;
        }
        let name = parse(&r, (0, 1, 1 << 50)).name;
        let mut o = le16(&r, 20) as usize;
        while o + 64 <= r.len() {
            let (t, n) = (le32(&r, o), le32(&r, o + 4) as usize);
            if t == 0x80 && r[o + 8] == 1 && r[o + 9] == 0 {
                let run = runlist(slice(&r, o + le16(&r, o + 32) as usize, n.saturating_sub(le16(&r, o + 32) as usize)), (0, 1, 1 << 50));
                return Some((name, run.first()?.0, run.iter().map(|e| e.1).sum(), le64(&r, o + 40), le64(&r, o + 48)));
            }
            if n < 16 || t == 0xFFFF_FFFF {
                break;
            }
            o += n;
        }
        None
    };
    let (name, lcn, count, bytes, _) = data(abs)?;
    let (mname, mirror, ..) = data(abs + rec as u64)?;
    let (bname, .., used) = data(abs + 6 * rec as u64)?;
    if name != "$MFT" || mname != "$MFTMirr" || bname != "$Bitmap" || count == 0 {
        return None;
    }
    let cl = bytes / count;
    if !cl.is_power_of_two() || !(512..=2 << 20).contains(&cl) || cl * count != bytes {
        return None;
    }
    let base = abs.checked_sub(lcn.checked_mul(cl)?)?;
    // The copy of these records elsewhere would give a wrong start; the right one
    // finds the mirror where it should be.
    if data(base.checked_add(mirror.checked_mul(cl)?)?)?.0 != "$MFT" {
        return None;
    }
    let sectors = (used.checked_mul(8)?.checked_mul(cl)?).min(src.len() - base) / 512;
    let mut b = vec![0; 512];
    b[3..11].copy_from_slice(b"NTFS    ");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    let spc = cl / 512;
    b[13] = if spc <= 128 { spc as u8 } else { (256 - spc.trailing_zeros()) as u8 };
    b[40..48].copy_from_slice(&sectors.to_le_bytes());
    b[48..56].copy_from_slice(&lcn.to_le_bytes());
    b[56..64].copy_from_slice(&mirror.to_le_bytes());
    b[64] = -(rec.trailing_zeros() as i8) as u8;
    b[510..].copy_from_slice(b"\x55\xAA");
    Some((base, b))
}

fn volume_label(src: &Source, mft: &[Extent], rec: usize) -> Option<String> {
    let e = mft.first().filter(|e| e.0 != HOLE && e.1 >= 4 * rec as u64)?;
    let mut r = src.get(e.0 + 3 * rec as u64, rec);
    if !fixup(&mut r) {
        return None;
    }
    let mut o = le16(&r, 20) as usize;
    while o + 24 <= r.len() {
        let (t, n) = (le32(&r, o), le32(&r, o + 4) as usize);
        if t == 0x60 {
            return Some(utf16(slice(&r, o + le16(&r, o + 20) as usize, le32(&r, o + 16) as usize), false));
        }
        if n < 16 || t == 0xFFFF_FFFF {
            break;
        }
        o += n;
    }
    None
}

fn emit(recs: &HashMap<u64, Rec>, gone: State, vol: u64, cl: u64) -> Vec<FileRec> {
    let mut out = Vec::new();
    for (&no, r) in recs {
        if r.dir || no < 24 || r.name.is_empty() {
            continue;
        }
        let Some(size) = r.size else { continue };
        if size > vol.saturating_mul(16) {
            continue;
        }
        // Rebuild the folder path, checking sequence numbers so a reused record
        // is never mistaken for the original parent.
        let (mut path, mut p, mut seq) = (Vec::new(), r.parent, r.pseq);
        loop {
            if p == 5 {
                break;
            }
            match recs.get(&p) {
                Some(d) if d.dir && (d.seq == seq || !d.used && d.seq == seq.wrapping_add(1)) && path.len() < 64 => {
                    path.push(d.name.clone());
                    (p, seq) = (d.parent, d.pseq);
                }
                _ => {
                    path.push("Orphaned".into());
                    break;
                }
            }
        }
        path.reverse();
        let path = path.join("/");
        let mut runs = r.runs.clone();
        runs.sort_by_key(|x| x.0);
        runs.dedup_by_key(|x| x.0);
        let ex: Vec<Extent> = runs.into_iter().flat_map(|x| x.1).collect();
        let squeezed = (r.flags & 0xFF == 1 && r.inline.is_none() && (1..=8).contains(&r.unit)).then(|| unpack(&ex, cl << r.unit, size));
        let st = if r.used && gone != State::Lost { State::Existing } else { gone };
        let mut f = FileRec::new(r.name.clone(), path, size, r.mtime, st, "NTFS", ex);
        if let Some(d) = &r.inline {
            f.inline = Some(hex(d));
        }
        if let Some((ex, pack)) = squeezed {
            (f.extents, f.pack) = (ex, pack);
        }
        if r.wof {
            f.blocked = Some("Compressed by Windows itself (CompactOS): not supported".into());
        } else if r.flags & 0x00FF != 0 && f.inline.is_none() && f.pack.is_empty() && size > 0 {
            f.blocked = Some("Unknown NTFS compression".into());
        } else if r.flags & 0x4000 != 0 {
            f.blocked = Some("EFS-encrypted file: not supported".into());
        }
        out.push(f);
    }
    out
}

/// Compressed files are stored in units. One without a hole is stored as is, one that
/// ends in a hole is compressed, and one that is all hole is zeros.
fn unpack(runs: &[Extent], unit: u64, size: u64) -> (Vec<Extent>, Vec<Piece>) {
    let (mut ex, mut pack): (Vec<Extent>, Vec<Piece>) = (vec![], vec![]);
    let (mut i, mut o, mut at, mut pos) = (0, 0, 0u64, 0u64);
    while pos < size && pack.len() < 1 << 24 {
        let (mut left, mut have, mut any) = (unit, 0, false);
        while left > 0 {
            let Some(r) = runs.get(i) else { break };
            any = true;
            let n = (r.1 - o).min(left);
            if r.0 != HOLE {
                have += n;
                match ex.last_mut() {
                    Some(e) if e.0 + e.1 == r.0 + o => e.1 += n,
                    _ => ex.push((r.0 + o, n)),
                }
            }
            left -= n;
            o += n;
            if o == r.1 {
                (i, o) = (i + 1, 0);
            }
        }
        if !any {
            break;
        }
        let len = unit.min(size - pos);
        pack.push(match have {
            0 => (NOTHING, 0, 0, 0, 0, len),
            n if n == unit => (crate::pack::PLAIN, at, 0, 0, 0, len),
            n => (crate::pack::LZNT1, at, n as u32, unit as u32, 0, len),
        });
        at += have;
        pos += len;
    }
    (ex, pack)
}

/// Deep pass: an MFT record outside the current MFT (previous format).
pub fn stray(src: &Source, g: &mut Geo, abs: u64) {
    if g.mft.end_of(abs).is_some() {
        return;
    }
    let mut r = src.get(abs, g.rec);
    if fixup(&mut r) && le64(&r, 32) == 0 {
        let f = parse(&r, (g.base, g.cl, g.size));
        g.stray.insert(le32(&r, 44) as u64, f);
    }
}
pub fn finish(g: &mut Geo) -> Vec<FileRec> {
    emit(&std::mem::take(&mut g.stray), State::Lost, g.size, g.cl)
}

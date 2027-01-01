//! Read-only access to a raw device, inherited descriptor or image file.
//! There is deliberately no write path in this module.

use std::cell::RefCell;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU64, Ordering};

/// Random-access byte reader; unreadable or out-of-range bytes come back as 0.
pub trait Rd {
    fn len(&self) -> u64;
    /// Returns the number of bytes that could not be read.
    fn read(&self, off: u64, buf: &mut [u8]) -> u64;

    fn get(&self, off: u64, n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        self.read(off, &mut v);
        v
    }
}

pub struct Source {
    file: File,
    size: u64,
    pub sector: usize,
    raw: bool,
    pub bad: AtomicU64,
}

impl Source {
    /// `spec` is a path, or `fd:N` for an inherited descriptor.
    pub fn open(spec: &str) -> io::Result<Source> {
        let file = match spec.strip_prefix("fd:") {
            Some(n) => {
                let n: i32 = n.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad fd"))?;
                let dup = unsafe { libc::dup(n) };
                if dup < 0 {
                    return Err(io::Error::last_os_error());
                }
                unsafe { File::from_raw_fd(dup) }
            }
            None => File::open(spec)?,
        };
        let md = file.metadata()?;
        if md.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "source is a folder; choose a disk or an image file"));
        }
        let (size, sector, raw) = if md.is_file() { (md.len(), 512, false) } else { device_geometry(&file)? };
        if size == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "source is empty"));
        }
        Ok(Source { file, size, sector, raw, bad: AtomicU64::new(0) })
    }

    /// Strict read used by the imager: fails on any I/O error. Caller aligns.
    pub fn read_strict(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, off)
    }

    fn read_sectors(&self, off: u64, buf: &mut [u8]) -> u64 {
        if self.file.read_exact_at(buf, off).is_ok() {
            return 0;
        }
        // Isolate the unreadable blocks so one bad sector costs one sector.
        let (mut bad, step) = (0, if buf.len() > 65536 { 65536 } else { self.sector });
        for (i, c) in buf.chunks_mut(step).enumerate() {
            let o = off + (i * step) as u64;
            if c.len() > self.sector {
                bad += self.read_sectors(o, c);
            } else if self.file.read_exact_at(c, o).is_err() {
                c.fill(0);
                bad += c.len() as u64;
            }
        }
        bad
    }
}

impl Rd for Source {
    fn len(&self) -> u64 {
        self.size
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let want = buf.len() as u64;
        let avail = self.size.saturating_sub(off).min(want);
        buf[avail as usize..].fill(0);
        let missing = want - avail;
        if avail == 0 {
            return missing;
        }
        let s = self.sector as u64;
        let end = off + avail;
        let aligned = off % s == 0 && end % s == 0;
        let bad = if !self.raw || aligned {
            self.read_sectors(off, &mut buf[..avail as usize])
        } else {
            let a = off - off % s;
            let b = end.div_ceil(s) * s;
            let mut t = vec![0; (b - a) as usize];
            let bad = self.read_sectors(a, &mut t);
            buf[..avail as usize].copy_from_slice(&t[(off - a) as usize..(end - a) as usize]);
            bad.min(avail)
        };
        if bad > 0 {
            self.bad.fetch_add(bad, Ordering::Relaxed);
        }
        bad + missing
    }
}

#[cfg(target_os = "macos")]
fn device_geometry(f: &File) -> io::Result<(u64, usize, bool)> {
    const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x40046418;
    const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x40086419;
    let (mut bs, mut n) = (0u32, 0u64);
    let fd = f.as_raw_fd();
    let ok = unsafe { libc::ioctl(fd, DKIOCGETBLOCKSIZE, &mut bs) == 0 && libc::ioctl(fd, DKIOCGETBLOCKCOUNT, &mut n) == 0 };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    Ok((n * bs as u64, (bs as usize).max(512), true))
}

#[cfg(not(target_os = "macos"))]
fn device_geometry(f: &File) -> io::Result<(u64, usize, bool)> {
    let n = unsafe { libc::lseek(f.as_raw_fd(), 0, libc::SEEK_END) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((n as u64, 4096, true))
}

/// Buffered window over a reader, starting at `base`. Used by format validators.
pub struct Win<'a> {
    src: &'a dyn Rd,
    base: u64,
    len: u64,
    buf: RefCell<(u64, Vec<u8>)>,
}
const WIN: usize = 128 * 1024;

impl<'a> Win<'a> {
    pub fn new(src: &'a dyn Rd, base: u64, len: u64) -> Self {
        Win { src, base, len: len.min(src.len().saturating_sub(base)), buf: RefCell::new((0, Vec::new())) }
    }
    pub fn len(&self) -> u64 {
        self.len
    }
    /// Up to `n` bytes at `off`; shorter at the end of the window.
    pub fn at(&self, off: u64, n: usize) -> Vec<u8> {
        let n = n.min(self.len.saturating_sub(off) as usize);
        if n == 0 {
            return Vec::new();
        }
        if n > WIN {
            return self.src.get(self.base + off, n);
        }
        let mut b = self.buf.borrow_mut();
        if b.1.is_empty() || off < b.0 || off + n as u64 > b.0 + b.1.len() as u64 {
            let sz = WIN.min((self.len - off) as usize);
            b.1.resize(sz, 0);
            b.0 = off;
            let (o, v) = (self.base + off, &mut b.1);
            self.src.read(o, v);
        }
        let s = (off - b.0) as usize;
        b.1[s..s + n].to_vec()
    }
    /// Find `pat` in [from, to).
    pub fn find(&self, pat: &[u8], from: u64, to: u64) -> Option<u64> {
        let to = to.min(self.len);
        let mut p = from;
        while p + pat.len() as u64 <= to {
            let b = self.at(p, (WIN as u64).min(to - p) as usize);
            if let Some(i) = crate::util::find(&b, pat) {
                return Some(p + i as u64);
            }
            p += (b.len() - (pat.len() - 1)) as u64;
        }
        None
    }
}

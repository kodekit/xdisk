//! Read-only access to devices, inherited descriptors and image files, and the
//! building blocks that join them. There is deliberately no write path in this module.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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

/// Something that holds disk contents: a device, an image, an assembled array...
pub trait Dev: Rd + Send + Sync {
    fn sector(&self) -> usize {
        512
    }
    /// Fails on the first I/O error instead of isolating it. Used by the imager.
    fn strict(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        match self.read(off, buf) {
            0 => Ok(()),
            _ => Err(io::Error::from_raw_os_error(libc::EIO)),
        }
    }
}
pub type Disk = Arc<dyn Dev>;

/// Splits a request into the part inside `len` and zero-fills the rest. Returns
/// (bytes available, bytes missing).
pub fn clip(len: u64, off: u64, buf: &mut [u8]) -> (usize, u64) {
    let avail = len.saturating_sub(off).min(buf.len() as u64) as usize;
    buf[avail..].fill(0);
    (avail, (buf.len() - avail) as u64)
}

/// A device node, inherited descriptor or plain image file.
pub struct FileDev {
    file: File,
    size: u64,
    sector: usize,
    raw: bool,
}

impl FileDev {
    /// `spec` is a path, or `fd:N` for an inherited descriptor.
    pub fn open(spec: &str) -> io::Result<FileDev> {
        let file = match spec.strip_prefix("fd:") {
            Some(n) => {
                let n: i32 = n.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad fd"))?;
                let dup = unsafe { libc::dup(n) };
                if dup < 0 {
                    return Err(io::Error::last_os_error());
                }
                unsafe { File::from_raw_fd(dup) }
            }
            None if spec.starts_with("in:") => passed(spec)?,
            None => File::open(spec).map_err(|e| match e.raw_os_error() {
                Some(libc::EACCES | libc::EPERM | libc::EBUSY) => e,
                _ => io::Error::new(e.kind(), format!("{spec}: {e}")),
            })?,
        };
        FileDev::new(file)
    }
    pub fn new(file: File) -> io::Result<FileDev> {
        let md = file.metadata()?;
        if md.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "source is a folder; choose a disk or an image file"));
        }
        let (size, sector, raw) = if md.is_file() { (md.len(), 512, false) } else { device_geometry(&file)? };
        if size == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "source is empty"));
        }
        Ok(FileDev { file, size, sector, raw })
    }
    pub fn is_raw(&self) -> bool {
        self.raw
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
impl Dev for FileDev {
    fn sector(&self) -> usize {
        self.sector
    }
    fn strict(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, off)
    }
}
impl Rd for FileDev {
    fn len(&self) -> u64 {
        self.size
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (avail, missing) = clip(self.size, off, buf);
        if avail == 0 {
            return missing;
        }
        let s = self.sector as u64;
        let end = off + avail as u64;
        let aligned = off % s == 0 && end % s == 0;
        let bad = if !self.raw || aligned {
            self.read_sectors(off, &mut buf[..avail])
        } else {
            let a = off - off % s;
            let b = end.div_ceil(s) * s;
            let mut t = vec![0; (b - a) as usize];
            let bad = self.read_sectors(a, &mut t);
            buf[..avail].copy_from_slice(&t[(off - a) as usize..(end - a) as usize]);
            bad.min(avail as u64)
        };
        bad + missing
    }
}

/// Pieces of other devices laid end to end; `None` is a stretch whose disk is missing.
#[derive(Default)]
pub struct Map {
    v: Vec<(u64, u64, Option<Disk>, u64)>,
    len: u64,
}
impl Map {
    pub fn push(&mut self, dev: Option<Disk>, off: u64, len: u64) {
        if len > 0 {
            self.v.push((self.len, len, dev, off));
            self.len += len;
        }
    }
    pub fn slice(dev: &Disk, off: u64, len: u64) -> Disk {
        let mut m = Map::default();
        m.push(Some(dev.clone()), off, len.min(dev.len().saturating_sub(off)));
        Arc::new(m)
    }
}
impl Dev for Map {
    fn sector(&self) -> usize {
        self.v.iter().filter_map(|p| p.2.as_ref()).map(|d| d.sector()).max().unwrap_or(512)
    }
}
impl Rd for Map {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (avail, mut bad) = clip(self.len, off, buf);
        let mut i = self.v.partition_point(|p| p.0 + p.1 <= off);
        let mut done = 0;
        while done < avail {
            let (at, len, dev, o) = &self.v[i];
            let skip = off + done as u64 - at;
            let n = ((len - skip) as usize).min(avail - done);
            let b = &mut buf[done..done + n];
            match dev {
                Some(d) => bad += d.read(o + skip, b),
                None => {
                    b.fill(0);
                    bad += n as u64;
                }
            }
            done += n;
            i += 1;
        }
        bad
    }
}

/// Block cache for sources where small reads are slow (network, compressed images).
/// Descriptors handed over by the app through a socket on standard input: `in:0`, `in:1`...
fn passed(spec: &str) -> io::Result<File> {
    static GOT: std::sync::OnceLock<Vec<i32>> = std::sync::OnceLock::new();
    let all = GOT.get_or_init(|| unsafe {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
        let mut ctl = [0u64; 64];
        let mut m: libc::msghdr = std::mem::zeroed();
        (m.msg_iov, m.msg_iovlen, m.msg_control, m.msg_controllen) = (&mut iov, 1, ctl.as_mut_ptr().cast(), std::mem::size_of_val(&ctl) as _);
        let mut v = vec![];
        if libc::recvmsg(0, &mut m, 0) > 0 {
            let c = libc::CMSG_FIRSTHDR(&m);
            if !c.is_null() && (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let n = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                v.extend((0..n).map(|i| std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<i32>().add(i))));
            }
        }
        v
    });
    let fd = spec[3..].parse::<usize>().ok().and_then(|i| all.get(i)).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a disk was not handed over"))?;
    match unsafe { libc::dup(*fd) } {
        -1 => Err(io::Error::last_os_error()),
        d => Ok(unsafe { File::from_raw_fd(d) }),
    }
}

pub struct Cached {
    dev: Disk,
    blocks: Mutex<(u64, Blocks)>,
    keep: usize,
}
type Blocks = HashMap<u64, (u64, u64, Arc<Vec<u8>>)>;
const BLOCK: u64 = 256 << 10;
impl Cached {
    /// `keep` is the number of 256 KB blocks to hold.
    pub fn new(dev: Disk, keep: usize) -> Disk {
        Arc::new(Cached { dev, keep, blocks: Mutex::new((0, HashMap::new())) })
    }
}
impl Dev for Cached {
    fn sector(&self) -> usize {
        self.dev.sector()
    }
    fn strict(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.dev.strict(off, buf)
    }
}
impl Rd for Cached {
    fn len(&self) -> u64 {
        self.dev.len()
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        if buf.len() as u64 > BLOCK {
            return self.dev.read(off, buf);
        }
        let (avail, mut bad) = clip(self.len(), off, buf);
        let mut done = 0;
        while done < avail {
            let pos = off + done as u64;
            let (k, o) = (pos / BLOCK, (pos % BLOCK) as usize);
            let hit = {
                let mut g = self.blocks.lock().unwrap();
                g.0 += 1;
                let t = g.0;
                g.1.get_mut(&k).map(|e| {
                    e.0 = t;
                    (e.1, e.2.clone())
                })
            };
            let (b, data) = hit.unwrap_or_else(|| {
                let mut v = vec![0; BLOCK.min(self.len() - k * BLOCK) as usize];
                let b = self.dev.read(k * BLOCK, &mut v);
                let v = Arc::new(v);
                let mut g = self.blocks.lock().unwrap();
                if g.1.len() >= self.keep {
                    let mut ages: Vec<u64> = g.1.values().map(|e| e.0).collect();
                    ages.sort_unstable();
                    let cut = ages[self.keep / 4];
                    g.1.retain(|_, e| e.0 > cut);
                }
                let t = g.0;
                g.1.insert(k, (t, b, v.clone()));
                (b, v)
            });
            let n = (data.len() - o).min(avail - done);
            buf[done..done + n].copy_from_slice(&data[o..o + n]);
            bad += b.min(n as u64);
            done += n;
        }
        bad
    }
}

/// What is scanned: one address space, whatever it is made of.
pub struct Source {
    dev: Disk,
    size: u64,
    pub sector: usize,
    pub bad: AtomicU64,
    /// Where file systems are expected, and how the space came about.
    pub pieces: Vec<Piece>,
    pub notes: Vec<String>,
    /// Settings of an array without metadata.
    pub raid: String,
    /// Size and sample of each disk, in the order used.
    pub inputs: Vec<(u64, String)>,
}
#[derive(Clone)]
pub struct Piece {
    pub at: u64,
    pub len: u64,
    /// Empty for a plain disk.
    pub title: String,
}

impl Source {
    pub fn new(dev: Disk) -> Source {
        let size = dev.len();
        Source { size, sector: dev.sector(), dev, bad: AtomicU64::new(0), pieces: vec![Piece { at: 0, len: size, title: String::new() }], notes: vec![], raid: String::new(), inputs: vec![] }
    }
    /// A single file, without looking inside it.
    pub fn plain(path: &str) -> io::Result<Source> {
        Ok(Source::new(Arc::new(FileDev::open(path)?)))
    }
    pub fn read_strict(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.dev.strict(off, buf)
    }
}

impl Rd for Source {
    fn len(&self) -> u64 {
        self.size
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (avail, missing) = clip(self.size, off, buf);
        if avail == 0 {
            return missing;
        }
        let bad = self.dev.read(off, &mut buf[..avail]);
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

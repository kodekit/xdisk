//! Copy files out of a scan session, then check what was written.

use crate::carve;
use crate::model::*;
use crate::scan::{emit, fingerprint, now, stamp, stopped, Header};
use crate::source::{Rd, Source, Win};
use crate::util::is_zero;
use serde_json::json;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub fn err(m: impl Into<String>) -> io::Error {
    io::Error::other(m.into())
}

pub struct Session {
    pub head: Header,
    lines: io::Lines<BufReader<File>>,
}
pub fn load(path: &str) -> io::Result<Session> {
    let mut lines = BufReader::with_capacity(1 << 20, File::open(path)?).lines();
    let first = lines.next().ok_or_else(|| err("empty session file"))??;
    let head: Header = serde_json::from_str(&first).map_err(|_| err("not an xdisk session file"))?;
    if head.xdisk != 1 {
        return Err(err("this session was made by a different version of xdisk"));
    }
    Ok(Session { head, lines })
}
impl Session {
    /// Records, parsing only the wanted ids when given.
    pub fn files(self, ids: Option<&HashSet<u64>>) -> impl Iterator<Item = io::Result<FileRec>> + '_ {
        self.lines.filter_map(move |l| {
            let l = match l {
                Ok(l) => l,
                Err(e) => return Some(Err(e)),
            };
            if let Some(want) = ids {
                let id: u64 = l.strip_prefix("{\"id\":")?.split(',').next()?.parse().ok()?;
                if !want.contains(&id) {
                    return None;
                }
            }
            Some(serde_json::from_str(&l).map_err(|e| err(format!("damaged session: {e}"))))
        })
    }
}

pub struct Opts<'a> {
    pub session: &'a str,
    pub sources: &'a [String],
    pub dest: &'a str,
    pub ids: Option<HashSet<u64>>,
    /// Write straight into `dest`, without folders or a report (previews).
    pub flat: bool,
}

pub fn run(o: &Opts) -> io::Result<()> {
    let s = load(o.session)?;
    let snap = s.head.source.strip_prefix("snapshot:").map(|m| PathBuf::from(o.sources.first().map_or(m, |s| s)));
    let src = match &snap {
        Some(_) => None,
        None => {
            let d = crate::storage::open_as(o.sources, &s.head.raid, &s.head.inputs)?;
            if d.len() != s.head.size {
                return Err(err("This is not the disk that was scanned (different size)."));
            }
            if fingerprint(&d) != s.head.print {
                return Err(err("This is not the disk that was scanned, or it was repartitioned since. Scan it again."));
            }
            Some(d)
        }
    };
    let list: Vec<FileRec> = s
        .files(o.ids.as_ref())
        .filter(|f| o.ids.is_some() || f.as_ref().is_ok_and(|f| f.state != State::Existing && f.chance != Chance::None) || f.is_err())
        .collect::<io::Result<_>>()?;
    let total: u64 = list.iter().map(|f| f.size).sum();
    let base = Path::new(o.dest);
    fs::create_dir_all(base)?;
    let need: u64 = list.iter().map(|f| f.extents.iter().filter(|e| e.0 != HOLE).map(|e| e.1).sum::<u64>().max(if snap.is_some() || !f.pack.is_empty() { f.size } else { 0 })).sum();
    if free_space(base)? < need {
        return Err(err(format!("Not enough space on the destination: {} MB needed.", need >> 20)));
    }
    let root = if o.flat { base.to_path_buf() } else { unique(&base.join(format!("xdisk recovery {}", stamp(now())))) };
    fs::create_dir_all(&root)?;
    let mut report = match o.flat {
        true => None,
        false => {
            let mut r = io::BufWriter::new(File::create_new(root.join("recovery-report.csv"))?);
            writeln!(r, "result,file,original path,size,unreadable bytes,detail")?;
            Some(r)
        }
    };
    let (mut n, mut done, mut tally) = (0u64, 0u64, [0u64; 4]);
    let mut tick = std::time::Instant::now();
    for f in &list {
        if stopped() {
            break;
        }
        let r = one(src.as_ref(), snap.as_deref(), f, &root, o.flat, &mut |k| {
            if tick.elapsed().as_millis() > 200 {
                tick = std::time::Instant::now();
                emit(json!({"t":"progress","done":done + k,"total":total,"files":n,"count":list.len(),"name":f.name}));
            }
        });
        n += 1;
        done += f.size;
        let (res, out, bad, why) = match r {
            Ok((p, bad, v)) => {
                let (i, s, w) = match v {
                    Check::Good(w) => (0, "verified", w),
                    Check::Unknown => (1, "recovered", "No structure check exists for this type"),
                    Check::Bad(w) => (2, "damaged", w),
                };
                tally[i] += 1;
                (s, p, bad, w.to_string())
            }
            Err(e) => {
                tally[3] += 1;
                // The destination failing affects every file; stop instead of spamming.
                if matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EROFS | libc::EDQUOT)) {
                    return Err(err(format!("Destination error after {} files: {e}", n - 1)));
                }
                ("failed", PathBuf::new(), 0, e.to_string())
            }
        };
        if let Some(r) = &mut report {
            let q = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
            let rel = out.strip_prefix(&root).unwrap_or(&out).to_string_lossy().into_owned();
            writeln!(r, "{res},{},{},{},{bad},{}", q(&rel), q(&crate::fs::join(&f.path, &f.name)), f.size, q(&why))?;
        }
        if res != "verified" || o.flat {
            emit(json!({"t":"result","id":f.id,"result":res,"file":out.to_string_lossy(),"why":why}));
        }
    }
    if let Some(mut r) = report {
        r.flush()?;
    }
    if !o.flat {
        unsafe { libc::sync() };
    }
    emit(json!({"t":"done","folder":root.to_string_lossy(),"verified":tally[0],"unchecked":tally[1],"damaged":tally[2],"failed":tally[3],"stopped":stopped()}));
    Ok(())
}

pub enum Check {
    Good(&'static str),
    Bad(&'static str),
    Unknown,
}

/// Structural check of finished output.
pub fn check(rd: &dyn Rd, ext: &str) -> Check {
    if rd.len() == 0 {
        return Check::Unknown;
    }
    let head = rd.get(0, 512.min(rd.len()) as usize);
    match carve::magic_ok(ext, &head) {
        None if ext != "mp3" => Check::Unknown,
        Some(false) if is_zero(&head) => Check::Bad("File is blank; its data was erased"),
        Some(false) => Check::Bad("Contents do not match the file type"),
        _ => {
            let k = carve::detect(&head);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| k.and_then(|k| carve::validate(k, &Win::new(rd, 0, rd.len())))));
            match r {
                Ok(Some(h)) if h.complete => Check::Good(h.note),
                Ok(Some(h)) => Check::Bad(h.note),
                _ if ext == "mp3" => Check::Unknown,
                _ => Check::Bad("File structure is not valid"),
            }
        }
    }
}

fn one(src: Option<&Source>, snap: Option<&Path>, f: &FileRec, root: &Path, flat: bool, tick: &mut dyn FnMut(u64)) -> io::Result<(PathBuf, u64, Check)> {
    if let Some(b) = &f.blocked {
        return Err(err(b.clone()));
    }
    let dir = if flat {
        root.to_path_buf()
    } else {
        let top = match f.state {
            State::Existing => "Existing files",
            State::Deleted => "Deleted files",
            State::Lost => "Lost files",
            State::Carved => "Found by content",
        };
        f.path.split('/').filter(|s| !s.is_empty()).fold(root.join(top), |p, s| p.join(safe(s)))
    };
    fs::create_dir_all(&dir)?;
    let out = unique(&dir.join(safe(&f.name)));
    let r = (|| {
        let mut w = OpenOptions::new().write(true).create_new(true).open(&out)?;
        let file;
        let rec;
        let rd: &dyn Rd = match (src, snap) {
            (_, Some(m)) => {
                // Snapshot files are ordinary files on a read-only mount.
                let p = f.at.as_ref().map_or_else(|| m.join(&f.path).join(&f.name), |a| m.join(a));
                if fs::symlink_metadata(&p)?.file_type().is_file() {
                    if f.size == 0 {
                        return Ok((0, Check::Unknown));
                    }
                    file = Source::plain(&p.to_string_lossy())?;
                    &file
                } else {
                    return Err(err("no longer a regular file"));
                }
            }
            (Some(s), _) => {
                rec = FileRd::new(s, f);
                &rec
            }
            _ => unreachable!(),
        };
        let len = rd.len();
        let (mut p, mut bad) = (0, 0);
        let mut buf = vec![0; (4 << 20).min(len) as usize];
        while p < len && !stopped() {
            let n = buf.len().min((len - p) as usize);
            bad += rd.read(p, &mut buf[..n]);
            if is_zero(&buf[..n]) {
                w.seek(SeekFrom::Current(n as i64))?;
            } else {
                w.write_all(&buf[..n])?;
            }
            p += n as u64;
            tick(p);
        }
        if p < len {
            return Err(err("stopped"));
        }
        w.set_len(len)?;
        if f.mtime > 0 {
            let t = libc::timespec { tv_sec: f.mtime as _, tv_nsec: 0 };
            unsafe { libc::futimens(w.as_raw_fd(), [t, t].as_ptr()) };
        }
        let c = match bad {
            0 => check(rd, &f.ext),
            _ => Check::Bad("Some of the data could not be read"),
        };
        Ok((bad, c))
    })();
    match r {
        Ok((bad, c)) => Ok((out, bad, c)),
        Err(e) => {
            let _ = fs::remove_file(&out); // only ever a file created above
            Err(e)
        }
    }
}

/// A name from a damaged disk must never escape the destination folder.
pub fn safe(s: &str) -> String {
    let mut t: String = s.chars().map(|c| if c == '/' || c == '\0' || c.is_control() { '_' } else { c }).collect();
    while t.len() > 200 {
        // Shorten the stem and keep the extension.
        let cut = t.rfind('.').filter(|&i| i > 0 && t.len() - i <= 16).unwrap_or(t.len());
        let prev = t[..cut].char_indices().next_back().map(|c| c.0).unwrap_or(0);
        t.replace_range(prev..cut, "");
    }
    if t.trim().is_empty() || t == "." || t == ".." { "_".into() } else { t }
}

fn unique(p: &Path) -> PathBuf {
    let (stem, ext) = (p.file_stem().unwrap_or_default().to_string_lossy().into_owned(), p.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default());
    (1u32..).map(|i| if i == 1 { p.to_path_buf() } else { p.with_file_name(format!("{stem} ({i}){ext}")) }).find(|q| fs::symlink_metadata(q).is_err()).unwrap()
}

pub fn free_space(p: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(s.f_bavail as u64 * s.f_frsize as u64)
    }
}

/// Refuse to write onto a disk being recovered. `devices` are like `disk4`, or paths.
#[cfg(target_os = "macos")]
pub fn guard_dest(devices: &[&str], dest: &str) -> io::Result<()> {
    let whole = |d: &str| {
        let d = d.trim_start_matches("/dev/").trim_start_matches('r');
        let n: String = d.strip_prefix("disk").unwrap_or("").chars().take_while(|c| c.is_ascii_digit()).collect();
        format!("disk{n}")
    };
    // Every physical disk behind a volume, following APFS containers to their stores.
    let disks = |target: &str| -> io::Result<HashSet<String>> {
        let o = std::process::Command::new("/usr/sbin/diskutil").args(["info", "-plist", target]).output()?;
        let t = String::from_utf8_lossy(&o.stdout).into_owned();
        let after = |key: &str| -> Vec<String> {
            t.split(&format!("<key>{key}</key>")).skip(1).filter_map(|s| s.split("<string>").nth(1)?.split("</string>").next().map(whole)).collect()
        };
        let mut s: HashSet<String> = after("APFSPhysicalStore").into_iter().collect();
        s.extend(after("ParentWholeDisk"));
        if s.is_empty() {
            return Err(err("cannot tell which disk the destination is on"));
        }
        Ok(s)
    };
    let mount = {
        // The folder may not exist yet.
        let at = Path::new(dest).ancestors().find(|p| p.exists() && !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let c = std::ffi::CString::new(at.to_string_lossy().as_bytes())?;
        unsafe {
            let mut s: libc::statfs = std::mem::zeroed();
            if libc::statfs(c.as_ptr(), &mut s) != 0 {
                return Err(io::Error::last_os_error());
            }
            let from = std::ffi::CStr::from_ptr(s.f_mntfromname.as_ptr()).to_string_lossy().into_owned();
            if !from.contains("/dev/") {
                return guard_host(devices, &from);
            }
            from[from.find("/dev/").unwrap()..].to_string()
        }
    };
    let mut a = disks(&mount)?;
    a.insert(whole(&mount));
    let mut b = HashSet::new();
    for d in devices.iter().filter(|d| d.starts_with("/dev/") || d.starts_with("disk")) {
        b.extend(disks(d)?);
        b.insert(whole(d));
    }
    if a.intersection(&b).next().is_some() {
        return Err(err(SAME_DISK));
    }
    Ok(())
}
#[cfg(not(target_os = "macos"))]
pub fn guard_dest(devices: &[&str], dest: &str) -> io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    /// Physical disks below a block device, through partitions, RAID, LVM and encryption.
    fn disks(dev: u64, out: &mut HashSet<PathBuf>, depth: usize) {
        let Ok(p) = fs::canonicalize(format!("/sys/dev/block/{}:{}", libc::major(dev), libc::minor(dev))) else { return };
        below(&p, out, depth);
    }
    fn below(p: &Path, out: &mut HashSet<PathBuf>, depth: usize) {
        let slaves: Vec<_> = fs::read_dir(p.join("slaves")).into_iter().flatten().flatten().filter_map(|e| fs::canonicalize(e.path()).ok()).collect();
        if slaves.is_empty() || depth > 8 {
            let whole = if p.join("partition").exists() { p.parent().unwrap_or(p) } else { p };
            out.insert(whole.to_path_buf());
        }
        slaves.iter().for_each(|s| below(s, out, depth + 1));
    }
    let mut a = HashSet::new();
    let at = Path::new(dest).ancestors().find(|p| p.exists() && !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    disks(fs::metadata(at)?.dev(), &mut a, 0);
    let at = fs::canonicalize(at)?;
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let on = mounts.lines().filter_map(|l| l.split_once(' ')).filter(|(_, r)| at.starts_with(r.split(' ').next().unwrap_or("").replace("\\040", " "))).max_by_key(|(_, r)| r.find(' '));
    if let Some((from, _)) = on {
        guard_host(devices, from)?;
    }
    let mut b = HashSet::new();
    for d in devices {
        let Ok(m) = fs::metadata(d) else { continue };
        if m.file_type().is_block_device() {
            disks(m.rdev(), &mut b, 0);
        }
    }
    if a.intersection(&b).next().is_some() {
        return Err(err(SAME_DISK));
    }
    Ok(())
}
/// A share of the very NAS whose disks are being read over SSH.
fn guard_host(devices: &[&str], mount: &str) -> io::Result<()> {
    // //user@host/share, host:/path, [v6]:/path
    let host = match mount.trim_start_matches("smb:").trim_start_matches("afp:").strip_prefix("//") {
        Some(r) => r.split('/').next().unwrap_or("").rsplit('@').next().unwrap_or(""),
        None => mount.split_once(":/").map_or("", |x| x.0),
    };
    let host = host.trim_matches(['[', ']']).split("._").next().unwrap_or("");
    if !host.is_empty() && devices.iter().filter_map(|d| crate::ssh::parse(d).ok()).any(|t| crate::ssh::same_host(&t.host, host)) {
        return Err(err(SAME_DISK));
    }
    Ok(())
}
const SAME_DISK: &str = "The destination is on the disk you are recovering from. Writing there can destroy the files you want back. Choose another disk.";

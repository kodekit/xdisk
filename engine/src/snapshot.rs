//! Files that are gone from where they were but still exist somewhere else: in a mounted
//! snapshot, or in the recycle bins and snapshot folders of a network share.

use crate::model::*;
use crate::scan::{emit, now, public, stopped, Header};
use crate::util::*;
use serde_json::json;
use std::collections::HashSet;
use std::fs::Metadata;
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const SKIP: &[&str] = &["Library/Caches", "Library/Logs", "Library/Biome", "Library/Metadata", ".Trash", ".Spotlight-V100", ".fseventsd"];
/// Synology, QNAP, Samba, Windows, macOS, Linux
const BINS: &[&str] = &["#recycle", "@recycle", ".recycle", "$recycle.bin", "recycler", ".trashes", ".trash", ".recycle bin", "network trash folder"];
/// Synology, QNAP, NetApp, Snapper, ZFS, TrueNAS
const SNAPS: &[&str] = &["#snapshot", "@Recently-Snapshot", ".snapshot", "~snapshot", ".snapshots", ".zfs/snapshot"];

/// The session being written.
struct Out {
    w: BufWriter<std::fs::File>,
    session: String,
    id: u64,
    seen: u64,
    denied: u64,
    batch: Vec<serde_json::Value>,
    tick: std::time::Instant,
}
impl Out {
    fn new(session: &str) -> io::Result<Out> {
        let w = BufWriter::new(std::fs::File::create(format!("{session}.body"))?);
        Ok(Out { w, session: session.into(), id: 0, seen: 0, denied: 0, batch: vec![], tick: std::time::Instant::now() })
    }
    fn add(&mut self, mut f: FileRec, why: &str) -> io::Result<()> {
        self.id += 1;
        (f.id, f.chance, f.why) = (self.id, Chance::High, why.into());
        self.batch.push(public(&f));
        writeln!(self.w, "{}", serde_json::to_string(&f)?)
    }
    fn beat(&mut self) {
        if self.tick.elapsed().as_millis() > 250 || self.batch.len() > 500 {
            self.tick = std::time::Instant::now();
            emit(json!({"t":"files","items":std::mem::take(&mut self.batch)}));
            emit(json!({"t":"progress","done":0,"total":0,"checked":self.seen,"found":self.id}));
        }
    }
    /// Every file below `dir`, by its path from there.
    fn walk(&mut self, dir: &Path, sub: &str, skip: &dyn Fn(&Path) -> bool, f: &mut dyn FnMut(&mut Out, &Path, &Metadata) -> io::Result<()>) -> io::Result<()> {
        let mut stack = vec![PathBuf::from(sub)];
        while let Some(rel) = stack.pop() {
            if stopped() {
                break;
            }
            let Ok(rd) = std::fs::read_dir(dir.join(&rel)) else {
                self.denied += 1;
                continue;
            };
            for e in rd.flatten() {
                let Ok(m) = e.metadata() else { continue };
                let r = rel.join(e.file_name());
                if m.is_dir() {
                    if !skip(&r) {
                        stack.push(r);
                    }
                } else if m.is_file() {
                    self.seen += 1;
                    f(self, &r, &m)?;
                }
            }
            self.beat();
        }
        Ok(())
    }
    fn finish(mut self, root: &Path, mut notes: Vec<String>) -> io::Result<()> {
        emit(json!({"t":"files","items":self.batch}));
        self.w.flush()?;
        if self.denied > 0 {
            notes.push(format!("{} folders could not be opened, so they are not included.{}", self.denied, if cfg!(target_os = "macos") { " For this Mac's own folders, give xdisk Full Disk Access in System Settings." } else { "" }));
        }
        notes.iter().for_each(|n| emit(json!({"t":"note","text":n})));
        let h = Header {
            xdisk: 1,
            source: format!("snapshot:{}", root.display()),
            size: 0,
            print: String::new(),
            raid: String::new(),
            inputs: vec![],
            created: now(),
            complete: !stopped(),
            deep: false,
            scanned: self.seen,
            files: self.id,
            notes,
        };
        let (session, body) = (&self.session, format!("{}.body", self.session));
        let mut out = BufWriter::new(std::fs::File::create(session)?);
        writeln!(out, "{}", serde_json::to_string(&h)?)?;
        io::copy(&mut std::fs::File::open(&body)?, &mut out)?;
        out.flush()?;
        std::fs::remove_file(body)?;
        emit(json!({"t":"done","session":session,"complete":h.complete,"files":self.id}));
        Ok(())
    }
}

fn gone(p: PathBuf) -> bool {
    matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound)
}
fn rec(path: &Path, m: &Metadata, fs: &str) -> FileRec {
    let text = |p: Option<&std::ffi::OsStr>| p.unwrap_or_default().to_string_lossy().into_owned();
    FileRec::new(text(path.file_name()), text(path.parent().map(Path::as_os_str)), m.len(), m.mtime(), State::Deleted, fs, vec![])
}

pub fn run(snap: &str, live: &str, sub: &str, session: &str) -> io::Result<()> {
    let (snap, live) = (Path::new(snap), Path::new(live));
    let dev = std::fs::metadata(live)?.dev();
    let mut o = Out::new(session)?;
    let skip = |r: &Path| SKIP.iter().any(|k| r.to_string_lossy().ends_with(k));
    o.walk(snap, sub, &skip, &mut |o, r, m| {
        // Gone from its path, and its file id is gone too (so not just moved).
        if gone(live.join(r)) && gone(PathBuf::from(format!("/.vol/{dev}/{}", m.ino()))) {
            o.add(rec(r, m, "APFS snapshot"), "Intact copy held by a snapshot")?;
        }
        Ok(())
    })?;
    o.finish(snap, vec![])
}

/// Windows keeps the original name of `$Rxxxx` in `$Ixxxx`.
fn windows_name(i: &Path) -> Option<String> {
    let b = std::fs::read(i).ok().filter(|b| b.len() < 1 << 17)?;
    let raw = match le64(&b, 0) {
        1 => slice(&b, 24, 520),
        2 => slice(&b, 28, (le32(&b, 24) as usize).min(32768) * 2),
        _ => return None,
    };
    let s: Vec<u16> = raw.chunks_exact(2).map(|c| le16(c, 0)).take_while(|c| *c != 0).collect();
    String::from_utf16(&s).ok().filter(|s| !s.is_empty())
}

/// A share shows files, not disk blocks, so what can come back is what the server kept.
pub fn share(root: &str, session: &str) -> io::Result<()> {
    let root = Path::new(root);
    if !std::fs::metadata(root)?.is_dir() {
        return Err(crate::recover::err("Choose the folder of a mounted share."));
    }
    let mut o = Out::new(session)?;
    let special = |p: &Path| {
        let n = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        BINS.contains(&n.as_str()) || n.starts_with(".trash-") || n == ".zfs" || SNAPS.iter().any(|s| s.eq_ignore_ascii_case(&n))
    };
    let dirs = |p: &Path| -> Vec<PathBuf> {
        let mut v: Vec<_> = std::fs::read_dir(p).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
        v.sort();
        v
    };
    // The share itself, and the folders in it: servers often export a folder of shares.
    let top = dirs(root);
    let mut places = vec![root.to_path_buf()];
    places.extend(top.iter().filter(|d| !special(d)).cloned());
    let (mut bins, mut snaps) = (0, 0);
    let mut kept: HashSet<PathBuf> = HashSet::new();
    for base in &places {
        for bin in dirs(base).into_iter().filter(|d| special(d) && !SNAPS.iter().any(|s| d.ends_with(s)) && !d.ends_with(".zfs")) {
            bins += 1;
            let rel = bin.strip_prefix(root).unwrap_or(&bin).to_path_buf();
            o.walk(&bin, "", &|_| false, &mut |o, r, m| {
                let n = r.file_name().unwrap_or_default().to_string_lossy().into_owned();
                if n.starts_with("$I") && m.len() < 1 << 17 && bin.join(r.with_file_name(n.replacen("$I", "$R", 1))).symlink_metadata().is_ok() || matches!(n.as_str(), "desktop.ini" | ".DS_Store") || n.ends_with(".trashinfo") {
                    return Ok(());
                }
                let mut f = rec(&rel.join(r), m, "Recycle bin");
                f.at = Some(rel.join(r).to_string_lossy().into_owned());
                // The deleted item is the file itself or a folder above it.
                let parts: Vec<_> = r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
                if let Some(k) = parts.iter().position(|p| p.starts_with("$R")) {
                    let i: PathBuf = parts[..k].iter().collect::<PathBuf>().join(parts[k].replacen("$R", "$I", 1));
                    if let Some(old) = windows_name(&bin.join(i)) {
                        let mut p: Vec<String> = old.replace(':', "").split('\\').map(String::from).collect();
                        p.extend(parts[k + 1..].iter().cloned());
                        let p: PathBuf = p.iter().filter(|s| !s.is_empty()).collect();
                        let g = rec(&p, m, "Recycle bin");
                        (f.name, f.path, f.ext, f.cat) = (g.name, g.path, g.ext, g.cat);
                    }
                }
                o.add(f, "Still whole in the share's recycle bin")
            })?;
        }
        for s in SNAPS {
            let dir = base.join(s);
            // Some servers answer for this folder everywhere, without listing it.
            if base != root && root.join(s).is_dir() || !dir.is_dir() {
                continue;
            }
            let mut all = dirs(&dir);
            let number = |p: &PathBuf| p.file_name().and_then(|n| n.to_str()?.parse::<u64>().ok());
            all.sort_by_key(|p| std::cmp::Reverse((number(p), p.clone()))); // newest first
            for shot in all {
                let shot = if shot.join("snapshot").is_dir() && number(&shot).is_some() { shot.join("snapshot") } else { shot };
                snaps += 1;
                let name = shot.strip_prefix(&dir).unwrap_or(&shot).to_string_lossy().into_owned();
                let here = shot.strip_prefix(root).unwrap_or(&shot).to_path_buf();
                let from = base.strip_prefix(root).unwrap_or(base).to_path_buf();
                o.walk(&shot, "", &special, &mut |o, r, m| {
                    let p = from.join(r);
                    if kept.contains(&p) || !gone(base.join(r)) {
                        return Ok(());
                    }
                    let mut f = rec(&p, m, &format!("Snapshot {name}"));
                    f.at = Some(here.join(r).to_string_lossy().into_owned());
                    kept.insert(p);
                    o.add(f, "Intact copy in a snapshot; no longer at this place on the share")
                })?;
            }
        }
    }
    let mut notes = vec![];
    if bins + snaps == 0 {
        notes.push("This share has no recycle bin or snapshots that it shows to this account.".into());
    }
    notes.push("A network share only hands out files, so files deleted past its recycle bin and snapshots cannot be seen through it by any program. To look for those, scan the server's own disks: over SSH, or connected to this computer.".into());
    o.finish(root, notes)
}

//! Files that exist in a mounted APFS snapshot but not on the live volume.

use crate::model::*;
use crate::scan::{emit, now, public, stopped, Header};
use serde_json::json;
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const SKIP: &[&str] = &["Library/Caches", "Library/Logs", "Library/Biome", "Library/Metadata", ".Trash", ".Spotlight-V100", ".fseventsd"];

pub fn run(snap: &str, live: &str, sub: &str, session: &str) -> io::Result<()> {
    let (snap, live) = (Path::new(snap), Path::new(live));
    let dev = std::fs::metadata(live)?.dev();
    let mut w = BufWriter::new(std::fs::File::create(format!("{session}.body"))?);
    let (mut id, mut seen, mut denied) = (0u64, 0u64, 0u64);
    let mut batch = Vec::new();
    let mut tick = std::time::Instant::now();
    let mut stack = vec![PathBuf::from(sub)];
    while let Some(rel) = stack.pop() {
        if stopped() {
            break;
        }
        let Ok(rd) = std::fs::read_dir(snap.join(&rel)) else {
            denied += 1;
            continue;
        };
        for e in rd.flatten() {
            let Ok(m) = e.metadata() else { continue };
            let r = rel.join(e.file_name());
            if m.is_dir() {
                let s = r.to_string_lossy();
                if !SKIP.iter().any(|k| s.ends_with(k)) {
                    stack.push(r);
                }
                continue;
            }
            seen += 1;
            // Gone from its path, and its file id is gone too (so not just moved).
            let gone = |p: PathBuf| matches!(std::fs::symlink_metadata(p), Err(e) if e.kind() == io::ErrorKind::NotFound);
            if !m.is_file() || !gone(live.join(&r)) || !gone(PathBuf::from(format!("/.vol/{dev}/{}", m.ino()))) {
                continue;
            }
            id += 1;
            let mut f = FileRec::new(e.file_name().to_string_lossy().into_owned(), rel.to_string_lossy().into_owned(), m.len(), m.mtime(), State::Deleted, "APFS snapshot", vec![]);
            f.id = id;
            f.chance = Chance::High;
            f.why = "Intact copy held by a snapshot".into();
            batch.push(public(&f));
            writeln!(w, "{}", serde_json::to_string(&f)?)?;
        }
        if tick.elapsed().as_millis() > 250 || batch.len() > 500 {
            tick = std::time::Instant::now();
            emit(json!({"t":"files","items":std::mem::take(&mut batch)}));
            emit(json!({"t":"progress","done":0,"total":0,"checked":seen,"found":id}));
        }
    }
    emit(json!({"t":"files","items":batch}));
    w.flush()?;
    let mut notes = vec![];
    if denied > 0 {
        notes.push(format!("{denied} folders could not be opened. Give xdisk Full Disk Access in System Settings to include them."));
        emit(json!({"t":"note","text":notes[0]}));
    }
    let h = Header {
        xdisk: 1,
        source: format!("snapshot:{}", snap.display()),
        size: 0,
        print: String::new(),
        raid: String::new(),
        created: now(),
        complete: !stopped(),
        deep: false,
        scanned: seen,
        files: id,
        notes,
    };
    let mut out = BufWriter::new(std::fs::File::create(session)?);
    writeln!(out, "{}", serde_json::to_string(&h)?)?;
    io::copy(&mut std::fs::File::open(format!("{session}.body"))?, &mut out)?;
    out.flush()?;
    std::fs::remove_file(format!("{session}.body"))?;
    emit(json!({"t":"done","session":session,"complete":h.complete,"files":id}));
    Ok(())
}

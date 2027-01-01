//! Byte-to-byte imaging of failing disks: easy areas first, then retries around
//! the bad spots. Interrupted runs resume from a small map file.

use crate::recover::{err, free_space};
use crate::scan::{emit, fingerprint, stopped};
use crate::source::{Rd, Source};
use crate::util::is_zero;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::Instant;

#[derive(Serialize, Deserialize)]
struct Map {
    size: u64,
    print: String,
    /// First-pass position; everything before it is copied or listed in `todo`/`bad`.
    pos: u64,
    todo: Vec<(u64, u64)>,
    bad: Vec<(u64, u64)>,
}

pub fn run(sources: &[String], raid: Option<&str>, out: &str) -> io::Result<()> {
    let src = match (sources, raid) {
        // One disk as it is, without assembling anything.
        ([one], None) => Source::new(crate::storage::device(one)?),
        _ => {
            let s = crate::storage::open(sources, raid.unwrap_or(""))?;
            if s.pieces.len() != 1 {
                return Err(err("These disks do not form one volume. Image them one by one."));
            }
            s
        }
    };
    let mp = format!("{out}.map");
    let print = fingerprint(&src);
    let (mut m, resumed) = match fs::read(&mp) {
        Ok(b) => {
            let m: Map = serde_json::from_slice(&b).map_err(|_| err("damaged map file"))?;
            if m.size != src.len() || m.print != print {
                return Err(err("The unfinished image belongs to a different disk."));
            }
            (m, true)
        }
        Err(_) => (Map { size: src.len(), print, pos: 0, todo: vec![], bad: vec![] }, false),
    };
    let f = match resumed {
        true => OpenOptions::new().write(true).open(out)?,
        false => OpenOptions::new().write(true).create_new(true).open(out).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => err("That file already exists. xdisk never overwrites; choose another name."),
            _ => e,
        })?,
    };
    if !resumed && free_space(Path::new(out).parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))? < src.len() {
        drop(f);
        let _ = fs::remove_file(out);
        return Err(err(format!("Not enough space: the image needs up to {} GB.", src.len().div_ceil(1_000_000_000))));
    }
    f.set_len(m.size)?;
    let save = |m: &Map| -> io::Result<()> {
        f.sync_data()?;
        fs::write(format!("{mp}.tmp"), serde_json::to_vec(m)?)?;
        fs::rename(format!("{mp}.tmp"), &mp)
    };
    save(&m)?;
    let (t0, p0, mut tick, mut saved) = (Instant::now(), m.pos, Instant::now(), Instant::now());
    let report = |m: &Map, phase: &str| {
        let bad: u64 = m.bad.iter().map(|b| b.1).sum::<u64>() + m.todo.iter().map(|b| b.1).sum::<u64>();
        let rate = (m.pos - p0) as f64 / t0.elapsed().as_secs_f64().max(0.001);
        emit(json!({"t":"progress","phase":phase,"done":m.pos,"total":m.size,"bad":bad,"rate":rate as u64}));
    };
    const CH: u64 = 1 << 20;
    let mut buf = vec![0u8; CH as usize];
    let put = |b: &[u8], o: u64| if is_zero(b) && !resumed { Ok(()) } else { f.write_all_at(b, o) };
    while m.pos < m.size && !stopped() {
        let n = CH.min(m.size - m.pos) as usize;
        match src.read_strict(m.pos, &mut buf[..n]) {
            Ok(()) => put(&buf[..n], m.pos)?,
            Err(_) => m.todo.push((m.pos, n as u64)),
        }
        m.pos += n as u64;
        if tick.elapsed().as_millis() > 250 {
            tick = Instant::now();
            report(&m, "Copying");
        }
        if saved.elapsed().as_secs() >= 5 {
            saved = Instant::now();
            save(&m)?;
        }
    }
    // Narrow each failed block: 64 KB pieces, then single sectors, two tries each.
    while !m.todo.is_empty() && !stopped() {
        let (o, n) = m.todo.remove(0);
        let ss = src.sector as u64;
        let step = if n > 65536 { 65536 } else { ss };
        let mut more = Vec::new();
        let mut p = 0;
        while p < n {
            let k = step.min(n - p);
            let b = &mut buf[..k as usize];
            if src.read_strict(o + p, b).is_ok() || step == ss && src.read_strict(o + p, b).is_ok() {
                f.write_all_at(b, o + p)?;
            } else if step == ss {
                match m.bad.last_mut() {
                    Some(l) if l.0 + l.1 == o + p => l.1 += k,
                    _ => m.bad.push((o + p, k)),
                }
            } else {
                more.push((o + p, k));
            }
            p += k;
        }
        m.todo.splice(0..0, more);
        if tick.elapsed().as_millis() > 250 {
            tick = Instant::now();
            report(&m, "Retrying bad areas");
            save(&m)?;
        }
    }
    save(&m)?;
    f.sync_all()?;
    let finished = m.pos >= m.size && m.todo.is_empty();
    let bad: u64 = m.bad.iter().map(|b| b.1).sum();
    if finished && bad == 0 {
        fs::remove_file(&mp)?; // nothing left to resume or document
    }
    emit(json!({"t":"done","complete":finished,"bad":bad,"file":out}));
    Ok(())
}

mod carve;
mod detect;
mod formats;
mod fs;
mod image;
mod model;
mod pack;
mod raid;
mod recover;
mod scan;
mod snapshot;
mod source;
mod ssh;
mod storage;
mod util;
mod vdisk;

use recover::err;
use scan::{emit, Header, STOP};
use serde_json::json;
use source::Rd;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::Ordering;

const USAGE: &str = "xdisk-engine: read-only file recovery

  scan     --source SRC --session FILE [--quick] [--full] [--name LABEL]
  raid     --source DISK1 --source DISK2 ...   how the disks belong together
  list     --session FILE
  recover  --session FILE --source SRC --dest DIR [--ids 1,2 | --ids-file FILE] [--flat] [--device diskN]
  image    --source SRC --out FILE [--device diskN]
  share    --source FOLDER --session FILE     recycle bins and snapshots of a mounted share
  remote   --source ssh://user@host           list a NAS's disks
  snapdiff --snapshot DIR --live DIR --session FILE [--sub Users]

SRC is a device (/dev/rdisk4), an image (raw, dmg, vmdk, vhd, vhdx, vdi, qcow2, E01, sparse
bundle), a disk of a NAS (ssh://user@host/dev/md0), or fd:N. It is never written to.
For SSH, keys and the terminal prompt work as usual; XDISK_SSH_PASSWORD gives the password
for signing in and for sudo.
Give --source once per disk for RAID and LVM: Linux arrays assemble themselves, others are
worked out from their contents. --raid level,layout,stripe,order[,+start] sets them by hand
(raid5,ls,64K,0/1/-/2 has its third disk missing); --raid none keeps the disks apart.
With several disks, image writes the volume they form.
--full also scans space that the file system marks as in use.
Without --ids, recover takes every deleted, lost or carved file that has a chance.
Output is one JSON object per line.";

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn main() {
    unsafe {
        for s in [libc::SIGINT, libc::SIGTERM] {
            libc::signal(s, on_signal as *const () as libc::sighandler_t);
        }
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    if ssh::askpass() {
        return;
    }
    if let Err(e) = run() {
        let msg = match e.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => format!("Permission denied. ({e})"),
            Some(libc::EBUSY) => format!("The disk is busy. Unmount it and try again. ({e})"),
            _ => e.to_string(),
        };
        emit(json!({"t":"error","text":msg}));
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let mut a = std::env::args().skip(1);
    let cmd = a.next().unwrap_or_default();
    let mut o: HashMap<String, String> = HashMap::new();
    let mut sources: Vec<String> = vec![];
    while let Some(k) = a.next() {
        let k = k.strip_prefix("--").ok_or_else(|| err(format!("unexpected argument {k}")))?.to_string();
        let v = if matches!(k.as_str(), "quick" | "full" | "flat") { String::new() } else { a.next().ok_or_else(|| err(format!("--{k} needs a value")))? };
        if k == "source" && !v.is_empty() {
            sources.push(v.clone());
        }
        o.insert(k, v);
    }
    let get = |k: &str| o.get(k).map(String::as_str).ok_or_else(|| err(format!("--{k} is required")));
    let opt = |k: &str| o.get(k).map(String::as_str);
    // Disks the destination must not be on.
    let devices: Vec<&str> = match opt("device") {
        Some(d) => d.split(',').collect(),
        None => sources.iter().map(String::as_str).filter(|s| !s.starts_with("fd:") && !s.starts_with("in:")).collect(),
    };
    let sources: &[String] = &sources;
    match cmd.as_str() {
        "scan" => {
            let (spec, out) = (get("source")?, get("session")?);
            let src = storage::open(sources, opt("raid").unwrap_or(""))?;
            emit(json!({"t":"start","size":src.len()}));
            let print = scan::fingerprint(&src);
            let mut s = scan::Scan::new(&src, false);
            s.quick();
            let deep = opt("quick").is_none();
            let (scanned, complete) = if deep && !scan::stopped() { s.deep(opt("full").is_some()) } else { (0, !scan::stopped()) };
            let bad = src.bad.load(Ordering::Relaxed);
            if bad > 0 {
                s.note(format!("{} KB could not be read. If the disk is failing, make an image first and scan that.", bad.div_ceil(1024)));
            }
            let mut h = Header {
                xdisk: 1,
                source: opt("name").or(opt("device")).unwrap_or(spec).into(),
                size: src.len(),
                print,
                raid: src.raid.clone(),
                // Descriptors mean nothing later; a disk is looked for by its size.
                inputs: src.inputs.iter().zip(sources).map(|((n, p), s)| (if s.starts_with("fd:") || s.starts_with("in:") || s.starts_with("/dev/") { format!("size:{n}") } else { s.clone() }, p.clone())).collect(),
                created: scan::now(),
                complete,
                deep,
                scanned,
                files: 0,
                notes: vec![],
            };
            s.save(out, &mut h)?;
            emit(json!({"t":"done","session":out,"complete":complete,"files":h.files}));
        }
        "raid" => {
            let disks = sources.iter().map(|s| storage::device(s)).collect::<io::Result<Vec<_>>>()?;
            let src = storage::compose(disks.clone(), None);
            let made: Vec<_> = src.pieces.iter().filter(|p| !p.title.starts_with("Disk ")).map(|p| json!({"title":p.title,"size":p.len})).collect();
            let found = if made.is_empty() { detect::run(&disks, &|s| emit(json!({"t":"phase","name":s}))) } else { vec![] };
            let found: Vec<_> = found.iter().map(|f| json!({"spec":f.spec.to_string(),"title":f.spec.title(),"agree":f.agree,"of":f.of,"next":f.next,"files":f.files,"bad":f.bad,"sure":f.sure})).collect();
            emit(json!({"t":"raid","volumes":made,"layouts":found,"notes":src.notes}));
        }
        "list" => {
            let s = recover::load(get("session")?)?;
            emit(json!({"t":"session","head":s.head}));
            let mut b = Vec::new();
            for f in s.files(None) {
                b.push(scan::public(&f?));
                if b.len() == 500 {
                    emit(json!({"t":"files","items":std::mem::take(&mut b)}));
                }
            }
            emit(json!({"t":"files","items":b}));
            emit(json!({"t":"done"}));
        }
        "recover" => {
            let list = match opt("ids-file") {
                Some(p) => Some(std::fs::read_to_string(p)?),
                None => opt("ids").map(String::from),
            };
            let dest = get("dest")?;
            if !o.contains_key("flat") {
                recover::guard_dest(&devices, dest)?;
            }
            recover::run(&recover::Opts {
                session: get("session")?,
                sources,
                dest,
                ids: list.map(|l| l.split([',', '\n']).filter_map(|x| x.trim().parse().ok()).collect()),
                flat: o.contains_key("flat"),
            })?;
        }
        "image" => {
            let out = get("out")?;
            let p = std::path::Path::new(out).parent().filter(|p| !p.as_os_str().is_empty());
            recover::guard_dest(&devices, &p.map(|p| p.to_string_lossy().into_owned()).unwrap_or(".".into()))?;
            image::run(sources, opt("raid"), out)?;
        }
        "snapdiff" => snapshot::run(get("snapshot")?, get("live")?, opt("sub").unwrap_or("Users"), get("session")?)?,
        "share" => snapshot::share(get("source")?, get("session")?)?,
        "remote" => ssh::list(get("source")?)?,
        "version" => println!("{}", env!("CARGO_PKG_VERSION")),
        _ => eprintln!("{USAGE}"),
    }
    Ok(())
}

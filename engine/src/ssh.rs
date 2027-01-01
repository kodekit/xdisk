//! Disks of a NAS or server, read through the system's `ssh`. The other side only ever
//! runs `dd if=DISK`; nothing is installed there and nothing is written.
use crate::recover::err;
use crate::scan::{emit, stopped, STOP};
use crate::source::{clip, Dev, Disk, Rd};
use serde_json::json;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const PASSWORD: &str = "XDISK_SSH_PASSWORD";
const ASKING: &str = "XDISK_ASKPASS";

/// ssh runs this program to ask for the password. True if that is what happened.
pub fn askpass() -> bool {
    if std::env::var_os(ASKING).is_none() {
        return false;
    }
    // Never answer a question about the other side's identity with it.
    let q = std::env::args().nth(1).unwrap_or_default().to_lowercase();
    println!("{}", if q.contains("yes/no") { "no".into() } else { std::env::var(PASSWORD).unwrap_or_default() });
    true
}

#[derive(Clone, PartialEq, Debug)]
pub struct Target {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}
/// ssh://user@host:port/dev/md0
pub fn parse(s: &str) -> io::Result<Target> {
    let wrong = || err("Write a disk on another computer as ssh://user@host/dev/md0");
    let r = s.strip_prefix("ssh://").ok_or_else(wrong)?;
    let (who, path) = r.find('/').map_or((r, ""), |i| r.split_at(i));
    let (user, at) = who.rsplit_once('@').unwrap_or(("", who));
    let (host, port) = match at.strip_prefix('[') {
        Some(v6) => v6.split_once(']').map(|(h, p)| (h, p.strip_prefix(':').unwrap_or(""))).ok_or_else(wrong)?,
        None => at.rsplit_once(':').unwrap_or((at, "")),
    };
    let port = if port.is_empty() { 22 } else { port.parse().map_err(|_| wrong())? };
    let fine = |s: &str| !s.starts_with('-') && s.chars().all(|c| c.is_alphanumeric() || "._-:%@\\+".contains(c));
    if host.is_empty() || !fine(host) || !fine(user) || path.chars().any(|c| c.is_control()) {
        return Err(wrong());
    }
    Ok(Target { user: user.into(), host: host.into(), port, path: path.into() })
}

struct Conn {
    child: Child,
    to: ChildStdin,
    from: ChildStdout,
    log: Arc<Mutex<String>>,
    mark: String,
    n: u64,
}
impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Conn {
    fn open(t: &Target) -> io::Result<Conn> {
        let mut r = [0u8; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut r)?;
        let mark = format!("x{}", crate::model::hex(&r));
        let pw = std::env::var(PASSWORD).ok().filter(|p| !p.is_empty() && !p.contains('\n'));
        let mut c = Command::new("ssh");
        // A host seen for the first time is remembered; a changed one is refused.
        for o in ["StrictHostKeyChecking=accept-new", "ConnectTimeout=20", "ServerAliveInterval=15", "ServerAliveCountMax=4", "NumberOfPasswordPrompts=1", "ClearAllForwardings=yes"] {
            c.args(["-o", o]);
        }
        c.args(["-T", "-p", &t.port.to_string()]);
        if !t.user.is_empty() {
            c.args(["-l", &t.user]);
        }
        if pw.is_some() {
            c.env("SSH_ASKPASS", std::env::current_exe()?).env("SSH_ASKPASS_REQUIRE", "force").env(ASKING, "1");
            c.env("DISPLAY", std::env::var("DISPLAY").unwrap_or(":0".into()));
        }
        let script = format!(
            r#"if [ "$(id -u)" = 0 ]; then echo {mark} root; exec sh; fi; if sudo -n true 2>/dev/null; then echo {mark} root; exec sudo -n sh; fi; if command -v sudo >/dev/null 2>&1; then echo {mark} sudo; exec sudo -S -p "" sh; fi; echo {mark} user; exec sh"#
        );
        c.args(["--", &t.host, &format!("exec sh -c '{script}'")]);
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| err(format!("ssh could not be started: {e}")))?;
        let (to, from, mut es) = (child.stdin.take().unwrap(), child.stdout.take().unwrap(), child.stderr.take().unwrap());
        let log = Arc::new(Mutex::new(String::new()));
        let l = log.clone();
        std::thread::spawn(move || {
            let mut b = [0; 1024];
            while let Ok(n @ 1..) = es.read(&mut b) {
                let mut g = l.lock().unwrap();
                if g.len() < 16384 {
                    g.push_str(&String::from_utf8_lossy(&b[..n]));
                }
            }
        });
        let mut c = Conn { child, to, from, log, mark, n: 0 };
        // Anything the login prints comes before the mark.
        let (mut line, mut b) = (vec![], [0]);
        let role = loop {
            match c.from.read(&mut b) {
                Ok(1) if b[0] == b'\n' => {
                    let s = String::from_utf8_lossy(&line).into_owned();
                    if let Some((_, role)) = s.split_once(&format!("{} ", c.mark)) {
                        break role.trim().to_string();
                    }
                    line.clear();
                }
                Ok(1) if line.len() < 1 << 16 => line.push(b[0]),
                _ => return Err(c.why(t, "")),
            }
        };
        if role == "sudo" {
            let Some(pw) = pw else { return Err(err(format!("Reading disks on {} needs administrator rights. Give the account's password in {PASSWORD}, or sign in as root.", t.host))) };
            writeln!(c.to, "{pw}")?;
            if c.run("id -u", 64).map_or(true, |r| r.0 != b"0\n") {
                return Err(c.why(t, "administrator rights were refused. The account must be allowed to use sudo"));
            }
        }
        Ok(c)
    }
    fn why(&mut self, t: &Target, what: &str) -> io::Error {
        let _ = self.child.kill();
        std::thread::sleep(Duration::from_millis(100));
        let l = self.log.lock().unwrap().clone();
        let last = l.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("the connection was closed").to_string();
        let text = if l.contains("IDENTIFICATION HAS CHANGED") {
            "its identity is not the one this computer remembers. If the NAS was set up again, remove its old entry with ssh-keygen -R and try again".into()
        } else if l.contains("Permission denied (") {
            "the user name or password was not accepted, or SSH is not allowed for this account".into()
        } else if !what.is_empty() {
            what.to_string()
        } else {
            last
        };
        err(format!("{}: {text}.", t.host))
    }
    /// Run a command; its output, up to `max` bytes, and whether it succeeded.
    fn run(&mut self, cmd: &str, max: usize) -> io::Result<(Vec<u8>, bool)> {
        self.n += 1;
        let end = format!("\n{}.{} ", self.mark, self.n);
        writeln!(self.to, "{{ {cmd}\n}} </dev/null 2>/dev/null; printf '\\n%s.%s %s\\n' {} {} $?", self.mark, self.n)?;
        self.to.flush()?;
        let mut out = Vec::with_capacity(max.min(8 << 20) + 64);
        let mut b = vec![0; 256 << 10];
        loop {
            let n = self.from.read(&mut b)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            out.extend_from_slice(&b[..n]);
            let tail = out.len().saturating_sub(end.len() + 8);
            if out.ends_with(b"\n") {
                if let Some(i) = crate::util::find(&out[tail..], end.as_bytes()) {
                    let ok = out[tail + i + end.len()..] == *b"0\n";
                    out.truncate(tail + i);
                    return Ok((out, ok));
                }
            }
            if out.len() > max + 4096 {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }
}

/// One connection per computer, however many of its disks are in use.
struct Host {
    target: Target,
    conn: Mutex<Option<Conn>>,
}
impl Host {
    fn get(t: &Target) -> Arc<Host> {
        static ALL: OnceLock<Mutex<HashMap<String, Arc<Host>>>> = OnceLock::new();
        let key = format!("{}@{}:{}", t.user, t.host, t.port);
        ALL.get_or_init(Default::default).lock().unwrap().entry(key).or_insert_with(|| Arc::new(Host { target: t.clone(), conn: Mutex::new(None) })).clone()
    }
    /// Connects if needed; after a break, tries again for about a minute.
    fn run(&self, cmd: &str, max: usize) -> io::Result<(Vec<u8>, bool)> {
        let mut g = self.conn.lock().unwrap();
        let first = g.is_none();
        for wait in [0u64, 1, 5, 15, 30] {
            for _ in 0..wait * 10 {
                if stopped() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if g.is_none() {
                match Conn::open(&self.target) {
                    Ok(c) => *g = Some(c),
                    Err(e) if first => return Err(e),
                    Err(_) => continue,
                }
            }
            match g.as_mut().unwrap().run(cmd, max) {
                Ok(r) => return Ok(r),
                Err(_) => *g = None,
            }
        }
        Err(err(format!("The connection to {} was lost.", self.target.host)))
    }
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

struct Remote {
    host: Arc<Host>,
    path: String,
    len: u64,
    sector: usize,
}
impl Remote {
    /// Exactly the bytes wanted, or None if the disk could not deliver them.
    fn dd(&self, off: u64, n: usize, bs: u64) -> io::Result<Option<Vec<u8>>> {
        let (v, _) = self.host.run(&format!("dd if={} bs={bs} skip={} count={}", quote(&self.path), off / bs, (n as u64).div_ceil(bs)), n + bs as usize)?;
        Ok((v.len() >= n).then_some(v))
    }
    fn fetch(&self, off: u64, buf: &mut [u8]) -> io::Result<u64> {
        let bs = if off % 65536 == 0 && buf.len() >= 65536 { 65536 } else { 4096 };
        if let Some(v) = self.dd(off, buf.len(), bs)? {
            buf.copy_from_slice(&v[..buf.len()]);
            return Ok(0);
        }
        // Close in on the spot that cannot be read.
        if buf.len() <= 4096 {
            buf.fill(0);
            return Ok(buf.len() as u64);
        }
        let (mut bad, mut at, step) = (0, off, if buf.len() > 65536 { 65536 } else { 4096 });
        for b in buf.chunks_mut(step) {
            if stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            bad += self.fetch(at, b)?;
            at += b.len() as u64;
        }
        Ok(bad)
    }
}
impl Dev for Remote {
    fn sector(&self) -> usize {
        self.sector
    }
}
impl Rd for Remote {
    fn len(&self) -> u64 {
        self.len
    }
    fn read(&self, off: u64, buf: &mut [u8]) -> u64 {
        let (avail, out) = clip(self.len, off, buf);
        if avail == 0 {
            return out;
        }
        let a = off / 4096 * 4096;
        let b = (off + avail as u64).next_multiple_of(4096).min(self.len);
        let mut v = vec![0; (b - a) as usize];
        match self.fetch(a, &mut v) {
            Ok(bad) => {
                buf[..avail].copy_from_slice(&v[(off - a) as usize..][..avail]);
                out + bad.min(avail as u64)
            }
            Err(e) => {
                // Going on would report the rest of the disk as unreadable.
                if !STOP.swap(true, Ordering::Relaxed) {
                    emit(json!({"t":"note","text":format!("{e} The scan was stopped there.")}));
                }
                buf[..avail].fill(0);
                out + avail as u64
            }
        }
    }
}

/// The disk, and whether it is really an image file.
pub fn open(spec: &str) -> io::Result<(Disk, bool)> {
    let t = parse(spec)?;
    if t.path.len() < 2 {
        return Err(err("Name the disk as well, like ssh://user@host/dev/md0"));
    }
    let host = Host::get(&t);
    let p = quote(&t.path);
    let (v, _) = host.run(
        &format!(
            "p={p}; if [ -f \"$p\" ]; then echo file; wc -c < \"$p\"; echo 512; elif [ -b \"$p\" ] || [ -c \"$p\" ]; then echo disk; s=/sys/class/block/$(basename \"$(readlink -f \"$p\")\"); blockdev --getsize64 \"$p\" || {{ [ -r $s/size ] && echo $(($(cat $s/size) * 512)); }} || diskinfo \"$p\" | awk '{{print $3}}'; cat $s/queue/logical_block_size || cat $s/../queue/logical_block_size; fi"
        ),
        4096,
    )?;
    let s = String::from_utf8_lossy(&v).into_owned();
    let w: Vec<&str> = s.split_whitespace().collect();
    let len = w.get(1).and_then(|n| n.parse().ok()).filter(|n| *n > 0).ok_or_else(|| err(format!("{} has no disk called {}.", t.host, t.path)))?;
    let sector = w.get(2).and_then(|n| n.parse().ok()).filter(|n: &usize| matches!(n, 512..=4096)).unwrap_or(512);
    Ok((Arc::new(Remote { host, path: t.path, len, sector }), w[0] == "file"))
}

/// What there is to scan on a Linux machine.
pub fn list(spec: &str) -> io::Result<()> {
    let t = parse(spec)?;
    let host = Host::get(&t);
    let (v, _) = host.run(
        r#"for d in /sys/class/block/*; do n=${d##*/}; echo "$n|$(cat $d/size)|$(cat $d/device/model)|$(cat $d/dm/name)|$(cat $d/md/level)|$(ls $d/holders | head -1)|$(cat $d/partition)"; done; echo =; cat /proc/mounts"#,
        4 << 20,
    )?;
    let s = String::from_utf8_lossy(&v).into_owned();
    let (blocks, mounts) = s.split_once("\n=\n").unwrap_or((&s, ""));
    let mounts: HashMap<&str, &str> = mounts.lines().filter_map(|l| l.split_once(' ')).map(|(d, r)| (d, r.split(' ').next().unwrap_or(""))).collect();
    let mut out = vec![];
    for l in blocks.lines() {
        let f: Vec<&str> = l.split('|').map(str::trim).collect();
        let size = f.get(1).and_then(|n| n.parse::<u64>().ok()).unwrap_or(0) * 512;
        if f.len() < 7 || size < 16 << 20 || ["loop", "ram", "zram", "sr", "fd", "nbd"].iter().any(|k| f[0].strip_prefix(k).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))) {
            continue;
        }
        let path = if f[3].is_empty() { format!("/dev/{}", f[0]) } else { format!("/dev/mapper/{}", f[3]) };
        let kind = if !f[3].is_empty() { "volume" } else if !f[4].is_empty() { "array" } else if !f[6].is_empty() { "partition" } else { "disk" };
        let name = if f[2].is_empty() { f[3].to_string() } else { f[2].into() };
        out.push(json!({"path":path,"size":size,"name":name,"kind":kind,"level":f[4],"used_by":f[5],"mount":mounts.get(path.as_str()).unwrap_or(&"")}));
    }
    emit(json!({"t":"remote","host":t.host,"disks":out}));
    Ok(())
}

/// Every address of a computer, to tell whether two names mean the same one.
pub fn same_host(a: &str, b: &str) -> bool {
    use std::net::ToSocketAddrs;
    let all = |h: &str| -> Vec<_> { (h, 22).to_socket_addrs().map(|i| i.map(|a| a.ip()).collect()).unwrap_or_default() };
    a.eq_ignore_ascii_case(b) || {
        let a = all(a);
        all(b).iter().any(|x| a.contains(x))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn addresses() {
        let t = parse("ssh://me@nas.local:2222/dev/mapper/vg1-volume_1").unwrap();
        assert_eq!((t.user.as_str(), t.host.as_str(), t.port, t.path.as_str()), ("me", "nas.local", 2222, "/dev/mapper/vg1-volume_1"));
        assert_eq!(parse("ssh://[fe80::1]/dev/sda").unwrap().host, "fe80::1");
        for bad in ["ssh://-oProxyCommand=x/dev/sda", "ssh://a@b;c/dev/sda", "ssh:///dev/sda", "ssh://-x@h/dev/sda", "ssh://h:x/dev/sda"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(quote("a'b"), r"'a'\''b'");
    }
}

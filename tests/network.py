"""Network sources: a NAS's disks over a real SSH server, and shares with recycle bins
and snapshots. Needs root; creates and removes a user, so only for throwaway machines.
The smb and nfs sections need the kernel's network file systems (the CI runner has them)."""
import contextlib, signal, socket, struct, time
from volumes_lib import *
PW = "pass word'1"

@contextlib.contextmanager
def server():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    d = TMP + "/sshd"; os.makedirs(d); os.makedirs("/run/sshd", exist_ok=True); user = f"xd{os.getpid()}"; rule = f"/etc/sudoers.d/{user}"
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", d + "/host"); sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", d + "/key"); shutil.copy(d + "/key.pub", d + "/auth")
    open(d + "/conf", "w").write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPidFile {d}/pid\nAuthorizedKeysFile {d}/auth\nStrictModes no\nPermitRootLogin yes\nPasswordAuthentication yes\nUsePAM no\n")
    sh("useradd", "-m", "-s", "/bin/bash", user); sh("chpasswd", input=f"{user}:{PW}\n"); open(f"/home/{user}/.bashrc", "w").write("echo Welcome to this NAS\n")
    open(rule, "w").write(f"{user} ALL=(ALL) ALL\n"); os.chmod(rule, 0o440)
    def start():
        p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", d + "/conf"], stderr=subprocess.DEVNULL); time.sleep(.5); return p
    p = [start()]
    def drop():
        """Break every connection and come back, like a NAS with a loose cable."""
        kids = subprocess.run(["pgrep", "-P", str(p[0].pid)], capture_output=True, text=True).stdout.split()
        p[0].kill(); p[0].wait(); [os.kill(int(k), signal.SIGKILL) for k in kids]; time.sleep(2); p[0] = start()
    try: yield user, port, drop
    finally:
        p[0].kill(); p[0].wait(); os.remove(rule); subprocess.run(["userdel", "-r", "-f", user], capture_output=True)
        subprocess.run(["ssh-keygen", "-R", f"[127.0.0.1]:{port}"], capture_output=True)

def ssh():
    os.environ.pop("SSH_AUTH_SOCK", None)
    img = raw(TMP + "/v.img", 200); make("ext4", img); good = md5(img)
    with server() as (user, port, drop_all):
        at = f"ssh://{user}@127.0.0.1:{port}"
        say = lambda *a: engine(*a, ok=False)[-1].get("text", "")
        os.environ["XDISK_SSH_PASSWORD"] = "wrong"
        check("a wrong password is explained", "not accepted" in say("remote", "--source", at))
        os.environ["XDISK_SSH_PASSWORD"] = PW
        dev = sh("losetup", "-r", "-f", "--show", img).strip()
        try:
            compare("NAS disk over SSH with password and sudo", H, at + dev, "--quick")
            compare("NAS disk over SSH, deep", H, at + dev)
            out = TMP + "/copy.img"; ev = engine("image", "--source", at + dev, "--out", out); check("image over SSH is identical", md5(out) == good, ev[-1])
            os.remove(out); p = subprocess.Popen([ENGINE, "image", "--source", at + dev, "--out", out], stdout=subprocess.PIPE, text=True)
            p.stdout.readline(); drop_all(); last = json.loads(p.communicate(timeout=90)[0].splitlines()[-1]); check("a dropped connection is picked up again", last["t"] == "done" and last["bad"] == 0 and md5(out) == good, last)
            check("a missing disk is explained", "no disk called" in say("scan", "--source", at + "/dev/nope", "--session", TMP + "/n"))
        finally: sh("losetup", "-d", dev)
        check("an image file on the NAS", any(f["name"] == "photo.jpg" for f in scan(f"{at}{img}", "--quick")[0].values()))
        d = engine("remote", "--source", at)[-1]["disks"]; check("lists the NAS's disks", d and all(x["size"] and x["path"].startswith("/dev/") for x in d), d); print("      ", d[:3])
        sh("useradd", "-m", "-s", "/bin/sh", user + "b"); sh("chpasswd", input=f"{user}b:{PW}\n")
        check("an account without sudo is explained", "administrator rights" in say("remote", "--source", at.replace(user, user + "b"))); subprocess.run(["userdel", "-r", "-f", user + "b"], capture_output=True)

def server_tree(r):
    """What a NAS keeps, in the layouts of the common makers."""
    def put(p, n): os.makedirs(os.path.dirname(f"{r}/{p}"), exist_ok=True); shutil.copy2(f"{src}/{n}", f"{r}/{p}")
    put("photos/kept.jpg", "photo.jpg")
    put("photos/#recycle/2024/trip.jpg", "photo.jpg")
    put("docs/@Recycle/letter.docx", "letter.docx")
    for s in ("GMT-2024.01.01", "GMT-2024.02.01"): put(f"photos/#snapshot/{s}/kept.jpg", "photo.jpg"); put(f"photos/#snapshot/{s}/old/song.mp3", "song.mp3")
    put("photos/#snapshot/GMT-2024.01.01/first.pdf", "report.pdf")
    put("docs/.zfs/snapshot/daily/clip.mov", "clip.mov")
    put(".snapshots/9/snapshot/docs/nine.zip", "archive.zip"); put(".snapshots/10/snapshot/docs/nine.zip", "data.sqlite")
    name = "D:\\Work\\Year end.xlsx".encode("utf-16le") + b"\0\0"
    put("docs/$RECYCLE.BIN/S-1-5-21/$RAB12CD.xlsx", "letter.docx"); open(f"{r}/docs/$RECYCLE.BIN/S-1-5-21/$IAB12CD.xlsx", "wb").write(struct.pack("<QQQI", 2, 1, 1, len(name) // 2) + name)
WANT = {"photos/#recycle/2024/trip.jpg": "photo.jpg", "docs/@Recycle/letter.docx": "letter.docx", "photos/old/song.mp3": "song.mp3", "photos/first.pdf": "report.pdf", "docs/clip.mov": "clip.mov", "docs/nine.zip": "data.sqlite", "D/Work/Year end.xlsx": "letter.docx"}

def shared(title, m, want):
    s = TMP + "/share.x"; d = TMP + "/out"; shutil.rmtree(d, ignore_errors=True)
    ev = engine("share", "--source", m, "--session", s); files = {f["path"] + "/" + f["name"]: f for e in ev if e["t"] == "files" for f in e["items"]}
    check(f"{title}: finds what the server kept", set(files) == set(want), (set(files) ^ set(want)))
    root = engine("recover", "--session", s, "--source", m, "--dest", d)[-1]["folder"]; got = hashes(root + "/Deleted files")
    check(f"{title}: files are exact", got == {k: H[v] for k, v in want.items()}, got)

def share():
    r = TMP + "/nas"; server_tree(r); shared("share", r, WANT)
    e = TMP + "/plain"; os.makedirs(e); ev = engine("share", "--source", e, "--session", TMP + "/n"); check("an empty share says what else to try", any("SSH" in x.get("text", "") for x in ev))

def smb():
    """A Samba server with the recycle bin that NAS boxes use; files deleted through the mount."""
    r, m, c = TMP + "/nas", TMP + "/mnt", TMP + "/smb"; server_tree(r); [os.makedirs(x) for x in (m, c)]; sh("chmod", "-R", "a+rwX", r)
    open(c + "/conf", "w").write(f"[global]\nserver role = standalone\nmap to guest = bad user\nguest account = root\nsmb ports = 4455\nbind interfaces only = yes\ninterfaces = lo\nlock directory = {c}\nstate directory = {c}\ncache directory = {c}\npid directory = {c}\nprivate dir = {c}\nncalrpc dir = {c}\nlog file = {c}/log\n"
        f"[nas]\npath = {r}\nguest ok = yes\nread only = no\nforce user = root\nveto files =\nhide dot files = no\nvfs objects = recycle\nrecycle:repository = .recycle\nrecycle:keeptree = yes\nrecycle:versions = yes\n")
    p = subprocess.Popen(["smbd", "-F", "--no-process-group", "-s", c + "/conf"], start_new_session=True, stdin=subprocess.PIPE)  # it quits when stdin ends
    for _ in range(60):
        with socket.socket() as k:
            k.settimeout(1)
            if k.connect_ex(("127.0.0.1", 4455)) == 0: break
        time.sleep(.5)
    else: print("smbd did not start:", p.poll(), subprocess.run(f"tail -n 40 {c}/log*", shell=True, capture_output=True, text=True))
    try:
        sh("mount", "-t", "cifs", "//127.0.0.1/nas", m, "-o", "guest,port=4455,vers=3.0,mapposix")
        try:
            shutil.copy(src + "/clip.mp4", m + "/docs/gone.mp4"); os.remove(m + "/docs/gone.mp4"); shared("SMB share", m, {**WANT, ".recycle/docs/gone.mp4": "clip.mp4"})
            img = raw(r + "/disk.img", 60); sh("mkfs.ext4", "-q", "-F", img)
            check("an image on an SMB share can be scanned", any(e["t"] == "volume" for e in scan(m + "/disk.img", "--quick")[2]))
            dev = engine("recover", "--session", TMP + "/s.xdisk", "--source", "ssh://root@127.0.0.1/dev/sda", "--dest", m + "/back", ok=False)[-1]; check("refuses a share of the NAS being recovered", "on the disk you are recovering" in dev.get("text", ""), dev)
        finally: sh("umount", m)
    finally: p.terminate(); p.wait()

def nfs():
    r, m = TMP + "/nas", TMP + "/mnt"; server_tree(r); os.makedirs(m); sh("exportfs", "-i", "-o", "rw,no_root_squash,insecure,fsid=77,no_subtree_check", f"127.0.0.1:{r}")
    try:
        sh("mount", "-t", "nfs", f"127.0.0.1:{r}", m)
        try: shared("NFS share", m, WANT)
        finally: sh("umount", m)
    finally: sh("exportfs", "-u", f"127.0.0.1:{r}")

main([ssh, share, smb, nfs], __file__)

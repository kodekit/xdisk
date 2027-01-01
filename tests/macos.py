"""End-to-end tests on macOS using volumes written by Apple's own drivers.
Sections run in parallel; `macos.py NAME` runs one."""
import glob, os, plistlib, random, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from common import *
import corpus
SHARED = os.environ.get("XDISK_CORPUS")
src = SHARED or os.path.join(TMP, "corpus")
if not SHARED: corpus.build(src)
H = hashes(src)

def attach(img, *a):
    # hdiutil sometimes fails for a moment when several images are attached at once.
    for i in range(10):
        r = subprocess.run(["hdiutil", "attach", "-plist", "-nobrowse", "-noautofsck", *a, img], capture_output=True)
        if r.returncode == 0: break
        print("  hdiutil attach:", r.stderr.decode().strip()); time.sleep(3)
    else: sys.exit(f"cannot attach {img}")
    p = plistlib.loads(r.stdout)["system-entities"]
    disk = min((e["dev-entry"] for e in p), key=lambda d: (len(d), d))
    return disk, next((e["mount-point"] for e in p if e.get("mount-point")), None)
def detach(disk):
    # Spotlight may hold a fresh volume for a moment.
    for i in range(30):
        if subprocess.run(["hdiutil", "detach", *(["-force"] if i > 10 else []), disk], capture_output=True).returncode == 0: return
        time.sleep(1)
    sys.exit(f"cannot detach {disk}")
def create(*a):
    for i in range(6):
        r = subprocess.run(["hdiutil", "create", *a], capture_output=True, text=True)
        if r.returncode == 0: return
        print("  hdiutil create:", r.stderr.strip()); time.sleep(5)
    r.check_returncode()
def image(fs, mb=160):
    p = os.path.join(TMP, "disk.dmg")
    create("-size", f"{mb}m", "-fs", fs, "-volname", "TESTVOL", "-layout", "GPTSPUD", p); return p

def volume(fs, kind):
    img = image(fs); d, m = attach(img)
    shutil.copytree(src, m + "/Trip/Inner"); shutil.copy(src + "/photo.jpg", m + "/alive.jpg"); os.sync(); detach(d)
    d, m = attach(img); shutil.rmtree(m + "/Trip"); os.sync(); detach(d)
    shutil.copy(img, img + ".keep")
    if kind == "APFS": shutil.copy(img, TMP + "/wiped.img")
    want = still_on_disk(H, src, img); print(f"  {kind}: {len(want)}/{len(H)} deleted files physically still on disk")
    check(f"{kind} test is meaningful", len(want) >= 15)
    if kind == "APFS":
        # How much older history survives is up to APFS, so a quick scan only has to be honest.
        q, *_ = scan(img, "--quick"); print("  APFS quick scan finds", sum(f["state"] == "deleted" and f["chance"] == "high" for f in q.values()), "by name")
    else: compare(f"{kind} quick scan", want, img, "--quick")
    fs_, ev, rep = compare(f"{kind} deep scan", want, img)
    check(f"{kind} path rebuilt", any(f["path"] == "Trip/Inner" for f in fs_.values()), {f["path"] for f in fs_.values()})
    live = [f for f in fs_.values() if f["name"] == "alive.jpg" and f["state"] == "existing"]
    check(f"{kind} live file", len(live) == 1, live)
    check(f"{kind} label", any("TESTVOL" in e.get("label", "") for e in ev))
    bad = [r for r in rep if r["result"] in ("damaged", "failed") and os.path.basename(r["original path"]) in want]
    lied = [r for r in rep if r["result"] == "verified" and os.path.basename(r["original path"]) in set(H) - set(want)]
    check(f"{kind} never verifies an overwritten file", not lied, lied)
    check(f"{kind} verification agrees", not bad, bad)
    root, *_ = recover(img, os.path.join(TMP, "s.xdisk"), [live[0]["id"]]) if live else ("",)
    check(f"{kind} live file is exact", live and H["photo.jpg"] in hashes(root).values())
    # Same disk through its raw device node, and refusing to write back onto it.
    d, m = attach(img); raw = d.replace("/dev/disk", "/dev/rdisk")
    f2, s2, _ = scan(raw, "--quick"); check(f"{kind} raw device scan", any(f["name"] == "alive.jpg" for f in f2.values()))
    ev = engine("recover", "--session", s2, "--source", raw, "--dest", m + "/out", ok=False)
    os.makedirs(m + "/out", exist_ok=True)
    ev = engine("recover", "--session", s2, "--source", raw, "--dest", m + "/out", ok=False)
    check(f"{kind} refuses same-disk destination", ev[-1]["t"] == "error" and "on the disk you are recovering" in ev[-1]["text"], ev[-1])
    detach(d)
    # Quick format on top.
    shutil.move(img + ".keep", img)
    d, m = attach(img); part = sh("diskutil", "info", "-plist", m); dev = plistlib.loads(part.encode())["DeviceIdentifier"]
    sh("diskutil", "eraseVolume", {"ExFAT": "ExFAT", "MS-DOS FAT32": "FAT32"}.get(fs, fs), "NEWVOL", dev); detach(d)
    want = still_on_disk(H, src, img); print(f"  {kind}: {len(want)}/{len(H)} files survive the reformat")
    if kind == "APFS": compare(f"{kind} after reformat, with names", want, img)
    # Elsewhere the folder records may be gone; files with a signature must still be found.
    else: compare(f"{kind} after reformat", {n: h for n, h in want.items() if not n.endswith((".txt", ".bin"))}, img, states=("deleted", "lost", "carved"), named=False)


def apfs():
    volume("APFS", "APFS")
    # The same deletion with the partition table, then every superblock, destroyed.
    img = TMP + "/wiped.img"
    want = still_on_disk(H, src, img); d = bytearray(open(img, "rb").read()); d[:20480] = d[-20480:] = bytes(20480)
    open(img, "wb").write(d); compare("APFS, partition table wiped", want, img)
    for o in range(20480, len(d), 4096):
        if d[o + 32:o + 36] == b"NXSB": d[o:o + 4096] = bytes(4096)
    open(img, "wb").write(d); compare("APFS, every superblock wiped", want, img)
def hfs(): volume("HFS+J", "HFS+")
def exfat(): volume("ExFAT", "exFAT")
def fat(): volume("MS-DOS FAT32", "FAT32")

def array():
    """Apple's file systems on a RAID 5 with a disk missing and no metadata."""
    from stripes import stripe
    img = TMP + "/a.dmg"; rnd = random.Random(1); os.makedirs(TMP + "/live")
    for i in range(300): corpus.png(f"{TMP}/live/{i}.png", rnd.randrange(8, 120), rnd.randrange(8, 120), rnd)
    for fs in ("APFS", "HFS+J", "ExFAT"):
        create("-size", "100m", "-fs", fs, "-volname", "ARRAY", "-layout", "GPTSPUD", img); d, m = attach(img)
        shutil.copytree(TMP + "/live", m + "/Live"); shutil.copytree(src, m + "/Trip"); os.sync(); detach(d); sh("hdiutil", "convert", img, "-format", "UDTO", "-o", TMP + "/a"); data = open(TMP + "/a.cdr", "rb").read(); paths = []
        for i, p in enumerate(stripe(data, 5, "ls", 65536, 4)):
            if i != 1: paths.append(f"{TMP}/m{i}"); open(paths[-1], "wb").write(p)
        r = engine("raid", *(a for p in paths for a in ("--source", p)))[-1]["layouts"]; top = r[0] if r else {}
        check(f"{fs} array without a disk is worked out", top.get("sure") and top["spec"] == "raid5,ls,64K,0/-/1/2", r[:3])
        os.remove(img); os.remove(TMP + "/a.cdr")


def encrypted():
    img = image("APFS", 1200); d, m = attach(img); c = plistlib.loads(sh("diskutil", "info", "-plist", m).encode())["APFSContainerReference"]
    subprocess.run(["diskutil", "apfs", "addVolume", c, "APFS", "Secret", "-passphrase", "pass1234"], check=True); detach(d)
    _, _, ev = scan(img, "--quick"); notes = [e["text"] for e in ev if e["t"] == "note"]
    check("encrypted APFS volume is explained", any("Secret" in n and "encrypted" in n for n in notes), notes)

def ssh():
    """Apple's ssh and sudo, against this same Mac."""
    import socket
    with socket.socket() as k: k.bind(("127.0.0.1", 0)); port = k.getsockname()[1]
    d = TMP + "/sshd"; os.makedirs(d); img = TMP + "/v.img"; r = random.Random(3); shutil.copy(src + "/photo.jpg", img); open(img, "ab").write(bytes(-os.path.getsize(img) % 4096) + r.randbytes(9_000_001))
    for k in ("host", "key"): sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/{k}")
    open(d + "/conf", "w").write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPidFile {d}/pid\nAuthorizedKeysFile {d}/key.pub\nStrictModes no\nUsePAM no\n")
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", d + "/conf"]); a = subprocess.Popen(["ssh-agent", "-D", "-a", d + "/agent"], stdout=subprocess.DEVNULL); time.sleep(1); os.environ["SSH_AUTH_SOCK"] = d + "/agent"
    try:
        sh("ssh-add", "-q", d + "/key"); out = TMP + "/copy"; e = engine("image", "--source", f"ssh://{os.environ['USER']}@127.0.0.1:{port}{img}", "--out", out, ok=False)[-1]
        check("read over SSH is identical", e["t"] == "done" and md5(out) == md5(img), e)
    finally: p.terminate(); a.terminate(); subprocess.run(["ssh-keygen", "-R", f"[127.0.0.1]:{port}"], capture_output=True)

def compressed_image():
    img = image("APFS", 60); d, m = attach(img); shutil.copy(src + "/photo.jpg", m); detach(d)
    out = TMP + "/ro.dmg"; sh("hdiutil", "convert", img, "-format", "UDZO", "-o", out)
    d, _ = attach(out, "-nomount", "-readonly"); fs_, *_ = scan(d.replace("/dev/disk", "/dev/rdisk"), "--quick"); detach(d)
    check("compressed DMG through its device", any(f["name"] == "photo.jpg" for f in fs_.values()))

ALL = [apfs, hfs, exfat, fat, encrypted, compressed_image, ssh, array]
if len(sys.argv) > 1:
    globals()[sys.argv[1]](); finish()
def one(f):
    t = time.time(); d = os.path.join(TMP, f.__name__); os.makedirs(d)
    try: r = subprocess.run([sys.executable, __file__, f.__name__], capture_output=True, text=True, timeout=600, env={**os.environ, "XDISK_TMP": d, "XDISK_CORPUS": src})
    except subprocess.TimeoutExpired as e: print(f"== {f.__name__}: TIMEOUT", e.stdout); return 1
    print(f"== {f.__name__} ({time.time() - t:.0f}s)\n{r.stdout}{r.stderr[-3000:]}", flush=True); return r.returncode
with ThreadPoolExecutor(3) as ex: bad = sum(map(bool, ex.map(one, ALL)))
print(len(H), "corpus files:", ", ".join(sorted(H)))
print(f"{bad} SECTIONS FAILED" if bad else "ALL PASSED"); sys.exit(bool(bad))

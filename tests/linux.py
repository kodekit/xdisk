"""End-to-end recovery tests for Linux (mtools, ntfs-3g; NTFS needs root).
Sections run in parallel, each in its own folder. `linux.py NAME` runs one."""
import os, random, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from common import *
import corpus
SHARED = os.environ.get("XDISK_CORPUS")
src = SHARED or os.path.join(TMP, "corpus")
if not SHARED: corpus.build(src)
H = hashes(src)

def raw(path, mb):
    with open(path, "wb") as f: f.truncate(mb << 20)
    return path

def carving():
    # --- content signatures, no file system, random junk between files
    img = raw(TMP + "/carve.img", 96); rnd = random.Random(5); pos = 1 << 20
    with open(img, "r+b") as f:
        f.write(rnd.randbytes(1 << 20))
        for n in sorted(H):
            f.seek(pos); d = open(os.path.join(src, n), "rb").read()
            f.write(d + rnd.randbytes(700)); pos += (len(d) + 4096 + 700) // 512 * 512
    plain = {n: h for n, h in H.items() if not n.endswith((".txt", ".bin", ".mts"))}
    fs_, ev, _ = compare("carving", plain, img, states=("carved",), named=False)
    for e in ("mts",):
        check(f"carving finds .{e}", any(f["ext"] == e and f["chance"] == "high" for f in fs_.values()))
    exts = {os.path.splitext(n)[1][1:] for n in plain} | {"mts"}
    junk = [f for f in fs_.values() if f["chance"] == "high" and f["ext"] not in exts | {"tif", "aiff"}]
    check("carving has no false positives marked high", not junk, junk)

def fat(kind, mb, spec):
    # --- FAT through mtools
    img = raw(TMP + "/fat.img", mb); sh("mkfs.vfat", *spec, "-n", "TESTVOL", img)
    sh("mmd", "-i", img, "::/Holiday Photos"); sh("mmd", "-i", img, "::/gone")
    live = raw(TMP + "/live.bin", 1); open(live, "wb").write(random.Random(9).randbytes(300_000))
    names = sorted(H)
    for i, n in enumerate(names):
        sh("mcopy", "-i", img, os.path.join(src, n), "::/gone/" if i % 2 else "::/Holiday Photos/")
        if i % 5 == 0: sh("mcopy", "-i", img, live, f"::/keep{i}.bin")
    for i, n in enumerate(names):
        if not i % 2: sh("mdel", "-i", img, "::/Holiday Photos/" + n)
    sh("mdeltree", "-i", img, "::/gone")
    fs_, ev, rep = compare(f"{kind} deleted files and folder", H, img, "--quick")
    check(f"{kind} lists live files as existing", sum(f["state"] == "existing" for f in fs_.values()) == (len(names) + 4) // 5)
    check(f"{kind} keeps folder names", any(f["path"] in ("gone", "_one") for f in fs_.values()) and any(f["path"] == "Holiday Photos" for f in fs_.values()))
    check(f"{kind} label", any(e.get("label") == "TESTVOL" for e in ev))
    bad = [r for r in rep if r["result"] in ("damaged", "failed")]
    check(f"{kind} verification agrees", not bad, bad)
    fs_, *_ = compare(f"{kind} deep", H, img)
    dup = [f for f in fs_.values() if f["state"] == "carved" and f["chance"] == "high"]
    check(f"{kind} deep adds no duplicates", not dup, [(f["name"], f["size"]) for f in dup])
    sh("mkfs.vfat", *spec, img)
    compare(f"{kind} after quick format (subfolders survive)", H, img)

def fat16(): fat("FAT16", 64, ["-F", "16"])
def fat32(): fat("FAT32", 80, ["-F", "32", "-s", "1"])

def fragments():
    # --- fragmentation around a live file, metadata erased: rejoin from free space
    img = raw(TMP + "/frag.img", 20); sh("mkfs.vfat", "-F", "16", "-s", "1", img)
    one = raw(TMP + "/x", 0); open(one, "wb").write(b"L" * 30_000)
    for i in range(40): sh("mcopy", "-i", img, one, f"::/l{i}.bin")
    for i in range(0, 40, 2): sh("mdel", "-i", img, f"::/l{i}.bin")
    sh("mcopy", "-i", img, os.path.join(src, "photo.jpg"), "::/p.jpg"); sh("mdel", "-i", img, "::/p.jpg")
    compare("fragmented JPEG by name", {"p.jpg": H["photo.jpg"]}, img, "--quick")
    b = bytearray(open(img, "rb").read()); k = b.find(b"\xe5       JPG")
    assert k > 0; b[k:k + 32] = b"\xe5" + bytes(31); open(img, "wb").write(b)
    fs_, *_ = compare("fragmented JPEG by content", {"p": H["photo.jpg"]}, img, states=("carved",), named=False)
    check("rejoin is explained", any("rejoined" in f["why"] for f in fs_.values()))

def honesty():
    # --- overwritten data must not be reported as good
    img = raw(TMP + "/over.img", 40); sh("mkfs.vfat", "-F", "16", img)
    sh("mcopy", "-i", img, os.path.join(src, "letter.rtf"), "::/slot.rtf")
    sh("mcopy", "-i", img, os.path.join(src, "photo.jpg"), "::/a.jpg"); sh("mcopy", "-i", img, os.path.join(src, "picture 2.png"), "::/z.png")
    sh("mdel", "-i", img, "::/slot.rtf"); sh("mdel", "-i", img, "::/a.jpg"); sh("mcopy", "-i", img, os.path.join(src, "big.bin"), "::/new.bin")
    fs_, *_ = scan(img, "--quick"); a = [f for f in fs_.values() if f["name"] == "_.jpg"]
    check("overwritten file is rated none/low", a and a[0]["chance"] in ("none", "low"), a)
    sh("mdel", "-i", img, "::/z.png"); b = open(img, "rb").read(); z = open(os.path.join(src, "picture 2.png"), "rb").read()
    open(img, "wb").write(b.replace(z, bytes(len(z))))
    fs_, *_ = scan(img, "--quick"); a = [f for f in fs_.values() if f["name"] == "_.png"]
    check("zeroed (TRIM) file is rated none", a and a[0]["chance"] == "none" and "zeros" in a[0]["why"], a)

def ntfs():
    # --- NTFS through ntfs-3g
    if os.geteuid() or not shutil.which("ntfs-3g"):
        return print("  skip NTFS (needs root and ntfs-3g)")
    img = raw(TMP + "/ntfs.img", 128); sh("mkntfs", "-F", "-Q", "-L", "NTVOL", img); m = TMP + "/mnt"; os.makedirs(m)
    sh("ntfs-3g", img, m)
    shutil.copytree(src, m + "/Docs/Inner"); shutil.copy(src + "/photo.jpg", m + "/alive.jpg"); os.sync()
    sh("umount", m); sh("ntfs-3g", img, m); shutil.rmtree(m + "/Docs"); os.sync(); sh("umount", m)
    fs_, ev, rep = compare("NTFS deleted folder", H, img, "--quick")
    check("NTFS path rebuilt", any(f["path"] == "Docs/Inner" for f in fs_.values()), {f["path"] for f in fs_.values()})
    check("NTFS live file", any(f["name"] == "alive.jpg" and f["state"] == "existing" for f in fs_.values()))
    check("NTFS label", any(e.get("label") == "NTVOL" for e in ev))
    # Partition table destroyed: the volume sits at 1 MB with nothing pointing to it.
    lost = TMP + "/lost.img"; open(lost, "wb").write(bytes(1 << 20) + open(img, "rb").read())
    compare("NTFS lost partition", H, lost, states=("deleted", "lost"))
    b = bytearray(open(lost, "rb").read()); b[1 << 20:(1 << 20) + 512] = bytes(512); open(lost, "wb").write(b)
    compare("NTFS lost partition, main boot sector wiped", H, lost)
    end = (1 << 20) + int.from_bytes(open(img, "rb").read(48)[40:48], "little") * 512
    b[end:end + 512] = bytes(len(b[end:end + 512])); open(lost, "wb").write(b)
    compare("NTFS lost partition, both boot sectors wiped", H, lost)

    # --- imaging: identical copy, refuses to overwrite
    out = TMP + "/copy.img"; ev = engine("image", "--source", img, "--out", out)
    check("image is identical", md5(out) == md5(img) and ev[-1]["complete"] and not os.path.exists(out + ".map"))
    ev = engine("image", "--source", img, "--out", out, ok=False); check("image never overwrites", ev[-1]["t"] == "error")

    # --- wrong source is refused
    fs_, s, _ = scan(img, "--quick"); ev = engine("recover", "--session", s, "--source", TMP + "/carve.img", "--dest", TMP + "/no", ok=False)
    sh("ntfs-3g", img, TMP + "/mnt"); sh("umount", TMP + "/mnt"); recover(img, s, list(fs_)[:1]); check("same disk is accepted after remounting", True)
    check("recover refuses a different disk", ev[-1]["t"] == "error")

    # --- the source is never modified
    before = md5(img); scan(img); check("source is untouched", md5(img) == before)

def snapshot():
    # --- snapshot comparison
    a, b = TMP + "/snap/Users/me", TMP + "/live/Users/me"; shutil.copytree(src, a); shutil.copytree(src, b); os.remove(b + "/photo.jpg"); os.remove(b + "/report.pdf")
    s = TMP + "/snap.xdisk"; ev = engine("snapdiff", "--snapshot", TMP + "/snap", "--live", TMP + "/live", "--session", s)
    check("snapshot finds exactly the deleted files", {f["name"] for e in ev if e["t"] == "files" for f in e["items"]} == {"photo.jpg", "report.pdf"})
    root, *_ = recover("", s); check("snapshot recovery is exact", {H["photo.jpg"], H["report.pdf"]} <= set(hashes(root).values()))

def bad_sectors():
    """Real I/O errors: only the unreadable sectors may be lost."""
    if b"ld-linux" not in open(ENGINE, "rb").read(4096): return print("  skipped: a static program does not load the library that simulates them")
    so = TMP + "/bad.so"; sh("cc", "-shared", "-fPIC", "-o", so, os.path.join(os.path.dirname(__file__), "badsectors.c"), "-ldl")
    img = raw(TMP + "/sick.img", 24); data = bytearray(random.Random(4).randbytes(24 << 20)); open(img, "wb").write(data)
    env = {**os.environ, "LD_PRELOAD": so}; out = TMP + "/copy.img"
    r = subprocess.run([ENGINE, "image", "--source", img, "--out", out], capture_output=True, text=True, env=env); ev = json.loads(r.stdout.splitlines()[-1])
    for a, b in ((2000, 2008), (9000, 9001)): data[a * 512:b * 512] = bytes((b - a) * 512)
    check("imaging loses only the bad sectors", open(out, "rb").read() == data and ev["bad"] == 9 * 512 and ev["complete"], ev)
    check("bad areas stay documented", os.path.exists(out + ".map"))
    # Resume: pretend the run stopped at 10 MB, and damage what follows in the copy.
    m = json.load(open(out + ".map")); m["pos"] = 10 << 20; json.dump(m, open(out + ".map", "w"))
    with open(out, "r+b") as f: f.seek(10 << 20); f.write(b"x" * (14 << 20))
    subprocess.run([ENGINE, "image", "--source", img, "--out", out], capture_output=True, env=env)
    check("imaging resumes", open(out, "rb").read() == data)
    r = subprocess.run([ENGINE, "scan", "--source", img, "--session", TMP + "/b.s"], capture_output=True, text=True, env=env)
    check("scan survives bad sectors and says so", r.returncode == 0 and "could not be read" in r.stdout, r.stdout[-400:])

def fuzz(seed):
    """Corrupt metadata must never crash the engine, hang it, or exhaust memory."""
    rnd = random.Random(seed); img = raw(TMP + "/fuzz.img", 40)
    kind = ["fat", "ntfs", "carve"][seed % 3]
    if kind == "fat":
        sh("mkfs.vfat", "-F", "16", img)
        for n in sorted(H): sh("mcopy", "-i", img, os.path.join(src, n), "::/")
    elif kind == "ntfs":
        sh("mkntfs", "-F", "-Q", img)
        for n in sorted(H)[:12]: sh("ntfscp", img, os.path.join(src, n), n)
    else:
        with open(img, "r+b") as f:
            for i, n in enumerate(sorted(H)): f.seek(i * (3 << 19) % (34 << 20)); f.write(open(os.path.join(src, n), "rb").read())
    orig = open(img, "rb").read()
    for i in range(int(os.environ.get("FUZZ", 6))):
        b = bytearray(orig)
        for _ in range(rnd.choice([20, 400, 6000])):
            k = rnd.randrange(len(b)) if rnd.random() < .5 else rnd.randrange(1 << 20); b[k] = rnd.choice([0, 255, rnd.randrange(256)])
        open(img, "wb").write(b); fs_, s, _ = scan(img); recover(img, s, list(fs_) or [0])
    check(f"corrupted {kind} images: no crash", True)
def fuzz0(): fuzz(0)
def fuzz1(): fuzz(1)
def fuzz2(): fuzz(2)

ALL = [fat32, fat16, ntfs, carving, fragments, honesty, snapshot, bad_sectors, fuzz0, fuzz1, fuzz2]
if len(sys.argv) > 1:
    globals()[sys.argv[1]](); finish()
def one(f):
    t = time.time(); d = os.path.join(TMP, f.__name__); os.makedirs(d)
    try: r = subprocess.run([sys.executable, __file__, f.__name__], capture_output=True, text=True, timeout=240, env={**os.environ, "XDISK_TMP": d, "XDISK_CORPUS": src})
    except subprocess.TimeoutExpired: print(f"== {f.__name__}: TIMEOUT"); return 1
    print(f"== {f.__name__} ({time.time() - t:.0f}s)\n{r.stdout}{r.stderr[-3000:]}", flush=True)
    shutil.rmtree(d, ignore_errors=True)
    return r.returncode
with ThreadPoolExecutor(os.cpu_count()) as ex: bad = sum(map(bool, ex.map(one, ALL)))
shutil.rmtree(TMP, ignore_errors=True)
print(len(H), "corpus files:", ", ".join(sorted(H)))
print(f"{bad} SECTIONS FAILED" if bad else "ALL PASSED"); sys.exit(bool(bad))

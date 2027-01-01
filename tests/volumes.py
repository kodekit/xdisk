"""Recovery tests on real Linux volumes (needs root and the kernel's own file systems).
Sections run in parallel, each in its own folder. `volumes.py NAME` runs one."""
import contextlib, os, random, shutil, subprocess, sys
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

@contextlib.contextmanager
def mounted(img, *opt):
    m = TMP + "/mnt"; os.makedirs(m, exist_ok=True); sh("mount", *opt, img, m)
    try: yield m
    finally: sh("sync", "-f", m); sh("umount", m)

def fill(m):
    """Live files, a folder that goes completely, and single files that go."""
    for d in ("Holiday Photos", "gone/deep"): os.makedirs(f"{m}/{d}")
    for i, n in enumerate(sorted(H)):
        shutil.copy(f"{src}/{n}", f"{m}/" + ("gone/deep/" if i % 2 else "Holiday Photos/") + n)
    for i in range(6): open(f"{m}/keep{i}.bin", "wb").write(random.Random(i).randbytes(200_000 + i))

def drop(m):
    for i, n in enumerate(sorted(H)):
        if not i % 2: os.remove(f"{m}/Holiday Photos/{n}")
    shutil.rmtree(f"{m}/gone")

def volume(kind, img, *opt):
    with mounted(img, *opt) as m: fill(m)
    with mounted(img, *opt) as m: drop(m)
    fs_, ev, rep = compare(f"{kind} deleted files and folder", H, img, "--quick")
    live = [f for f in fs_.values() if f["state"] == "existing"]
    check(f"{kind} lists live files as existing", len(live) == 6, [f["name"] for f in live])
    check(f"{kind} keeps folder names", {f["path"] for f in fs_.values()} >= {"gone/deep", "Holiday Photos"}, {f["path"] for f in fs_.values()})
    bad = [r for r in rep if r["result"] in ("damaged", "failed")]
    check(f"{kind} verification agrees", not bad, bad)
    root, _, _ = recover(img, TMP + "/s.xdisk", [f["id"] for f in live])
    want = {hashlib.md5(random.Random(i).randbytes(200_000 + i)).hexdigest() for i in range(6)}
    check(f"{kind} live files read correctly", want == {h for n, h in hashes(root).items() if n.endswith(".bin")})
    fs_, *_ = compare(f"{kind} deep", H, img)
    dup = [f for f in fs_.values() if f["state"] == "carved" and f["chance"] == "high"]
    check(f"{kind} deep adds no duplicates", not dup, [(f["name"], f["size"]) for f in dup])

def ext(kind, *o):
    img = raw(TMP + "/v.img", 200); sh(f"mkfs.{kind}", "-q", "-F", *o, img); volume(" ".join((kind,) + o), img)
def ext4(): ext("ext4")
def ext4_1k(): ext("ext4", "-b", "1024")
def ext4_old(): ext("ext4", "-O", "^metadata_csum,^64bit,^flex_bg", "-I", "128")
def ext4_inline(): ext("ext4", "-O", "inline_data,bigalloc", "-C", "16384")
def ext3(): ext("ext3")
def ext2():
    # Linux wipes inode and name, and there is no journal: content only.
    img = raw(TMP + "/v.img", 200); sh("mkfs.ext2", "-q", "-F", img)
    with mounted(img) as m: fill(m)
    with mounted(img) as m: drop(m)
    plain = {n: h for n, h in H.items() if not n.endswith((".txt", ".bin"))}
    fs_, *_ = compare("ext2 deleted files, by content", plain, img, states=("carved",), named=False)
    junk = [f for f in fs_.values() if f["state"] == "carved" and f["chance"] == "high"]
    check("ext2 has no false positives marked high", len(junk) <= len(plain), [(f["name"], f["size"]) for f in junk])
    check("ext2 lists live files as existing", sum(f["state"] == "existing" for f in fs_.values()) == 6)

def damaged():
    img = raw(TMP + "/v.img", 200); sh("mkfs.ext4", "-q", "-F", img)
    with mounted(img) as m: fill(m)
    with mounted(img) as m: drop(m)
    good = open(img, "rb").read()
    with open(img, "r+b") as f: f.write(bytes(64 << 10))  # boot area, superblock, first descriptors
    fs_, *_ = compare("ext4 without superblock", H, img)
    check("ext4 without superblock lists live files", sum(f["name"].startswith("keep") and f["chance"] == "medium" for f in fs_.values()) == 6, [f for f in fs_.values() if f["name"].startswith("keep")])
    # As the second partition of a disk whose table is gone
    with open(img, "wb") as f: f.write(bytes(7 << 20)); f.write(good)
    compare("ext4 in a lost partition", H, img)
    open(img, "wb").write(good); sh("mkfs.ext4", "-q", "-F", "-E", "nodiscard", img)
    plain = {n: h for n, h in H.items() if not n.endswith((".txt", ".bin"))}
    fs_, *_ = compare("ext4 after quick format", plain, img, states=("deleted", "lost", "carved"), named=False)
    junk = [f for f in fs_.values() if f["state"] == "existing"]
    check("ext4 after quick format shows nothing as existing", not junk, junk)

def fuzzed(kind, seed, build):
    """Corrupt metadata at random. The scan must end, without a crash, in reasonable time."""
    import time
    rnd = random.Random(seed); img = raw(TMP + "/f.img", 300 if kind == "xfs" else 120); build(img)
    with mounted(img) as m: fill(m)
    with mounted(img) as m: drop(m)
    good = open(img, "rb").read(); used = [o for o in range(0, len(good), 4096) if any(good[o:o + 4096])]
    meta = [o for o in used if len(set(good[o:o + 4096])) < 200]; slow = 0
    for k in range(25):
        b = bytearray(good)
        for o in rnd.sample(meta, min(len(meta), rnd.choice((5, 50, 400)))):
            for _ in range(rnd.choice((1, 8))):
                p = o + rnd.choice((rnd.randrange(64), rnd.randrange(4096)))
                b[p:p + 4] = rnd.choice((b"\xff" * 4, bytes(4), rnd.randbytes(4), b"\x01\0\0\0"))
        open(img, "wb").write(b); t = time.time(); scan(img, *(["--quick"] if k % 2 else [])); slow = max(slow, time.time() - t)
    check(f"{kind} survives corruption (slowest {slow:.1f}s)", slow < 20)
def ext_fuzz0(): fuzzed("ext4", 0, lambda i: sh("mkfs.ext4", "-q", "-F", i))
def ext_fuzz1(): fuzzed("ext3", 1, lambda i: sh("mkfs.ext3", "-q", "-F", i))

ALL = [damaged, ext_fuzz0, ext_fuzz1, ext4, ext4_1k, ext4_old, ext4_inline, ext3, ext2]
def one(f):
    d = os.path.join(TMP, f.__name__); os.makedirs(d, exist_ok=True)
    r = subprocess.run([sys.executable, __file__, f.__name__], env={**os.environ, "XDISK_TMP": d, "XDISK_CORPUS": src}, capture_output=True, text=True)
    shutil.rmtree(d, ignore_errors=True)
    return f.__name__, r
if len(sys.argv) > 1:
    for f in ALL:
        if f.__name__ in sys.argv[1:]: f()
    finish()
with ThreadPoolExecutor(os.cpu_count()) as p:
    for n, r in p.map(one, ALL):
        print(f"{n}\n{r.stdout}{r.stderr}", end="", flush=True)
        if r.returncode: fails.append(n)
if not SHARED: shutil.rmtree(TMP, ignore_errors=True)
finish()

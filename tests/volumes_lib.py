"""Shared by the tests that mount real volumes."""
import contextlib, os, random, shutil, subprocess, sys, time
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
    finally:
        sh("sync", "-f", m)
        for _ in range(20):
            # Something on the system may look at a fresh volume for a moment.
            if subprocess.run(["umount", m], capture_output=True).returncode == 0: break
            time.sleep(.5)
        else: sh("umount", m)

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

def crowd(m):
    """As many small live files as any volume in use has."""
    rnd = random.Random(3)
    for d in range(30):
        os.makedirs(f"{m}/album {d}")
        for i in range(60): corpus.png(f"{m}/album {d}/{i}.png", rnd.randrange(8, 120), rnd.randrange(8, 120), rnd)

def make(kind, img):
    """A volume of this kind in which every corpus file was deleted."""
    if kind == "ntfs":
        sh("mkntfs", "-F", "-Q", "-s", "512", "-p", "0", "-H", "255", "-S", "63", img); opt = ("-t", "ntfs-3g")
    elif kind == "fat32":  # not every kernel has vfat
        sh("mkfs.vfat", "-F", "32", "-s", "2", img); t = TMP + "/tree"; os.makedirs(t); crowd(t); fill(t)
        sh("mcopy", "-s", "-Q", "-i", img, *(f"{t}/{d}" for d in sorted(os.listdir(t))), "::/")
        for i, n in enumerate(sorted(H)):
            if not i % 2: sh("mdel", "-i", img, "::/Holiday Photos/" + n)
        sh("mdeltree", "-i", img, "::/gone"); shutil.rmtree(t); return
    else: sh(f"mkfs.{kind}", "-q", *(["-f"] if kind in ("xfs", "btrfs") else ["-F"]), img); opt = ()
    with mounted(img, *opt) as m: crowd(m); fill(m)
    with mounted(img, *opt) as m: drop(m)

def main(tests, file):
    """Run the sections named on the command line, or all in parallel, each in its own folder."""
    def one(f):
        d = os.path.join(TMP, f.__name__); os.makedirs(d, exist_ok=True)
        r = subprocess.run([sys.executable, file, f.__name__], env={**os.environ, "XDISK_TMP": d, "XDISK_CORPUS": src}, capture_output=True, text=True)
        shutil.rmtree(d, ignore_errors=True)
        return f.__name__, r
    if len(sys.argv) > 1:
        for f in tests:
            if f.__name__ in sys.argv[1:]: f()
        finish()
    with ThreadPoolExecutor(os.cpu_count()) as p:
        for n, r in p.map(one, tests):
            print(f"{n}\n{r.stdout}{r.stderr}", end="", flush=True)
            if r.returncode: fails.append(n)
    if not SHARED: shutil.rmtree(TMP, ignore_errors=True)
    finish()

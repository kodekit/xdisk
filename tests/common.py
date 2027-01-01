import csv, glob, hashlib, json, os, subprocess, sys, tempfile, shutil, unicodedata
ENGINE = os.environ.get("XDISK_ENGINE") or os.path.join(os.path.dirname(__file__), "../engine/target/release/xdisk-engine")
TMP = os.environ.get("XDISK_TMP") or tempfile.mkdtemp(prefix="xdisk-test-")

def md5(p): return hashlib.md5(open(p, "rb").read()).hexdigest()
def sh(*a, **k):
    r = subprocess.run(a, capture_output=True, text=True, **k)
    if r.returncode: print(" ".join(a), r.stdout, r.stderr, flush=True)
    r.check_returncode(); return r.stdout
def hashes(d):
    return {os.path.relpath(os.path.join(r, f), d): md5(os.path.join(r, f)) for r, _, fs in os.walk(d) for f in fs}

def engine(*a, ok=True):
    r = subprocess.run([ENGINE, *a], capture_output=True, text=True)
    ev = [json.loads(l) for l in r.stdout.splitlines()]
    if "panicked" in r.stderr: sys.exit("PANIC: " + r.stderr[:2000])
    if ok and r.returncode: sys.exit(f"engine failed: {ev[-1:]} {r.stderr}")
    return ev

def sources(img):
    return [x for p in ([img] if isinstance(img, str) else img) for x in ("--source", p)]

def scan(img, *a):
    s = os.path.join(TMP, "s.xdisk")
    ev = engine("scan", *sources(img), "--session", s, *a)
    files = {}
    for e in ev:
        if e["t"] == "files": files.update({f["id"]: f for f in e["items"]})
        if e["t"] == "drop": [files.pop(i, None) for i in e["ids"]]
    saved = [f for e in engine("list", "--session", s) if e["t"] == "files" for f in e["items"]]
    assert {f["id"] for f in saved} == set(files), "live events and saved session differ"
    return files, s, ev

def recover(img, s, ids=None):
    d = os.path.join(TMP, "out"); shutil.rmtree(d, ignore_errors=True)
    ev = engine("recover", "--session", s, *sources(img), "--dest", d, *(["--ids", ",".join(map(str, ids))] if ids else []))
    root = ev[-1]["folder"]
    return root, ev[-1], list(csv.DictReader(open(glob.glob(root + "/*.csv")[0])))

fails = []
def check(name, cond, info=""):
    print(("  ok   " if cond else "  FAIL ") + name, "" if cond else info, flush=True)
    if not cond: fails.append(name)

def named_as(want, rel):
    # FAT overwrites the first letter of a deleted name; without a long-name entry it is lost.
    # HFS+ stores decomposed Unicode.
    have, want = (unicodedata.normalize("NFC", x) for x in (os.path.basename(rel), want))
    return have == want or have == "_" + want[1:]

def still_on_disk(want, folder, img):
    """Files whose every 512-byte block still exists on the image. The rest were
    overwritten by the file system itself and nothing could bring them back."""
    blocks = set()
    with open(img, "rb") as f:
        while b := f.read(1 << 20): blocks.update(hash(b[i:i + 512]) for i in range(0, len(b), 512))
    def ok(n):
        b = open(os.path.join(folder, n), "rb").read()
        return all(hash(b[i:i + 512]) in blocks for i in range(0, len(b) - 511, 512))
    return {n: h for n, h in want.items() if ok(n)}

def compare(title, want, img, *args, states=("deleted", "lost"), named=True):
    """Scan, recover, and demand that every wanted file is back byte for byte."""
    files, s, ev = scan(img, *args)
    ids = [i for i, f in files.items() if f["state"] in states and f["chance"] != "none"]
    root, done, rep = recover(img, s, ids) if ids else ("", {}, [])
    got = {}
    for rel, h in (hashes(root) if root else {}).items(): got.setdefault(h, []).append(rel)
    ok = lambda n, h: h in got and (not named or any(named_as(n, g) for g in got[h]))
    miss = [n for n, h in want.items() if not ok(n, h)]
    if miss and os.environ.get("KEEP"):
        os.makedirs(os.environ["KEEP"], exist_ok=True); 
        for i, x in enumerate([img] if isinstance(img, str) else img):
            if os.path.isfile(x): shutil.copy(x, os.path.join(os.environ["KEEP"], f"{title.replace(' ', '-').replace('/', '-')}.{i}.img"))
    check(f"{title}: {len(want) - len(miss)}/{len(want)} recovered byte-exact", not miss, f"missing {miss}")
    return files, ev, rep

def finish():
    print("FAILED: " + ", ".join(fails) if fails else "ALL PASSED"); sys.exit(bool(fails))

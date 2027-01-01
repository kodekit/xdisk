"""Arrays without any metadata: geometry, order and a missing disk must be worked out
from the contents. Arrays are built here in Python, apart from the engine's own code."""
import random, sys, time
from volumes_lib import *
from stripes import stripe

def case(fskind, level, layout, chunk, n, seed, missing=0, table=False):
    title = f"{fskind} RAID{level} {layout} {chunk >> 10}K x{n}" + (f" without {missing} disk" if missing else "") + (" partitioned" if table else "")
    rnd = random.Random(seed); img = raw(TMP + "/v.img", 300)
    make(fskind, img); data = open(img, "rb").read(); os.remove(img)
    if table:
        mbr = bytearray(1 << 20); mbr[446 + 4] = 0x83; mbr[454:458] = (2048).to_bytes(4, "little"); mbr[458:462] = (len(data) // 512).to_bytes(4, "little"); mbr[510:512] = b"\x55\xaa"
        data = bytes(mbr) + data
    disks = stripe(data, level, layout, chunk, n); order = list(range(n)); rnd.shuffle(order)
    order = order[:n - missing]; paths = []; t = time.time()
    for i, d in enumerate(order):
        paths.append(f"{TMP}/d{i}.img"); open(paths[-1], "wb").write(disks[d])
    want = "/".join(str(order.index(d)) if d in order else "-" for d in range(n))
    if os.environ.get("KEEP"): shutil.copytree(TMP, os.environ["KEEP"], dirs_exist_ok=True)
    r = [e for e in engine("raid", *sources(paths)) if e["t"] == "raid"][0]
    spec = r["layouts"][0] if r["layouts"] else {}
    exp = f"raid{level},{layout},{chunk >> 10}K,{want}" if chunk < 1 << 20 else f"raid{level},{layout},{chunk >> 20}M,{want}"
    check(f"{title}: geometry", spec.get("spec") == exp and spec["sure"], (exp, r["layouts"][:3])); print(f"       {time.time() - t:.1f} s, {spec.get('agree')} of {spec.get('of')} agree, next {spec.get('next')}, {spec.get('files')} files open, {spec.get('bad')} bad")
    fs_, s, ev = scan(paths, "--quick")
    ids = [i for i, f in fs_.items() if f["state"] == "deleted" and f["chance"] != "none"]
    root, *_ = recover(paths, s, ids) if ids else ("",)
    got = set(hashes(root).values()) if root else set()
    check(f"{title}: {sum(h in got for h in H.values())}/{len(H)} files byte-exact", set(H.values()) <= got)

def t0(): case("ext4", 0, "-", 64 << 10, 3, 1)
def t1(): case("ext4", 5, "ls", 64 << 10, 4, 2, table=True)
def t2(): case("ext4", 5, "ls", 512 << 10, 4, 3, missing=1)
def t3(): case("ntfs", 5, "la", 64 << 10, 3, 4)
def t4(): case("ntfs", 0, "-", 128 << 10, 2, 5)
def t5(): case("ext4", 6, "ls", 64 << 10, 5, 6)
def t6(): case("ntfs", 5, "rs", 16 << 10, 5, 7, missing=1)
def t7(): case("fat32", 5, "ra", 32 << 10, 4, 8)
def t8(): case("ext3", 5, "ls", 64 << 10, 3, 9)
def handover():
    """The way the Mac app works: descriptors through a socket, and a saved scan whose
    disks come back in another order."""
    import socket
    img = raw(TMP + "/v.img", 200); make("ext4", img); parts = []
    for i, d in enumerate(stripe(open(img, "rb").read(), 5, "ls", 65536, 4)):
        if i != 2: parts.append(f"{TMP}/m{i}.img"); open(parts[-1], "wb").write(d)
    def run(order, *a):
        fds = [os.open(p, os.O_RDONLY) for p in order]; x, y = socket.socketpair(); socket.send_fds(x, [b"d"], fds); x.close()
        r = subprocess.run([ENGINE, *a, *(v for i in range(len(fds)) for v in ("--source", f"in:{i}"))], stdin=y, capture_output=True, text=True); y.close(); [os.close(f) for f in fds]
        return [json.loads(l) for l in r.stdout.splitlines()]
    s = TMP + "/h.x"; ev = run(parts, "scan", "--quick", "--session", s); check("scan through handed over descriptors", ev[-1]["t"] == "done", ev[-1])
    head = json.loads(open(s).readline()); check("the session remembers its disks", len(head["inputs"]) == 3 and head["inputs"][0][0].startswith("size:"), head)
    for order in (parts, parts[::-1], parts[1:] + parts[:1]):
        d = TMP + "/back"; shutil.rmtree(d, ignore_errors=True); ev = run(order, "recover", "--session", s, "--dest", d); got = set(hashes(d).values()); check("recovered with the disks in any order", not set(H.values()) - got, ev[-1])
def unrelated():
    a, b = TMP + "/a.img", TMP + "/b.img"
    for k, p in (("ext4", a), ("ntfs", b)): raw(p, 200); make(k, p)
    r = [e for e in engine("raid", "--source", a, "--source", b) if e["t"] == "raid"][0]
    check("unrelated disks are not taken for an array", not any(f["sure"] for f in r["layouts"]), r)
    fs_, *_ = compare("unrelated disks scanned side by side", H, [a, b], "--quick")
    s = TMP + "/n.x"; engine("scan", "--quick", "--source", a, "--source", b, "--raid", "none", "--session", s); e = engine("recover", "--session", s, "--source", b, "--source", a, "--dest", TMP + "/apart")[-1]; check("disks kept apart are recovered", e["failed"] == 0 and not set(H.values()) - set(hashes(TMP + "/apart").values()), e)
    check("both disks are listed", {f["fs"] for f in fs_.values()} == {"ext4", "NTFS"}, {f["fs"] for f in fs_.values()})
def chance():
    """Random arrays, some of them beyond rescue. Whatever is called sure has to give the
    original back byte for byte; judged by contents, as two layouts can be the same."""
    img = {}
    for k in ("ext4", "ntfs", "btrfs", "xfs", "fat32"):
        p = raw(f"{TMP}/{k}.img", 320 if k == "xfs" else 160); make(k, p); img[k] = open(p, "rb").read(); os.remove(p)
    seed = int(os.environ.get("SEED", time.time())); rnd = random.Random(seed); print("       seed", seed)
    t0 = time.time(); n = sure = able = 0
    while time.time() - t0 < 60:
        k = rnd.choice(list(img)); level = rnd.choice((0, 5, 5, 6)); disks = rnd.choice({0: (2, 3, 4), 5: (3, 4, 5), 6: (4, 5)}[level]); spare = {0: 0, 5: 1, 6: 2}[level]
        lay = rnd.choice(("ls", "la", "rs", "ra")) if level else "-"; kb = rnd.choice((4, 16, 64, 128, 512, 1024)); gone = min(rnd.choice((0, 1, spare, spare + 1)), disks - 2)
        order = rnd.sample(range(disks), disks - gone); parts = stripe(img[k], level, lay, kb << 10, disks); paths = []
        for i, d in enumerate(order): paths.append(f"{TMP}/c{i}"); open(paths[-1], "wb").write(parts[d])
        top = (engine("raid", *sources(paths))[-1]["layouts"] or [{"sure": False}])[0]; n += 1; able += gone <= spare; what = f"{k} RAID{level} {lay} {kb}K x{disks} {order}"
        if top["sure"]:
            x = TMP + "/whole"; engine("image", *sources(paths), "--raid", top["spec"], "--out", x); got = open(x, "rb").read(len(img[k])); os.remove(x); sure += 1
            if got != img[k]: check(f"{what} called sure: {top['spec']}", False, top)
        elif gone <= spare: print("       not sure:", what, top)
    check(f"{n} random arrays: {sure} solved of {able} that can be, none wrong", sure * 10 >= able * 9)
main([chance, handover, unrelated, t0, t1, t2, t3, t4, t5, t6, t7, t8], __file__)

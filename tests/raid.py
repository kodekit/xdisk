"""Arrays without any metadata: geometry, order and a missing disk must be worked out
from the contents. Arrays are built here in Python, apart from the engine's own code."""
import random, sys, time
from volumes_lib import *

def stripe(data, level, layout, chunk, n):
    """Split `data` over n disks the way Linux md does; level 5/6 layouts by name."""
    dp = {0: n, 5: n - 1, 6: n - 2}[level]; rows = (len(data) + dp * chunk - 1) // (dp * chunk)
    data = data.ljust(rows * dp * chunk, b"\0"); disks = [bytearray(rows * chunk) for _ in range(n)]
    for r in range(rows):
        c = [data[(r * dp + i) * chunk:(r * dp + i + 1) * chunk] for i in range(dp)]
        if level == 0: where = list(range(n))
        else:
            p = n - 1 - r % n if layout[0] == "l" else r % n
            if level == 5:
                where = [(p + 1 + i) % n for i in range(dp)] if layout[1] == "s" else [d for d in range(n) if d != p]
                q = None
            else:
                q = (p + 1) % n
                where = [(p + 2 + i) % n for i in range(dp)] if layout[1] == "s" else [d for d in range(n) if d not in (p, q)]
            if any(map(any, c)):
                x = 0
                for b in c: x ^= int.from_bytes(b, "little")
                disks[p][r * chunk:(r + 1) * chunk] = x.to_bytes(chunk, "little")
                if q is not None: disks[q][r * chunk:(r + 1) * chunk] = qsum(c, chunk)
        for i, d in enumerate(where): disks[d][r * chunk:(r + 1) * chunk] = c[i]
    return disks

M7 = M8 = None
def qsum(c, chunk):
    """Q = sum of g^i * D_i, by Horner's rule on big integers, eight bits per lane."""
    global M7, M8
    ones = int.from_bytes(b"\x01" * chunk, "little"); q = 0
    for b in reversed(c):
        hi = q >> 7 & ones
        q = ((q & ones * 0x7f) << 1) ^ hi * 0x1d ^ int.from_bytes(b, "little")
    return q.to_bytes(chunk, "little")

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
    spec = r["found"][0] if r["found"] else {}
    exp = f"raid{level},{layout},{chunk >> 10}K,{want}" if chunk < 1 << 20 else f"raid{level},{layout},{chunk >> 20}M,{want}"
    check(f"{title}: geometry", spec.get("spec") == exp and spec["sure"], (exp, r["found"][:3])); print(f"       {time.time() - t:.1f} s, {spec.get('agree')} of {spec.get('of')} agree, next {spec.get('next')}, {spec.get('files')} files open, {spec.get('bad')} bad")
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
def unrelated():
    a, b = TMP + "/a.img", TMP + "/b.img"
    for k, p in (("ext4", a), ("ntfs", b)): raw(p, 200); make(k, p)
    r = [e for e in engine("raid", "--source", a, "--source", b) if e["t"] == "raid"][0]
    check("unrelated disks are not taken for an array", not any(f["sure"] for f in r["found"]), r)
    fs_, *_ = compare("unrelated disks scanned side by side", H, [a, b], "--quick")
    check("both disks are listed", {f["fs"] for f in fs_.values()} == {"ext4", "NTFS"}, {f["fs"] for f in fs_.values()})
main([unrelated, t0, t1, t2, t3, t4, t5, t6, t7, t8], __file__)

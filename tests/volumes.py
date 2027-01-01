"""Recovery tests on real Linux volumes (needs root and the kernel's own file systems).
Sections run in parallel. `volumes.py NAME` runs one."""
from volumes_lib import *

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

def ntfs_compressed():
    img = raw(TMP + "/v.img", 200); sh("mkntfs", "-F", "-Q", "-c", "4096", img); o = ("-t", "ntfs-3g", "-o", "compression")
    rnd = random.Random(4); want = {}
    os.makedirs(TMP + "/t")
    for n, b in (("words.txt", b" ".join(rnd.choice((b"alpha", b"beta", b"gamma", b"delta")) for _ in range(90_000))), ("mixed.bin", b"".join(rnd.randbytes(40_000) + b"ab" * 30_000 + bytes(150_000) for _ in range(6))), ("short.txt", b"word " * 2000)):
        open(f"{TMP}/t/{n}", "wb").write(b); want[n] = md5(f"{TMP}/t/{n}")
    with mounted(img, *o) as m:
        os.makedirs(m + "/packed"); os.setxattr(m + "/packed", "system.ntfs_attrib_be", (0x810).to_bytes(4, "big"))
        for n in want: shutil.copy(f"{TMP}/t/{n}", m + "/packed/" + n)
    with mounted(img, *o) as m:
        check("files really are compressed", os.stat(m + "/packed/words.txt").st_blocks * 512 < os.stat(m + "/packed/words.txt").st_size)
        for n in want: os.remove(m + "/packed/" + n)
    compare("NTFS compressed files", want, img, "--quick")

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

main([ntfs_compressed, damaged, ext_fuzz0, ext_fuzz1, ext4, ext4_1k, ext4_old, ext4_inline, ext3, ext2], __file__)

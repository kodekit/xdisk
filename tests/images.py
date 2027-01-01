"""Disk images in other programs' formats, made by qemu-img and ewfacquire."""
from volumes_lib import *

def build():
    img = raw(TMP + "/v.img", 200); make("ext4", img)
    data = open(img, "rb").read(); good = md5(img)
    return img, good

def same(title, f, good, mb=200):
    out = TMP + "/back.img"
    if os.path.exists(out): os.remove(out)
    ev = engine("image", "--source", f, "--out", out, ok=False)
    check(f"{title}: reads back identical", ev[-1]["t"] == "done" and md5(out) == good, ev[-1])

def qemu():
    img, good = build()
    for title, fmt, *opt in (("VMDK", "vmdk"), ("VMDK stream", "vmdk", "subformat=streamOptimized"), ("VMDK split", "vmdk", "subformat=twoGbMaxExtentSparse"),
                             ("VMDK flat", "vmdk", "subformat=monolithicFlat"), ("VDI", "vdi"), ("VDI fixed", "vdi", "static=on"), ("VHD", "vpc", "force_size=on"), ("VHD fixed", "vpc", "subformat=fixed,force_size=on"),
                             ("VHDX", "vhdx"), ("VHDX 1M", "vhdx", "block_size=1M"), ("QCOW2", "qcow2"), ("QCOW2 v2 4K", "qcow2", "compat=0.10,cluster_size=4096")):
        f = f"{TMP}/x.{fmt}"; sh("qemu-img", "convert", "-O", fmt, *(["-o", opt[0]] if opt else []), img, f); same(title, f, good)
    for title, *o in (("QCOW2 compressed", "-c"), ("QCOW2 zstd", "-c", "-o", "compression_type=zstd")):
        f = TMP + "/c.qcow2"; sh("qemu-img", "convert", "-O", "qcow2", *o, img, f); same(title, f, good)
    compare("deleted files inside a compressed image", H, f, "--quick")
    sh("qemu-img", "create", "-q", "-f", "qcow2", "-b", f, "-F", "qcow2", TMP + "/d.qcow2")
    ev = engine("scan", "--source", TMP + "/d.qcow2", "--session", TMP + "/n", ok=False); check("a snapshot file is refused with a reason", "changes to another" in ev[-1].get("text", ""), ev)

def ewf():
    img, good = build()
    for title, *o in (("E01", "-c", "deflate:fast"), ("E01 uncompressed, several parts", "-c", "deflate:none", "-S", "30M")):
        for f in glob.glob(TMP + "/e.E*"): os.remove(f)
        sh("ewfacquire", "-u", "-q", "-t", TMP + "/e", "-f", "encase6", *o, img); print("      ", len(glob.glob(TMP + "/e.E*")), "file(s)"); same(title, TMP + "/e.E01", good)
    os.remove(TMP + "/e.E03"); ev = engine("scan", "--source", TMP + "/e.E01", "--session", TMP + "/n", ok=False); check("a missing part is named", "e.E03" in ev[-1].get("text", ""), ev)

def bundle():
    img, good = build(); d = TMP + "/Mac.sparsebundle"; os.makedirs(d + "/bands"); b = open(img, "rb").read(); n = 8 << 20
    open(d + "/Info.plist", "w").write(f"<plist><dict><key>band-size</key><integer>{n}</integer><key>size</key><integer>{len(b)}</integer></dict></plist>")
    for i in range(0, len(b), n):
        c = b[i:i + n].rstrip(b"\0")
        if c: open(f"{d}/bands/{i // n:x}", "wb").write(c)
    same("sparse bundle", d, good)

def fuzz():
    """Damaged headers must give an error or a disk, never a crash or a hang."""
    img = raw(TMP + "/v.img", 20); sh("mkfs.ext4", "-q", "-F", img); rnd = random.Random(8); n = 0
    for fmt in ("vmdk", "vdi", "vpc", "vhdx", "qcow2", "e"):
        f = f"{TMP}/x.{fmt}"
        if fmt == "e": sh("ewfacquire", "-u", "-q", "-t", TMP + "/x", img); f = TMP + "/x.E01"
        else: sh("qemu-img", "convert", "-O", fmt, img, f)
        good = open(f, "rb").read()
        for i in range(40):
            b = bytearray(good)
            for _ in range(rnd.choice((1, 4, 30))):
                p = rnd.choice((rnd.randrange(512), rnd.randrange(min(len(b), 1 << 20)), len(b) - 1 - rnd.randrange(512))); b[p] = rnd.choice((0, 255, rnd.randrange(256)))
            open(f, "wb").write(b); r = subprocess.run([ENGINE, "scan", "--quick", "--source", f, "--session", TMP + "/n"], capture_output=True, text=True, timeout=60)
            if r.returncode not in (0, 1) or "panicked" in r.stderr: n += 1; print(fmt, r.returncode, r.stderr[:300])
    check("damaged images: no crash", n == 0)

main([qemu, ewf, bundle, fuzz], __file__)

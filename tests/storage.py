"""Arrays and volume groups made by the real tools: mdadm and LVM on loop devices.
Needs root and the md and dm kernel modules (the CI runner has them)."""
import glob, time
from volumes_lib import *

def loops(n, mb, sizes=None):
    imgs = [raw(f"{TMP}/disk{i}.img", (sizes or [mb] * n)[i]) for i in range(n)]
    return imgs, [sh("losetup", "-f", "--show", i).strip() for i in imgs]

def done(imgs, devs):
    sh("sync"); [sh("losetup", "-d", d) for d in devs]

def use(dev, kind="ext4"):
    sh(f"mkfs.{kind}", "-q", "-F" if kind == "ext4" else "-f", dev)
    with mounted(dev) as m: crowd(m); fill(m)
    with mounted(dev) as m: drop(m)

def create(dev, *opt, input="y\n"):
    for i in range(4):
        r = subprocess.run(["mdadm", "--create", dev, *opt], input=input, capture_output=True, text=True)
        if r.returncode == 0: return
        # Now and then the kernel is not ready for the next device yet.
        print("  mdadm:", r.stderr.strip()); subprocess.run(["mdadm", "--stop", dev], capture_output=True); subprocess.run(["udevadm", "settle"]); time.sleep(2)
    r.check_returncode()

def md(title, level, n, *opt, lose=(), mb=120, sizes=None, wipe=False, expect=None):
    imgs, devs = loops(n, mb, sizes); dev = f"/dev/md/x{os.getpid()}"
    try:
        create(dev, "--run", "--assume-clean" if level not in ("linear", "0") else "--force", f"--level={level}", f"--raid-devices={n}", *opt, *devs, input="y\n")
        use(dev); sh("mdadm", "--stop", dev)
    finally:
        subprocess.run(["mdadm", "--stop", dev], capture_output=True); time.sleep(.5)
        if wipe: [subprocess.run(["mdadm", "--zero-superblock", d], check=True) for d in devs]
        done(imgs, devs)
    left = [p for i, p in enumerate(imgs) if i not in lose]; random.Random(n).shuffle(left)
    fs_, ev, _ = compare(title, H, left, "--quick")
    if os.environ.get("SHOW"): print([e["text"] for e in ev if e["t"] == "note"])
    bad = [f["name"] for f in fs_.values() if f["state"] == "existing" and f["chance"] != "high"]
    check(f"{title}: one volume, live files intact", not bad and len({f["fs"] for f in fs_.values()}) == 1, bad[:5])
    for p in imgs: os.remove(p)

def raid0(): md("RAID 0", "0", 3); md("RAID 0, unequal disks", "0", 3, sizes=[60, 120, 200])
def raid1(): md("RAID 1 (1.0)", "1", 2, "--metadata=1.0", lose=(0,)); md("RAID 1 (0.90)", "1", 2, "--metadata=0.90")
def raid4(): md("RAID 4", "4", 3, lose=(0,))
def raid5():
    for l in ("left-symmetric", "right-asymmetric", "parity-first"): md(f"RAID 5 {l} degraded", "5", 4, f"--layout={l}", lose=(1,))
    md("RAID 5 (0.90) 64K", "5", 3, "--metadata=0.90", "--chunk=64", lose=(2,))
def raid6():
    for l in ("left-symmetric", "right-symmetric", "left-asymmetric", "parity-last"): md(f"RAID 6 {l} without two", "6", 5, f"--layout={l}", "--chunk=64", lose=(1, 3))
def raid6ddf():
    for l in ("ddf-zero-restart", "ddf-N-restart", "ddf-N-continue", "left-symmetric-6"): md(f"RAID 6 {l} without two", "6", 5, f"--layout={l}", "--chunk=64", lose=(0, 2))
def raid10():
    for l, n, lose in (("n2", 4, (1, 2)), ("n2", 3, (0,)), ("f2", 4, (2,)), ("o2", 3, (1,)), ("n3", 4, (0, 1))): md(f"RAID 10 {l} x{n}", "10", n, f"--layout={l}", lose=lose)
def wiped():
    md("RAID 5, array information erased", "5", 4, "--chunk=64", wipe=True)
    md("RAID 5, array information erased, disk missing", "5", 4, "--chunk=64", wipe=True, lose=(2,))

def stale():
    """One disk drops out, the array goes on, then another dies."""
    imgs, devs = loops(4, 120); dev = f"/dev/md/x{os.getpid()}"
    create(dev, "--run", "--assume-clean", "--level=5", "--raid-devices=4", *devs)
    sh("mkfs.ext4", "-q", dev); sh("mdadm", dev, "--fail", devs[1], "--remove", devs[1])
    use(dev); sh("mdadm", "--stop", dev); done(imgs, devs)
    compare("RAID 5 with an out-of-date disk present", H, imgs, "--quick")

count = 0
def vg(n, mb):
    imgs, devs = loops(n, mb); global count; count += 1; name = f"xd{os.getpid()}x{count}"
    sh("vgcreate", name, *devs); return imgs, devs, name
def lv(title, *create, n=2, mb=250, lose=(), before=None, after=None, lvname="data", **k):
    imgs, devs, name = vg(n, mb); dev = f"/dev/{name}/{lvname}"
    for c in (create if isinstance(create[0], tuple) else (create,)): sh("lvcreate", "-y", *(x.replace("VG", name) for x in c))
    use(dev); sh("sync")
    if after: sh(*(x.replace("VG", name) for x in after))
    sh("vgchange", "-an", name); done(imgs, devs)
    left = [p for i, p in enumerate(imgs) if i not in lose]
    _, ev, _ = compare(title, H, left, *k.get("args", ("--quick",)))
    if os.environ.get("SHOW"): print([e["text"] for e in ev if e["t"] == "note"])
    for p in imgs: os.remove(p)

def linear(): lv("LVM linear across two disks", "-L", "400M", "-n", "data", "VG")
def striped(): lv("LVM striped", "-L", "400M", "-i", "2", "-I", "64k", "-n", "data", "VG")
def lvraid():
    lv("LVM RAID 1 without one", "-L", "200M", "--type", "raid1", "-n", "data", "VG", lose=(0,))
    lv("LVM RAID 5 without one", "-L", "300M", "--type", "raid5", "-i", "2", "-n", "data", "VG", n=3, lose=(1,))
    lv("LVM RAID 6", "-L", "300M", "--type", "raid6", "-i", "3", "-n", "data", "VG", n=5, lose=(1, 2))
    lv("LVM RAID 10", "-L", "300M", "--type", "raid10", "-i", "2", "-n", "data", "VG", n=4, lose=(3,))
def thin(): lv("LVM thin volume", ("-L", "400M", "-T", "VG/pool"), ("-V", "300M", "-T", "VG/pool", "-n", "data"))
def removed(): lv("LVM volume removed", "-L", "300M", "-n", "data", "VG", after=("lvremove", "-y", "--config", "devices{issue_discards=0}", "VG/data"))

def guard():
    """Recovered files must not land on the disks they come from, however these are stacked."""
    imgs, devs = loops(2, 200); dev = f"/dev/md/x{os.getpid()}"; s = TMP + "/g.x"; m = TMP + "/mnt"; os.makedirs(m, exist_ok=True)
    create(dev, "--run", "--assume-clean", "--level=1", "--raid-devices=2", *devs, input="y\n")
    try:
        use(dev); engine("scan", "--quick", "--source", devs[0], "--session", s); sh("mount", dev, m)
        for to in (m, m + "/new folder/deeper"):
            e = engine("recover", "--session", s, "--source", devs[0], "--dest", to, ok=False)[-1]; check("refuses the array built on the disk", "on the disk you are recovering" in e.get("text", ""), e)
        sh("umount", m); e = engine("recover", "--session", s, "--source", devs[0], "--dest", TMP + "/else", ok=False)[-1]; check("accepts another disk", e["t"] == "done", e)
    finally: subprocess.run(["umount", m], capture_output=True); sh("mdadm", "--stop", dev); done(imgs, devs)

def metadata():
    """Damaged array and volume group records: an answer or an error, never a crash."""
    imgs, devs = loops(3, 60); dev, name = f"/dev/md/x{os.getpid()}", f"fz{os.getpid()}"
    create(dev, "--run", "--assume-clean", "--level=5", "--raid-devices=3", *devs, input="y\n"); sh("vgcreate", name, dev); sh("lvcreate", "-y", "-l", "50%FREE", "-n", "a", name); sh("lvcreate", "-y", "-L", "20M", "-T", f"{name}/pool")
    sh("vgchange", "-an", name); sh("mdadm", "--stop", dev); done(imgs, devs); good = [open(i, "rb").read() for i in imgs]
    hot = [p for p in range(0, len(good[0]), 512) if any(good[0][p:p + 512])]; rnd = random.Random(5); n = 0
    for k in range(60):
        for g, i in zip(good, imgs):
            b = bytearray(g)
            for _ in range(rnd.choice((1, 5, 60))): b[rnd.choice(hot) + rnd.randrange(512)] = rnd.choice((0, 255, 57, rnd.randrange(256)))
            open(i, "wb").write(b)
        r = subprocess.run([ENGINE, "scan", "--quick", *sources(imgs), "--session", TMP + "/n"], capture_output=True, text=True, timeout=60)
        if r.returncode not in (0, 1) or "panicked" in r.stderr: n += 1; print(r.returncode, r.stderr[:300])
    check("damaged array records: no crash", n == 0)

def shr():
    """The way Synology stacks it: partitions, RAID 5 on them, LVM on top, Btrfs or ext4."""
    for kind in ("ext4", "btrfs"):
        imgs = [raw(f"{TMP}/disk{i}.img", 220) for i in range(3)]
        for i in imgs: sh("sfdisk", "-q", i, input="label: gpt\n,8M\n,8M\n,\n")
        devs = [sh("losetup", "-P", "-f", "--show", i).strip() for i in imgs]; time.sleep(1)
        dev, name = f"/dev/md/x{os.getpid()}", f"shr{os.getpid()}"
        create(dev, "--run", "--assume-clean", "--level=5", "--raid-devices=3", "--chunk=64", *(d + "p3" for d in devs))
        sh("vgcreate", name, dev); sh("lvcreate", "-y", "-l", "100%FREE", "-n", "volume_1", name)
        use(f"/dev/{name}/volume_1", kind); want = still_on_disk(H, src, f"/dev/{name}/volume_1"); sh("vgchange", "-an", name); sh("mdadm", "--stop", dev); done(imgs, devs)
        check(f"{kind} test is meaningful", len(want) >= 25, set(H) - set(want)); compare(f"NAS stack (RAID 5, LVM, {kind}) without a disk", want, [imgs[2], imgs[0]], "--quick")

main([guard, metadata, raid0, raid1, raid4, raid5, raid6, raid6ddf, raid10, wiped, stale, linear, striped, lvraid, thin, removed, shr], __file__)

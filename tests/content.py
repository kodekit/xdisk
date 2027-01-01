"""Files found by content alone: one of every type on an unformatted disk, no names."""
import bz2, gzip, io, lzma, struct, tarfile
from common import *
import corpus, random
src = TMP + "/corpus"; corpus.build(src); rnd = random.Random(12); q = ("ffmpeg", "-y", "-loglevel", "quiet")
p = lambda n: f"{src}/{n}"
def put(n, b): open(p(n), "wb").write(b)
body = open(p("letter.docx"), "rb").read() * 3; words = lambda n: " ".join(rnd.choice("lorem ipsum dolor sit amet, größe élan data value 42".split()) for _ in range(n))
put("a.gz", gzip.compress(body)); put("two.gz", gzip.compress(body[:5000]) + gzip.compress(body[5000:])); put("b.bz2", bz2.compress(body)); put("c.xz", lzma.compress(body))
with tarfile.open(p("d.tar"), "w") as t: [t.add(p(n), n) for n in ("report.pdf", "tiny note.txt", "sound.wav")]
with tarfile.open(p("e.tgz"), "w:gz") as t: t.add(p("report.pdf"), "r.pdf")
# `find` and not a recursive glob, which follows links and may never end.
for at, pat, n in (("/usr/share/fonts", "DejaVuSans.ttf", "f.ttf"), ("/usr/share/fonts", "*.otf", "g.otf"), ("/System/Library/Fonts", "*.ttc", "g.ttc"), ("/System/Library/Fonts/Supplemental", "Arial.ttf", "h.ttf"),
                   ("/root/.local", "w64.exe", "i.exe"), ("/usr/lib/python3", "w64.exe", "i.exe"), ("/usr/lib/x86_64-linux-gnu", "libz.so.1", "k.so"), ("/var/cache/apt/archives", "*.deb", "l.deb")):
    if not os.path.exists(p(n)):
        for f in subprocess.run(["find", at, "-name", pat], capture_output=True, text=True).stdout.splitlines()[:1]: shutil.copy(f, p(n))
shutil.copy("/bin/ls", p("j.elf"))
if shutil.which("ffmpeg"):
    v = ("-f", "lavfi", "-i", "testsrc2=d=3:s=320x240", "-f", "lavfi", "-i", "anoisesrc=d=3")
    for n in ("m.wmv", "n.flv", "o.ts"): corpus.tool(*q, *v, p(n))
    for n in ("p.wma", "q.caf"): corpus.tool(*q, "-f", "lavfi", "-i", "anoisesrc=d=3", p(n))
    corpus.tool(*q, "-i", p("picture 1.png"), p("r.jp2"))
# Made by hand from the published layouts.
trk = rnd.randbytes(3000); put("s.mid", b"MThd" + struct.pack(">IHHH", 6, 1, 2, 96) + (b"MTrk" + struct.pack(">I", len(trk)) + trk) * 2)
put("t.glb", b"glTF" + struct.pack("<III", 2, 12 + 8 + 4096, 4096) + b"JSON" + b" " * 4096); ev = bytearray(4096); ev[:8] = b"ElfFile\0"; ev[42:44] = b"\3\0"; put("u.evtx", bytes(ev) + b"".join(b"ElfChnk\0" + rnd.randbytes(65528) for _ in range(3)))
pst = bytearray(rnd.randbytes(300_000)); pst[:12] = b"!BDN" + bytes(4) + b"SM" + struct.pack("<H", 23); pst[184:192] = struct.pack("<Q", len(pst)); put("v.pst", bytes(pst))
reg = bytearray(4096); reg[:4] = b"regf"; reg[40:44] = struct.pack("<I", 8192); x = 0
for i in range(127): x ^= struct.unpack_from("<I", reg, i * 4)[0]
reg[508:512] = struct.pack("<I", x); hb = bytearray(rnd.randbytes(8192)); hb[:12] = b"hbin" + struct.pack("<II", 0, 8192); put("w.hiv", bytes(reg + hb))
# Plain text in its many forms.
put("novel.txt", "\n".join(words(12) for _ in range(3000)).encode()); put("utf16.txt", b"\xff\xfe" + "\r\n".join(words(9) for _ in range(300)).encode("utf-16le")); put("page.html", ("<!DOCTYPE html><html><body>" + words(900) + "</body></html>").encode())
put("table.csv", "\n".join(f"{i},name {i},{i * 7},x" for i in range(900)).encode()); put("conf.json", json.dumps({"k": [words(5) for _ in range(99)]}).encode()); put("mail.eml", ("Received: from a\r\nSubject: b\r\n\r\n" + words(400)).encode()); put("card.vcf", ("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A B\r\nNOTE:" + words(40) + "\r\nEND:VCARD\r\n").encode())
put("cyrillic.txt", ("Привет, это обычный текст без подписи. " * 200).encode())
for n in ("big.bin", "tiny note.txt"): os.remove(p(n))
H = hashes(src); out = bytearray(rnd.randbytes(1 << 20))
for n in sorted(H):
    b = open(p(n), "rb").read(); out += b + bytes(-len(b) % 4096) + rnd.randbytes(4096 * rnd.randrange(1, 9))
img = TMP + "/v.img"; open(img, "wb").write(out)
files, *_ = compare(f"{len(H)} files of every type, by content alone", H, img, states=("carved",), named=False)
odd = {f["name"]: f["size"] for f in files.values() if f["size"] not in {os.path.getsize(p(n)) for n in H}}; check("nothing invented", not odd, odd)
ext = {os.path.getsize(p(n)): n.rsplit(".")[-1] for n in H}; bad = {(ext[f["size"]], f["ext"]) for f in files.values() if f["size"] in ext and ext[f["size"]] != f["ext"]}; print("  named differently:", sorted(bad))
for at, magic, word in ((3, b"ReFS\0\0\0\0", "ReFS"), (0, b"LUKS\xba\xbe", "LUKS"), (4096, b"SPACEDB ", "Storage Space"), (128 << 10, struct.pack("<Q", 0xbab10c), "ZFS")):
    b = bytearray(1 << 20); b[at:at + len(magic)] = magic; open(img, "wb").write(b); check(f"{word} is named as the reason", any(word in e.get("text", "") for e in scan(img, "--quick")[2]))
def fuzz(k):
    r = random.Random(k); b = bytearray(out)
    for _ in range(4000): b[r.randrange(len(b))] = r.choice((0, 255, r.randrange(256)))
    i = f"{TMP}/f{k}.img"; open(i, "wb").write(b); x = subprocess.run([ENGINE, "scan", "--source", i, "--session", i + ".s"], capture_output=True, text=True, timeout=100); return x.returncode or "panicked" in x.stderr and x.stderr[:400]
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(os.cpu_count()) as e: r = [x for x in e.map(fuzz, range(6)) if x]
check("damaged files: no crash", not r, r); shutil.rmtree(TMP, ignore_errors=True); finish()

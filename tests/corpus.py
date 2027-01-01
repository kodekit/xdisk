"""Build a folder of real, varied files using only the standard library plus
ffmpeg/sips/textutil when present. Usage: corpus.py DIR"""
import os, random, shutil, sqlite3, struct, subprocess, sys, wave, zipfile, zlib, binascii

def png(path, w, h, rnd):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", binascii.crc32(t + d))
    raw = b"".join(b"\0" + rnd.randbytes(w * 3) for _ in range(h))
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)))
        z = zlib.compress(raw, 1)
        for i in range(0, len(z), 65536):
            f.write(chunk(b"IDAT", z[i:i + 65536]))
        f.write(chunk(b"IEND", b""))

def pdf(path, rnd, n):
    out, offs = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
    objs = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
            b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 300]/Contents 4 0 R>>"]
    data = zlib.compress(rnd.randbytes(n))
    objs.append(b"<</Length %d/Filter/FlateDecode>>stream\n" % len(data) + data + b"\nendstream")
    for i, o in enumerate(objs, 1):
        offs.append(len(out)); out += b"%d 0 obj" % i + o + b"endobj\n"
    x = len(out)
    out += b"xref\n0 5\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer<</Size 5/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n" % x
    open(path, "wb").write(out)

def tool(*a):
    return shutil.which(a[0]) and subprocess.run(a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

def build(d, seed=1):
    rnd = random.Random(seed)
    os.makedirs(d, exist_ok=True)
    p = lambda n: os.path.join(d, n)
    for i, (w, h) in enumerate([(40, 30), (300, 200), (900, 700)]):
        png(p(f"picture {i}.png"), w, h, rnd)
    pdf(p("report.pdf"), rnd, 300_000)
    with wave.open(p("sound.wav"), "wb") as w:
        w.setparams((2, 2, 44100, 0, "NONE", "")); w.writeframes(rnd.randbytes(400_000))
    with zipfile.ZipFile(p("letter.docx"), "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "<Types/>"); z.writestr("word/document.xml", rnd.randbytes(90_000).hex())
    with zipfile.ZipFile(p("archive.zip"), "w") as z:
        for i in range(3): z.writestr(f"f{i}.bin", rnd.randbytes(50_000))
    db = sqlite3.connect(p("data.sqlite")); db.execute("create table t(a,b)")
    db.executemany("insert into t values(?,?)", [(i, rnd.randbytes(200)) for i in range(2000)]); db.commit(); db.close()
    open(p("tiny note.txt"), "w").write("small resident file\n")
    open(p("Ünïcode – naïve файл 文件.txt"), "w").write("unicode name\n" * 900)
    open(p("letter.rtf"), "w").write("{\\rtf1\\ansi " + "Some text \\{x\\} {\\b bold} " * 800 + "}")
    open(p("big.bin"), "wb").write(rnd.randbytes(6_000_000))
    a = p("picture 2.png")
    if tool("ffmpeg", "-version"):
        q = ("ffmpeg", "-y", "-loglevel", "quiet")
        tool(*q, "-i", a, p("photo.jpg")); tool(*q, "-i", a, p("image.gif")); tool(*q, "-i", a, p("image.bmp")); tool(*q, "-i", a, p("image.tiff"))
        v = ("-f", "lavfi", "-i", "testsrc2=d=4:s=640x360", "-f", "lavfi", "-i", "anoisesrc=d=4")
        for n in ("clip.mp4", "clip.mov", "clip.mkv", "clip.avi", "clip.mpg", "clip.webm"):
            tool(*q, *v, *(("-c:v", "libvpx", "-b:v", "2M") if n.endswith("webm") else ()), p(n))
        for n in ("song.mp3", "song.flac", "song.ogg", "song.m4a", "song.aiff"):
            tool(*q, "-f", "lavfi", "-i", "anoisesrc=d=4", p(n))
        tool(*q, *v, "-f", "mpegts", "-mpegts_m2ts_mode", "1", p("camera.mts"))
    elif tool("sips", "--help"):
        for f, n in (("jpeg", "photo.jpg"), ("gif", "image.gif"), ("bmp", "image.bmp"), ("tiff", "image.tiff"), ("heic", "photo.heic")):
            tool("sips", "-s", "format", f, a, "--out", p(n))
        tool("afconvert", "-f", "m4af", "-d", "aac", p("sound.wav"), p("song.m4a")); tool("afconvert", "-f", "AIFF", "-d", "BEI16", p("sound.wav"), p("song.aiff"))
        tool("textutil", "-convert", "doc", p("letter.rtf"), "-output", p("old.doc"))
    if shutil.which("7z"):
        tool("7z", "a", p("pack.7z"), p("report.pdf"))
    for n in os.listdir(d):
        if os.path.getsize(p(n)) == 0: os.remove(p(n))

if __name__ == "__main__":
    build(sys.argv[1])

#!/bin/bash
# Launches the built app on a prepared disk image and captures it: gui.sh OUTDIR
set -uo pipefail
cd "$(dirname "$0")/.."; OUT=${1:-shots}; mkdir -p "$OUT"; T=$(mktemp -d)
python3 tests/corpus.py "$T/corpus"
hdiutil create -quiet -size 200m -fs APFS -volname "Camera Card" -layout GPTSPUD "$T/card.dmg"
M=$(hdiutil attach -nobrowse "$T/card.dmg" | grep -o '/Volumes/.*'); mkdir -p "$M/Trip"; cp -R "$T/corpus/" "$M/Trip/"; cp "$T/corpus/photo.jpg" "$M/kept.jpg"; sync
hdiutil detach -quiet "$M"; M=$(hdiutil attach -nobrowse "$T/card.dmg" | grep -o '/Volumes/.*'); rm -rf "$M/Trip"; sync; hdiutil detach -quiet "$M"
hdiutil convert -quiet "$T/card.dmg" -format UDTO -o "$T/card"; mv "$T/card.cdr" "$T/card.raw"
shot() { screencapture -x "$OUT/$1.png"; }
ui() { osascript -e "tell application \"System Events\" to tell process \"xdisk\"" -e "$1" -e "end tell"; }
# Real mouse click at an offset from the window's top left; negative values count from the bottom right.
click() { osascript -l JavaScript - "$1" "$2" <<'JS'
ObjC.import('CoreGraphics');
function run(a) {
  const w = Application('System Events').processes.byName('xdisk').windows[0], p = w.position(), s = w.size();
  const at = (v, i) => p[i] + (v < 0 ? s[i] + v : v), pt = $.CGPointMake(at(+a[0], 0), at(+a[1], 1));
  for (const t of [5, 1, 2]) { $.CGEventPost(0, $.CGEventCreateMouseEvent($(), t, pt, 0)); delay(0.15); }
}
JS
}
# Clicks a control by its title, wherever it is.
press() { osascript -l JavaScript - "$1" <<'JS'
ObjC.import('CoreGraphics');
function run(a) {
  const w = Application('System Events').processes.byName('xdisk').windows[0];
  for (let t = 0; t < 10; t++) {
    for (const e of w.entireContents()) try {
      if (!['AXButton', 'AXCheckBox', 'AXTextField'].includes(e.role()) || ![e.title(), e.description()].includes(a[0])) continue;
      const p = e.position(), s = e.size(), pt = $.CGPointMake(p[0] + s[0] / 2, p[1] + s[1] / 2);
      for (const k of [5, 1, 2]) { $.CGEventPost(0, $.CGEventCreateMouseEvent($(), k, pt, 0)); delay(0.15); }
      return 'pressed ' + a[0];
    } catch (x) {}
    delay(1);
  }
  return 'NOT FOUND: ' + a[0];
}
JS
}
# The ARM runner has a 1024-point screen, like a 13-inch MacBook set to larger text.
SW=$(osascript -l JavaScript -e 'ObjC.import("AppKit"); $.NSScreen.mainScreen.frame.size.width'); W=$((${SW%.*} < 1220 ? 984 : 1180)); echo "screen $SW, window $W"
APP=dist/xdisk.app/Contents/MacOS/xdisk
"$APP" & P=$!; sleep 6; ui 'set position of window 1 to {20, 40}'; ui "set size of window 1 to {$W, 640}"; shot 1-welcome
ui 'set frontmost to true'
click 80 85; sleep 2; shot 2-disk; click 80 158; sleep 2; shot 2b-sidebar
kill $P; sleep 1
# On the Intel runner image Apple's file panel service does not answer, for any program, so the folder is given up front.
mkdir "$T/back"; ARM=0; TO=(-RecoverTo "$T/back"); [ "$(uname -m)" = arm64 ] && { ARM=1; TO=(); }
"$APP" --scan "$T/card.dmg" ${TO[@]+"${TO[@]}"} & P=$!; for i in $(seq 30); do sleep 1; ui 'get position of window 1' >/dev/null 2>&1 && break; done; sleep 8
ui 'set frontmost to true'; ui 'set position of window 1 to {20, 40}'; ui "set size of window 1 to {$W, 640}"; sleep 1
click 370 411; sleep 4; shot 3-results
# Recover everything through the real dialogs, then compare with the originals.
click 326 -22; sleep 1; click -58 -22
if [ $ARM = 1 ]; then
  for i in $(seq 30); do [ "$(ui 'count of sheets of window 1' 2>/dev/null)" = 1 ] && break; sleep 1; done; sleep 2; shot 4a-panel
  ui 'keystroke "g" using {command down, shift down}'; sleep 2; ui "keystroke \"$T/back\""; sleep 2; shot 4b-path; ui 'key code 36'; sleep 2; shot 4c-chosen; ui 'key code 36'
fi
sleep 6; shot 5-recovered
kill -0 $P && echo "app alive" || { echo "APP CRASHED"; exit 1; }
osascript -e 'tell application "System Events" to tell appearance preferences to set dark mode to true'; sleep 2; shot 6-dark
kill $P; sleep 1
# An array of four disks without one: worked out from the contents, scanned and recovered.
osascript -e 'tell application "System Events" to tell appearance preferences to set dark mode to false'
python3 - "$T" <<'PY'
import sys; sys.path.insert(0, "tests")
from stripes import stripe
t = sys.argv[1]
for i, d in enumerate(stripe(open(t + "/card.raw", "rb").read(), 5, "ls", 65536, 4)):
    if i != 2: open(f"{t}/disk {i + 1}.img", "wb").write(d)
PY
mkdir "$T/raid"
"$APP" -RecoverTo "$T/raid" --raid "$T/disk 1.img" "$T/disk 2.img" "$T/disk 4.img" & P=$!; for i in $(seq 30); do sleep 1; ui 'get position of window 1' >/dev/null 2>&1 && break; done; sleep 4
ui 'set frontmost to true'; ui 'set position of window 1 to {20, 40}'; ui "set size of window 1 to {$W, 700}"; sleep 1
press Check; sleep 8; shot 7-raid
press Scan; sleep 10; shot 8-raid-results
press "Select All Shown"; sleep 1; press "Recover…"; sleep 6; shot 9-raid-recovered
kill -0 $P && echo "app alive" || { echo "APP CRASHED"; exit 1; }
press Close; sleep 1; press Back; sleep 1; click 80 -300; sleep 1; shot 10-network
kill $P
python3 - "$T" <<'PY'
import sys; sys.path.insert(0, "tests")
from common import hashes, still_on_disk
t = sys.argv[1]; H = hashes(t + "/corpus"); want = still_on_disk(H, t + "/corpus", t + "/card.dmg"); bad = 0
for what in ("back", "raid"):
    got = set(hashes(f"{t}/{what}").values()); miss = [n for n, h in want.items() if h not in got]; bad += len(miss)
    print(f"GUI recovery, {what}: {len(want) - len(miss)}/{len(want)} byte-exact", miss)
sys.exit(bool(bad))
PY

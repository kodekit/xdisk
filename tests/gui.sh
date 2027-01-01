#!/bin/bash
# Launches the built app on a prepared disk image and captures it: gui.sh OUTDIR
set -uo pipefail
cd "$(dirname "$0")/.."; OUT=${1:-shots}; mkdir -p "$OUT"; T=$(mktemp -d)
python3 tests/corpus.py "$T/corpus"
hdiutil create -quiet -size 200m -fs APFS -volname "Camera Card" -layout GPTSPUD "$T/card.dmg"
M=$(hdiutil attach -nobrowse "$T/card.dmg" | grep -o '/Volumes/.*'); mkdir -p "$M/Trip"; cp -R "$T/corpus/" "$M/Trip/"; cp "$T/corpus/photo.jpg" "$M/kept.jpg"; sync
hdiutil detach -quiet "$M"; M=$(hdiutil attach -nobrowse "$T/card.dmg" | grep -o '/Volumes/.*'); rm -rf "$M/Trip"; sync; hdiutil detach -quiet "$M"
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
# Starting Apple's file panel service for the first time can take most of a minute on the Intel runner, and
# NSOpenPanel() gives up if it takes longer. Start it from a bare program, so xdisk is tested on a warm system.
cat > "$T/panel.swift" <<'SWIFT'
import AppKit
NSApplication.shared.setActivationPolicy(.accessory)
let t = Date(); _ = NSOpenPanel(); let s = Int(Date().timeIntervalSince(t)); print("bare program: file panel after \(s) s"); exit(s < 20 ? 0 : 1)
SWIFT
swiftc "$T/panel.swift" -o "$T/panel"; for i in 1 2 3 4 5 6 7 8; do "$T/panel" && break; done
# The ARM runner has a 1024-point screen, like a 13-inch MacBook set to larger text.
SW=$(osascript -l JavaScript -e 'ObjC.import("AppKit"); $.NSScreen.mainScreen.frame.size.width'); W=$((${SW%.*} < 1220 ? 984 : 1180)); echo "screen $SW, window $W"
APP=dist/xdisk.app/Contents/MacOS/xdisk
"$APP" & P=$!; sleep 6; ui 'set position of window 1 to {20, 40}'; ui "set size of window 1 to {$W, 640}"; shot 1-welcome
ui 'set frontmost to true'
ui 'select row 3 of outline 1 of scroll area 1 of group 1 of splitter group 1 of group 1 of window 1'; sleep 2; shot 2-disk
kill $P; sleep 1
"$APP" --scan "$T/card.dmg" & P=$!; for i in $(seq 30); do sleep 1; ui 'get position of window 1' >/dev/null 2>&1 && break; done; sleep 8
ui 'set frontmost to true'; ui 'set position of window 1 to {20, 40}'; ui "set size of window 1 to {$W, 640}"; sleep 1
click 370 411; sleep 4; shot 3-results
# Recover everything through the real dialogs, then compare with the originals.
click 326 -22; sleep 1; click -58 -22
for i in $(seq 30); do [ "$(ui 'count of sheets of window 1' 2>/dev/null)" = 1 ] && break; sleep 1; done; echo "folder panel after ${i}s"; shot 4a-panel
[ "$i" = 30 ] && sample $P 1 -file "$OUT/hang.txt" >/dev/null
sleep 2
mkdir "$T/back"; ui 'keystroke "g" using {command down, shift down}'; sleep 2; ui "keystroke \"$T/back\""; sleep 2; shot 4b-path; ui 'key code 36'; sleep 2; shot 4c-chosen; ui 'key code 36'; sleep 6; shot 5-recovered
kill -0 $P && echo "app alive" || { echo "APP CRASHED"; exit 1; }
osascript -e 'tell application "System Events" to tell appearance preferences to set dark mode to true'; sleep 2; shot 6-dark
kill $P
python3 - "$T" <<'PY'
import sys; sys.path.insert(0, "tests")
from common import hashes, still_on_disk
t = sys.argv[1]; H = hashes(t + "/corpus"); want = still_on_disk(H, t + "/corpus", t + "/card.dmg"); got = set(hashes(t + "/back").values())
miss = [n for n, h in want.items() if h not in got]
print(f"GUI recovery: {len(want) - len(miss)}/{len(want)} byte-exact", miss); sys.exit(bool(miss))
PY

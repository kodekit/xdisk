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
APP=dist/xdisk.app/Contents/MacOS/xdisk
"$APP" & P=$!; sleep 8; ui 'set position of window 1 to {20, 40}'; ui 'set size of window 1 to {1180, 700}'; shot 1-welcome
ui 'get entire contents of window 1' > "$OUT/ax-welcome.txt" 2>&1
ui 'select row 2 of outline 1 of scroll area 1 of group 1 of splitter group 1 of group 1 of window 1'; sleep 2; shot 2-disk
kill $P; sleep 1
"$APP" --scan "$T/card.dmg" & P=$!; sleep 12; ui 'set frontmost to true'; ui 'set position of window 1 to {20, 40}'; ui 'set size of window 1 to {1180, 700}'; sleep 1; shot 3-results
ui 'get entire contents of window 1' > "$OUT/ax-results.txt" 2>&1
kill -0 $P && echo "app alive" || { echo "APP CRASHED"; exit 1; }
kill $P; ls ~/Library/Application\ Support/xdisk/Sessions

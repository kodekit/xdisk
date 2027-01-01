set -uo pipefail
T=$(mktemp -d); ts() { date +%H:%M:%S; }
cat > $T/p.swift <<'S'
import AppKit
NSApplication.shared.setActivationPolicy(.accessory)
let t = Date(); _ = NSOpenPanel(); let s = Date().timeIntervalSince(t); print("   panel after", Int(s), "s"); exit(s < 55 ? 0 : 1)
S
swiftc $T/p.swift -o $T/p
B=$T/ctl.app/Contents; mkdir -p $B/MacOS; cp $T/p $B/MacOS/ctl
plutil -create xml1 $B/Info.plist; for kv in CFBundleIdentifier=org.example.ctl CFBundleExecutable=ctl CFBundlePackageType=APPL CFBundleName=ctl; do plutil -insert ${kv%=*} -string ${kv#*=} $B/Info.plist; done
codesign -s - $T/ctl.app
ui() { osascript -e 'tell application "System Events" to tell process "xdisk"' -e "$1" -e 'end tell' 2>/dev/null; }
eval "$(sed -n '/^click()/,/^}/p' tests/gui.sh)"
hdiutil create -quiet -size 60m -fs APFS -volname C -layout GPTSPUD $T/c.dmg; M=$(hdiutil attach -nobrowse $T/c.dmg | grep -o '/Volumes/.*'); cp README.md CLAUDE.md "$M"; sync; rm "$M/README.md"; hdiutil detach -quiet "$M"
for round in 1 2 3; do
  echo "$(ts) round $round load $(sysctl -n vm.loadavg)"; top -l 1 -o cpu -n 5 -stats command,cpu | tail -5
  echo "$(ts) bare"; $T/p; echo "$(ts) bundle"; $B/MacOS/ctl
  dist/xdisk.app/Contents/MacOS/xdisk --scan $T/c.dmg & P=$!; sleep 14
  ui 'set frontmost to true'; ui 'set size of window 1 to {1180, 640}'; sleep 1; click 326 -22; sleep 1
  for try in 1 2; do
    S=$(date +%s); click -58 -22; r=none
    while [ $(($(date +%s) - S)) -lt 75 ]; do [ "$(ui 'count of sheets of window 1')" = 1 ] && r=opened && break; sleep 1; done
    echo "$(ts) xdisk try $try: $r after $(($(date +%s) - S))s"; [ $r = opened ] && break
  done
  screencapture -x ab$round.png; kill $P; sleep 1
done
log show --last 12m --style compact --predicate '(process == "xdisk" OR process == "ctl" OR process == "p") AND (messageType == error OR messageType == fault OR eventMessage CONTAINS[c] "panel")' 2>/dev/null | cut -c1-330 > ab.log; wc -l ab.log
log show --last 12m --style compact --predicate 'process CONTAINS "openAndSave" OR (process == "launchd" AND eventMessage CONTAINS "openAndSave")' 2>/dev/null | cut -c1-260 | head -400 > svc.log; wc -l svc.log

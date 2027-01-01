// Clicks a control of a running app by its title, with a real mouse event, once it is
// there and enabled: press PID TITLE. With a third argument it only waits,
// and the beginning of the text will do.
import ApplicationServices
import Foundation

let app = AXUIElementCreateApplication(pid_t(CommandLine.arguments[1])!), want = CommandLine.arguments[2], wait = CommandLine.arguments.count > 3
func get(_ e: AXUIElement, _ k: String) -> CFTypeRef? { var v: CFTypeRef?; return AXUIElementCopyAttributeValue(e, k as CFString, &v) == .success ? v : nil }
func find(_ e: AXUIElement, _ depth: Int = 0) -> AXUIElement? {
    let role = get(e, kAXRoleAttribute) as? String ?? ""
    // The list of files is long, and nothing in it is pressed by name.
    if role == kAXTableRole || role == kAXMenuBarRole || depth > 30 { return nil }
    if [kAXButtonRole, kAXCheckBoxRole, kAXStaticTextRole].contains(role),
       [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute].contains(where: { let t = get(e, $0) as? String; return t == want || wait && t?.hasPrefix(want) == true }), get(e, kAXEnabledAttribute) as? Bool ?? true { return e }
    for c in get(e, kAXChildrenAttribute) as? [AXUIElement] ?? [] { if let f = find(c, depth + 1) { return f } }
    return nil
}
AXUIElementSetMessagingTimeout(app, 2)
let until = Date(timeIntervalSinceNow: 60)
while Date() < until {
    let found = find(app)
    if found != nil && wait { exit(0) }
    if let e = found, let p = get(e, kAXPositionAttribute), let s = get(e, kAXSizeAttribute) {
        var at = CGPoint(), size = CGSize()
        AXValueGetValue(p as! AXValue, .cgPoint, &at)
        AXValueGetValue(s as! AXValue, .cgSize, &size)
        at.x += size.width / 2
        at.y += size.height / 2
        for t in [CGEventType.mouseMoved, .leftMouseDown, .leftMouseUp] {
            CGEvent(mouseEventSource: nil, mouseType: t, mouseCursorPosition: at, mouseButton: .left)?.post(tap: .cghidEventTap)
            usleep(150_000)
        }
        print("pressed \(want) at \(Int(at.x)),\(Int(at.y))")
        exit(0)
    }
    usleep(500_000)
}
print("NOT FOUND: \(want), trusted: \(AXIsProcessTrusted())")
exit(1)

// t3confirm ORIGIN [TIMEOUT_SECONDS]
// Presses Confirm in T3 Code's "Add the backend at ORIGIN?" prompt, and nowhere else.
// Uses live AXUIElement handles: T3's window keeps changing (timers, titles), which breaks
// System Events' name-path references. Exit 0 = pressed, 1 = not found in time, 2 = not trusted.
import AppKit
import ApplicationServices

let args = CommandLine.arguments
guard args.count >= 2 else { print("usage: t3confirm ORIGIN [TIMEOUT]"); exit(64) }
let origin = args[1]
let timeout = args.count > 2 ? Double(args[2]) ?? 20 : 20
let debug = ProcessInfo.processInfo.environment["T3CONFIRM_DEBUG"] != nil

guard AXIsProcessTrusted() else { print("not-trusted"); exit(2) }

func attr(_ e: AXUIElement, _ name: String) -> AnyObject? {
    var v: AnyObject?
    return AXUIElementCopyAttributeValue(e, name as CFString, &v) == .success ? v : nil
}
func str(_ e: AXUIElement, _ name: String) -> String { (attr(e, name) as? String) ?? "" }
func kids(_ e: AXUIElement) -> [AXUIElement] { (attr(e, kAXChildrenAttribute) as? [AXUIElement]) ?? [] }

func findPrompt(_ e: AXUIElement, depth: Int = 0) -> AXUIElement? {
    if depth > 60 { return nil }
    let role = str(e, kAXRoleAttribute)
    if role == kAXStaticTextRole {
        let v = str(e, kAXValueAttribute)
        if v == "Add the backend at \(origin)?" { return e }
    }
    for k in kids(e) { if let hit = findPrompt(k, depth: depth + 1) { return hit } }
    return nil
}

func findConfirm(_ e: AXUIElement, depth: Int = 0) -> AXUIElement? {
    if depth > 30 { return nil }
    if str(e, kAXRoleAttribute) == kAXButtonRole {
        let label = [str(e, kAXTitleAttribute), str(e, kAXDescriptionAttribute)]
        if label.contains("Confirm") { return e }
    }
    for k in kids(e) { if let hit = findConfirm(k, depth: depth + 1) { return hit } }
    return nil
}

let deadline = Date().addingTimeInterval(timeout)
while Date() < deadline {
    for app in NSWorkspace.shared.runningApplications where (app.localizedName ?? "").hasPrefix("T3 Code") {
        let appEl = AXUIElementCreateApplication(app.processIdentifier)
        // Electron exposes web content to accessibility clients only when asked.
        AXUIElementSetAttributeValue(appEl, "AXManualAccessibility" as CFString, kCFBooleanTrue)
        guard let text = findPrompt(appEl) else { continue }
        // The prompt text must sit inside a dialog, and Confirm must be in that same dialog: never
        // a Confirm elsewhere in T3 (the transcript can quote this text; approvals have buttons too).
        var node: AXUIElement? = text
        var dialog: AXUIElement?
        for _ in 0..<12 {
            guard let n = node else { break }
            let role = str(n, kAXRoleAttribute), sub = str(n, kAXSubroleAttribute)
            if debug { print("  ancestor role=\(role) subrole=\(sub) desc=\(str(n, kAXRoleDescriptionAttribute))") }
            if sub == "AXApplicationAlertDialog" || sub == "AXApplicationDialog" || sub == "AXDialog" || role == "AXSheet" || str(n, kAXRoleDescriptionAttribute) == "alert dialog" {
                dialog = n; break
            }
            node = attr(n, kAXParentAttribute) as! AXUIElement?
        }
        guard let d = dialog else { if debug { print("text found, but not inside a dialog") }; continue }
        if let button = findConfirm(d), AXUIElementPerformAction(button, kAXPressAction as CFString) == .success {
            print("pressed"); exit(0)
        }
    }
    Thread.sleep(forTimeInterval: 0.7)
}
print("not-found")
exit(1)

// Usage: swift shot.swift <in.html> <#/route> <theme> <out.png> [width=1440] [waitSeconds=7] [jsAfterLoad]  (jsAfterLoad runs once after the wait, e.g. a click, then 1.2s settle)  -- hash-route and theme aware variant of design/apple-redesign/render.swift
import Cocoa
import WebKit

let a = CommandLine.arguments
guard a.count >= 5 else { print("usage: shot.swift in.html #/route theme out.png [width] [wait]"); exit(1) }
let input = URL(fileURLWithPath: a[1]), output = URL(fileURLWithPath: a[4]), route = a[2], theme = a[3]
let width = a.count > 5 ? CGFloat(Double(a[5]) ?? 1440) : 1440
let wait = a.count > 6 ? Double(a[6]) ?? 7 : 7
let fixedH: CGFloat = 0
let after = a.count > 7 ? a[7] : ""

final class R: NSObject, WKNavigationDelegate {
  let web: WKWebView, win: NSWindow
  override init() {
    let cfg = WKWebViewConfiguration(); cfg.websiteDataStore = .nonPersistent()  // no disk cache, so edits always show
    cfg.userContentController.addUserScript(WKUserScript(source: "window.requestAnimationFrame = (cb) => setTimeout(() => cb(performance.now()), 16); try{localStorage.setItem('fs-next-theme','\(theme)')}catch(e){}", injectionTime: .atDocumentStart, forMainFrameOnly: false))  // off-screen windows never fire rAF
    web = WKWebView(frame: NSRect(x: 0, y: 0, width: width, height: fixedH > 0 ? fixedH : 1000), configuration: cfg)
    win = NSWindow(contentRect: web.frame, styleMask: [.borderless], backing: .buffered, defer: false)
    win.contentView = web
    win.setFrameOrigin(NSPoint(x: -30000, y: -30000)); win.ignoresMouseEvents = true   // far off-screen: never visible, still composited
    win.orderFrontRegardless()
    super.init()
    web.navigationDelegate = self
  }
  func webView(_ w: WKWebView, didFinish _: WKNavigation!) {
    // wait for fonts, then the page's own ready flag, then measure
    let pre = "await document.fonts.ready; await new Promise(r=>setTimeout(r,\(Int(wait*1000)))); return 1;"
    let js = "await document.fonts.ready; await new Promise(r=>setTimeout(r,\(Int(wait*1000)))); return Math.ceil(Math.max(document.documentElement.scrollHeight, document.body.scrollHeight));"
    w.callAsyncJavaScript(pre, arguments: [:], in: nil, in: .page) { _ in
    if !after.isEmpty { w.evaluateJavaScript(after, completionHandler: nil) }   // evaluateJavaScript is exempt from the page CSP
    DispatchQueue.main.asyncAfter(deadline: .now() + (after.isEmpty ? 0 : 1.2)) {
    w.callAsyncJavaScript(js, arguments: [:], in: nil, in: .page) { res in
      var h: CGFloat = 1000
      if case .success(let v) = res, let n = v as? NSNumber { h = CGFloat(truncating: n) }
      if fixedH > 0 { h = fixedH }; h = min(h, 9000)
      self.win.setContentSize(NSSize(width: width, height: h)); self.web.frame = NSRect(x: 0, y: 0, width: width, height: h)
      self.web.evaluateJavaScript("window.__demo && window.__demo()", completionHandler: nil)   // pages place tooltips after the final size is known
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
        let c = WKSnapshotConfiguration(); c.rect = NSRect(x: 0, y: 0, width: width, height: h); c.snapshotWidth = NSNumber(value: Double(width))
        self.web.takeSnapshot(with: c) { img, err in
          guard let img = img, let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff), let png = rep.representation(using: .png, properties: [:]) else { print("snapshot failed: \(String(describing: err))"); exit(2) }
          try? png.write(to: output); print("wrote \(output.path) \(Int(width))x\(Int(h)) @2x (retina backing)"); exit(0)
        }
      }
    }
    }
    }
  }
  func webView(_ w: WKWebView, didFail _: WKNavigation!, withError e: Error) { print("load failed \(e)"); exit(3) }
}

let app = NSApplication.shared; app.setActivationPolicy(.accessory)
let r = R()
var loadURL = URL(string: input.absoluteString + route) ?? input
r.web.loadFileURL(loadURL, allowingReadAccessTo: URL(fileURLWithPath: "/"))
DispatchQueue.main.asyncAfter(deadline: .now() + 120) { print("timeout"); exit(4) }
app.run()

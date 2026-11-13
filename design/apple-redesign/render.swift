// Usage: swift render.swift <in.html> <out.png> [width=1600] [height=0 (0 = full page)]
import Cocoa
import WebKit

let a = CommandLine.arguments
guard a.count >= 3 else { print("usage: render.swift in.html out.png [width] [height]"); exit(1) }
let inParts = a[1].split(separator: "?", maxSplits: 1).map(String.init)  // "page.html?theme=blue": query kept for the page
let input = URL(fileURLWithPath: inParts[0]), output = URL(fileURLWithPath: a[2])
let width = a.count > 3 ? CGFloat(Double(a[3]) ?? 1600) : 1600
let fixedH = a.count > 4 ? CGFloat(Double(a[4]) ?? 0) : 0

final class R: NSObject, WKNavigationDelegate {
  let web: WKWebView, win: NSWindow
  override init() {
    let cfg = WKWebViewConfiguration(); cfg.websiteDataStore = .nonPersistent()  // no disk cache, so edits always show
    cfg.userContentController.addUserScript(WKUserScript(source: "window.requestAnimationFrame = (cb) => setTimeout(() => cb(performance.now()), 16);", injectionTime: .atDocumentStart, forMainFrameOnly: false))  // off-screen windows never fire rAF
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
    let js = "await document.fonts.ready; for (let i=0;i<50 && window.__ready!==true;i++) await new Promise(r=>setTimeout(r,100)); await new Promise(r=>setTimeout(r,400)); return Math.ceil(Math.max(document.documentElement.scrollHeight, document.body.scrollHeight));"
    w.callAsyncJavaScript(js, arguments: [:], in: nil, in: .page) { res in
      var h: CGFloat = 1000
      if case .success(let v) = res, let n = v as? NSNumber { h = CGFloat(truncating: n) }
      if fixedH > 0 { h = fixedH }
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
  func webView(_ w: WKWebView, didFail _: WKNavigation!, withError e: Error) { print("load failed \(e)"); exit(3) }
}

let app = NSApplication.shared; app.setActivationPolicy(.accessory)
let r = R()
var loadURL = input
if inParts.count > 1, var c = URLComponents(url: input.absoluteURL, resolvingAgainstBaseURL: false) { c.query = inParts[1]; loadURL = c.url ?? input }
r.web.loadFileURL(loadURL, allowingReadAccessTo: URL(fileURLWithPath: "/"))
DispatchQueue.main.asyncAfter(deadline: .now() + 60) { print("timeout"); exit(4) }
app.run()

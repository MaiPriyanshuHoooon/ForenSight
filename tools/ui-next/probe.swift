// Usage: swift probe.swift <page.html> "<js expression>" [#/route] — loads the page off-screen, waits 8s, prints {errs, js} as JSON.
import Cocoa
import WebKit
let a = CommandLine.arguments
final class R: NSObject, WKNavigationDelegate, WKScriptMessageHandler {
  let web: WKWebView, win: NSWindow
  override init() {
    let cfg = WKWebViewConfiguration(); cfg.websiteDataStore = .nonPersistent()
    let js = "window.requestAnimationFrame=(cb)=>setTimeout(()=>cb(performance.now()),16);window.__errs=[];window.addEventListener('error',e=>__errs.push('ERR '+e.message+' @'+(e.filename||'').slice(-30)+':'+e.lineno));window.addEventListener('unhandledrejection',e=>__errs.push('REJ '+(e.reason&&e.reason.stack||e.reason)));if(\(a.count > 3 ? "\"" + a[3] + "\"" : "\"\"")) try{location.hash=\(a.count > 3 ? "\"" + a[3] + "\"" : "\"\"")}catch(e){};const ce=console.error;console.error=(...x)=>{__errs.push('CE '+x.join(' '));ce(...x)};"
    cfg.userContentController.addUserScript(WKUserScript(source: js, injectionTime: .atDocumentStart, forMainFrameOnly: true))
    web = WKWebView(frame: NSRect(x: 0, y: 0, width: 1440, height: 1000), configuration: cfg)
    win = NSWindow(contentRect: web.frame, styleMask: [.borderless], backing: .buffered, defer: false)
    win.contentView = web; win.setFrameOrigin(NSPoint(x: -30000, y: -30000)); win.orderFrontRegardless()
    super.init(); web.navigationDelegate = self
  }
  func userContentController(_ u: WKUserContentController, didReceive m: WKScriptMessage) {}
  func webView(_ w: WKWebView, didFinish _: WKNavigation!) {
    w.callAsyncJavaScript("await new Promise(r=>setTimeout(r,8000)); return JSON.stringify({errs:__errs, js: (\(a[2]))});", arguments: [:], in: nil, in: .page) { r in
      switch r { case .success(let v): print(v as? String ?? "nil"); case .failure(let e): print("fail", e) }; exit(0) }
  }
}
let app = NSApplication.shared; let r = R()
r.web.loadFileURL(URL(fileURLWithPath: a[1]), allowingReadAccessTo: URL(fileURLWithPath: "/"))
app.run()

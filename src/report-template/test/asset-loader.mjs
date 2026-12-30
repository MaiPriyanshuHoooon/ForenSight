// Vite resolves `import logo from "../assets/*.png"` to a URL string at build time. Plain Node has
// no idea what a .png module is and throws ERR_UNKNOWN_FILE_EXTENSION, so any test that reaches
// topbar.js (which imports the brand mark) died on import before asserting anything.
//
// This hook stands in for Vite's asset handling with the one thing the modules under test actually
// use: a string. Deliberately not a real image — no test asserts on the bytes, only that an <img>
// gets a src at all.
export async function load(url, context, next) {
  if (/\.(png|jpe?g|svg|gif|webp|woff2?)$/i.test(url))
    return { format: "module", shortCircuit: true, source: 'export default "asset:stub";' };
  if (/\?worker/.test(url)) return { format: "module", shortCircuit: true, source: "export default null;" }; // no workers under Node: scan.js runs on the page
  if (/\.css$/i.test(url)) return { format: "module", shortCircuit: true, source: "export default \"\";" };
  // Node 26 requires `with { type: "json" }`; Vite does not, so supply it here.
  if (/\.json$/i.test(url)) return next(url, { ...context, importAttributes: { type: "json" } });
  return next(url, context);
}

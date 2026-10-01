import { el } from "./dom.js";
import briefs from "./sub-artifact-briefs.json";

/** "About this artifact" box under a sub-module's title: what it is, what the table shows and why it
 * matters, in plain words. Native <details>, open by default, so an investigator who knows it can fold
 * it away. Returns null for a sub-artifact with no brief. */
export function subArtifactBrief(subArtifact) {
  const b = Object.hasOwn(briefs, subArtifact) ? briefs[subArtifact] : null;
  if (!b) return null;
  const label = (text) => el("p", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted mb-1.5" }, text);
  return el("details", { open: "", class: "brief-card mb-5 rounded-lg border border-border-rest border-l-2 border-l-accent-cyan bg-bg-tertiary/30" }, [
    el("summary", { class: "cursor-pointer select-none px-4 py-2.5 text-[12px] font-medium uppercase tracking-[0.5px] text-accent-cyan" }, "About this artifact"),
    el("div", { class: "px-4 pb-4" }, [
      el("p", { class: "text-[14px] text-text-primary leading-relaxed mb-3" }, b.summary),
      el("div", { class: "grid grid-cols-1 md:grid-cols-2 gap-4" }, [
        el("div", {}, [
          label("What you will see"),
          el(
            "ul",
            { class: "space-y-1" },
            (b.shows ?? []).map((s) =>
              el("li", { class: "flex gap-2 text-[13px] text-text-secondary leading-relaxed" }, [el("span", { class: "mt-2 h-1 w-1 shrink-0 rounded-full bg-accent-cyan", "aria-hidden": "true" }), s])
            )
          ),
        ]),
        el("div", {}, [label("Why it matters"), el("p", { class: "text-[13px] text-text-secondary leading-relaxed" }, b.matters)]),
      ]),
    ]),
  ]);
}

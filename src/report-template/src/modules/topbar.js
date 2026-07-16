import { el, fmtDateTimeUtc } from "./dom.js";

/** Top app bar (UI.md §4 v2.1): brand + tagline left, scan metadata summary
 * + page-level actions right. Spans the full width, above the sidebar +
 * content partition. Static chrome — glass/blur allowed per §3. */
export function renderTopbar(container, scanMetadata) {
  const meta = scanMetadata ?? {};

  const bar = el("header", { id: "topbar", class: "glass-card rounded-none border-x-0 border-t-0 flex items-center justify-between gap-4 px-4 lg:px-6" }, [
    el("div", { class: "flex items-baseline gap-3 min-w-0" }, [
      el("span", { class: "text-[20px] font-semibold text-accent-cyan tracking-tight leading-none" }, "ForenSight"),
      el("span", { class: "text-[12px] text-text-secondary truncate hidden sm:inline" }, "Digital evidence triage"),
    ]),
    el("div", { id: "topbar-actions", class: "flex items-center gap-4 shrink-0" }, [
      el("div", { class: "hidden md:flex items-center gap-5 text-[12px]" }, [
        el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Host"), el("span", { class: "mono text-text-primary" }, meta.HostOs ?? "—")]),
        el("span", { class: "flex items-baseline gap-1.5" }, [el("span", { class: "text-text-muted" }, "Scan"), el("span", { class: "mono text-text-primary" }, fmtDateTimeUtc(meta.ScanStartUtc))]),
      ]),
      el(
        "button",
        {
          type: "button",
          class: "hover-glow ambient-glow no-print px-3 py-1.5 rounded-lg text-[12px] font-medium text-accent-cyan border border-accent-cyan/40",
          onClick: () => window.print(),
        },
        "Print / Export"
      ),
    ]),
  ]);

  container.appendChild(bar);
}

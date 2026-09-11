import { el } from "./dom.js";
import { expandTablesForPrint, restoreTablesAfterPrint, expandTableInContainer } from "./facts-table.js";

/**
 * Three ways to print, because "print" was being asked to do two incompatible jobs at once:
 * produce a readable case-file document, AND preserve the complete record so nothing looks hidden.
 * Solving both with one button failed at both — a full-record print of a real scan runs to four
 * figures of pages (57,566 facts measured on one Linux sweep), which no one reads, and which took
 * long enough to generate that the attempt was abandoned.
 *
 * The completeness job is already solved, and not by paper: `facts.json` sits beside the report,
 * always complete, never trimmed by the exhibit's volume budget, and now carried with its SHA-256
 * in ScanMetadata. So the summary print CITES that record and its hash instead of reproducing it.
 * An omission that is stated, counted and hash-anchored is evidentially sound; 1,500 pages that
 * nobody reads is ceremony, not evidence.
 *
 *   summary  (default) — every view's headline: dashboard, module/sub-artifact summary strips,
 *                        critical hits, scan integrity, footprint. NO row tables.
 *   current            — only the view on screen, with its filters applied and stated, every
 *                        MATCHED row (not just the visible page).
 *   complete           — the old behaviour: every view, every row. Page-estimated up front so the
 *                        operator chooses it knowingly rather than discovering it at the printer.
 *
 * The mode is published as `data-print-mode` on <html> for style.css's @media print rules, and
 * cleared on afterprint so the on-screen report is never left in a print shape.
 */

/** Rows per printed page at the report's print type size — measured against the generated
 * stylesheet, not guessed: used only to give the operator an order-of-magnitude page estimate
 * before they commit to a full-record print. */
const ROWS_PER_PRINTED_PAGE = 34;

/** Views that carry no fact table and are cheap to print in any mode. */
const NARRATIVE_PAGES = 4; // dashboard + modules overview + critical hits + scan integrity

export function estimateCompletePageCount(factCount) {
  return Math.max(1, Math.ceil((factCount ?? 0) / ROWS_PER_PRINTED_PAGE) + NARRATIVE_PAGES);
}

/** The print-only block that keeps a summary honest: what this exhibit does NOT contain, how much
 * of it there is, and the hash of the file that does. Rendered into the DOM once and shown only
 * while printing in a mode that omits rows. */
function completenessStamp(scanMetadata, mode) {
  const total = scanMetadata?.FactsFileFactCount ?? 0;
  const sha = scanMetadata?.FactsFileSha256;

  const lines = [
    el("p", { class: "print-stamp-title" }, mode === "current"
      ? "PARTIAL EXHIBIT — filtered view"
      : "SUMMARY EXHIBIT — per-artifact totals, individual records omitted"),
    el(
      "p",
      {},
      mode === "current"
        ? "This document reproduces one view of the report with a filter applied. It is deliberately a subset. " +
          "The filter in force is stated above the table."
        : "This document reproduces each artifact's summary — counts, breakdowns and the highest severity present — " +
          "and every finding scored High or above. Individual records are NOT reproduced here."
    ),
    el(
      "p",
      {},
      total > 0
        ? `The complete, untrimmed record is ${total.toLocaleString()} fact(s) in 'facts.json', written beside this report.`
        : "The complete, untrimmed record is in 'facts.json', written beside this report."
    ),
  ];

  // The hash is what makes the citation checkable rather than a promise. Its ABSENCE is stated
  // plainly too — a silently missing provenance line is exactly the kind of gap that matters later.
  lines.push(
    sha
      ? el("p", { class: "print-stamp-hash" }, [el("span", {}, "facts.json SHA-256: "), el("span", { class: "mono" }, sha)])
      : el("p", {}, "NOTE: facts.json could not be hashed when this report was generated, so this exhibit cites the complete record without a verifying digest. See the footprint log.")
  );

  return el("div", { class: "print-only print-completeness-stamp" }, lines);
}

/** Stamps the currently-applied filter onto a printed 'current view' exhibit, so a subset is never
 * mistaken for the whole. Reads the live summary text the table already maintains. Returns null for
 * a view that has no fact table at all (Dashboard, Scan Integrity, a module overview) — claiming
 * "no filter applied" on a page that never had one to apply is noise dressed up as provenance. */
function filterStamp(activeSection) {
  const text = activeSection?.querySelector("[data-role='result-summary']")?.textContent?.trim();
  return text ? el("div", { class: "print-only print-filter-stamp" }, `Filter in force — ${text}`) : null;
}

function activeSection() {
  return document.querySelector(".view:not(.view-hidden)");
}

/**
 * @param {"summary"|"current"|"complete"} mode
 * @param {object} ctx
 * @param {() => Promise<void>} ctx.flushAllViews - builds any view not yet constructed, decoding
 *   its facts island first (lazy-views). Awaited: an exhibit must never go to the printer with a
 *   section still loading.
 * @param {object} ctx.scanMetadata
 */
export async function print(mode, { flushAllViews, scanMetadata }) {
  const root = document.documentElement;
  const section = activeSection();
  const stamps = [];

  // 'current' prints only what is on screen, so it must NOT build the other views — that is the
  // whole point of it being the fast, everyday path.
  if (mode !== "current") {
    // Defensive, and deliberately loud. This dependency reaches print-modes through two layers
    // (main.js → renderTopbar → exportDropdown), and when one layer was missed the button did
    // nothing at all: no print, no error the operator could see. For a print action on an evidence
    // report, silently doing nothing is the worst available outcome — and silently printing an
    // exhibit missing every view nobody happened to open is worse still.
    if (typeof flushAllViews !== "function") {
      window.alert(
        "Print unavailable: this report could not prepare every view for the exhibit, so it will not " +
        "print a partial one. Use 'This view only' to print what is on screen, or read facts.json for " +
        "the complete record."
      );
      return;
    }
    await flushAllViews();
  }

  if (mode === "complete") {
    expandTablesForPrint();
  } else if (mode === "current" && section) {
    expandTableInContainer(section);
    const filter = filterStamp(section);
    if (filter) {
      section.prepend(filter);
      stamps.push(filter);
    }
  }

  if (mode !== "complete") {
    const stamp = completenessStamp(scanMetadata, mode);
    (section ?? document.body).prepend(stamp);
    stamps.push(stamp);
  }

  root.dataset.printMode = mode;

  const cleanup = () => {
    delete root.dataset.printMode;
    for (const s of stamps) s.remove();
    restoreTablesAfterPrint();
    window.removeEventListener("afterprint", cleanup);
  };
  window.addEventListener("afterprint", cleanup);

  window.print();

  // Safari/Firefox fire afterprint reliably; a headless or scripted print may not. A deferred
  // sweep guarantees the on-screen report is never stranded in a print shape either way — cleanup
  // is idempotent (removing an already-removed node and deleting an absent dataset key are no-ops).
  setTimeout(cleanup, 1000);
}

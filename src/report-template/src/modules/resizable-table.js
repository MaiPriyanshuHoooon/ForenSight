// Draggable column resize (UI.md §4 v2.4 item 10) — vanilla pointer events,
// no library. Requires the caller's table to use `table-layout: fixed` with
// one <col> per column AND an explicit width on the <table> itself equal to
// the sum of the column widths (facts-table.js's colgroup + estimateTotal-
// Width) — verified against real Chromium: an auto-width `table-layout:
// fixed` table does NOT reliably ignore cell content when sizing columns,
// even with colgroup widths, `min-width: 0`, and overflow/ellipsis on the
// cells — the column silently blows out to fit an unbroken long token (a
// URL has no spaces to break on) regardless. An explicit table width is
// what actually makes the "fixed" algorithm take over. A resize handle only
// ever touches its own column's width, so it composes cleanly with items
// 8-9 (nowrap/ellipsis cells just clip to whatever width the column
// currently has) — and keeps the table's own explicit width in lockstep so
// growing one column doesn't squeeze the rest.

const MIN_WIDTH = 64;

/** Adds a drag handle to the trailing edge of every header cell (skipping
 * the last — nothing to its right worth resizing against) and wires it to
 * resize the matching `<col>`, growing/shrinking the table's own explicit
 * width by the same amount so the other columns are never squeezed. */
export function makeColumnsResizable(table, theadRow, cols) {
  cols.forEach((col, i) => {
    if (i === cols.length - 1) return; // last column: no handle, nothing to its right
    const th = theadRow.cells[i];
    if (!th) return;
    th.classList.add("relative");

    const handle = document.createElement("span");
    handle.className = "col-resize-handle no-print";
    handle.setAttribute("aria-hidden", "true");
    th.appendChild(handle);

    let startX = 0;
    let startColWidth = 0;
    let startTableWidth = 0;
    const onMove = (e) => {
      const newColWidth = Math.max(MIN_WIDTH, startColWidth + (e.clientX - startX));
      col.style.width = `${newColWidth}px`;
      table.style.width = `${startTableWidth + (newColWidth - startColWidth)}px`;
    };
    const onUp = () => {
      document.removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerup", onUp);
    };
    handle.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      startX = e.clientX;
      startColWidth = col.getBoundingClientRect().width;
      startTableWidth = table.getBoundingClientRect().width;
      document.addEventListener("pointermove", onMove);
      document.addEventListener("pointerup", onUp);
    });
  });
}

/** Cheap, data-driven initial column width: wide enough for the header text
 * and a sample of real values, clamped to a sane range — no per-field-name
 * heuristics, so it works for any module's columns. */
export function estimateColumnWidth(column, facts, sampleSize = 30) {
  // The header renders uppercase with 0.5px letter-spacing (facts-table.js's
  // th styling) — a few px wider per character than the mono/sans body
  // text — so it sets its own floor independent of the value sample.
  let maxLen = column.length;
  for (let i = 0; i < Math.min(sampleSize, facts.length); i++) {
    const v = facts[i].Fields?.[column];
    if (v != null) maxLen = Math.max(maxLen, String(v).length);
  }
  return Math.min(420, Math.max(100, maxLen * 8.5 + 24));
}

// Page-count estimate for the complete-record print option (next/shell/print.js).

/** Rows per printed page at the report's print type size, measured against the generated stylesheet. */
const ROWS_PER_PRINTED_PAGE = 34;

/** Views that carry no fact table and are cheap to print in any mode. */
const NARRATIVE_PAGES = 4; // dashboard + modules overview + critical hits + scan integrity

export function estimateCompletePageCount(factCount) {
  return Math.max(1, Math.ceil((factCount ?? 0) / ROWS_PER_PRINTED_PAGE) + NARRATIVE_PAGES);
}

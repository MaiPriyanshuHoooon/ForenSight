// First use of a machine, found once from the payload and shared by the Constellation time list and the Story chart. Pure, no DOM.
const MIN = Date.UTC(1995, 0, 1);
const INSTALL = /^(os_)?install_date(_utc)?$/i, ACCOUNT = /^(account_creation|user_created|account_created|creation_time)(_utc)?$/i, OS_SUB = /install|os info|system info|machine|device info/i, USER_SUB = /user account|local user/i;
const iso = (v) => { if (typeof v !== "string" || !/^\d{4}-\d\d-\d\d/.test(v)) return null; const t = Date.parse(v); return Number.isFinite(t) ? t : null; };

/** The earliest plausible install / account-creation time among the facts, as { ms, source }, or null. A source is named so the screen can say where the date came from. */
export function findFirstUse(facts, now = Date.now()) {
  let best = null;
  for (const f of facts) {
    const sub = f.SubArtifact ?? "", os = OS_SUB.test(sub), us = USER_SUB.test(sub); if (!os && !us) continue;
    for (const [k, v] of Object.entries(f.Fields ?? {})) {
      const re = os && INSTALL.test(k) ? "install" : us && ACCOUNT.test(k) ? "account" : null; if (!re) continue;
      const t = iso(v); if (t == null || t < MIN || t > now) continue;
      if (!best || t < best.ms) best = { ms: t, source: re === "install" ? `OS install date (${sub}${f.Fields.install_date_source ? `: ${f.Fields.install_date_source}` : ""})` : `first user account creation (${sub})` };
    }
  }
  return best;
}
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** "Aug 2021" for a time in ms (UTC). */
export const monthYear = (ms) => { const d = new Date(ms); return `${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };

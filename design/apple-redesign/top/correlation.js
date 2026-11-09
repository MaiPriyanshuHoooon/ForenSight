/* Correlation: findings grouped by what the person was doing; the drawer shows the chain of steps. */
(function () {
  const I = FS.icon, { F, GROUPS, sev, esc } = D, RANK = { high: 0, medium: 1 };
  const open = window.VARIANT === "drawer";
  const order = Object.keys(GROUPS);
  const byGroup = (g) => F.filter((f) => f.group === g).sort((a, b) => RANK[a.sev] - RANK[b.sev] || a.t.localeCompare(b.t));
  const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const short = (t) => `${+t.slice(8, 10)} ${MON[+t.slice(5, 7) - 1]}, ${t.slice(11, 16)}`;
  const pips = (f) => `<span style="display:inline-flex;gap:3px">${Array.from({ length: Math.min(f.total, 6) }, (_, i) => `<i style="width:5px;height:5px;border-radius:50%;background:${i < Math.min(f.done, 6) ? "var(--label-2)" : "var(--label-4)"}"></i>`).join("")}</span>`;
  const row = (f, sel) => `<a class="row ${sel ? "selected" : ""}" href="#" style="padding:14px 16px"><span style="width:84px;flex:none">${sev(f.sev)}</span>
      <div class="grow"><div class="title">${esc(f.title)}</div><div class="meta"><span class="mono">${esc(f.subject)}</span></div></div>
      <div style="width:130px;text-align:right" class="t-subhead c-2 num">${short(f.t)} UTC</div>
      <div style="width:156px;white-space:nowrap;display:flex;align-items:center;gap:8px;justify-content:flex-end" class="t-footnote c-3">${pips(f)}<span class="num">${f.done} of ${f.total} steps</span></div>${I("chevron", "chev")}</a>`;
  const SELECTED = 6;
  const groupCard = (g) => { const list = byGroup(g), shown = open ? list : list.slice(0, 2);
    const hi = list.filter((x) => x.sev === "high").length;
    return `<section class="card" style="padding:8px 8px 10px"><div style="padding:14px 16px 8px;display:flex;align-items:baseline;gap:12px"><h3 class="t-title3" style="margin:0">${GROUPS[g]}</h3><span class="c-3 t-subhead num">${list.length} finding${list.length > 1 ? "s" : ""}${hi ? `, ${hi} high` : ""}</span></div>
      <div class="rows">${shown.map((f) => row(f, open && f.i === SELECTED)).join("")}</div>${!open && list.length > 2 ? `<div style="padding:4px 12px"><button class="btn ghost">Show ${list.length - 2} more${I("chevron")}</button></div>` : ""}</section>`; };
  const sum = order.map((g) => { const l = byGroup(g), h = l.filter((x) => x.sev === "high").length, m = l.length - h;
    return `<button class="card" aria-pressed="${open && g === 'Accounts'}" style="text-align:left;padding:18px 20px;display:block"><div class="t-subhead c-2 w5" style="height:36px">${GROUPS[g]}</div><div class="stat"><div class="v">${l.length}</div></div>
      <div style="display:flex;height:6px;border-radius:3px;overflow:hidden;gap:2px;margin:12px 0 8px"><i class="fill-high" style="flex:${h || 0.0001}"></i><i class="fill-medium" style="flex:${m || 0.0001}"></i></div>
      <div class="t-footnote c-3 num">${h} high, ${m} medium</div></button>`; }).join("");

  const steps = [["21:08:17", "Account created", "p2-admin, created by Priyanshu", "Account changes, event 4720", null], ["21:08:19", "Added to Administrators", "Group: Administrators, by Priyanshu", "Account changes, event 4732", "Added to a privileged group"], ["21:08:23", "Six failed sign-ins", "p2-admin, from ::1", "Sign-in events, event 4625", null], ["21:09:03", "Signed in", "Network logon (type 3), from ::1", "Sign-in events, event 4672", null]];
  const sheet = `<aside class="sheet" aria-label="Finding detail"><div class="sheet-head"><div style="flex:1"><div style="display:flex;gap:8px;align-items:center;margin-bottom:12px">${sev("high")}<span class="t-footnote c-3">4 of 4 steps, 2 sources</span></div><div class="t-title3">A new account, p2-admin, was created and made an administrator</div><div class="t-subhead c-3" style="margin-top:6px">19 Oct 2026, 21:08:17 to 21:09:03 UTC. Account: Priyanshu</div></div><button class="btn round" aria-label="Close">${I("x")}</button></div>
    <div class="sheet-body"><h4>Why this matters</h4><div class="t-body c-2">Someone created a local account and gave it full control within two seconds, then failed to sign in to it six times before it worked. Newly added administrators are how access is kept after the first visit.</div>
    <h4>What happened, in order</h4><ol class="steps">${steps.map((s) => `<li style="color:${s[4] ? "var(--sev-high)" : "var(--label-3)"}"><span class="node"></span><div style="color:var(--label-1)"><div style="display:flex;justify-content:space-between;gap:12px"><b class="t-body w6">${s[1]}</b><span class="t-subhead c-3 num">${s[0]}</span></div><div class="t-subhead c-2" style="margin-top:2px">${s[2]}</div><div style="display:flex;gap:8px;align-items:center;margin-top:6px"><a class="link t-footnote" href="#">${s[3]}</a>${s[4] ? `<span class="chip" style="height:22px;font-size:11.5px;color:var(--sev-high)">${s[4]}</span>` : ""}</div></div></li>`).join("")}</ol>
    <h4>Other explanations to rule out</h4><div class="inset t-subhead c-2" style="line-height:20px"><div style="padding:6px 0">IT staff or a script creating a service account and testing it.</div><div style="padding:6px 0;border-top:1px solid var(--hairline)">The creating account may be a management tool acting for someone else.</div><div style="padding:6px 0;border-top:1px solid var(--hairline)">Failed sign-ins before the first success can be a mistyped password.</div></div></div>
    <div class="sheet-foot"><button class="btn primary" style="flex:1">Show in Story${I("chevron")}</button><button class="btn" style="flex:1">Open Sign-ins and accounts</button></div></aside>`;

  document.querySelector(".page").innerHTML = `
  <div class="page-head"><div><h1>Correlation</h1><p>Single artifacts rarely prove an act. These 23 findings link two or more artifacts into one thing a person did.</p></div><button class="btn">${I("download")}Export findings</button></div>
  <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:16px">${sum}</div>
  <div style="display:flex;align-items:center;gap:12px;margin:36px 0 16px">
    <div class="seg" role="group" aria-label="Severity"><button aria-pressed="true">All <span class="n">23</span></button><button aria-pressed="false"><i class="sevdot high"></i>High <span class="n">7</span></button><button aria-pressed="false"><i class="sevdot medium"></i>Medium <span class="n">16</span></button></div>
    <span class="chip">${I("user")}Any account${I("chevron")}</span><span class="chip">${I("clock")}Whole scan${I("chevron")}</span><div class="tb-spacer"></div><span class="t-subhead c-3">Sorted by severity, then time</span></div>
  <div style="display:flex;flex-direction:column;gap:16px">${(open ? ["Accounts"] : order).map(groupCard).join("")}</div>`;
  FS.mount({ page: "correlation" });
  if (open) { document.body.classList.add("has-sheet"); document.body.insertAdjacentHTML("beforeend", sheet); }
  window.__ready = true;
})();

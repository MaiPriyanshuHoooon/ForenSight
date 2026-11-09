/* People and identities: contact cards A-Z with linked activity, group rosters, identity cards. */
(function () {
  const { esc, ico, av } = B, I = FS.icon;
  // [name, org, phones, emails, sources(g=google,w=whatsapp), star, wa msgs, wa calls, calls, sms]
  const C = [
    ["Arjun K 14B", "", ["+91 98xxx 41207"], [], "w", 0, 96, 0, 0, 0], ["Aman Verma", "Hostel 4", ["+91 97xxx 55018"], [], "gw", 0, 31, 2, 0, 0],
    ["Kunal Goswami (Manager)", "TNS", ["95400 6xxxx"], ["kunal@tns.example"], "gw", 0, 412, 0, 37, 4], ["Kavya Rao", "", ["+91 99xxx 80412"], ["kavya.r@mail.example"], "g", 0, 0, 0, 3, 0],
    ["Mom", "", ["+91 99xxx 00311", "0124-xxxxxx"], [], "g", 1, 0, 0, 214, 61], ["Neha Sharma", "", ["+91 98xxx 22014"], [], "w", 0, 1208, 9, 0, 0], ["Nikhil Bansal", "Placement team", ["+91 98xxx 77120"], [], "gw", 0, 54, 0, 6, 0],
    ["Placement Cell", "University", ["1800-xxx-xxxx"], ["placement@uni.example"], "g", 0, 0, 0, 0, 0], ["Rohit Menon", "", ["+91 70xxx 18833"], [], "w", 0, 640, 14, 0, 0], ["Sana Qureshi", "", ["+91 88xxx 90771"], ["sana.q@mail.example"], "gw", 0, 188, 3, 0, 0],
    ["Dev Arora", "Hostel 4", ["+91 96xxx 30415"], [], "w", 0, 22, 0, 0, 0], ["Ishaan N", "", ["+91 98xxx 66017"], [], "w", 0, 17, 1, 0, 0], ["Yash Trivedi", "", ["+91 99xxx 12098"], ["yash.t@mail.example"], "gw", 0, 63, 0, 2, 0], ["Zaid Khan", "", ["+91 97xxx 81230"], [], "g", 0, 0, 0, 5, 1]
  ].map((c, i) => ({ i, kind: "person", name: c[0], org: c[1], ph: c[2], em: c[3], src: c[4], star: c[5], wa: c[6], wc: c[7], calls: c[8], sms: c[9] }));
  const INT = [{ i: 20, kind: "int", name: "Dr. R. Mehta", app: "Mail and Calendar", n: 38, first: "3 Sep", last: "28 Oct", times: [1, 0, 0, 2, 0, 1, 0, 0, 0, 3, 2, 0, 1, 4, 1, 0, 2, 0, 0, 1, 5, 2, 0, 3, 1, 0, 6, 2, 1, 0] }];
  const GR = [
    { i: 30, name: "Final Year Project — Group 7", by: "Arjun K 14B", on: "12 Aug 2026", mem: ["Arjun K 14B", "Neha Sharma", "Rohit Menon", "You", "+91 70xxx 18833"], adm: [0, 3], former: ["Sana Qureshi"], removed: ["Karan P"], notices: 14 },
    { i: 31, name: "Hostel 4 floor 2", by: "Aman Verma", on: "2 Jul 2025", mem: ["Aman Verma", "You", "Dev Arora", "Ishaan N", "Yash T", "Rahul G", "Mohit S", "Zaid K"], adm: [0], former: ["Pranav J", "Tanmay R"], removed: [], notices: 31 }
  ];
  const ACC = {
    people: [{ i: 40, name: "priyanshu", sub: "Standard user", uid: 1000, home: "/home/priyanshu", shell: "/bin/bash", last: "20 Oct 2026, 21:03", from: "tty2" }, { i: 41, name: "p2-admin", sub: "Administrator, created 19 Oct", uid: 1001, home: "/home/p2-admin", shell: "/bin/bash", last: "19 Oct 2026, 21:09", from: "ssh from ::1" }],
    svc: ["root", "daemon", "bin", "sys", "www-data", "systemd-resolve", "messagebus", "sshd", "avahi", "cups-pk-helper", "colord", "gdm"].map((n, i) => ({ i: 50 + i, name: n, sub: "Service account", uid: i ? 100 + i : 0, home: "/nonexistent", shell: "/usr/sbin/nologin", last: "Never signed in", from: "" })),
    phone: [{ i: 60, name: "r.verma.work@gmail.example", sub: "Google account", kind: "com.google" }, { i: 61, name: "+91 98xxx 12345", sub: "WhatsApp account", kind: "com.whatsapp" }]
  };
  const st = { kind: window.VARIANT === "accounts" ? "accounts" : "people", act: false, star: false, src: new Set(), q: "", svc: false };
  const sl = (a) => a.length < 2 ? "" : `<svg class="spark" viewBox="0 0 120 28" width="120" height="28">${a.map((v, i) => `<rect x="${i * 4}" y="${28 - Math.min(26, v * 5 + 1)}" width="3" height="${Math.min(26, v * 5 + 1)}" rx="1.5" fill="${v ? "var(--tint)" : "var(--label-4)"}"/>`).join("")}</svg>`;
  const person = (c) => `<article class="card pcard click" data-open="${c.i}"><div class="top">${av(c.name, "lg")}<div style="min-width:0"><div class="nm">${esc(c.name)}${c.star ? `<span style="color:var(--sev-medium)" data-tip="Starred contact">${ico("star").replace("<svg", '<svg style="width:14px;height:14px;fill:currentColor"')}</span>` : ""}</div><div class="org">${esc(c.org || "No organisation")}</div></div><div class="srcs">${c.src.includes("g") ? '<i data-tip="Google contact">G</i>' : ""}${c.src.includes("w") ? '<i data-tip="WhatsApp contact">W</i>' : ""}</div></div>
    <div class="chips">${c.ph.map((p) => `<span class="pill line mono">${esc(p)}</span>`).join("")}${c.em.map((p) => `<span class="pill">${esc(p)}</span>`).join("")}</div>
    ${c.wa + c.calls + c.sms + c.wc ? `<div class="linked">${[["WhatsApp messages", c.wa], ["Calls", c.calls + c.wc], ["SMS", c.sms]].filter((x) => x[1]).map((x) => `<a href="#" data-tip="Open in Messages and calls||${x[0]}:${x[1]}"><b>${x[1].toLocaleString()}</b><small>${x[0]}</small></a>`).join("")}</div>` : `<div class="t-subhead c-3">No messages or calls link to this contact</div>`}</article>`;
  const inter = (c) => `<article class="card pcard click" data-open="${c.i}"><div class="top">${av(c.name, "lg")}<div><div class="nm">${esc(c.name)}</div><div class="org">${c.app}</div></div><span class="pill tint" style="margin-left:auto">Interactions</span></div><div style="display:flex;align-items:end;justify-content:space-between" data-tip="Interactions per day||First:${c.first}|Last:${c.last}|Records:${c.n}">${sl(c.times)}<div style="text-align:right"><b class="t-title3 num">${c.n}</b><div class="t-footnote c-3">${c.first} to ${c.last}</div></div></div></article>`;
  const stackOf = (names, adm) => `<div class="stack">${names.map((n, i) => `<span data-tip="${esc(n)}${adm && adm.includes(i) ? "||Role:Admin" : ""}">${av(n, "sm" + (adm && adm.includes(i) ? " admin" : ""))}</span>`).join("")}</div>`;
  const group = (g) => `<article class="card pcard click" style="grid-column:span 1" data-open="${g.i}"><div class="top"><span class="av lg sq" style="--h:236">${ico("users")}</span><div><div class="nm">${esc(g.name)}</div><div class="org">Created by ${esc(g.by)}, ${g.on}</div></div></div>
    <div><div class="t-footnote c-3" style="margin-bottom:6px">Current members, ${g.mem.length} (ring marks an admin)</div>${stackOf(g.mem, g.adm)}</div>
    ${g.former.length ? `<div><div class="t-footnote c-3" style="margin-bottom:6px">Left the group</div>${stackOf(g.former)}</div>` : ""}${g.removed.length ? `<div><div class="t-footnote c-3" style="margin-bottom:6px">Removed</div>${stackOf(g.removed)}</div>` : ""}<div class="t-subhead c-2">${g.notices} group notices</div></article>`;
  const ident = (a, dim) => `<article class="card idcard click ${dim ? "dim" : ""}" data-open="${a.i}"><div style="display:flex;gap:14px;align-items:center">${av(a.name, "")}<div style="min-width:0"><div class="t-headline" style="font-size:16px">${esc(a.name)}</div><div class="t-subhead c-3">${esc(a.sub)}</div></div>${a.shell ? `<span class="shellp" style="margin-left:auto" data-tip="Login shell||${a.shell === "/bin/bash" ? "Can sign in interactively" : "Cannot sign in"}">${a.shell}</span>` : ""}</div>${a.uid != null ? `<dl class="dl"><dt>User ID</dt><dd>${a.uid}</dd><dt>Home folder</dt><dd class="mono">${a.home}</dd><dt>Last sign-in</dt><dd>${a.last}${a.from ? ", " + a.from : ""}</dd></dl>` : `<span class="pill">${a.kind}</span>`}</article>`;
  const match = (c) => (!st.act || c.wa + c.calls + c.sms + c.wc > 0) && (!st.star || c.star) && (!st.src.size || [...st.src].some((s) => c.src.includes(s))) && (!st.q || (c.name + c.ph.join("") + c.org).toLowerCase().includes(st.q.toLowerCase()));
  const all = {};
  const P = B.page({
    group: "net", navItem: ["Contacts and accounts", "users", 14, ""], title: "Contacts and accounts", viewName: "People", viewIcon: "users", count: "14 contacts, 2 groups, 14 accounts",
    sum: "Who this person knows, which groups they sit in, and which accounts are theirs. Counts link into Messages and calls.",
    table: () => ({ cols: ["Name", "Organisation", "Phone numbers", "Emails", "Sources", "WhatsApp messages", "Calls", "SMS"], rows: C.map((c) => [c.name, c.org, c.ph.join("; "), c.em.join("; "), c.src.replace("g", "Google ").replace("w", "WhatsApp"), c.wa, c.calls + c.wc, c.sms]) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="kind" data-v="people">People <span class="n">${C.length + INT.length}</span></button><button data-f="kind" data-v="groups">Groups <span class="n">${GR.length}</span></button><button data-f="kind" data-v="accounts">Accounts <span class="n">${ACC.people.length + ACC.svc.length + ACC.phone.length}</span></button></div>
        <button class="chip" data-f="act" data-bool>Has activity</button><button class="chip" data-f="star" data-bool>${ico("star")}Starred</button><button class="chip" data-f="src" data-set data-v="g">Google</button><button class="chip" data-f="src" data-set data-v="w">WhatsApp</button><div class="grow"></div><label class="sinput">${I("search")}<input data-q placeholder="Search people"></label></div>`;
      const draw = () => {
        let h = "";
        if (st.kind === "people") {
          const list = [...C.filter(match), ...(!st.act && !st.star && !st.src.size && !st.q ? INT : [])].sort((a, b) => a.name.localeCompare(b.name)); let L = "";
          h = list.map((c) => { const l = c.name[0].toUpperCase(); const first = l !== L; L = l; const card = c.kind === "int" ? inter(c) : person(c); return first ? card.replace("<article", `<article id="L${l}" data-l2="${l}"`) : card; }).join("") || `<div class="empty" style="grid-column:1/-1">No contacts match.</div>`;
          h = `<div class="pgrid">${h}</div>`; B.letters = [...new Set(list.map((c) => c.name[0].toUpperCase()))];
        } else if (st.kind === "groups") h = `<div class="pgrid" style="grid-template-columns:repeat(2,1fr)">${GR.map(group).join("")}</div>`;
        else h = `<div class="section-h" style="margin-top:0"><h2>People on this machine</h2><span class="aside">Real sign-in shells, user ID 1000 and up</span></div><div class="pgrid" style="grid-template-columns:repeat(2,1fr)">${ACC.people.map((a) => ident(a)).join("")}</div>
          <div class="section-h"><h2>Phone accounts</h2></div><div class="pgrid" style="grid-template-columns:repeat(2,1fr)">${ACC.phone.map((a) => ident(a)).join("")}</div>
          <div class="section-h"><h2>Service accounts</h2><button class="btn ghost" data-f="svc" data-bool>${st.svc ? "Hide" : "Show"} ${ACC.svc.length} that cannot sign in</button></div>${st.svc ? `<div class="pgrid">${ACC.svc.map((a) => ident(a, 1)).join("")}</div>` : `<div class="card flat t-subhead c-3" style="padding:18px 22px">${ACC.svc.length} system accounts with a no-login shell are folded away: ${ACC.svc.slice(0, 6).map((a) => a.name).join(", ")} and more.</div>`}`;
        stage.innerHTML = h + (st.kind === "people" ? `<nav class="azidx">${"ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("").map((l) => `<b class="${(B.letters || []).includes(l) ? "on" : "dim"}" data-l="${l}">${l}</b>`).join("")}</nav>` : "");
        const m = stage.querySelector(".azidx"); if (m) m.querySelectorAll("b").forEach((b) => { if (!b.classList.contains("dim")) b.classList.remove("on"); b.style.cursor = "pointer"; if (!b.classList.contains("dim")) b.style.color = "var(--label-1)"; });
      };
      stage.addEventListener("click", (e) => {
        const l = e.target.closest("[data-l]"); if (l) { const t = document.getElementById("L" + l.dataset.l); t && t.scrollIntoView({ behavior: "smooth", block: "start" }); return; }
        const o = e.target.closest("[data-open]"); if (o) detail(+o.dataset.open, o);
      });
      B.filters(bar, st, draw); draw();
      if (window.VARIANT === "drawer") detail(10 - 10 + 2, stage.querySelector('[data-open="2"]'), true);
    }
  });
  const find = (i) => [...C, ...INT, ...GR, ...ACC.people, ...ACC.svc, ...ACC.phone].find((x) => x.i === i);
  function detail(i, a, inst) {
    const x = find(i), p = x.kind === "person", g = x.mem;
    B.sheet(`${B.head(esc(x.name), p ? esc(x.org || "Contact") : g ? "WhatsApp group" : esc(x.sub || ""), p ? '<span class="pill tint">Contact</span>' : "")}<div class="sheet-body">${p ? `<h4>Reach them on</h4>${B.rec([["Phone", x.ph.join(", ")], ["Email", x.em.join(", ")], ["Source", x.src.replace("g", "Google ").replace("w", "WhatsApp ")]])}<h4>Linked conversations</h4><div class="rows">${[["WhatsApp messages", x.wa], ["WhatsApp calls", x.wc], ["Phone calls", x.calls], ["SMS", x.sms]].filter((r) => r[1]).map((r) => `<a class="row" href="#" style="padding:12px 4px"><div class="grow"><div class="title">${r[0]}</div></div><b class="num">${r[1].toLocaleString()}</b>${I("chevron", "chev")}</a>`).join("") || '<div class="t-subhead c-3">None found.</div>'}</div><div class="t-footnote c-3" style="margin-top:10px">Matched on the last 10 digits of each number.</div>` : g ? `<h4>Members</h4>${B.rec(x.mem.map((m, k) => [m, x.adm.includes(k) ? "Admin" : "Member"]))}<h4>History</h4>${B.rec([["Created by", x.by], ["Created", x.on], ["Left", x.former.join(", ") || "Nobody"], ["Removed", x.removed.join(", ") || "Nobody"]])}` : `<h4>Record</h4>${B.rec(Object.entries(x).filter((e) => !["i", "times"].includes(e[0])).map((e) => [e[0], String(e[1])]))}`}</div><div class="sheet-foot"><button class="btn primary" style="flex:1">${p ? "Open conversations" : "Show raw record"}${I("chevron")}</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();

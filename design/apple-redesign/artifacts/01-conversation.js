/* Conversation: thread rail + bubbles with calls and group notices merged in time order. */
(function () {
  const { esc, ico, av, hue, dd, hm } = B, I = FS.icon;
  const ME = "You";
  // [iso, kind, dir, who, alias, body, extra]
  const G = [
    ["2026-10-27T15:02:11", "text", "in", "Arjun", "Arjun K 14B", "Did anyone get the dataset from Prof. Mehta?"],
    ["2026-10-27T15:03:02", "text", "in", "Rohit", "Rohit Menon", "He said he would mail it by evening"],
    ["2026-10-27T15:03:20", "text", "in", "Rohit", "Rohit Menon", "I will forward when it lands"],
    ["2026-10-27T15:04:40", "doc", "out", ME, "", "", { name: "Dataset_v2.xlsx", mime: "application/vnd.ms-excel", size: "1.8 MB", path: "Media/WhatsApp/Documents/Dataset_v2.xlsx" }],
    ["2026-10-27T15:05:02", "image", "in", "Neha ✨", "Neha Sharma", "", { name: "IMG-20261027-WA0011.jpg", mime: "image/jpeg", size: "337 KB", path: "Media/WhatsApp/Images/IMG-20261027-WA0011.jpg" }],
    ["2026-10-27T15:05:44", "text", "in", "Neha ✨", "Neha Sharma", "this is the old version btw, columns are different"],
    ["2026-10-27T15:06:55", "text", "in", "Arjun", "Arjun K 14B", "", { del: true }],
    ["2026-10-27T15:08:10", "text", "out", ME, "", "Thanks, I will merge it tonight and push to the repo"],
    ["2026-10-27T18:20:00", "notice", "", "", "", "Arjun K 14B added +91 70xxx 18833", { ev: "member added" }],
    ["2026-10-27T18:22:31", "text", "in", "sana", "Sana Qureshi", "hi all, Neha added me. which section is mine?"],
    ["2026-10-27T18:24:05", "text", "out", ME, "", "Chapter 4, results and evaluation"],
    ["2026-10-27T21:47:30", "call", "in", "Group", "", "", { type: "voice", miss: true, dur: 0, outcome: "Nobody answered" }],
    ["2026-10-27T21:49:12", "call", "out", ME, "", "", { type: "voice", dur: 312 }],
    ["2026-10-27T22:30:00", "notice", "", "", "", "Subject changed to “Final Year Project — Group 7”", { ev: "subject changed" }],
    ["2026-10-28T09:12:03", "link", "out", ME, "", "Draft is up, please read before 5", { title: "Project report draft", url: "https://drive.example.org/file/d/1xK9…/view" }],
    ["2026-10-28T09:14:50", "text", "in", "Rohit", "Rohit Menon", "reading now"],
    ["2026-10-28T09:31:08", "voice", "in", "Neha ✨", "Neha Sharma", "", { name: "PTT-20261028-WA0003.opus", mime: "audio/ogg", size: "74 KB", dur: 38, path: "Media/WhatsApp/Voice Notes/PTT-20261028-WA0003.opus" }],
    ["2026-10-28T09:40:22", "text", "in", "Arjun", "Arjun K 14B", "Fig 3 is blurry, can you export at 300 dpi"],
    ["2026-10-28T09:41:00", "text", "out", ME, "", "Sure"],
    ["2026-10-28T11:05:17", "call", "in", "Rohit", "", "", { type: "video", dur: 1284 }],
    ["2026-10-28T13:48:09", "text", "in", "sana", "Sana Qureshi", "Evaluation table is done, check page 14"],
    ["2026-10-28T13:50:41", "image", "out", ME, "", "", { name: "IMG-20261028-WA0006.jpg", mime: "image/jpeg", size: "512 KB", path: "Media/WhatsApp/Images/Sent/IMG-20261028-WA0006.jpg" }],
    ["2026-10-28T13:51:12", "text", "in", "Neha ✨", "Neha Sharma", "perfect 👍"],
    ["2026-10-28T16:02:44", "text", "in", "Arjun", "Arjun K 14B", "", { del: true }],
    ["2026-10-28T16:30:00", "notice", "", "", "", "Sana Qureshi left", { ev: "member left" }],
    ["2026-10-28T16:31:20", "text", "out", ME, "", "She is off for the day, ping tomorrow"],
    ["2026-10-28T18:55:03", "text", "in", "Rohit", "Rohit Menon", "Submitted to the portal. Receipt attached in mail."]
  ].map((m, i) => ({ i, t: m[0], k: m[1], d: m[2], who: m[3], alias: m[4], body: m[5], x: m[6] || {} }));
  const small = (n, rows) => rows.map((r, i) => ({ i, t: r[0], k: r[1], d: r[2], who: r[2] === "out" ? ME : n, alias: "", body: r[3] || "", x: r[4] || {} }));
  const T = [
    { id: "g", name: "Final Year Project — Group 7", group: true, mem: 5, src: "WhatsApp", msgs: G, un: 0 },
    { id: "n", name: "Neha Sharma", src: "WhatsApp", mem: 0, un: 2, msgs: small("Neha Sharma", [["2026-10-28T20:11:02", "text", "in", "are you coming tomorrow"], ["2026-10-28T20:12:40", "text", "out", "Yes, 10 sharp"], ["2026-10-28T20:13:10", "call", "in", "", { type: "voice", dur: 96 }], ["2026-10-28T21:40:55", "text", "in", "ok see you"]]) },
    { id: "m", name: "Mom", src: "SMS and calls", mem: 0, un: 0, msgs: small("Mom", [["2026-10-26T08:02:00", "call", "out", "", { type: "voice", dur: 421 }], ["2026-10-26T19:44:10", "text", "in", "Call when you reach"], ["2026-10-26T19:50:00", "call", "in", "", { type: "voice", miss: true, dur: 0, outcome: "Missed" }], ["2026-10-26T19:52:33", "text", "out", "Reached, will call in 5"]]) },
    { id: "k", name: "Kunal Goswami (Manager)", src: "SMS and calls", mem: 0, un: 0, msgs: small("Kunal Goswami", [["2026-10-25T11:20:00", "text", "in", "Send the weekly update by noon"], ["2026-10-25T11:41:12", "text", "out", "Done, sent on mail"]]) },
    { id: "p", name: "Placement Cell", src: "SMS", mem: 0, un: 1, msgs: small("Placement Cell", [["2026-10-24T09:00:00", "text", "in", "Drive registration closes 30 Oct"]]) },
    { id: "a", name: "Arjun K 14B", src: "WhatsApp", mem: 0, un: 0, msgs: small("Arjun K 14B", [["2026-10-23T22:10:00", "text", "in", "bro send notes"]]) },
    { id: "b", name: "+91 99xxx 61102", src: "SMS", mem: 0, un: 0, msgs: small("+91 99xxx 61102", [["2026-10-22T14:00:00", "text", "in", "Your OTP is 5xxxx. Do not share."]]) }
  ];
  const st = { th: window.VARIANT ? "g" : "g", dir: "all", kind: "all", att: false, del: false, q: "" };
  const ATT = ["doc", "image", "voice"], KIND = { text: ["text", "link"], media: ["doc", "image", "voice", "link"], calls: ["call"], notices: ["notice"] };
  const fmtd = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  const cur = () => T.find((t) => t.id === st.th);
  const pass = (m) => (st.dir === "all" || (m.k !== "notice" && m.d === (st.dir === "sent" ? "out" : "in"))) && (st.kind === "all" || KIND[st.kind].includes(m.k)) && (!st.att || ATT.includes(m.k)) && (!st.del || m.x.del) && (!st.q || (m.body + m.x.name + m.alias + m.who + (m.x.title || "")).toLowerCase().includes(st.q.toLowerCase()));
  const hl = (s) => { s = esc(s); if (!st.q) return s; const q = esc(st.q).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); return s.replace(new RegExp(q, "ig"), (m) => `<mark class="hit">${m}</mark>`); };
  const bubbleBody = (m) => {
    const x = m.x;
    if (x.del) return `<div class="bub del" data-open="${m.i}" data-tip="Deleted message||Sent:${hm(m.t)} UTC|Content:Not recoverable from this store">This message was deleted</div>`;
    let inner = "";
    if (m.k === "doc") inner = `<div class="att"><span class="gl">${ico("doc")}</span><div><b>${hl(x.name)}</b><small>${esc(x.mime.split("/")[1].replace("vnd.ms-excel", "Excel"))} · ${x.size}</small></div></div>`;
    if (m.k === "image") inner = `<div class="img-tile">${ico("image")}<em>${x.size}</em></div>${m.body ? `<div>${hl(m.body)}</div>` : ""}`;
    if (m.k === "voice") inner = `<div class="att"><span class="gl" style="border-radius:50%;width:40px;height:40px">${ico("play")}</span><div><b>Voice note</b><small>${fmtd(x.dur)} · ${x.size}</small></div></div>`;
    if (m.k === "link") inner = `<div class="linkc"><b>${hl(x.title)}</b><small>${esc(x.url)}</small></div><div>${hl(m.body)}</div>`;
    if (m.k === "text") inner = `<div>${hl(m.body)}</div>`;
    const who = m.d === "in" && cur().group ? `<div class="who" style="--h:${hue(m.who)}">${hl(m.who)}${m.alias && m.alias !== m.who ? `<i>${esc(m.alias)}</i>` : ""}</div>` : "";
    return `<div class="bub" data-open="${m.i}" data-tip="Message||Sent by sender:${hm(m.t).slice(0, 4)}${(+m.t.slice(17, 19) - 2 + 60) % 60 < 10 ? "0" : ""}${(+m.t.slice(17, 19) + 58) % 60}|Received on device:${m.t.slice(11, 19)}|Read:${m.d === "out" ? "yes" : "n/a"}">${who}${inner}<span class="ts">${hm(m.t)}${m.d === "out" ? " · Read" : ""}</span></div>`;
  };
  const view = (list) => {
    let out = "", day = "", prev = null;
    list.forEach((m) => {
      const d = dd(m.t.slice(0, 10) + "T"); if (d !== day) { out += `<div class="day">${d}</div>`; day = d; prev = null; }
      if (m.k === "notice") { out += `<div class="notice click" data-open="${m.i}">${esc(m.body)}<small>${hm(m.t)}</small></div>`; prev = null; return; }
      if (m.k === "call") { const c = m.x, arrow = c.miss ? "↙" : m.d === "out" ? "↗" : "↘"; out += `<div class="callp ${c.miss ? "miss" : ""} click" data-open="${m.i}" data-tip="${c.miss ? "Missed" : m.d === "out" ? "Outgoing" : "Incoming"} ${c.type} call||Started:${hm(m.t)} UTC|Length:${c.dur ? fmtd(c.dur) : "none"}${c.outcome ? "|Outcome:" + c.outcome : ""}"><span class="ic">${arrow}</span>${c.miss ? "Missed" : m.d === "out" ? "Outgoing" : "Incoming"} ${c.type} call${m.who && m.who !== ME && m.who !== "Group" ? ` from ${esc(m.who)}` : m.who === "Group" ? " in the group" : ""}<span class="d">${c.dur ? fmtd(c.dur) : c.outcome}</span></div>`; prev = null; return; }
      const cont = prev && prev.d === m.d && prev.who === m.who;
      const av2 = m.d === "in" && cur().group ? (cont ? '<span class="gap"></span>' : av(m.who, "sm")) : "";
      out += `<div class="mrow ${m.d} ${cont ? "cont" : ""}">${av2}${bubbleBody(m)}</div>`; prev = m;
    });
    return out || `<div class="empty">No messages match these filters.</div>`;
  };
  const count = (t) => { const c = (k) => t.msgs.filter((m) => k.includes(m.k)).length; return { msg: c(["text", "link", "doc", "image", "voice"]), call: c(["call"]), media: c(["doc", "image", "voice"]) }; };
  const P = B.page({
    group: "net", navItem: ["Messages and calls", "msg", 1382, ""], title: "Messages and calls", viewName: "Conversation", viewIcon: "msg", count: "1,382 messages from 1,382 records",
    sum: "Every thread on this phone as it was read, with calls and group notices placed where they happened.",
    table: () => ({ cols: ["Time (UTC)", "Thread", "Direction", "Sender", "Type", "Content"], rows: T.flatMap((t) => t.msgs.map((m) => [m.t.replace("T", " "), t.name, m.k === "notice" ? "System" : m.d === "out" ? "Sent" : "Received", m.who || "Group", m.k, m.x.del ? "(deleted)" : m.body || m.x.name || m.x.title || (m.x.type ? m.x.type + " call" : "")])) }),
    view: (stage, bar) => {
      bar.innerHTML = `<div class="bar"><div class="seg"><button data-f="dir" data-v="all">All</button><button data-f="dir" data-v="sent">Sent</button><button data-f="dir" data-v="recv">Received</button></div>
        <div class="seg"><button data-f="kind" data-v="all">Everything</button><button data-f="kind" data-v="text">Text</button><button data-f="kind" data-v="media">Media</button><button data-f="kind" data-v="calls">Calls</button><button data-f="kind" data-v="notices">Notices</button></div>
        <button class="chip" data-f="att" data-bool>${ico("clip")}Has attachment</button><button class="chip" data-f="del" data-bool>${ico("trash")}Deleted only</button><div class="grow"></div><label class="sinput">${I("search")}<input data-q placeholder="Search this thread"></label></div>`;
      stage.innerHTML = `<div class="stage chat"><div class="rail" id="rail"></div><div id="pane"></div></div>`;
      const draw = () => {
        const t = cur(), c = count(t), shown = t.msgs.filter(pass);
        document.getElementById("rail").innerHTML = `<h5>Threads</h5>` + T.map((x) => { const last = x.msgs[x.msgs.length - 1], cc = count(x); return `<div class="thr click ${x.id === st.th ? "sel" : ""}" data-th="${x.id}">${av(x.name, "")}<div style="flex:1;min-width:0"><div class="t1"><span>${x.group ? ico("users", "") .replace("<svg", '<svg style="width:13px;height:13px;display:inline;vertical-align:-2px;margin-right:5px;color:var(--label-3)"') : ""}${esc(x.name)}</span><time>${dd(last.t.slice(0, 10) + "T").slice(0, -5)}</time></div><div class="t2"><span>${last.x.del ? "Deleted message" : esc(last.k === "call" ? "Call" : last.body || last.x.name || "")}</span>${x.un ? `<span class="badge" style="background:var(--tint);color:#06101f">${x.un}</span>` : `<span class="badge">${cc.msg + cc.call}</span>`}</div></div></div>`; }).join("");
        document.getElementById("pane").innerHTML = `<div class="thread-h"><div style="display:flex;gap:14px;align-items:center">${av(t.name, "lg")}<div style="flex:1"><div class="t-title3">${esc(t.name)}</div><div class="t-subhead c-3">${t.src}${t.group ? ` · group of ${t.mem}` : ""}</div></div><a class="btn" href="#">${ico("user")}Open person card</a></div>
          <div class="meta"><span>First <b>${dd(t.msgs[0].t)}</b></span><span>Last <b>${dd(t.msgs[t.msgs.length - 1].t)}</b></span><span><b class="num">${c.msg}</b> messages</span><span><b class="num">${c.call}</b> calls</span><span><b class="num">${c.media}</b> media</span><span class="num">Showing ${shown.length} of ${t.msgs.length}</span></div></div><div class="msgs">${view(shown)}</div>`;
      };
      stage.addEventListener("click", (e) => {
        const th = e.target.closest("[data-th]"); if (th) { st.th = th.dataset.th; draw(); return; }
        const o = e.target.closest("[data-open]"); if (o) detail(+o.dataset.open, o);
      });
      B.filters(bar, st, draw); draw();
      document.querySelector(".mrow.out + .mrow .bub") && 0;
      if (window.VARIANT === "drawer") detail(4, document.querySelector('[data-open="4"]'), true);
    }
  });
  function detail(i, a, inst) {
    const m = cur().msgs[i], x = m.x, dir = m.k === "notice" ? "System notice" : m.d === "out" ? "Sent" : "Received";
    const body = m.k === "image" ? `<div class="hero img-tile" style="width:100%;height:230px">${ico("image")}<em>${x.name}</em></div>` : "";
    B.sheet(`${B.head(m.k === "image" ? "Photo " + (m.d === "out" ? "sent" : "received") : m.k === "call" ? "Call" : m.k === "notice" ? "Group notice" : "Message", `${dd(m.t)}, ${m.t.slice(11, 19)} UTC · ${esc(cur().name)}`, `<span class="pill tint">${dir}</span>${x.del ? '<span class="pill warn">Deleted</span>' : ""}`)}<div class="sheet-body">${body}<h4>What was recorded</h4>${B.rec([["Record", `wa:33:${1000 + m.i}`], ["Sender", m.d === "out" ? "You (device owner)" : m.who], ["Saved contact name", m.alias || ""], ["Content", x.del ? "Deleted, text not recovered" : m.body || x.title || x.name || ""], ["File", x.name ? `${x.name} (${x.mime}, ${x.size})` : ""], ["Call", x.type ? `${x.miss ? "Missed" : "Answered"} ${x.type} call, ${x.dur ? fmtd(x.dur) : x.outcome}` : ""]])}
      <h4>Send versus receive time</h4><div class="inset"><dl class="dl"><dt>Sent by sender</dt><dd>${m.t.slice(11, 17)}${String(Math.max(0, +m.t.slice(17, 19) - 2)).padStart(2, "0")} UTC</dd><dt>Received on device</dt><dd>${m.t.slice(11, 19)} UTC</dd><dt>Read</dt><dd>${m.d === "out" ? hm(m.t) + ":" + String((+m.t.slice(17, 19) + 14) % 60).padStart(2, "0") + " UTC" : "Not recorded"}</dd></dl></div>
      ${x.path ? `<h4>Where the file is</h4><div class="raw">${esc(x.path)}</div>` : ""}<h4>Source</h4><div class="t-subhead c-2">ChatStorage.sqlite, table ZWAMESSAGE, backup 2026-CF-0105</div></div><div class="sheet-foot"><button class="btn primary" style="flex:1">Open in Story${I("chevron")}</button><button class="btn" style="flex:1">Show raw record</button></div>`, a, { instant: inst || !!window.VARIANT });
  }
  window.__ready = true;
})();

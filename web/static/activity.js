import { el, api, num, addr, addrHref, resultChip, pager, showMore, rowsFor, setPref, loading, failed, toast, phone, visit } from "./lib.js";
import { kindWord, eventLine } from "./overview.js";
import { searchBox, select, setQ, query, tools, goPage } from "./bans.js";
import { selecting } from "./move.js";
import { shell } from "./app.js";

const kinds = [["", "All kinds"], ["probe", "Probes"], ["exploit", "Exploit strings"], ["agent", "Scanner tools"], ["nohost", "Unknown names"], ["trapname", "Trap names"],
  ["web", "Web errors"], ["login", "Failed logins"], ["scan", "Port knocks"], ["ssh", "SSH"]];
const results = [["", "Any result"], ["banned", "Banned"], ["review", "Review"], ["spared", "Spared"], ["watching", "Watching"], ["would ban", "Would ban (Watch)"]];
const counted = [["banned", "bad"], ["review", "warn"], ["spared", "ok"], ["watching", "mute"], ["would ban", "info"]];
const ranges = [["", "Any time"], ["1", "Last hour"], ["24", "24 hours"], ["168", "7 days"], ["720", "30 days"]];
const worth = (w) => w >= 100 ? "+100" : w > 0 ? "+" + (Math.round(w * 10) / 10) : "";
const keys = ["kind", "q", "hours", "result"];

// a minute's heading: "09:46" today, else "18 Dec 09:46"
function minute(t) {
  const d = new Date(t * 1000), hm = d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  return d.toDateString() === new Date().toDateString() ? hm : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + " " + hm;
}

let paused = false; // kept while you move between screens

export default async function activity(main, r) {
  const q = r.q, mem = visit.now;
  const [limit, sum] = await Promise.all([rowsFor("Activity"), shell.summary || api("GET", "/api/v1/summary").catch(() => null)]);
  // only when bouncer reads CrowdSec, or a link asks for it
  const shown = sum?.crowdsec || q.get("kind") === "crowdsec" ? [...kinds, ["crowdsec", "CrowdSec alerts"]] : kinds;
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  const filters = query(q, keys);
  const liveBtn = el("button", { type: "button", class: "btn", onclick: () => { paused = !paused; drawLive(); if (!paused) draw(); } });
  const drawLive = () => {
    liveBtn.setAttribute("aria-pressed", String(!paused));
    liveBtn.replaceChildren(el("span", { class: "dot " + (paused ? "d-off" : "d-ok d-new"), "aria-hidden": "true" }), paused ? "Paused" : "Live");
    liveBtn.title = paused ? "The list stays as it is. Press to follow new lines again." : "New lines come in every 10 seconds. Press to pause.";
  };
  drawLive();
  const counts = el("div", { class: "row counts", style: "gap: 8px", "aria-live": "polite" });
  const pick = (label, opts, k) => select(label, opts, q.get(k) || "", (v) => setQ("activity", k, v));
  main.append(
    el("header", { class: "row top" },
      el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Activity"), el("p", { class: "muted" }, "Everything bouncer saw, as it comes in")), liveBtn),
    tools("Filter activity", searchBox(q, "activity", "Search activity", "Address, path or name"), null,
      [pick("Kind", shown, "kind"), pick("Result", results, "result"), pick("Time", ranges, "hours")]),
    counts);
  const box = el("div", {}, loading());
  main.append(box);
  const load = (offset, lim) => api("GET", `/api/v1/activity?offset=${offset}&limit=${lim}&` + filters.toString());

  const row = (e) => el("a", { href: addrHref(e.ip), class: "li act", style: "color: var(--tx); text-decoration: none" },
    el("span", { class: "chip c-mute kind" }, kindWord(e.kind)),
    el("span", { class: "mono ip" }, addr(e.ip), e.country && e.country !== "??" ? el("span", { class: "small muted" }, " " + e.country) : null),
    el("span", { class: "mono small what" }, eventLine(e)),
    el("span", { class: "small muted worth" }, worth(e.worth)),
    resultChip(e.result, e.score));
  // rows under a heading per minute; last is the minute the list ends with, so more rows join it
  let last = null;
  const rows = (items) => items.flatMap((e) => {
    const m = minute(e.time), out = [];
    if (m !== last) out.push(el("div", { class: "li", style: "background: var(--sf2); padding-top: 8px; padding-bottom: 8px" }, el("h2", { style: "font-size: 13px; color: var(--tx2)" }, m)));
    last = m;
    out.push(row(e));
    return out;
  });

  let extended = phone() && mem.rows > limit;
  async function draw() {
    let data;
    try { data = await load((page - 1) * limit, extended ? mem.rows : limit); } catch (e) { box.replaceChildren(failed(e)); return; }
    const c = data.results || {};
    counts.replaceChildren(...counted.map(([k, kind], i) => el("a", { href: "#/activity?result=" + encodeURIComponent(k), class: "chip c-" + kind + (c[k] || !i ? "" : " desk"), style: "text-decoration: none" }, num(c[k]) + " " + k)),
      el("span", { class: "small muted" }, "addresses, last hour"));
    if (!data.total) {
      box.replaceChildren(el("p", { class: "card empty" }, [...filters].length ? "Nothing matches. Clear the search or the filters." : "Nothing seen yet."));
      return;
    }
    last = null;
    const list = el("section", { class: "card", "aria-label": "Activity", style: "display: flex; flex-direction: column" }, rows(data.items));
    let shown = data.items.length;
    const pg = () => pager({ total: data.total, offset: data.offset, limit, list: "Events", exportHref: "/api/v1/activity?export=csv&" + filters.toString(),
      onPage: (p) => goPage("activity", p, phone()), onRows: async (v) => { await setPref("rowsActivity", v); goPage("activity", 1); } });
    if (phone()) {
      const more = () => showMore(shown, data.total - data.offset, async () => {
        try {
          const next = await load(data.offset + shown, limit);
          list.lastChild?.remove();
          extended = true;
          list.append(...rows(next.items));
          mem.rows = shown += next.items.length; // for when you come back
          const m = more(); if (m) list.append(m);
        } catch (e) { toast(e.message, true); }
      }, () => goPage("activity", Math.floor((data.offset + shown) / limit) + 1, true));
      const m = more(); if (m) list.append(m);
      if (data.offset) list.append(pg());
    } else if (data.total > limit || page > 1) list.append(pg());
    box.replaceChildren(list);
  }
  await draw();
  // live: page 1 refreshes by itself every 10 s, unless paused, the phone list was extended, you are
  // using something in it or reading further down: new lines would move it under your eyes
  const t = setInterval(() => { if (!paused && page === 1 && !extended && !box.contains(document.activeElement) && !selecting(box) && box.getBoundingClientRect().top >= 0) draw(); }, 10000);
  return () => clearInterval(t);
}

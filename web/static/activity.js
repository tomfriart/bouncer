import { el, api, num, addr, addrHref, resultChip, pager, showMore, rowsFor, setPref, go, loading, failed, toast, phone } from "./lib.js";
import { kindWord, eventLine } from "./overview.js";
import { searchBox, select, setQ, query } from "./bans.js";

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
  const q = r.q;
  const limit = await rowsFor("Activity");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  const filters = query(q, keys);
  const liveBtn = el("button", { type: "button", class: "btn", onclick: () => { paused = !paused; drawLive(); if (!paused) draw(); } });
  const drawLive = () => {
    liveBtn.setAttribute("aria-pressed", String(!paused));
    liveBtn.replaceChildren(el("span", { class: "dot " + (paused ? "d-off" : "d-ok d-new"), "aria-hidden": "true" }), paused ? "Paused" : "Live");
    liveBtn.title = paused ? "The list stays as it is. Press to follow new lines again." : "New lines come in every 10 seconds. Press to pause.";
  };
  drawLive();
  const counts = el("div", { class: "row", style: "gap: 8px", "aria-live": "polite" });
  main.append(
    el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
      el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Activity"), el("p", { class: "muted" }, "Everything bouncer saw, as it comes in")), liveBtn),
    el("div", { role: "toolbar", "aria-label": "Filter activity", class: "row", style: "gap: 10px" },
      searchBox(q, "activity", "Search activity", "Address, path or name"),
      select("Kind", kinds, q.get("kind") || "", (v) => setQ("activity", q, "kind", v)),
      select("Result", results, q.get("result") || "", (v) => setQ("activity", q, "result", v)),
      select("Time", ranges, q.get("hours") || "", (v) => setQ("activity", q, "hours", v))),
    counts);
  const box = el("div", {}, loading());
  main.append(box);
  const load = (offset, lim) => api("GET", `/api/v1/activity?offset=${offset}&limit=${lim}&` + filters.toString());

  const row = (e) => el("a", { href: addrHref(e.ip), class: "li", style: "color: var(--tx); text-decoration: none" },
    el("span", { class: "chip c-mute", style: "width: 116px; justify-content: center; box-sizing: border-box" }, kindWord(e.kind)),
    el("span", { class: "mono", style: "flex: 0 0 140px; overflow-wrap: anywhere" }, addr(e.ip), e.country && e.country !== "??" ? el("span", { class: "small muted" }, " " + e.country) : null),
    el("span", { class: "mono small", style: "flex: 1 1 220px; overflow-wrap: anywhere" }, eventLine(e)),
    el("span", { class: "small muted", style: "width: 64px" }, worth(e.worth)),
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

  let extended = false;
  async function draw() {
    let data;
    try { data = await load((page - 1) * limit, limit); } catch (e) { box.replaceChildren(failed(e)); return; }
    const c = data.results || {};
    counts.replaceChildren(...counted.map(([k, kind]) => el("a", { href: "#/activity?result=" + encodeURIComponent(k), class: "chip c-" + kind, style: "text-decoration: none" }, num(c[k]) + " " + k)),
      el("span", { class: "small muted" }, "addresses, last hour"));
    if (!data.total) {
      box.replaceChildren(el("p", { class: "card empty" }, [...filters].length ? "Nothing matches. Clear the search or the filters." : "Nothing seen yet."));
      return;
    }
    last = null;
    const list = el("section", { class: "card", "aria-label": "Activity", style: "display: flex; flex-direction: column" }, rows(data.items));
    let shown = data.items.length;
    const toPage = (p) => { const n = new URLSearchParams(q); p > 1 ? n.set("page", p) : n.delete("page"); go("activity", n); };
    const pg = () => pager({ total: data.total, offset: data.offset, limit, list: "Events", exportHref: "/api/v1/activity?export=csv&" + filters.toString(),
      onPage: toPage, onRows: async (v) => { await setPref("rowsActivity", v); go("activity", filters); } });
    if (phone()) {
      const more = () => showMore(shown, data.total - data.offset, async () => {
        try {
          const next = await load(data.offset + shown, limit);
          list.lastChild?.remove();
          extended = true;
          list.append(...rows(next.items));
          shown += next.items.length;
          const m = more(); if (m) list.append(m);
        } catch (e) { toast(e.message, true); }
      }, () => toPage(Math.floor((data.offset + shown) / limit) + 1));
      const m = more(); if (m) list.append(m);
      if (data.offset) list.append(pg());
    } else if (data.total > limit || page > 1) list.append(pg());
    box.replaceChildren(list);
  }
  await draw();
  // live: page 1 refreshes by itself every 10 s, unless paused, the phone list was
  // extended or you are using something in it
  const t = setInterval(() => { if (!paused && page === 1 && !extended && !box.contains(document.activeElement)) draw(); }, 10000);
  return () => clearInterval(t);
}

import { el, api, when, addr, place, addrLink, addrHref, resultChip, chip, pager, showMore, rowsFor, setPref, go, loading, failed, toast } from "./lib.js";
import { kindWord, eventLine } from "./overview.js";
import { searchBox, select, setQ, query } from "./bans.js";

const kinds = [["", "All kinds"], ["probe", "Probes"], ["exploit", "Exploit strings"], ["agent", "Scanner tools"], ["nohost", "Unknown names"], ["trapname", "Trap names"],
  ["web", "Web errors"], ["login", "Failed logins"], ["scan", "Port knocks"], ["ssh", "SSH"]];
const ranges = [["", "Any time"], ["1", "Last hour"], ["24", "24 hours"], ["168", "7 days"], ["720", "30 days"]];
const worth = (w) => w >= 100 ? "+100" : w > 0 ? "+" + (Math.round(w * 10) / 10) : "";

export default async function activity(main, r) {
  const q = r.q;
  const limit = await rowsFor("Activity");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  const filters = query(q, ["kind", "q", "hours"]);
  main.append(
    el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Activity"), el("p", { class: "muted" }, "Everything bouncer saw, as it comes in. Now: what its address is now.")),
    el("div", { role: "toolbar", "aria-label": "Filter activity", class: "row", style: "gap: 10px" },
      searchBox(q, "activity", "Search activity", "Address, path or name"),
      select("Kind", kinds, q.get("kind") || "", (v) => setQ("activity", q, "kind", v)),
      select("Time", ranges, q.get("hours") || "", (v) => setQ("activity", q, "hours", v))));
  const box = el("div", {}, loading());
  main.append(box);
  const load = (offset, lim) => api("GET", `/api/v1/activity?offset=${offset}&limit=${lim}&` + filters.toString());

  let extended = false;
  async function draw() {
    let data;
    try { data = await load((page - 1) * limit, limit); } catch (e) { box.replaceChildren(failed(e)); return; }
    if (!data.total) {
      box.replaceChildren(el("p", { class: "card empty" }, [...filters].length ? "Nothing matches. Clear the search, kind or time." : "Nothing seen yet."));
      return;
    }
    const table = el("section", { class: "card desk", "aria-label": "Events" },
      el("div", { class: "scroll" }, el("table", { class: "t" },
        el("thead", {}, el("tr", {}, ["Time", "Kind", "Address", "What", "Adds", "Now"].map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", {}, data.items.map((e) => el("tr", {},
          el("td", { class: "muted nowrap" }, when(e.time) + (when(e.time).includes(":") ? "" : " " + new Date(e.time * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" }))),
          el("td", {}, chip(kindWord(e.kind), "mute")),
          el("td", {}, addrLink(e.ip), place(e.country) ? el("span", { class: "small muted" }, " " + e.country) : null),
          el("td", { class: "small mono wrap" }, eventLine(e)),
          el("td", { class: "nowrap" }, worth(e.worth)),
          el("td", {}, resultChip(e.result, e.score))))))),
      pager({ total: data.total, offset: data.offset, limit, list: "Events", exportHref: "/api/v1/activity?export=csv&" + filters.toString(),
        onPage: (p) => { const n = new URLSearchParams(q); p > 1 ? n.set("page", p) : n.delete("page"); go("activity", n); },
        onRows: async (v) => { await setPref("rowsActivity", v); go("activity", filters); } }));
    const mrow = (e) => el("a", { href: addrHref(e.ip), class: "li", style: "color: var(--tx); align-items: flex-start; flex-wrap: nowrap" },
      el("div", { class: "col", style: "gap: 4px; flex: 1; min-width: 0" },
        el("span", { class: "row", style: "gap: 6px" }, chip(kindWord(e.kind), "mute"), el("span", { class: "mono", style: "font-weight: 600" }, addr(e.ip))),
        el("span", { class: "small mono wrap" }, eventLine(e))),
      el("div", { class: "col small", style: "gap: 4px; text-align: right; align-items: flex-end" }, el("span", { class: "muted" }, when(e.time)), resultChip(e.result, e.score)));
    const list = el("section", { class: "card mob", "aria-label": "Events", style: "flex-direction: column" }, data.items.map(mrow));
    let shown = data.items.length;
    const more = () => showMore(shown, data.total - data.offset, async () => {
      try {
        const next = await load(data.offset + shown, limit);
        list.lastChild?.remove();
        extended = true;
        list.append(...next.items.map(mrow));
        shown += next.items.length;
        const m = more(); if (m) list.append(m);
      } catch (e) { toast(e.message, true); }
    }, () => { const n = new URLSearchParams(q); n.set("page", Math.floor((data.offset + shown) / limit) + 1); go("activity", n); });
    const m = more(); if (m) list.append(m);
    box.replaceChildren(table, list);
  }
  await draw();
  // live: page 1 refreshes by itself every 10 s, unless the phone list was
  // extended or you are using something in it
  const t = setInterval(() => { if (page === 1 && !extended && !box.contains(document.activeElement)) draw(); }, 10000);
  return () => clearInterval(t);
}

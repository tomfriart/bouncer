import { el, api, num, when, ends, addr, addrLink, chip, place, searchIcon, pager, showMore, rowsFor, setPref, go, card, confirmDo, plural, loading, failed, toast, ruleWords, certainRules, countryName } from "./lib.js";

export function banKind(b) {
  const c = b.category || (b.source === "manual" ? "manual" : b.rule === "range" ? "range" : certainRules.has(b.rule) ? "certain" : "uncertain");
  return { manual: chip("by hand", "mute"), range: chip("range", "info"), certain: chip("certain", "bad") }[c] || chip("uncertain", "warn");
}
const categories = [["", "Any category"], ["certain", "Certain"], ["uncertain", "Uncertain"], ["range", "Range"], ["manual", "By hand"]];
const networks = [["", "Any network"], ["hosting", "Hosting"], ["home", "Home and mobile"]];
const states = [["banned", "Banned"], ["ended", "Ended"], ["pardoned", "Pardoned"]];
const ranges = [["", "Any time"], ["1", "Last hour"], ["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["2160", "90 days"], ["8760", "1 year"]];
// several kinds is a choice only when a link asks for it: such bans are from before 0.28
const evidence = (cur) => [["", "Any evidence"], ...Object.entries(ruleWords).filter(([k]) => k !== "multi" || k === cur)];

// query is the API query for a list's filters, without the page
export function query(q, keys) {
  const p = new URLSearchParams();
  for (const k of keys) if (q.get(k)) p.set(k, q.get(k));
  return p;
}

// a search box that waits for typing to stop, then puts q in the hash
let typing = null; // the box being typed in when the search redrew the screen: the new box takes over
export function searchBox(q, path, label, placeholder) {
  let t;
  const send = () => {
    clearTimeout(t);
    const at = location.hash;
    t = setTimeout(() => { if (location.hash !== at) return; const n = new URLSearchParams(q); input.value ? n.set("q", input.value) : n.delete("q"); n.delete("page"); typing = { path, input }; go(path, n); }, 350);
  };
  const input = el("input", { "aria-label": label, placeholder, value: q.get("q") || "", style: "border: 0; outline: 0; background: transparent; color: inherit; font: inherit; flex: 1; min-width: 0", oninput: send });
  if (typing && typing.path === path) {
    const old = typing.input;
    typing = null;
    input.value = old.value; // and what was typed while the list loaded
    const at = old.selectionStart ?? input.value.length;
    setTimeout(() => { input.focus({ preventScroll: true }); input.setSelectionRange(at, at); }, 0);
    if (old.value !== (q.get("q") || "")) send();
  }
  return el("label", { class: "in", style: "display: flex; align-items: center; gap: 8px; flex: 1 1 260px" }, searchIcon(), input);
}

export function seg(label, opts, cur, onPick) {
  return el("div", { class: "seg", role: "radiogroup", "aria-label": label }, opts.map(([v, l]) =>
    el("button", { type: "button", role: "radio", "aria-checked": v === cur, class: v === cur ? "on" : null, onclick: () => onPick(v) }, l)));
}

export function select(label, opts, cur, onPick) {
  return el("select", { class: "in", "aria-label": label, onchange: (e) => onPick(e.target.value) }, opts.map(([v, l]) => el("option", { value: v, selected: v === cur }, l)));
}

// setQ changes one filter and goes back to page 1
export const setQ = (path, q, k, v) => { const n = new URLSearchParams(q); v ? n.set(k, v) : n.delete(k); n.delete("page"); go(path, n); };

function banDialog(done) {
  const net = el("input", { class: "in", required: true, placeholder: "203.0.113.5 or 203.0.113.0/24", autocomplete: "off" });
  const note = el("input", { class: "in", placeholder: "why, for you later" });
  const len = el("select", { class: "in" }, [["1", "1 day"], ["7", "7 days"], ["30", "30 days"], ["365", "1 year"], ["", "For good"]].map(([v, l]) => el("option", { value: v, selected: v === "30" }, l)));
  const widen = el("input", { type: "checkbox" });
  const d = el("dialog", { "aria-labelledby": "bdh" }, el("form", { class: "pad col", method: "dialog", onsubmit: async (e) => {
    e.preventDefault();
    const days = len.value ? parseInt(len.value, 10) : null;
    try {
      await api("POST", "/api/v1/bans", { network: net.value.trim(), note: note.value.trim(), expires: days ? Math.floor(Date.now() / 1000) + days * 86400 : null, widen: widen.checked });
      d.close(); toast("Banned " + net.value.trim()); done();
    } catch (err) { toast(err.message, true); }
  } },
  el("h2", { id: "bdh" }, "Ban an address"),
  el("label", { class: "f" }, "Address or range", net), el("label", { class: "f" }, "Note", note), el("label", { class: "f" }, "For", len),
  el("label", { class: "row small", style: "gap: 8px" }, widen, "Ban the whole /24 (IPv4) or /48 (IPv6) around it"),
  el("div", { class: "row", style: "justify-content: flex-end" }, el("button", { type: "button", class: "btn", onclick: () => d.close() }, "Cancel"), el("button", { class: "btn p" }, "Ban"))));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  net.focus();
}

// importDialog imports a list of bans, or downloads this one for another bouncer.
// A chosen file is only looked at first: what it would do shows before Import.
function importDialog(done) {
  let list = null, asked = 0; // the file's name and text; the newest question to the server
  const says = el("div", { class: "small", role: "status" });
  const len = el("select", { class: "in", onchange: () => look() }, [["1", "1 day"], ["7", "7 days"], ["30", "30 days"], ["365", "1 year"]].map(([v, l]) => el("option", { value: v, selected: v === "30" }, l)));
  const lenBox = el("label", { class: "f", style: "display: none" }, "How long a plain list's bans last", len);
  const file = el("input", { class: "in", type: "file", accept: ".json,.txt,.csv", style: "padding: 8px 12px; height: auto", onchange: async () => {
    const f = file.files[0], n = ++asked;
    list = null;
    if (!f) { show(); return; }
    try { const text = await f.text(); if (n === asked) { list = { name: f.name, text }; look(); } } catch (e) { if (n === asked) show(null, "Couldn't read this file: " + e.message); }
  } });
  const yes = el("button", { class: "btn p", style: "display: none" }, "Import");
  const what = (r) => [r.added ? plural(r.added, "new ban") : "", r.extended ? num(r.extended) + " made longer" : ""].filter(Boolean).join(", ");
  const body = () => ({ ...list, days: parseInt(len.value, 10) });
  // show says what the list would do, or what is wrong with it
  const show = (r, err) => {
    const n = r ? r.added + r.extended : 0;
    lenBox.style.display = list && !list.text.trim().startsWith("{") ? "" : "none";
    yes.style.display = n ? "" : "none";
    yes.textContent = "Import " + plural(n, "ban");
    yes.disabled = false;
    says.style.color = err ? "var(--bad)" : "";
    says.replaceChildren(...(err ? [err] : !r ? [] : [
      el("p", {}, (n ? what(r) : "Nothing to import") + "." + (r.skippedCount ? ` Skips ${num(r.skippedCount)}:` : "")),
      r.skippedCount ? el("ul", { style: "margin: 6px 0 0; padding-left: 18px" }, r.skipped.slice(0, 5).map((x) => el("li", { class: "wrap" }, addr(x.network) + ": " + x.why)),
        r.skippedCount > 5 ? el("li", {}, `and ${num(r.skippedCount - 5)} more`) : null) : ""]));
  };
  const look = async () => {
    const n = ++asked;
    show();
    try { const r = await api("POST", "/api/v1/bans/import", body()); if (n === asked) show(r); } catch (e) { if (n === asked) show(null, e.message); }
  };
  const d = el("dialog", { "aria-labelledby": "mvh" }, el("form", { class: "pad col", method: "dialog", onsubmit: async (e) => {
    e.preventDefault();
    if (yes.style.display) return; // Enter, with nothing to import
    yes.disabled = true;
    try { const r = await api("POST", "/api/v1/bans/import", { ...body(), apply: true }); d.close(); toast(`Imported ${what(r) || "nothing"}.`); done(); } catch (err) { show(null, err.message); }
  } },
  el("h2", { id: "mvh" }, "Import bans"),
  el("label", { class: "f" }, "File", file, el("span", { class: "small muted", style: "font-weight: 400" }, "A list from another bouncer, or one address or range per line.")),
  lenBox, says,
  el("p", { class: "small" }, el("a", { href: "/api/v1/bans/export", download: "" }, "Download this list"), " to import it into another bouncer."),
  el("div", { class: "row", style: "justify-content: flex-end" }, el("button", { type: "button", class: "btn", onclick: () => d.close() }, "Cancel"), yes)));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
}

// everyMatch is every address a filter finds, not only the page shown
async function everyMatch(filters) {
  const nets = new Set();
  for (let offset = 0, total = 1; offset < total; offset += 200) {
    const p = await api("GET", `/api/v1/bans?offset=${offset}&limit=200&` + filters.toString());
    p.items.forEach((b) => nets.add(b.network));
    total = p.total;
  }
  return [...nets];
}

// unbanAll lifts every ban a filter finds, once one is set
function unbanAll(total, filters, done) {
  const one = total === 1;
  return el("div", { class: "row", style: "margin-bottom: 12px" }, el("span", { class: "small muted" }, one ? "1 ban matches." : `${num(total)} bans match.`),
    el("button", { type: "button", class: "btn s d", onclick: async () => {
      let nets;
      try { nets = await everyMatch(filters); } catch (e) { toast(e.message, true); return; }
      if (!nets.length) { done(); return; }
      confirmDo(nets.length === 1 ? "Unban it? bouncer bans it again only if it does something new. It learns nothing from this."
        : `Unban all ${num(nets.length)}? bouncer bans them again only if they do something new. It learns nothing from this.`, "Unban", async () => {
        try {
          const r = await api("POST", "/api/v1/bans/unban", { networks: nets });
          toast(`Unbanned ${num(r.unbanned)}.` + (r.missing ? ` ${num(r.missing)} had ended already.` : ""));
        } catch (e) { toast(e.message, true); }
        done();
      });
    } }, one ? "Unban it" : "Unban all " + num(total)));
}

// protectedHits puts who would be banned now, were they not protected, above the list
async function protectedHits(list) {
  let box = null;
  const rows = (await api("GET", "/api/v1/pending")).protected.map((d) => {
    const row = el("div", { class: "li" }, el("div", { class: "sp", style: "min-width: 0" }, addrLink(d.network),
      el("div", { class: "small wrap" }, `${ruleWords[d.rule] || d.rule}. Not banned: ${d.protected}.`)),
    el("button", { type: "button", class: "btn s", "aria-label": "Dismiss " + addr(d.network), onclick: async () => {
      try { await api("POST", "/api/v1/pending/dismiss", { network: d.network }); } catch (e) { if (e.status !== 404) { toast(e.message, true); return; } }
      row.remove();
      if (!box.querySelector(".li")) box.remove();
    } }, "Dismiss"));
    return row;
  });
  if (rows.length) list.before(box = card("Would be banned, but protected", null, rows));
}

export default async function bans(main, r) {
  const q = r.q, state = q.get("state") || "banned";
  const limit = await rowsFor("Bans");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  const keys = ["state", "q", "hours", "category", "rule", "network", "country"], filters = query(q, keys);
  const narrowed = keys.some((k) => k !== "state" && q.get(k)), again = () => go("bans", q);
  const sub = el("p", { class: "muted" }, "…");
  const stateSeg = seg("State", states, state, (v) => setQ("bans", q, "state", v === "banned" ? "" : v));
  main.append(
    el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
      el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Bans"), sub),
      el("div", { class: "row", style: "gap: 8px" }, el("button", { type: "button", class: "btn", onclick: () => importDialog(again) }, "Import"),
        el("button", { type: "button", class: "btn p", onclick: () => banDialog(again) }, "+ Ban an address"))),
    el("div", { role: "toolbar", "aria-label": "Filter bans", class: "row", style: "gap: 10px" },
      searchBox(q, "bans", "Search bans", "Address, owner, country or reason"),
      stateSeg,
      select("Category", categories, q.get("category") || "", (v) => setQ("bans", q, "category", v)),
      select("Evidence", evidence(q.get("rule")), q.get("rule") || "", (v) => setQ("bans", q, "rule", v)),
      select("Network", networks, q.get("network") || "", (v) => setQ("bans", q, "network", v)),
      q.get("country") ? select("Country", [["", "Any country"], [q.get("country"), countryName(q.get("country"))]], q.get("country"), (v) => setQ("bans", q, "country", v)) : null, // a link from the map
      select("Time", ranges, q.get("hours") || "", (v) => setQ("bans", q, "hours", v))));
  const box = el("div", {}, loading());
  main.append(box);
  if (state === "banned" && !narrowed && page === 1) protectedHits(box).catch(() => {});

  Promise.all(["banned", "ended", "pardoned"].map((s) => api("GET", `/api/v1/bans?offset=0&limit=1&state=${s}` + (s === "banned" ? "" : "&hours=720")).then((x) => x.total)))
    .then(([b, e, p]) => { stateSeg.firstChild.textContent = "Banned " + num(b); sub.textContent = `${num(b)} banned · ${num(e)} ended and ${num(p)} pardoned in the last 30 days`; }).catch(() => {});

  const load = (offset, lim) => api("GET", `/api/v1/bans?offset=${offset}&limit=${lim}&` + filters.toString());
  let data;
  try { data = await load((page - 1) * limit, limit); } catch (e) { box.replaceChildren(failed(e)); return; }
  const exportHref = "/api/v1/bans?export=csv&" + filters.toString();
  const when2 = (b) => state === "pardoned" ? b.unbanned : state === "ended" ? b.expires : b.created;
  const endsCell = (b) => state === "banned" ? ends(b.expires) : state === "ended" ? "ended " + when(b.expires) : "pardoned " + when(b.unbanned);
  if (!data.total) {
    box.replaceChildren(el("p", { class: "card empty" }, narrowed ? "Nothing matches. Clear the search or the filters." : state === "banned" ? "Nothing is banned." : "Nothing here in this time."));
    return;
  }
  const owner = (b) => place(b.owner, b.country);
  const netWord = (b) => b.hosting ? "hosting" : b.owner ? "home" : "";
  const table = el("section", { "aria-label": "Bans", class: "card desk" },
    el("div", { class: "scroll" }, el("table", { class: "t" },
      el("thead", {}, el("tr", {}, ["Address", "Owner", "Why", "Since", state === "banned" ? "Ends" : "Ended", "Dropped"].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, data.items.map((b) => el("tr", {},
        el("td", {}, addrLink(b.network), b.coveredBy ? el("div", { class: "small muted" }, "inside " + addr(b.coveredBy)) : null),
        el("td", {}, owner(b) || el("span", { class: "muted" }, "unknown"), netWord(b) ? el("div", { class: "small muted" }, netWord(b)) : null),
        el("td", { class: "wrap" }, banKind(b), " ", el("span", { class: "small" }, b.reason || b.note), b.protected ? el("div", { class: "small", style: "color: var(--warn)" }, "not applied: " + b.protected) : null),
        el("td", { class: "muted nowrap" }, when(b.created)),
        el("td", { class: "muted nowrap" }, endsCell(b)),
        el("td", { class: "nowrap" }, num(b.blocked))))))),
    pager({ total: data.total, offset: data.offset, limit, list: "Bans", exportHref,
      onPage: (p) => { const n = new URLSearchParams(q); p > 1 ? n.set("page", p) : n.delete("page"); go("bans", n); },
      onRows: async (n) => { await setPref("rowsBans", n); go("bans", query(q, keys)); } }));

  const mrow = (b) => el("a", { href: "#/address/" + encodeURIComponent(addr(b.network)), class: "li", style: "color: var(--tx); align-items: flex-start; flex-wrap: nowrap" },
    el("div", { class: "col", style: "gap: 4px; flex: 1; min-width: 0" }, el("span", { class: "mono", style: "font-weight: 600" }, addr(b.network)),
      el("span", { class: "small muted" }, place(owner(b), netWord(b)) || "owner unknown"), el("span", { class: "small wrap" }, banKind(b), " ", b.reason || b.note)),
    el("div", { class: "col small muted", style: "gap: 4px; text-align: right" }, el("span", {}, when(when2(b))), el("span", {}, state === "banned" ? ends(b.expires).replace(/^in /, "") : "")));
  const list = el("section", { "aria-label": "Bans", class: "card mob", style: "flex-direction: column" }, data.items.map(mrow));
  let shown = data.items.length, offset = data.offset;
  const moreBtn = () => showMore(shown, data.total - offset, async () => {
    try {
      const next = await load(offset + shown, limit);
      list.lastChild?.remove();
      list.append(...next.items.map(mrow));
      shown += next.items.length;
      const m = moreBtn(); if (m) list.append(m);
    } catch (e) { toast(e.message, true); }
  }, () => { const n = new URLSearchParams(q); n.set("page", Math.floor((offset + shown) / limit) + 1); go("bans", n); });
  const m = moreBtn(); if (m) list.append(m);
  if (offset) list.append(pager({ total: data.total, offset, limit, list: "Bans", onPage: (p) => { const n = new URLSearchParams(q); n.set("page", p); go("bans", n); }, onRows: async (n) => { await setPref("rowsBans", n); go("bans", filters); } }));
  box.replaceChildren(...(state === "banned" && narrowed ? [unbanAll(data.total, filters, again)] : []), table, list);
}

import { el, api, agoText, num, plural, addr, chip, phone, pager, showMore, rowsFor, setPref, go, confirmDo, loading, failed, toast, reload as reloadIf, later, visit, asTyped } from "./lib.js";
import { goPage } from "./bans.js";

// the kinds, in the order of the filter: [hash value, filter label, chip text, chip colour]
const kinds = [["allowed", "Allowed", "allowed", "ok"], ["home", "Home", "home", "ok"], ["mail", "Mail providers", "mail provider", "ok"],
  ["person", "People", "person", "warn"], ["regular", "Regular visitors", "regular", "info"]];
const kindOf = Object.fromEntries(kinds.map((k) => [k[0], k]));

function date(t) {
  const d = new Date(t * 1000);
  const o = { day: "numeric", month: "short" };
  if (d.getFullYear() !== new Date().getFullYear()) o.year = "numeric";
  return d.toLocaleDateString("en-GB", o);
}
const isNet = (s) => s.includes("/") || /^[\d.:a-fA-F]+$/.test(s) && /[.:]/.test(s);
const reload = () => reloadIf("never");

function allowForm() {
  const net = el("input", { class: "in mono", name: "network", required: true, placeholder: "203.0.113.5 or 2001:db8::/48", autocomplete: "off", ...asTyped, "data-typed": "net" });
  const note = el("input", { class: "in", name: "note", placeholder: "My other server", maxlength: 200, "data-typed": "note" });
  const day = el("input", { class: "in", type: "date", min: new Date(Date.now() + 86400000).toISOString().slice(0, 10), "data-typed": "day" });
  const dayBox = el("label", { class: "f", style: "flex: 0 1 170px; display: none" }, "End date", day);
  const len = el("select", { class: "in", "data-typed": "len", onchange: () => { dayBox.style.display = len.value === "date" ? "" : "none"; day.required = len.value === "date"; } },
    [["", "Always"], ["1", "1 day"], ["30", "30 days"], ["date", "A date…"]].map(([v, l]) => el("option", { value: v }, l)));
  return el("form", { class: "card pad row", style: "gap: 10px; align-items: flex-end", "aria-label": "Allow an address", onsubmit: async (e) => {
    e.preventDefault();
    let expires = null;
    if (len.value === "date") {
      const [y, m, d] = day.value.split("-").map(Number);
      expires = Math.floor(new Date(y, m - 1, d, 23, 59, 59).getTime() / 1000); // the end of that day
    } else if (len.value) expires = Math.floor(Date.now() / 1000) + parseInt(len.value, 10) * 86400;
    try {
      const r = await api("POST", "/api/v1/allow", { network: net.value.trim(), note: note.value.trim(), expires });
      toast("Allowed " + addr(r.network || net.value.trim()) + (r.unbanned?.length ? ". Unbanned " + r.unbanned.map(addr).join(", ") : ""));
      e.target.reset(); // sent: nothing of it to keep
      reload();
    } catch (err) { toast(err.message, true); }
  } },
  el("label", { class: "f", style: "flex: 1 1 200px" }, "Address or range", net),
  el("label", { class: "f", style: "flex: 2 1 240px" }, "Why", note),
  el("label", { class: "f", style: "flex: 0 1 160px" }, "Until", len), dayBox,
  el("button", { type: "submit", class: "btn p" }, "Allow"));
}

// the mail providers to allow, and their state
async function mailDialog() {
  let m;
  try { m = await api("GET", "/api/v1/mailproviders"); } catch (e) { toast(e.message, true); return; }
  const d = el("dialog", { "aria-labelledby": "mph" }, el("div", { class: "pad col" },
    el("h2", { id: "mph" }, "Mail providers"),
    el("p", { class: "small muted" }, m.active
      ? "This server receives mail. The networks these providers send mail from are never banned. They are looked up every day."
      : "This server receives no mail (25/tcp isn't a service), so these aren't used. They count once it does."),
    el("div", { class: "col", style: "gap: 0" }, m.providers.map((p) => el("label", { class: "row", style: "gap: 10px; min-height: 44px; flex-wrap: nowrap" },
      el("input", { type: "checkbox", checked: p.on, style: "width: 20px; height: 20px; accent-color: var(--ac)", onchange: async (e) => {
        try {
          await api("PUT", "/api/v1/mailproviders", { id: p.id, on: e.target.checked });
          toast(e.target.checked ? "Allowed " + p.name + ". Looking it up." : p.name + " is no longer allowed.");
          changed = true;
        } catch (err) { e.target.checked = !e.target.checked; toast(err.message, true); }
      } }),
      el("span", { class: "sp" }, p.name),
      p.error ? el("span", { class: "small", style: "color: var(--bad)" }, p.error)
        : el("span", { class: "small muted" }, p.on ? (p.updated ? plural(p.networks, "range") + ", " + agoText(p.updated) : "not looked up yet") : "")))),
    el("div", { class: "row", style: "justify-content: flex-end" },
      el("button", { type: "button", class: "btn", onclick: async () => {
        try { await api("POST", "/api/v1/mailproviders/refresh"); toast("Looking them up."); changed = true; } catch (e) { toast(e.message, true); }
      } }, "Look up again"),
      el("button", { type: "button", class: "btn p", onclick: () => d.close() }, "Done"))));
  let changed = false;
  d.addEventListener("close", () => { d.remove(); if (changed) later("never", 1500); });
  document.body.append(d);
  d.showModal();
}

// Cloudflare's networks: allowed or not, and the button to change that
function cloudflareRow(cf) {
  const put = (on, done) => async () => {
    try { await api("PUT", "/api/v1/cloudflare", { on }); toast(done); later("never", 1500); } catch (e) { toast(e.message, true); }
  };
  const nets = plural(cf.networks, "range");
  const button = (label, name, onclick) => el("button", { type: "button", class: "btn s", style: "width: 80px", "aria-label": name, onclick }, label);
  if (!cf.on) return { k: "allowed", off: true, entry: "Cloudflare", until: "",
    note: "For sites behind Cloudflare. Certificate checks never count, also without this.",
    act: button("Allow", "Allow Cloudflare", () => confirmDo(`Never ban Cloudflare? Its ${nets} then pass every ban, country and network block. So do attackers who come through Cloudflare: only your sites' own protection stops those.`,
      "Allow", put(true, "Allowed Cloudflare."))) };
  const look = cf.error ? "lookup failing: " + cf.error + "; the last known ranges stay allowed" : cf.updated ? "checked " + agoText(cf.updated) : "not looked up yet";
  return { k: "allowed", entry: "Cloudflare", note: nets + ", " + look, bad: cf.error, until: "always",
    act: button("Remove", "Remove Cloudflare", () => confirmDo("Remove Cloudflare from the never-ban list? Its addresses can be banned again, and bans still running on them count again.",
      "Remove", put(false, "Removed Cloudflare."))) };
}

export default async function never(main, r) {
  const q = r.q, kind = kindOf[q.get("kind")] ? q.get("kind") : "", mem = visit.now;
  main.append(el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Never ban"),
    el("p", { class: "muted" }, "Allowed, home and mail providers are never banned. People and regular visitors go to review instead of a ban.")),
  allowForm());
  const box = el("div", { class: "col", style: "gap: 16px" }, loading());
  main.append(box);

  let nb, allow, mail, sum, cf;
  try {
    [nb, allow, mail, sum, cf] = await Promise.all([api("GET", "/api/v1/neverban"), api("GET", "/api/v1/allow"),
      api("GET", "/api/v1/mailproviders").catch(() => null), api("GET", "/api/v1/summary").catch(() => ({})),
      api("GET", "/api/v1/cloudflare").catch(() => null)]);
  } catch (e) { box.replaceChildren(failed(e)); return; }
  const mine = new Map(allow.list.map((a) => [a.network, a]));
  const homes = new Map((sum.home || []).map((h) => [h.name, h]));

  const remove = (label, question, path, done) => el("button", { type: "button", class: "btn s", style: "width: 80px", "aria-label": label,
    onclick: () => confirmDo(question, "Remove", async () => {
      try { await api("DELETE", path); toast(done); reload(); } catch (e) { toast(e.message, true); }
    }) }, "Remove");

  // every entry as a row: kind, entry, what it is, how long, what you can do
  const rows = [];
  for (const e of nb.entries) {
    if (e.kind === "allowed" && e.entry === "Cloudflare") continue; // its own row, below
    if (e.kind === "allowed") {
      const a = mine.get(e.entry);
      let note = e.note;
      if (a && !isNet(e.entry)) { // a host name, followed
        const look = a.error ? "lookup failing: " + a.error + (a.addrs?.length ? "; still allowed: " + a.addrs.map(addr).join(", ") : "")
          : a.addrs?.length ? a.addrs.map(addr).join(", ") + ", checked " + agoText(a.checked) : "not looked up yet";
        note = [note, look].filter(Boolean).join("; ");
      }
      rows.push({ k: "allowed", entry: addr(e.entry), note, bad: a?.error, until: e.until ? "until " + date(e.until) : "always",
        act: a ? remove("Remove " + addr(e.entry), `Remove ${addr(e.entry)} from the never-ban list? It can be banned again after that.`,
          "/api/v1/allow?network=" + encodeURIComponent(e.entry), "Removed " + addr(e.entry)) : null });
    } else if (e.kind === "home") {
      const h = homes.get(e.entry) || {};
      const look = h.error ? "lookup failing: " + h.error : h.lastOK ? "checked " + agoText(h.lastOK) : "not looked up yet";
      rows.push({ k: "home", entry: (e.addrs || []).map(addr).join(", ") || e.entry, note: e.entry + ", your home name, followed; " + look, bad: h.error, until: "while it points here" });
    } else if (e.kind === "person") {
      rows.push({ k: "person", entry: addr(e.entry), note: e.note, until: e.until ? "until " + date(e.until) : "",
        act: remove("Remove " + addr(e.entry), `Remove ${addr(e.entry)} from people? Its evidence can lead to a ban again.`,
          "/api/v1/people?network=" + encodeURIComponent(e.entry), "Removed " + addr(e.entry)) });
    } else if (e.kind === "regular") {
      rows.push({ k: "regular", entry: addr(e.entry), note: e.note, until: "while it visits" });
    }
  }
  if (cf) rows.push(cloudflareRow(cf));
  const picked = mail ? mail.providers.filter((p) => p.on) : [];
  if (mail) {
    const names = picked.length > 2 ? picked.slice(0, 2).map((p) => p.name).join(", ") + " and " + (picked.length - 2) + " more" : picked.map((p) => p.name).join(" and ");
    const nets = picked.reduce((n, p) => n + (p.networks || 0), 0);
    rows.push({ k: "mail", entry: picked.length ? plural(picked.length, "provider") : "none picked",
      note: !picked.length ? "Pick the providers that send you mail" : names + " · " + plural(nets, "range") + (mail.active ? "" : " · not used: this server receives no mail"),
      until: "while picked", act: el("button", { type: "button", class: "btn s", style: "width: 80px", "aria-label": "Change mail providers", onclick: mailDialog }, "Change") });
  }
  const order = ["home", "allowed", "mail", "person", "regular"];
  rows.sort((a, b) => order.indexOf(a.k) - order.indexOf(b.k));
  const count = (k) => k === "mail" ? picked.length : rows.filter((x) => x.k === k && !x.off).length;
  const all = kinds.reduce((n, [k]) => n + count(k), 0);
  const light = (b, on) => { b.className = "chip " + (on ? "c-info" : "c-mute"); b.setAttribute("aria-checked", on); };
  const filterBtn = (k, label, n) => {
    const b = el("button", { type: "button", role: "radio", style: "border: 0; min-height: " + (phone() ? 40 : 32) + "px; padding: 0 12px; font: inherit; font-size: 13px; font-weight: 600; cursor: pointer", onclick: () => {
      for (const x of filters.children) light(x, x === b);
      go("never", k ? new URLSearchParams({ kind: k }) : null);
    } }, label + " " + num(n));
    light(b, k === kind);
    return b;
  };
  const filters = el("div", { class: "row", style: "gap: 8px", role: "radiogroup", "aria-label": "Kind" },
    filterBtn("", "All", all), kinds.map(([k, label]) => filterBtn(k, label, count(k))));

  const shown = rows.filter((x) => !kind || x.k === kind);
  const li = (x) => {
    const [, , text, colour] = x.off ? [, , "not allowed", "mute"] : kindOf[x.k];
    if (phone()) return el("div", { class: "li", style: "align-items: flex-start; flex-wrap: nowrap" },
      el("div", { class: "col", style: "gap: 4px; flex: 1; min-width: 0" },
        el("div", { class: "row", style: "gap: 8px" }, el("span", { class: "chip c-" + colour }, text), el("span", { class: "mono wrap", style: "font-weight: 600" }, x.entry)),
        x.note ? el("span", { class: "small wrap", style: x.bad ? "color: var(--bad)" : null }, x.note) : null,
        el("span", { class: "small muted" }, x.until)),
      x.act ? (x.act.style.minHeight = "44px", x.act) : null);
    return el("div", { class: "li" },
      el("span", { class: "chip c-" + colour, style: "width: 112px; justify-content: center" }, text),
      el("span", { class: "mono wrap", style: "flex: 0 0 170px" }, x.entry),
      el("span", { class: "small wrap", style: "flex: 1 1 220px" + (x.bad ? "; color: var(--bad)" : "") }, x.note),
      el("span", { class: "small muted", style: "width: 120px" }, x.until),
      x.act || el("span", { style: "width: 80px" }));
  };
  const limit = await rowsFor("Never");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  let offset = (page - 1) * limit;
  if (offset >= shown.length) offset = 0;
  const list = el("section", { class: "card", "aria-label": "Never ban list", style: "display: flex; flex-direction: column" });
  if (!shown.length) list.append(el("p", { class: "empty" }, kind === "person" ? "Nobody is marked as a person." : kind === "regular" ? "No regular visitors yet." : "Nothing here."));
  else if (phone()) {
    let n = 0, m = null;
    const more = (by) => {
      m?.remove();
      const next = shown.slice(offset + n, offset + n + by);
      list.append(...next.map(li));
      n += next.length;
      m = showMore(n, shown.length - offset, () => { more(limit); mem.rows = n; }, () => goPage("never", Math.floor((offset + n) / limit) + 1, true));
      if (m) list.append(m);
    };
    more(Math.max(limit, mem.rows || 0));
  } else {
    list.append(...shown.slice(offset, offset + limit).map(li));
    if (shown.length > limit) list.append(pager({ total: shown.length, offset, limit, list: "Never ban",
      exportHref: "/api/v1/neverban?export=csv" + (kind && kind !== "mail" ? "&kind=" + kind : kind === "mail" ? "&kind=mail+provider" : ""),
      onPage: (p) => goPage("never", p), onRows: async (v) => { await setPref("rowsNever", v); goPage("never", 1); } }));
  }
  const reserved = nb.entries.filter((e) => e.kind === "reserved").length;
  box.replaceChildren(filters, list, reserved ? el("p", { class: "small muted" }, "Private and reserved ranges (" + num(reserved) + ") are never banned either.") : "");
}

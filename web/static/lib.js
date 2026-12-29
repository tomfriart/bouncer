// Shared parts of the new page. Everything from the logs is put in as text,
// never as HTML: log lines are written by the people bouncer watches.

export function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    const aria = k.startsWith("aria-"); // there false is a word of its own
    if (v === null || v === undefined || v === false && !aria) continue;
    if (k.startsWith("on") && typeof v === "function") e.addEventListener(k.slice(2), v);
    else if (k === "class") e.className = v;
    else e.setAttribute(k, v === true && !aria ? "" : String(v));
  }
  add(e, kids);
  return e;
}

function add(e, kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false) continue;
    if (Array.isArray(k)) add(e, k);
    else e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}

export async function api(method, path, body) {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch { /* not json */ }
  if (!r.ok) throw Object.assign(new Error((data && data.error) || r.status + " " + r.statusText), { status: r.status });
  if (data && data.warning) toast(data.warning, true);
  return data;
}

let toastTimer;
export function toast(msg, err = false) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.className = "toast" + (err ? " err" : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, err ? 8000 : 4000);
}

export const phone = () => matchMedia("(max-width: 760px)").matches;

// an address as people read it: a single address without /32 or /128
export const addr = (n) => String(n || "").replace(/\/(32|128)$/, "");
export const addrHref = (n) => "#/address/" + encodeURIComponent(addr(n));
export const addrLink = (n) => el("a", { href: addrHref(n), class: "mono" }, addr(n));

const nf = new Intl.NumberFormat("en-GB");
export const num = (n) => nf.format(n || 0);
export const plural = (n, one, many) => num(n) + " " + (n === 1 ? one : many || one + "s");

export function when(t) {
  if (!t) return "";
  const d = new Date(t * 1000), now = new Date();
  if (d.toDateString() === now.toDateString()) return d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
  const y = new Date(now); y.setDate(now.getDate() - 1);
  if (d.toDateString() === y.toDateString()) return "yesterday";
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}

export function ago(t, now) {
  if (!t) return "never";
  const s = Math.max(0, (now || Date.now() / 1000) - t);
  if (s < 10) return "now";
  if (s < 60) return Math.floor(s) + " s";
  if (s < 3600) return Math.floor(s / 60) + " min";
  if (s < 86400) return Math.floor(s / 3600) + " h";
  return Math.floor(s / 86400) + " d";
}

export const agoText = (t, now) => { const a = ago(t, now); return a === "now" || a === "never" ? a : a + " ago"; };

export function ends(exp) {
  if (exp === null || exp === undefined) return "for good";
  const s = exp - Date.now() / 1000;
  if (s <= 0) return "ended";
  if (s < 3600) return "in " + Math.ceil(s / 60) + " min";
  if (s < 86400) return "in " + Math.round(s / 3600) + " hours";
  const d = Math.round(s / 86400);
  return "in " + d + (d === 1 ? " day" : " days");
}

// joined parts of a place or owner, without the unknown ones ("??": no country known)
let regions;
try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch { /* codes then */ }
export const countryName = (c) => !c || c === "??" ? "Unknown" : (() => { try { return regions?.of(c) || c; } catch { return c; } })();

export const place = (...p) => p.filter((x) => x && x !== "??").join(" · ");
// what kind of network an address is on
export const netWord = (x) => x.shared ? "shared" : x.hosting ? "hosting" : x.owner ? "home" : "";

// a timestamp with seconds: today "09:46:12", else "18 Dec 09:46"
export function stamp(t) {
  const d = new Date(t * 1000);
  if (d.toDateString() === new Date().toDateString()) return d.toLocaleTimeString("en-GB");
  return d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + " " + d.toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}

export function searchIcon() {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({ width: 16, height: 16, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "aria-hidden": "true" })) s.setAttribute(k, v);
  s.innerHTML = "<circle cx=\"11\" cy=\"11\" r=\"7\"></circle><path d=\"m20 20-3.5-3.5\"></path>";
  return s;
}

// an icon of one path, drawn on 24 by 24
export function icon(d, size = 22) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({ width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) s.setAttribute(k, v);
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", d);
  s.append(p);
  return s;
}

export const chip = (text, kind) => el("span", { class: "chip c-" + (kind || "mute") }, text);

// what an address is now, as a chip
const results = { banned: "bad", review: "warn", "would ban": "warn", watching: "info", spared: "ok", ended: "mute", pardoned: "mute" };
export const resultChip = (r, score) => r ? chip(r === "watching" && score ? "watching " + score : r, results[r] || "mute") : null;

// for a box with addresses, names or paths: a phone shouldn't correct them or start with a capital
export const asTyped = { autocapitalize: "none", autocorrect: "off", spellcheck: "false" };

// the page's choices, kept by bouncer
let prefsP;
export const prefs = () => (prefsP ||= api("GET", "/api/v1/prefs").catch(() => ({})));
export async function setPref(k, v) {
  try { prefsP = Promise.resolve(await api("PUT", "/api/v1/prefs", { [k]: String(v) })); } catch (e) { toast(e.message, true); }
}

// rows per page for a list: the saved choice, else 25 (15 on phones)
export async function rowsFor(list) {
  const p = await prefs();
  const v = parseInt(p["rows" + list], 10);
  return v > 0 ? v : (phone() ? 15 : 25);
}

// The hash holds the screen and its filters, so Back and links work: #/bans?state=ended&page=2
export function route() {
  const h = location.hash.replace(/^#\/?/, "");
  const [path, qs] = h.split("?");
  const dec = (p) => { try { return decodeURIComponent(p); } catch { return p; } };
  return { parts: path.split("/").filter(Boolean).map(dec), q: new URLSearchParams(qs || "") };
}
// visit is the memory of the step in the browser's history you are at. now: its rows (how many a phone
// list had) and from (where you came from); the rest is app.js's. Set before moving: fresh makes the
// next screen start over at its top; like, the id of an earlier step, makes it repeat that one.
export const visit = { now: {}, fresh: false, like: "" };

// reload draws the screen again; with a screen name, only while it is still shown (a late timer draws nothing elsewhere)
export function reload(screen) {
  if (screen !== undefined && (route().parts[0] || "") !== screen) return;
  window.dispatchEvent(new HashChangeEvent("hashchange"));
}
// later does that in a while, when bouncer has done its part in the background; not while you are
// typing something or answering a question. It gives back how to call it off.
export function later(screen, ms) {
  let t;
  const busy = () => document.querySelector("dialog[open]") || document.activeElement?.matches("textarea, input:not([type=checkbox])") && document.activeElement.value;
  const wait = (n) => { t = setTimeout(() => busy() ? wait(3000) : reload(screen), n); };
  wait(ms);
  return () => clearTimeout(t);
}
// a click that opens the link here, not in a new tab
export const plainClick = (e) => !(e.ctrlKey || e.metaKey || e.shiftKey);
export function go(path, q) {
  const s = q && [...q].length ? "?" + q.toString() : "";
  const h = "#/" + path + s;
  if (location.hash !== h) location.hash = h;
  else { visit.fresh = false; reload(); }
}

// pager is the footer of a list: "51–75 of 3,412", rows per page, First / Previous / page / Next / Last, Export.
export function pager({ total, offset, limit, list, onPage, onRows, exportHref }) {
  const pages = Math.max(1, Math.ceil(total / limit)), page = Math.floor(offset / limit) + 1;
  const from = total ? offset + 1 : 0, to = Math.min(offset + limit, total);
  const btn = (label, p, aria, more = "") => el("button", { type: "button", class: "btn s" + more, "aria-label": aria, disabled: p < 1 || p > pages || p === page, onclick: () => onPage(p) }, label);
  const rows = el("select", { class: "in", "aria-label": "Rows per page", onchange: (e) => onRows(parseInt(e.target.value, 10)) },
    [15, 25, 50, 100, 200].filter((n) => n !== 15 || limit === 15).map((n) => el("option", { value: n, selected: n === limit }, n)));
  const jump = el("input", { class: "in", type: "number", min: 1, max: pages, value: page, "aria-label": "Page", onchange: (e) => {
    const p = Math.min(pages, Math.max(1, parseInt(e.target.value, 10) || 1)); onPage(p);
  } });
  return el("div", { class: "pager small muted", role: "navigation", "aria-label": (list || "List") + " pages" },
    el("span", { "aria-live": "polite" }, total ? `${num(from)}–${num(to)} of ${num(total)}` : "Nothing"),
    el("span", { class: "row", style: "gap: 6px" },
      el("label", { class: "row desk", style: "gap: 6px" }, "Rows", rows),
      btn("«", 1, "First page", " desk"), btn("‹", page - 1, "Previous page"),
      el("span", { class: "row", style: "gap: 4px" }, el("span", { class: "desk" }, "Page"), jump, "of " + num(pages)),
      btn("›", page + 1, "Next page"), btn("»", pages, "Last page", " desk"),
      exportHref ? el("a", { class: "btn s desk", href: exportHref, download: "" }, "Export") : null));
}

// a phone list adds a page at a time with Show more, up to 200 rows; then Next rows opens the next page
export function showMore(shown, total, onMore, onNext) {
  if (shown >= total) return null;
  if (shown >= 200) return el("div", { class: "li", style: "justify-content: center" }, el("button", { type: "button", class: "btn", style: "width: 100%", onclick: onNext }, "Next rows"));
  return el("div", { class: "li", style: "justify-content: center" }, el("button", { type: "button", class: "btn", style: "width: 100%", onclick: onMore }, "Show more"));
}

// leave.dirty, set by a screen with changes not saved, makes moving to
// another screen ask first
export const leave = { dirty: null };

export function confirmDo(question, yes, action) {
  const d = el("dialog", { "aria-label": question },
    el("div", { class: "pad col" }, el("p", {}, question),
      el("div", { class: "row", style: "justify-content: flex-end" },
        el("button", { type: "button", class: "btn", onclick: () => d.close() }, "Cancel"),
        el("button", { type: "button", class: "btn p", onclick: async () => { d.close(); await action(); } }, yes))));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
}

export function card(title, extra, ...body) {
  const id = "h" + Math.random().toString(36).slice(2, 8);
  return el("section", { class: "card", "aria-labelledby": id }, el("div", { class: "hd" }, el("h2", { id }, title), extra), body);
}

// fold is the button that opens and closes a part of a screen, with its two texts. key is its name on
// that screen: opened, it stays open when the screen is drawn again.
export function fold(key, part, [more, less], cls = "btn s q", style) {
  const b = el("button", { type: "button", class: cls, style, "data-keep": key, onclick: () => set(part.hidden) });
  const set = (open) => { part.hidden = !open; b.setAttribute("aria-expanded", open); b.textContent = open ? less : more; };
  set(!part.hidden);
  return b;
}

export const loading = () => el("p", { class: "muted", role: "status" }, "Loading…");
export const failed = (e) => el("p", { class: "card pad", role: "alert", style: "color: var(--bad)" }, "Couldn't load this: " + e.message);

// the evidence that is proof on its own, as the engine has it (detect.CertainRules)
export const certainRules = new Set(["probe", "exploit", "agent", "trap", "trapname", "sshuser", "range", "stray"]);

// the evidence a ban was made by, in words ("manual": by hand; "multi": only bans from before 0.28)
export const ruleWords = { probe: "Probe paths", exploit: "Exploit strings", trap: "Trap ports", trapname: "Trap names", sshuser: "Unused SSH users", range: "Bad ranges", stray: "Stray pages",
  scan: "Port scans", ssh: "SSH", web: "Error answers", login: "Failed logins", nohost: "Unknown names", owndomain: "Unknown names under your domains", agent: "Scanner tools",
  multi: "Several kinds", burst: "Refused bursts", waf: "Blocked by CrowdSec's web firewall", manual: "By hand" };

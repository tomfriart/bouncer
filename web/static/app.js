import { el, api, ago, agoText, icon, prefs, setPref, route, toast, leave, confirmDo, visit, reload, plainClick } from "./lib.js";
import { swap, fill, opened, reopen } from "./move.js";
import overview from "./overview.js";
import bans from "./bans.js";
import address from "./address.js";
import review from "./review.js";
import activity from "./activity.js";
import services from "./services.js";
import never from "./never.js";
import lists from "./lists.js";
import logs from "./logs.js";
import stats from "./stats.js";
import settings from "./settings.js";

const screens = { "": overview, bans, address, review, activity, services, never, lists, logs, stats, settings, more };
const nav = [
  { name: "Watch", items: [["", "Overview"], ["activity", "Activity"], ["logs", "Logs"], ["stats", "Statistics"]] },
  { name: "Decide", items: [["bans", "Bans"], ["review", "Review"], ["never", "Never ban"]] },
  { name: "Set up", items: [["services", "Services"], ["lists", "Blocklists & countries"], ["settings", "Settings"]] },
];
const tabs = [["", "Overview", "M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z"], ["bans", "Bans", "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"],
  ["review", "Review", "M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"], ["activity", "Activity", "M3 12h4l3-8 4 16 3-8h4"], ["more", "More", "M4.5 12h.01M12 12h.01M19.5 12h.01"]];

export const shell = { summary: null };
let reviews = 0;

// the menus are made once; after that only the screen you are on and the number of reviews change
const count = (id, style) => id === "review" ? el("span", { class: "chip c-warn", style, "data-reviews": "", hidden: true }) : null;
document.getElementById("navSide").append(...nav.map((g) => el("div", { style: "display: flex; flex-direction: column; gap: 2px" },
  el("div", { class: "muted", style: "font-size: 11px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; padding: 0 10px 4px" }, g.name),
  g.items.map(([id, label]) => el("a", { class: "nvi", href: "#/" + id, "data-id": id }, el("span", {}, label), count(id, "padding: 0 8px"))))));
document.getElementById("navMob").append(...tabs.map(([id, label, d]) => el("a", { class: "tab", href: "#/" + id, "data-id": id },
  el("span", { style: "position: relative; display: inline-flex" }, icon(d), count(id, "position: absolute; top: -6px; right: -14px; padding: 0 6px; font-size: 11px")),
  el("span", {}, label))));
function drawNav(cur) {
  const inTabs = tabs.some(([id]) => id === cur) ? cur : cur === "address" ? "bans" : "more";
  for (const a of document.querySelectorAll("#navSide a, #navMob a")) {
    if (a.dataset.id === (a.className === "tab" ? inTabs : cur)) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  for (const n of document.querySelectorAll("[data-reviews]")) { n.hidden = !reviews; n.textContent = reviews; }
}
// a screen in the menu starts over, at its top: also the one you are on
for (const id of ["navSide", "navMob"]) document.getElementById(id).addEventListener("click", (e) => {
  const a = e.target.closest("a");
  if (!a || !plainClick(e)) return;
  if (a.getAttribute("href") !== (location.hash || "#/")) { visit.fresh = true; return; }
  e.preventDefault();
  scrollTo(0, 0);
  if (!leave.dirty?.()) reload();
});

// the mode chip: Off, Watch or Enforce for everything
export function modeOf(s) {
  if (!s) return { label: "…", kind: "mute", dot: "d-off" };
  if (s.off) return { label: "Off", kind: "mute", dot: "d-off", note: "nothing is banned" };
  if (s.dryRun) return { label: "Watching", kind: "warn", dot: "d-off", note: "bans nothing" };
  return { label: "Enforcing", kind: "ok", dot: "d-ok", note: "bans what it finds" };
}

// a log's light: green running, red not running or unreadable, grey not checked; blue when new lines came
export function lightOf(src, now) {
  const dot = { green: "d-ok", red: "d-bad" }[src.light] || "d-off";
  const fresh = src.lastActivity && now - src.lastActivity < 10;
  const state = { green: "running", red: "down or unreadable" }[src.light] || "not checked";
  const why = (src.error || src.checkText || state).replace(/\.$/, "") + ". " + (src.lastActivity ? "Last line " + agoText(src.lastActivity, now) : "No lines yet") + ".";
  return { cls: "dot " + dot + (fresh ? " d-new" : ""), state, why };
}

function drawShell(s) {
  shell.summary = s;
  document.getElementById("version").textContent = s.version;
  const m = modeOf(s);
  const side = document.getElementById("modeSide");
  side.style.background = `var(--${m.kind === "ok" ? "oks" : m.kind === "warn" ? "warns" : "sf2"})`;
  side.style.color = `var(--${m.kind === "ok" ? "ok" : m.kind === "warn" ? "warn" : "tx2"})`;
  side.replaceChildren(el("span", { class: "dot " + m.dot }), m.label);
  document.getElementById("modeMob").replaceChildren(el("span", { class: "chip c-" + m.kind }, el("span", { class: "dot " + m.dot }), m.label));
  const lights = (s.sources || []).map((src) => ({ src, ...lightOf(src, s.now) }));
  fill(document.getElementById("logsSide"), ...lights.map((l) => el("a", { href: "#/logs/" + encodeURIComponent(l.src.name), title: l.why, class: "row", style: "gap: 8px; padding: 6px 4px; border-radius: 6px; color: var(--tx); font-size: 13px; flex-wrap: nowrap" },
    el("span", { class: l.cls }), el("span", { class: "mono", style: "font-size: 12.5px" }, l.src.name), el("span", { class: "visually-hidden" }, l.state),
    el("span", { class: "sp" }), el("span", { class: "muted", style: "font-size: 12px" }, ago(l.src.lastActivity, s.now)))));
  const bad = lights.filter((l) => l.src.light === "red").length;
  const mob = document.getElementById("logsMob");
  mob.setAttribute("aria-label", "Logs read: " + (bad ? bad + " not working" : "all working"));
  mob.replaceChildren(...lights.map((l) => el("span", { class: l.cls })));
  if (s.reviews !== reviews) { reviews = s.reviews; drawNav(route().parts[0] || ""); }
}

async function poll() {
  try { drawShell(await api("GET", "/api/v1/summary")); } catch { /* the next try shows it */ }
}

// theme: light, dark or auto (the system's)
let theme = "auto";
function applyTheme(t) {
  theme = t;
  document.body.className = "app" + (t === "dark" ? " dark" : t === "auto" ? " auto" : "");
  for (const b of document.querySelectorAll("#themeSeg button")) {
    const on = b.dataset.theme === t;
    b.classList.toggle("on", on);
    b.setAttribute("aria-checked", on);
  }
}
document.getElementById("themeSeg").addEventListener("click", (e) => {
  const t = e.target.closest("button")?.dataset.theme;
  if (t) { applyTheme(t); setPref("theme", t); }
});
document.getElementById("themeMob").addEventListener("click", () => {
  const dark = theme === "dark" || theme === "auto" && matchMedia("(prefers-color-scheme: dark)").matches;
  const t = dark ? "light" : "dark";
  applyTheme(t);
  setPref("theme", t);
});

// the More tab on phones: the screens that have no tab
const about = { logs: "the lines bouncer reads", stats: "what it did over time", never: "addresses and people it leaves alone", services: "what answers on this server",
  lists: "networks blocked before any evidence", settings: "how sure, how long, alerts" };
function more(main) {
  main.append(el("header", {}, el("h1", {}, "More")),
    el("section", { class: "card", "aria-label": "Other screens" }, nav.flatMap((g) => g.items).filter(([id]) => about[id]).map(([id, label]) =>
      el("a", { class: "li to", href: "#/" + id, style: "color: var(--tx)" }, el("span", { class: "col", style: "gap: 2px" }, el("b", {}, label), el("span", { class: "small muted" }, about[id])), icon("m9 6 6 6-6 6", 18)))));
}

// ---- moving around
// Each step in the browser's history has a memory, under an id kept in history.state: how far down
// you were, what you had opened, how many rows a phone list had and where you came from. So Back, a
// reload and the link "‹ Bans" bring you back to where you were, not to the top.
const main = document.getElementById("main"), KEPT = "bouncer.visits";
let visits = {};
try { visits = JSON.parse(sessionStorage.getItem(KEPT)) || {}; } catch { /* starts empty */ }
let at = "", on = null, turn = 0; // the step you are at; what is on screen; the newest call of show

// filters, pages and the choice of log don't make it another place
const placeOf = (r) => r.parts[0] === "logs" ? "logs" : r.parts.join("/");

function remember() {
  if (on?.done && visits[on.id]) Object.assign(visits[on.id], { y: Math.max(0, Math.round(scrollY)), open: opened(on.view) });
}
// arrive finds the memory of the step you are at, or starts one. It has a y once you have been
// there, or when it is to start at the top or like an earlier one.
function arrive() {
  at = history.state?.id;
  if (!visits[at]) {
    const like = visits[visit.like], last = on && visits[on.id];
    at = "v" + Math.random().toString(36).slice(2);
    visits[at] = like ? { ...like } : { from: !last ? null : on.place === placeOf(route()) ? last.from : { id: on.id, hash: on.hash, title: on.title } };
    if (visit.fresh) visits[at].y = 0;
    history.replaceState({ id: at }, "");
  }
  history.scrollRestoration = "manual"; // Safari keeps this for each step on its own
  visit.fresh = false;
  visit.like = "";
}
function keepVisits() {
  remember();
  for (const id of Object.keys(visits).slice(0, -50)) if (id !== at && id !== on?.id) delete visits[id];
  try { sessionStorage.setItem(KEPT, JSON.stringify(visits)); } catch { /* then a reload starts at the top */ }
}
window.addEventListener("pagehide", keepVisits);
document.addEventListener("visibilitychange", () => { if (document.hidden) keepVisits(); });

// show draws the screen the address asks for, out of sight; the one on screen stays until it is
// ready. When that takes long the old one dims, and at last the new one shows with "Loading…".
// One that is ready after the next was opened is stopped and never shown.
async function show() {
  const n = ++turn, r = route(), name = r.parts[0] || "", place = placeOf(r), id = at, hash = location.hash;
  const mem = visit.now = visits[id], again = on?.id === id, known = !again && mem.y !== undefined, same = on?.place === place;
  drawNav(name);
  const view = el("div", { style: "display: contents" });
  let out = false;
  const put = (done) => {
    if (!out) {
      const old = on, stay = same && !known;
      const open = stay ? opened(old.view) : mem.open;
      on = { id, hash, place, name, view: swap(main, old?.view, view, { near: old?.name === name, stay, y: known ? mem.y : stay ? scrollY : 0, open }), stop: null };
      old?.stop?.();
      out = true;
    } else if (known) { // its name was there already, now the rest is
      if (mem.open) reopen(view, mem.open);
      if (scrollY < 2) scrollTo(0, mem.y);
    }
    on.done = done;
    main.removeAttribute("aria-busy");
    on.title = main.querySelector("h1")?.textContent || "";
    document.title = on.title + " · bouncer";
  };
  const dim = setTimeout(() => { if (n === turn && on) main.setAttribute("aria-busy", "true"); }, 400);
  const late = setTimeout(() => { if (n === turn && !same) put(false); }, on ? 1500 : 400);
  let stop = null;
  try {
    stop = (await (screens[name] || overview)(view, r)) || null;
  } catch (e) {
    if (n === turn) toast(e.message, true);
  }
  clearTimeout(dim);
  clearTimeout(late);
  if (n !== turn) { if (stop) stop(); return; }
  put(true);
  on.stop = stop;
}

document.querySelector(".skip").addEventListener("click", (e) => { e.preventDefault(); main.focus(); });
// changes not saved: going elsewhere asks first; "Stay" puts the address back
let here = location.hash, back = false;
window.addEventListener("hashchange", () => {
  if (back) { back = false; history.replaceState({ id: at }, ""); return; }
  if (location.hash === here) { // the same screen drawn again: nothing to put back
    const redraw = () => { leave.dirty = null; show(); };
    if (leave.dirty && leave.dirty()) confirmDo("Draw this page again? Your changes aren't saved.", "Discard changes", redraw);
    else redraw();
    return;
  }
  if (leave.dirty && leave.dirty()) {
    const to = location.hash, { fresh, like } = visit;
    back = true;
    visit.fresh = false;
    visit.like = "";
    location.hash = here;
    confirmDo("Leave this page? Your changes aren't saved.", "Leave without saving", () => { leave.dirty = null; Object.assign(visit, { fresh, like }); location.hash = to; });
    return;
  }
  here = location.hash;
  for (const d of document.querySelectorAll("dialog[open]")) d.close(); // it asked about the page you leave
  remember();
  arrive();
  show();
});
// turning a phone can change what fits: drawn again for it
matchMedia("(max-width: 760px)").addEventListener("change", () => { if (!leave.dirty?.()) reload(); });
prefs().then((p) => applyTheme(p.theme || "auto"));
applyTheme("auto");
poll();
setInterval(poll, 5000);
arrive();
show();

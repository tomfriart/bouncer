import { el, api, ago, prefs, setPref, route, toast, leave, confirmDo } from "./lib.js";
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
  ["review", "Review", "M9 11l3 3 8-8M20 12v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h9"], ["activity", "Activity", "M3 12h4l3-8 4 16 3-8h4"], ["more", "More", "M5 12h.01M12 12h.01M19 12h.01"]];

export const shell = { summary: null };
let reviews = 0;

function drawNav(cur) {
  const side = document.getElementById("navSide");
  side.replaceChildren(...nav.map((g) => el("div", { style: "display: flex; flex-direction: column; gap: 2px" },
    el("div", { class: "muted", style: "font-size: 11px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; padding: 0 10px 4px" }, g.name),
    g.items.map(([id, label]) => el("a", { class: "nvi", href: "#/" + id, "aria-current": id === cur ? "page" : null },
      el("span", {}, label),
      id === "review" && reviews ? el("span", { class: "chip c-warn", style: "padding: 0 8px" }, reviews) : null)))));
  const inTabs = tabs.some(([id]) => id === cur) ? cur : cur === "address" ? "bans" : "more";
  document.getElementById("navMob").replaceChildren(...tabs.map(([id, label, d]) => el("a", { class: "tab", href: "#/" + id, "aria-current": id === inTabs ? "page" : null },
    el("span", { style: "position: relative; display: inline-flex" },
      svg(d), id === "review" && reviews ? el("span", { class: "chip c-warn", style: "position: absolute; top: -6px; right: -14px; padding: 0 6px; font-size: 11px" }, reviews) : null),
    el("span", {}, label))));
}

function svg(d) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  for (const [k, v] of Object.entries({ width: 22, height: 22, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) s.setAttribute(k, v);
  const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
  p.setAttribute("d", d);
  s.append(p);
  return s;
}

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
  const why = (src.error || src.checkText || state) + ". Last line " + ago(src.lastActivity, now) + (src.lastActivity ? " ago." : ".");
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
  document.getElementById("logsSide").replaceChildren(...lights.map((l) => el("a", { href: "#/logs/" + encodeURIComponent(l.src.name), title: l.why, class: "row", style: "gap: 8px; padding: 6px 4px; border-radius: 6px; color: var(--tx); font-size: 13px; flex-wrap: nowrap" },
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
function more(main) {
  main.append(el("header", {}, el("h1", {}, "More")),
    el("section", { class: "card", "aria-label": "Other screens" }, nav.flatMap((g) => g.items).filter(([id]) => !tabs.some(([t]) => t === id)).map(([id, label]) =>
      el("a", { class: "li", href: "#/" + id, style: "color: var(--tx)" }, el("span", { class: "sp" }, label)))),
    el("a", { href: "/old/", class: "btn" }, "The old page (until 0.28)"));
}

let cleanup = null, shown = 0;
// each screen draws into its own box; one that finishes after the next was
// opened is stopped and never shown
async function show() {
  const turn = ++shown;
  const r = route();
  const name = r.parts[0] || "";
  const screen = screens[name] || overview;
  if (cleanup) { cleanup(); cleanup = null; }
  drawNav(name);
  const main = document.getElementById("main");
  const view = el("div", { style: "display: contents" });
  main.replaceChildren(view);
  let stop = null;
  try {
    stop = (await screen(view, r)) || null;
  } catch (e) {
    if (turn === shown) toast(e.message, true);
  }
  if (turn !== shown) { if (stop) stop(); return; }
  cleanup = stop;
  document.title = (main.querySelector("h1")?.textContent || "") + " · bouncer";
}

document.querySelector(".skip").addEventListener("click", (e) => { e.preventDefault(); document.getElementById("main").focus(); });
// changes not saved: going elsewhere asks first; "Stay" puts the address back
let here = location.hash, back = false;
window.addEventListener("hashchange", () => {
  if (back) { back = false; return; }
  if (location.hash === here) { // the same screen drawn again: nothing to put back
    const redraw = () => { leave.dirty = null; show(); };
    if (leave.dirty && leave.dirty()) confirmDo("Draw this page again? Your changes aren't saved.", "Discard changes", redraw);
    else redraw();
    return;
  }
  if (leave.dirty && leave.dirty()) {
    const to = location.hash;
    back = true;
    location.hash = here;
    confirmDo("Leave this page? Your changes aren't saved.", "Leave without saving", () => { leave.dirty = null; location.hash = to; });
    return;
  }
  here = location.hash;
  show();
  document.getElementById("main").focus({ preventScroll: true });
});
prefs().then((p) => applyTheme(p.theme || "auto"));
applyTheme("auto");
poll();
setInterval(poll, 5000);
show();

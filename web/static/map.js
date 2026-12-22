import { el, num, plural, phone, countryName, when } from "./lib.js";
import { mapSteps, stepNames, openTo, letIn } from "./words.js";

const svg = (tag, attrs) => { const n = document.createElementNS("http://www.w3.org/2000/svg", tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); return n; };
const link = (href, text) => el("a", { href }, text);
const names = (list) => list.length > 8 ? list.length + " countries" : list.map(countryName).join(", ");
// which of the four colours the steps use when there are fewer
const shades = [[], [3], [2, 4], [2, 3, 4], [1, 2, 3, 4]];
const west = 118; // the map starts here: west of it are only tiny islands, which the list has
let view = "bans"; // stays while the page is open

// the card "By country": new bans and what country blocks stopped, on a world
// map and as a list. s: the statistics; inPeriod: "in 90 days"; from: the
// period's start; hours: the period as the Bans filter takes it.
export default function byCountry(s, { inPeriod, from, hours }) {
  const b = s.blocked, open = openTo(b.open);
  const bans = s.banCountries, tries = b.countries;
  const per = (list) => Object.fromEntries(list.map((x) => [x.key, x.count]));
  const banned = per(bans), tried = per(tries);
  const world = import("./world.js").catch(() => null); // big, so only here
  const body = el("div", { class: "col", style: "gap: 14px" }), sub = el("span", { class: "small muted" });
  const seg = el("div", { class: "seg", role: "radiogroup", "aria-label": "What the map shows" }, [["bans", "Bans"], ["blocks", "Blocked tries"]].map(([v, l]) =>
    el("button", { type: "button", role: "radio", "data-v": v, onclick: () => { if (view !== v) { view = v; draw(); } } }, l)));

  function draw() {
    seg.querySelectorAll("button").forEach((x) => { const on = x.dataset.v === view; x.className = on ? "on" : ""; x.setAttribute("aria-checked", on); });
    const blocks = view === "blocks", list = blocks ? tries : bans, now = blocks ? tried : banned;
    const total = list.reduce((a, x) => a + x.count, 0), known = list.filter((x) => x.key !== "??").length;
    const since = blocks && b.since > from ? ", counted since " + when(b.since) : "";
    sub.textContent = !total ? !blocks ? `No new bans ${inPeriod}.` : b.since ? `Country blocks stopped nothing ${inPeriod}${since}.` : "Country blocks stopped nothing yet."
      : blocks ? `Country blocks stopped ${plural(total, "try", "tries")} from ${plural(known, "country", "countries")} ${since ? since.slice(2) : inPeriod}` : `${plural(total, "new ban")} from ${plural(known, "country", "countries")} ${inPeriod}`;

    const max = Math.max(0, ...list.filter((x) => x.key !== "??").map((x) => x.count)), steps = mapSteps(max), used = shades[steps.length];
    const colour = (i) => `var(--${blocks ? "k" : "b"}${used[i]})`;
    // where only some countries are let in they stand out; where only some are blocked, those do
    const inColour = b.on && b.mode === "allow" ? "var(--letin)" : "var(--land)";
    const fill = (c) => now[c] ? colour(steps.filter((x) => now[c] >= x).length - 1) : !blocks ? "var(--land)" : letIn(b, c) ? inColour : "var(--k0)";

    const rows = {}, marks = {};
    let shown = "", over = null;
    const tip = el("div", { class: "tip small", hidden: true });
    const hide = () => { rows[shown]?.classList.remove("on"); over?.replaceChildren(); tip.hidden = true; shown = ""; };
    // show marks a country on the map and in the list; with info, its numbers too
    const show = (c, info) => {
      if (shown === c && info === !tip.hidden) return;
      hide();
      shown = c;
      rows[c]?.classList.add("on");
      over?.replaceChildren(...(marks[c] || []).map((m) => m.cloneNode()));
      if (!info) return;
      const line = (l, n) => el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap" }, el("span", { style: "flex: 1" }, l), el("b", {}, num(n)));
      const stopped = !letIn(b, c);
      tip.replaceChildren(el("div", { style: "font-weight: 600; margin-bottom: 4px" }, countryName(c)), line("New bans", banned[c]),
        ...(stopped || tried[c] ? [line("Blocked tries", tried[c])] : []),
        ...(b.on ? [el("div", { class: "muted", style: "border-top: 1px solid var(--ln); margin-top: 4px; padding-top: 4px" }, !stopped ? "Let in" : "Blocked" + (open ? ", except " + open : ""))] : []));
      tip.hidden = false;
      const m = map.getBoundingClientRect(), r = marks[c][0].getBoundingClientRect();
      const x = Math.min(m.width, Math.max(0, r.x + r.width / 2 - m.x)), y = r.y + r.height / 2 - m.y, right = x > m.width / 2, low = y > m.height / 2;
      const side = Math.max(0, Math.min((right ? m.width - x : x) + 14, m.width - tip.offsetWidth)) + "px";
      Object.assign(tip.style, { left: right ? "auto" : side, right: right ? side : "auto", top: low ? "auto" : y + 14 + "px", bottom: low ? m.height - y + 14 + "px" : "auto" });
    };
    const map = el("div", { class: "map" }, tip);
    const key = (c, t) => el("span", { class: "row", style: "gap: 6px; flex-wrap: nowrap" }, el("i", { style: `width: 12px; height: 12px; border-radius: 3px; background: ${c}` }), t);
    const legend = el("div", { class: "row small muted", style: "gap: 6px 16px; margin-top: 10px" }, el("b", { style: "font-weight: 600" }, blocks ? "Blocked tries" : "New bans"),
      blocks ? (b.on ? key("var(--k0)", "blocked, none yet") : null) : key("var(--land)", "none"), stepNames(steps, max).map((t, i) => key(colour(i), t)), blocks ? key(inColour, "let in") : null);
    const left = el("div", {}, map, legend);
    world.then((w) => {
      if (!w) { left.remove(); return; } // the list has it all
      const pic = svg("svg", { viewBox: `${west} 0 ${w.size[0] - west - 8} ${w.size[1]}`, role: "img", "aria-label": `World map: ${blocks ? "blocked tries" : "new bans"} by country. The list has the same numbers.` });
      const put = (c, m) => {
        m.style.fill = fill(c);
        (marks[c] ??= []).push(m);
        m.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") show(c, true); });
        m.addEventListener("click", () => show(c, true));
        pic.append(m);
      };
      for (const [c, d] of Object.entries(w.shapes)) put(c, svg("path", { d }));
      for (const [c, [cx, cy]] of Object.entries(w.dots)) if (now[c]) put(c, svg("circle", { cx, cy, r: 3.4 }));
      over = svg("g", { class: "over" });
      pic.append(over);
      pic.addEventListener("click", (e) => { if (e.target === pic) hide(); });
      pic.addEventListener("pointerleave", (e) => { if (e.pointerType === "mouse") hide(); });
      map.prepend(pic);
    });

    const first = phone() ? 5 : 8, top = Math.max(1, ...list.map((x) => x.count));
    const row = (x) => rows[x.key] = el("div", { class: "mrow small", onpointerenter: (e) => { if (e.pointerType === "mouse") show(x.key, false); }, onpointerleave: hide, onfocusin: () => show(x.key, false), onfocusout: hide },
      el("div", { class: "row", style: "justify-content: space-between; flex-wrap: nowrap" },
        blocks ? el("span", {}, countryName(x.key)) : link("#/bans?country=" + encodeURIComponent(x.key) + hours, countryName(x.key)), el("b", {}, num(x.count))),
      el("span", { class: "bar", style: `width: ${Math.max(1, (x.count / top) * 100)}%; margin-top: 4px; background: var(--${blocks ? "ac" : "bad"})` }));
    const right = el("div", { class: "col", style: "gap: 4px" }, list.slice(0, first).map(row));
    if (list.length > first) {
      const rest = el("div", { class: "col", style: "gap: 4px", hidden: true }, list.slice(first).map(row));
      right.append(rest, el("button", { type: "button", class: "btn s q", style: "align-self: flex-start", "aria-expanded": "false", onclick: (e) => {
        rest.hidden = !rest.hidden;
        e.currentTarget.setAttribute("aria-expanded", !rest.hidden);
        e.currentTarget.textContent = rest.hidden ? `Show all ${list.length}` : "Show fewer";
      } }, `Show all ${list.length}`));
    }

    const lists = link("#/lists", "Blocklists & countries"), are = open.includes(" and ") || open.endsWith("ports");
    const note = !blocks ? null : el("p", { class: "small muted" }, b.on
      ? [`${b.mode === "allow" ? "Let in" : "Blocked"}: ${names(b.chosen)}. `, open ? `${open[0].toUpperCase() + open.slice(1)} ${are ? "are" : "is"} open to every country. ` : "", "Change it under ", lists, open ? [" and ", link("#/services", "Services")] : "", "."]
      : b.chosen.length ? "bouncer is off, so no country is blocked now." : ["No country is blocked. Choose countries under ", lists, "."]);
    body.replaceChildren(...[el("div", { class: "bymap" }, left, right), note].filter(Boolean));
  }
  draw();
  return el("section", { "aria-labelledby": "bycountry", class: "card pad col", style: "gap: 14px" },
    el("div", { class: "row", style: "justify-content: space-between" }, el("div", { class: "col", style: "gap: 2px" }, el("h2", { id: "bycountry" }, "By country"), sub), seg), body);
}

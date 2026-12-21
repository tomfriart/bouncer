import { el, api, num, plural, addrHref, prefs, setPref, go, loading, failed, ruleWords } from "./lib.js";
import { kindWord } from "./overview.js";

const periods = [["24h", "24 h"], ["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "1 year"], ["3650", "All"]];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
let regions;
try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch { /* codes then */ }
const countryName = (c) => !c || c === "??" ? "Unknown" : (() => { try { return regions?.of(c) || c; } catch { return c; } })();

// "2026-12-17" → "17 Dec"; an hour "2026-12-17 13:00" → "13:00"
const short = (d) => d.length > 10 ? d.slice(11) : Number(d.slice(8, 10)) + " " + MONTHS[Number(d.slice(5, 7)) - 1];
const long = (d) => d.length > 10 ? `${d.slice(11)}, ${short(d.slice(0, 10))}` : short(d) + " " + d.slice(0, 4);

// days folded into at most 92 bars: a bar is a day, or a run of days
function buckets(perDay) {
  const size = Math.max(1, Math.ceil(perDay.length / 92)), out = [];
  for (let i = 0; i < perDay.length; i += size) {
    const run = perDay.slice(i, i + size);
    const sum = (f) => run.reduce((a, d) => a + f(d), 0);
    const kinds = {};
    for (const d of run) for (const [k, n] of Object.entries(d.byKind || {})) kinds[k] = (kinds[k] || 0) + n;
    const rules = {};
    for (const d of run) for (const [k, n] of Object.entries(d.byRule || {})) rules[k] = (rules[k] || 0) + n;
    out.push({ from: run[0].day, to: run[run.length - 1].day, bans: sum((d) => d.bans), rules,
      attempts: sum((d) => Object.values(d.byKind || {}).reduce((a, n) => a + n, 0)), kinds });
  }
  return { size, bars: out };
}
const label = (b) => b.from === b.to ? long(b.from) : `${long(b.from)} to ${long(b.to)}`;

// a round top for the scale and its step: 0, 5, 10, 15, 20
function scale(max) {
  const raw = max / 4, p = 10 ** Math.floor(Math.log10(raw));
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * p).find((x) => x >= raw));
  return { step, top: step * Math.ceil(max / step) };
}

// a bar chart: each bar stacks its series from the bottom; series: [[name, colour, value(b)]].
// A scale on the left; pointing at a bar (or tapping it) shows what it holds.
function chart(name, bars, series) {
  const total = (b) => series.reduce((a, s) => a + s[2](b), 0);
  const { step, top } = scale(Math.max(1, ...bars.map(total)));
  const ticks = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  const every = Math.ceil(bars.length / 10);
  const cols = `repeat(${bars.length}, minmax(0, 1fr))`, gap = bars.length > 31 ? "2px" : bars.length > 14 ? "6px" : "12px";
  const text = bars.map((b) => short(b.from) + ": " + num(total(b))).join(", ");
  const H = 200;

  const tip = el("div", { class: "tip small", hidden: true });
  let shown = -1;
  const show = (i, col) => {
    if (i === shown) return;
    shown = i;
    plot.querySelectorAll(".cbar.on").forEach((x) => x.classList.remove("on"));
    col.classList.add("on");
    const bar = bars[i], parts = series.filter((s) => s[2](bar) > 0);
    tip.replaceChildren(el("div", { style: "font-weight: 600; margin-bottom: 4px" }, label(bar)),
      ...(parts.length ? parts : [["nothing", "transparent", () => 0]]).map((s) => el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap" },
        el("i", { style: `width: 10px; height: 10px; border-radius: 2px; background: ${s[1]}; flex: none` }), el("span", { style: "flex: 1" }, s[0]), el("b", {}, num(s[2](bar))))),
      parts.length > 1 ? el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap; border-top: 1px solid var(--ln); margin-top: 4px; padding-top: 4px" },
        el("span", { style: "flex: 1" }, "Total"), el("b", {}, num(total(bar)))) : null);
    tip.hidden = false;
    const x = (i + 0.5) / bars.length;
    tip.style.left = x <= 0.5 ? `calc(${x * 100}% + 10px)` : "auto";
    tip.style.right = x > 0.5 ? `calc(${(1 - x) * 100}% + 10px)` : "auto";
  };
  const hide = () => { shown = -1; tip.hidden = true; plot.querySelectorAll(".cbar.on").forEach((x) => x.classList.remove("on")); };

  const plot = el("div", { style: `position: relative; height: ${H}px` },
    ticks.map((v) => el("div", { "aria-hidden": "true", style: `position: absolute; left: 0; right: 0; bottom: ${(v / top) * 100}%; border-top: 1px ${v ? "dashed" : "solid"} var(--ln)` })),
    el("div", { role: "img", "aria-label": `${name}: ${text}`, style: `position: absolute; inset: 0; display: grid; grid-template-columns: ${cols}; gap: ${gap}; align-items: end` },
      bars.map((b, i) => {
        const parts = series.filter((s) => s[2](b) > 0);
        const col = el("div", { class: "col cbar", style: "gap: 2px; justify-content: flex-end; height: 100%; cursor: pointer",
          onpointerenter: (e) => { if (e.pointerType === "mouse") show(i, col); },
          onclick: () => (shown === i ? hide() : show(i, col)) },
          parts.slice().reverse().map((s, j) => el("i", { style: `display: block; height: ${(s[2](b) / top) * 100}%; min-height: 2px; background: ${s[1]}` + (j === 0 ? "; border-radius: 4px 4px 0 0" : "") })));
        return col;
      })),
    tip);
  plot.addEventListener("pointerleave", (e) => { if (e.pointerType === "mouse") hide(); });

  const axis = el("div", { "aria-hidden": "true", class: "small muted", style: `position: relative; height: ${H}px; min-width: ${num(top).length + 1}ch` },
    ticks.map((v) => el("span", { style: `position: absolute; right: 0; bottom: ${(v / top) * 100}%; transform: translateY(50%); line-height: 1` }, num(v))));
  const dates = el("div", { class: "small muted", "aria-hidden": "true", style: `display: grid; grid-template-columns: ${cols}; gap: ${gap}; white-space: nowrap` },
    bars.map((b, i) => el("span", { style: i === bars.length - 1 && bars.length > 14 ? "display: flex; justify-content: flex-end" : "overflow: visible; text-align: center" }, // the last one ends at the edge
      i % every === 0 || i === bars.length - 1 && bars.length > 14 && (bars.length - 1) % every > every / 2 ? (b.from.length > 10 ? b.from.slice(11, 13) : bars.length <= 14 && b.from.slice(5, 7) === bars[0].from.slice(5, 7) ? String(Number(b.from.slice(8))) : short(b.from)) : "")));
  return [el("div", { style: "display: grid; grid-template-columns: auto minmax(0, 1fr); column-gap: 8px; row-gap: 6px" }, axis, plot, el("span"), dates)];
}

// the numbers behind a chart, newest first, for screen readers and copying
function table(bars, cols, unit) {
  const rows = bars.filter((b) => cols.some((c) => c[1](b))).reverse();
  return el("div", { class: "scroll" }, el("table", { class: "t" },
    el("thead", {}, el("tr", {}, el("th", { scope: "col" }, unit), cols.map((c) => el("th", { scope: "col", style: "text-align: right" }, c[0])))),
    el("tbody", {}, rows.length ? rows.map((b) => el("tr", {}, el("td", { class: "nowrap" }, label(b)), cols.map((c) => el("td", { style: "text-align: right" }, num(c[1](b))))))
      : el("tr", {}, el("td", { colspan: cols.length + 1, class: "muted" }, "Nothing in this period.")))));
}

function tableToggle(t) {
  t.hidden = true;
  return el("button", { type: "button", class: "btn s q", "aria-expanded": "false", onclick: (e) => {
    t.hidden = !t.hidden;
    e.currentTarget.setAttribute("aria-expanded", !t.hidden);
    e.currentTarget.textContent = t.hidden ? "Show as table" : "Hide table";
  } }, "Show as table");
}

const legend = (items) => el("span", { class: "row small muted", style: "gap: 14px" }, items.map(([n, c]) =>
  el("span", { class: "row", style: "gap: 6px" }, el("i", { style: `width: 10px; height: 10px; border-radius: 2px; background: ${c}; display: inline-block` }), n)));

// a card of bars: label, count, bar; five at first, the rest on request
let ids = 0;
function bars(title, items, labelOf, colour, extra) {
  const id = "st" + ++ids;
  const max = Math.max(1, ...items.map((x) => x.count));
  const row = (x) => el("div", {}, el("div", { class: "row small", style: "justify-content: space-between; flex-wrap: nowrap; gap: 10px" },
    el("span", { class: "wrap", style: "min-width: 0" }, labelOf(x)), el("span", { class: "muted" }, num(x.count))),
  el("span", { class: "bar", style: `width: ${Math.max(1, (x.count / max) * 100)}%; margin-top: 4px` + (colour ? "; background: " + colour(x) : "") }));
  const sec = el("section", { "aria-labelledby": id, class: "card pad col" }, el("h2", { id }, title));
  if (!items.length) sec.append(el("p", { class: "small muted" }, "Nothing in this period."));
  else {
    sec.append(...items.slice(0, 5).map(row));
    if (items.length > 5) {
      const rest = el("div", { class: "col", hidden: true }, items.slice(5).map(row));
      sec.append(rest, el("button", { type: "button", class: "btn s q", style: "align-self: flex-start", "aria-expanded": "false", onclick: (e) => {
        rest.hidden = !rest.hidden;
        e.currentTarget.setAttribute("aria-expanded", !rest.hidden);
        e.currentTarget.textContent = rest.hidden ? `Show all ${items.length}` : "Show fewer";
      } }, `Show all ${items.length}`));
    }
  }
  if (extra) sec.append(extra);
  return sec;
}

const tile = (name, big, sub, subColour) => el("div", { class: "card pad" }, el("div", { class: "muted small" }, name),
  el("div", { style: "font-size: 26px; font-weight: 700" }, big), el("div", { class: "small" + (subColour ? "" : " muted"), style: subColour ? "color: " + subColour : null }, sub));

export default async function stats(main, r) {
  const saved = (await prefs()).statsPeriod;
  const period = [r.q.get("period"), saved].find((p) => periods.some(([v]) => v === p)) || "90";
  const pick = (v) => { if (v === period) return; setPref("statsPeriod", v); go("stats", new URLSearchParams({ period: v })); };
  main.append(el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
    el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Statistics"), el("p", { class: "muted" }, "What bouncer did over time")),
    el("div", { class: "seg", role: "radiogroup", "aria-label": "Period", style: "max-width: 100%; overflow-x: auto" }, periods.map(([v, l]) =>
      el("button", { type: "button", role: "radio", "aria-checked": v === period, class: v === period ? "on" : null, style: "white-space: nowrap", onclick: () => pick(v) }, l)))));
  const box = el("div", { class: "col", style: "gap: 20px" }, loading());
  main.append(box);
  let s, sum;
  try { [s, sum] = await Promise.all([api("GET", "/api/v1/stats?" + (period === "24h" ? "hours=24" : "days=" + period)), api("GET", "/api/v1/summary")]); } catch (e) { box.replaceChildren(failed(e)); return; }

  const hourly = s.unit === "hour", days = hourly ? 1 : s.perDay.length;
  const { size, bars: bs } = buckets(s.perDay);
  const perHead = hourly ? "per hour" : size === 1 ? "per day" : size === 7 ? "per week" : `per ${num(size)} days`;
  const total = s.perDay.reduce((a, d) => a + d.bans, 0), hand = s.perDay.reduce((a, d) => a + (d.bansByHand || 0), 0);
  // new bans split by the evidence that made them: the five commonest, the rest together
  const top = (s.banRules || []).slice(0, 5).map((x) => x.key), shown = new Set(top);
  const colours = ["var(--ac)", "var(--bad)", "var(--warn)", "var(--teal)", "var(--violet)"];
  const banSeries = top.map((k, i) => [ruleWords[k] || k, colours[i], (b) => b.rules[k] || 0]);
  if ((s.banRules || []).length > 5) banSeries.push(["Other", "var(--ln2)", (b) => Object.entries(b.rules).reduce((a, [k, n]) => a + (shown.has(k) ? 0 : n), 0)]);
  const dropped = sum.dropped || {}, allDropped = (dropped.ban || 0) + (dropped.scan || 0) + (dropped.country || 0);
  const rv = s.reviews || { sent: 0, bot: 0, person: 0 }, waiting = rv.sent - rv.bot - rv.person;
  const inPeriod = { "24h": "in 24 hours", 7: "this week", 30: "in 30 days", 90: "in 90 days", 365: "this year", 3650: "so far" }[period];

  const totals = el("section", { "aria-label": "Totals", class: "g4" },
    tile("New bans", num(total), hourly ? `${num(total)} in 24 hours` : `${num(Math.round(total / Math.max(1, days)))} a day`),
    tile("Packets dropped", num(allDropped), `${num(dropped.ban)} by bans · since counting began`),
    tile("Sent to review", num(rv.sent), [`${num(rv.bot)} bot`, `${num(rv.person)} person`, waiting > 0 ? `${num(waiting)} waiting` : ""].filter(Boolean).join(" · ")),
    tile("Wrong bans", num(s.wrongBans || 0), s.wrongBans ? `of ${plural(total, "new ban")}` : "none " + inPeriod, s.wrongBans ? "var(--warn)" : "var(--ok)"));

  const banTable = table(bs, [["New bans", (b) => b.bans], ...banSeries.map(([n, , f]) => [n, f])], hourly ? "Hour" : size === 1 ? "Day" : "From");
  const perday = el("section", { "aria-labelledby": "perday", class: "card pad col", style: "gap: 14px" },
    el("div", { class: "row", style: "justify-content: space-between" }, el("h2", { id: "perday" }, "New bans " + perHead),
      el("span", { class: "row", style: "gap: 14px" }, legend(banSeries), tableToggle(banTable))),
    chart("New bans " + perHead, bs, banSeries), banTable);

  const sure = Math.max(0, total - hand - rv.bot);
  const people = [{ key: "Banned, sure", count: sure, c: "var(--bad)" }, { key: "Spared people", count: (s.triage || {}).person || 0, c: "var(--ok)" }, { key: "Reviewed by you", count: rv.bot + rv.person, c: "var(--warn)" }];
  const why = el("div", { class: "g3" },
    bars("By evidence", s.banRules || [], (x) => el("a", { href: "#/bans?rule=" + encodeURIComponent(x.key) + (hourly ? "&hours=24" : period === "3650" ? "" : "&hours=" + period * 24) }, ruleWords[x.key] || x.key),
      (x) => { const i = top.indexOf(x.key); return i < 0 ? "var(--ln2)" : colours[i]; }),
    bars("By country", s.banCountries || [], (x) => countryName(x.key)),
    bars("People and bots", people, (x) => x.key, (x) => x.c,
      el("p", { class: "small muted" }, "Spared people had bot evidence of 100 or more and a strong person sign.")));

  // what was tried: every event bouncer counted, banned or not
  const attempts = s.perDay.reduce((a, d) => a + Object.values(d.byKind || {}).reduce((x, n) => x + n, 0), 0);
  const kindKeys = (s.kinds || []).map((k) => k.key);
  const attTable = table(bs, [["All", (b) => b.attempts], ...kindKeys.map((k) => [kindWord(k), (b) => b.kinds[k] || 0])], hourly ? "Hour" : size === 1 ? "Day" : "From");
  const tried = el("section", { "aria-labelledby": "tried", class: "card pad col", style: "gap: 14px" },
    el("div", { class: "row", style: "justify-content: space-between" },
      el("div", { class: "col", style: "gap: 2px" }, el("h2", { id: "tried" }, "Attempts " + perHead), el("span", { class: "small muted" }, `${plural(attempts, "attempt")} from ${plural(s.uniqueIPs || 0, "address", "addresses")}`)),
      tableToggle(attTable)),
    chart("Attempts " + perHead, bs, [["attempts", "var(--ac)", (b) => b.attempts]]), attTable);

  const mono = (t) => el("span", { class: "mono" }, t);
  const place = (x) => x.country && x.country !== "??" ? el("span", { class: "muted" }, " " + x.country) : null;
  const suggest = (s.suggest || []).length ? el("div", { class: "col", style: "gap: 8px; border-top: 1px solid var(--ln); padding-top: 12px" },
    el("p", { class: "small muted" }, "Many addresses tried these in the last day. If one is a service of yours, add it so its connections stop counting as scans."),
    s.suggest.map((x) => el("div", { class: "row small", style: "justify-content: space-between" }, el("span", {}, mono(x.port), el("span", { class: "muted" }, " " + plural(x.addresses, "address", "addresses"))),
      el("a", { class: "btn s", href: "#/services?add=" + encodeURIComponent(x.port) }, "Add as service")))) : null;
  const tops = el("div", { class: "g3" },
    bars("Most active addresses", s.topIPs || [], (x) => [el("a", { href: addrHref(x.key), class: "mono" }, x.key), place(x)]),
    bars("Most active ranges", s.topNets || [], (x) => [el("a", { href: addrHref(x.key), class: "mono" }, x.key), place(x)]),
    bars(hourly ? "Closed ports tried" : "Closed ports tried (7 days)", s.ports || [], (x) => mono(x.key), null, suggest),
    bars("Probe paths", s.paths || [], (x) => mono(x.key)),
    bars("Usernames tried", s.users || [], (x) => mono(x.key)),
    bars("Countries", s.topCountries || [], (x) => countryName(x.key)),
    bars("What they tried", s.kinds || [], (x) => kindWord(x.key)));

  box.replaceChildren(totals, perday, why, tried, tops);
}

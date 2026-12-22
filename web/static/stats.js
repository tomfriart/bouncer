import { el, api, num, plural, addrHref, prefs, setPref, go, route, fold, loading, failed, ruleWords, countryName } from "./lib.js";
import byCountry from "./map.js";
import { seg } from "./bans.js";
import { kindWord } from "./overview.js";

const periods = [["24h", "24 h"], ["7", "7 days"], ["30", "30 days"], ["90", "90 days"], ["365", "1 year"], ["3650", "All"]];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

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
// A scale on the left. Pointing at it, tapping it or sliding a finger over it shows what the nearest
// bar holds: beside that bar, or under a chart too narrow for that.
function chart(name, bars, series) {
  const total = (b) => series.reduce((a, s) => a + s[2](b), 0);
  const { step, top } = scale(Math.max(1, ...bars.map(total)));
  const ticks = [];
  for (let v = 0; v <= top; v += step) ticks.push(v);
  const cols = `repeat(${bars.length}, minmax(0, 1fr))`, gap = bars.length > 31 ? "2px" : bars.length > 14 ? "6px" : "12px";
  const text = bars.map((b) => short(b.from) + ": " + num(total(b))).join(", ");
  const H = 200;

  const tip = el("div", { class: "tip small", hidden: true });
  let shown = -1;
  const hide = () => { cbars[shown]?.classList.remove("on"); shown = -1; tip.hidden = true; };
  const show = (i) => {
    if (i === shown) return;
    hide();
    shown = i;
    cbars[i].classList.add("on");
    const bar = bars[i], parts = series.filter((s) => s[2](bar) > 0);
    tip.replaceChildren(el("div", { style: "font-weight: 600; margin-bottom: 4px" }, label(bar)),
      ...(parts.length ? [] : [el("div", {}, "nothing")]), ...parts.map((s) => el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap" },
        el("i", { style: `width: 10px; height: 10px; border-radius: 2px; background: ${s[1]}; flex: none` }), el("span", { style: "flex: 1" }, s[0]), el("b", {}, num(s[2](bar))))),
      parts.length > 1 ? el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap; border-top: 1px solid var(--ln); margin-top: 4px; padding-top: 4px" },
        el("span", { style: "flex: 1" }, "Total"), el("b", {}, num(total(bar)))) : ""); // null would show as a word here
    tip.hidden = false;
    // under the chart it keeps the height of the longest one, so what follows stays where it is
    if (getComputedStyle(tip).position === "static") { tip.style.minHeight = tip.offsetHeight + "px"; return; }
    const w = plot.offsetWidth, x = ((i + 0.5) / bars.length) * w;
    const left = x <= w / 2 ? x + 10 : x - 10 - tip.offsetWidth;
    tip.style.left = plot.offsetLeft + Math.max(0, Math.min(left, w - tip.offsetWidth)) + "px";
  };

  const cbars = bars.map((b) => {
    const parts = series.filter((s) => s[2](b) > 0);
    return el("div", { class: "col cbar", style: "gap: 2px; justify-content: flex-end; height: 100%" },
      parts.slice().reverse().map((s, j) => el("i", { style: `display: block; height: ${(s[2](b) / top) * 100}%; min-height: 2px; background: ${s[1]}` + (j === 0 ? "; border-radius: 4px 4px 0 0" : "") })));
  });
  const plot = el("div", { class: "plot", style: `position: relative; height: ${H}px` },
    ticks.map((v) => el("div", { "aria-hidden": "true", style: `position: absolute; left: 0; right: 0; bottom: ${(v / top) * 100}%; border-top: 1px ${v ? "dashed" : "solid"} var(--ln)` })),
    el("div", { role: "img", "aria-label": `${name}: ${text}`, style: `position: absolute; inset: 0; display: grid; grid-template-columns: ${cols}; gap: ${gap}; align-items: end` }, cbars));
  const nearest = (x) => {
    const off = cbars.map((c) => { const r = c.getBoundingClientRect(); return Math.abs(r.x + r.width / 2 - x); });
    return off.indexOf(Math.min(...off));
  };
  const mouse = (e) => e.pointerType === "mouse";
  let down = null; // where a finger came down, and the bar shown then: tapping that one again closes it
  plot.addEventListener("pointerdown", (e) => { down = mouse(e) ? null : { x: e.clientX, shown }; });
  plot.addEventListener("pointermove", (e) => { if (mouse(e) || down && Math.abs(e.clientX - down.x) > 8) show(nearest(e.clientX)); });
  plot.addEventListener("pointerleave", (e) => { if (mouse(e)) hide(); });
  plot.addEventListener("click", (e) => { const i = nearest(down ? down.x : e.clientX); if (down?.shown === i) hide(); else show(i); });

  const axis = el("div", { "aria-hidden": "true", class: "small muted", style: `position: relative; height: ${H}px; min-width: ${num(top).length + 1}ch` },
    ticks.map((v) => el("span", { style: `position: absolute; right: 0; bottom: ${(v / top) * 100}%; transform: translateY(50%); line-height: 1` }, num(v))));
  // the dates under it, counted back from the last bar: up to ten, or four on a narrow chart. Hours and
  // days of one month are short: those all fit
  const last = bars.length - 1, hours = bars[0].from.length > 10, days = !hours && last < 14 && bars[last].from.slice(0, 7) === bars[0].from.slice(0, 7);
  const each = (n) => Math.max(1, Math.ceil(last / n)), wide = each(9), narrow = hours || days ? wide : each(3.5);
  const dates = el("div", { class: "dates small muted", "aria-hidden": "true", style: `grid-template-columns: ${cols}; gap: ${gap}` },
    bars.map((b, i) => {
      const w = (last - i) % wide === 0, n = (last - i) % narrow === 0;
      return el("span", { class: [w && !n && "many", n && !w && "few", i === last && last >= 14 && "end"].filter(Boolean).join(" ") || null },
        w || n ? hours ? b.from.slice(11, 13) : days ? String(Number(b.from.slice(8))) : short(b.from) : "");
    }));
  return el("div", { class: "chart" }, el("div", { style: "display: grid; grid-template-columns: auto minmax(0, 1fr); column-gap: 8px; row-gap: 6px" }, axis, plot, el("span"), dates, tip));
}

// the numbers behind a chart, newest first, for screen readers and copying
function table(bars, cols, unit) {
  const rows = bars.filter((b) => cols.some((c) => c[1](b))).reverse();
  return el("div", { class: "scroll" }, el("table", { class: "t" },
    el("thead", {}, el("tr", {}, el("th", { scope: "col" }, unit), cols.map((c) => el("th", { scope: "col", style: "text-align: right" }, c[0])))),
    el("tbody", {}, rows.length ? rows.map((b) => el("tr", {}, el("td", { class: "nowrap" }, label(b)), cols.map((c) => el("td", { style: "text-align: right" }, num(c[1](b))))))
      : el("tr", {}, el("td", { colspan: cols.length + 1, class: "muted" }, "Nothing in this period.")))));
}

const tableToggle = (key, t) => { t.hidden = true; return fold(key, t, ["Show as table", "Hide table"], "btn s q", "margin-right: -10px"); };

const legend = (items) => el("span", { class: "row small muted legend", style: "gap: 4px 14px" }, items.map(([n, c]) =>
  el("span", { class: "row", style: "gap: 6px" }, el("i", { style: `width: 10px; height: 10px; border-radius: 2px; background: ${c}; display: inline-block` }), n)));

// a card of bars: label, count, bar; five at first, the rest on request
let ids = 0;
function bars(title, items, labelOf, colour, extra) {
  const id = "st" + ++ids;
  const max = Math.max(1, ...items.map((x) => x.count));
  const row = (x) => el("div", { class: "hit" }, el("div", { class: "row small", style: "justify-content: space-between; flex-wrap: nowrap; gap: 10px" },
    el("span", { class: "wrap", style: "min-width: 0" }, labelOf(x)), el("span", { class: "muted" }, num(x.count))),
  el("span", { class: "bar", style: `width: ${Math.max(1, (x.count / max) * 100)}%; margin-top: 4px` + (colour ? "; background: " + colour(x) : "") }));
  const sec = el("section", { "aria-labelledby": id, class: "card pad col" }, el("h2", { id }, title));
  if (!items.length) sec.append(el("p", { class: "small muted" }, "Nothing in this period."));
  else {
    sec.append(...items.slice(0, 5).map(row));
    if (items.length > 5) {
      const rest = el("div", { class: "col", hidden: true }, items.slice(5).map(row));
      sec.append(rest, fold(title, rest, [`Show all ${items.length}`, "Show fewer"], "btn s q", "align-self: flex-start; margin-left: -10px"));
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
  const pick = (v) => { if (v === (route().q.get("period") || period)) return; setPref("statsPeriod", v); go("stats", new URLSearchParams({ period: v })); };
  main.append(el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
    el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Statistics"), el("p", { class: "muted" }, "What bouncer did over time")),
    seg("Period", periods, period, pick)));
  const box = el("div", { class: "col", style: "gap: 20px" }, loading());
  main.append(box);
  let s, sum, world;
  try {
    [s, sum, world] = await Promise.all([api("GET", "/api/v1/stats?" + (period === "24h" ? "hours=24" : "days=" + period)), api("GET", "/api/v1/summary"),
      import("./world.js").catch(() => null)]); // the map's shapes: big, so only here
  } catch (e) { box.replaceChildren(failed(e)); return; }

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
  const rv = s.reviews || { sent: 0, bot: 0, person: 0, open: 0 }, closed = rv.sent - rv.bot - rv.person - rv.open; // without you: banned or allowed some other way, or a person after all
  const inPeriod = { "24h": "in 24 hours", 7: "this week", 30: "in 30 days", 90: "in 90 days", 365: "this year", 3650: "so far" }[period];

  const totals = el("section", { "aria-label": "Totals", class: "g4" },
    tile("New bans", num(total), hourly ? `${num(total)} in 24 hours` : `${num(Math.round(total / Math.max(1, days)))} a day`),
    tile("Packets dropped", num(allDropped), `${num(dropped.ban)} by bans · since counting began`),
    tile("Sent to review", num(rv.sent), [`${num(rv.bot)} bot`, `${num(rv.person)} person`, closed > 0 ? `${num(closed)} settled without you` : "", rv.open ? `${num(rv.open)} waiting` : ""].filter(Boolean).join(" · ")),
    tile("Wrong bans", num(s.wrongBans || 0), s.wrongBans ? `of ${plural(total, "new ban")}` : "none " + inPeriod, s.wrongBans ? "var(--warn)" : "var(--ok)"));

  const banTable = table(bs, [["New bans", (b) => b.bans], ...banSeries.map(([n, , f]) => [n, f])], hourly ? "Hour" : size === 1 ? "Day" : "From");
  const perday = el("section", { "aria-labelledby": "perday", class: "card pad col", style: "gap: 14px" },
    el("div", { class: "row charthead" }, el("h2", { id: "perday" }, "New bans " + perHead), legend(banSeries), tableToggle("bans", banTable)),
    chart("New bans " + perHead, bs, banSeries), banTable);

  const sure = Math.max(0, total - hand - rv.bot);
  const people = [{ key: "Banned, sure", count: sure, c: "var(--bad)" }, { key: "Spared people", count: (s.triage || {}).person || 0, c: "var(--ok)" }, { key: "Reviewed by you", count: rv.bot + rv.person, c: "var(--warn)" }];
  const inBans = hourly ? "&hours=24" : period === "3650" ? "" : "&hours=" + period * 24;
  const why = el("div", { class: "g2" },
    bars("By evidence", s.banRules || [], (x) => el("a", { href: "#/bans?rule=" + encodeURIComponent(x.key) + inBans }, ruleWords[x.key] || x.key),
      (x) => { const i = top.indexOf(x.key); return i < 0 ? "var(--ln2)" : colours[i]; }),
    bars("People and bots", people, (x) => x.key, (x) => x.c,
      el("p", { class: "small muted" }, "Spared people had bot evidence of 100 or more and a strong person sign.")));

  // what was tried: every event bouncer counted, banned or not
  const attempts = s.perDay.reduce((a, d) => a + Object.values(d.byKind || {}).reduce((x, n) => x + n, 0), 0);
  const kindKeys = (s.kinds || []).map((k) => k.key);
  const attTable = table(bs, [["All", (b) => b.attempts], ...kindKeys.map((k) => [kindWord(k), (b) => b.kinds[k] || 0])], hourly ? "Hour" : size === 1 ? "Day" : "From");
  const tried = el("section", { "aria-labelledby": "tried", class: "card pad col", style: "gap: 14px" },
    el("div", { class: "row charthead" },
      el("div", { class: "col", style: "gap: 2px" }, el("h2", { id: "tried" }, "Attempts " + perHead), el("span", { class: "small muted" }, `${plural(attempts, "attempt")} from ${plural(s.uniqueIPs || 0, "address", "addresses")}`)),
      tableToggle("attempts", attTable)),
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

  const map = byCountry(s, world, { inPeriod, from: Date.now() / 1000 - days * 86400, hours: inBans });
  box.replaceChildren(totals, perday, map, why, tried, tops);
}

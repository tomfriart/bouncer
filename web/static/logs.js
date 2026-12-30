import "./plainlog.js"; // the plain sentences (sets window.PlainLog)
import { el, api, ago, agoText, num, chip, addrHref, prefs, setPref, go, loading, failed, toast, certainRules, visit, asTyped, phone } from "./lib.js";
import { lightOf, shell } from "./app.js";
import { fill, selecting } from "./move.js";
import { kindWord } from "./overview.js";
import { blocksCard } from "./crowdsec.js";

const PlainLog = window.PlainLog;
const KEEP = 2000; // lines kept
const STEP = 50; // rows shown at a time
const BIG = 1 << 30; // a log with its copies above this gets a warning
const QUIET = 4 * 3600; // no lines for this long: said in the log's card

export function bytes(n) {
  if (n < 1024) return n + " bytes";
  const u = ["KB", "MB", "GB", "TB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return (n < 10 ? n.toFixed(1) : Math.round(n)) + " " + u[i];
}

const hm = (t) => new Date(t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
function hms(t) {
  if (t === null || t === undefined) return "";
  const d = new Date(t * 1000), s = d.toLocaleTimeString("en-GB");
  return d.toDateString() === new Date().toDateString() ? s : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }) + " " + s;
}
const span = (s) => s < 60 ? s + " s" : s < 3600 ? Math.round(s / 60) + " min" : Math.round(s / 3600) + " h";

// s as text, with what re matches marked
function marked(s, re) {
  if (!re) return [s];
  re.lastIndex = 0;
  const out = [];
  let i = 0;
  for (const m of s.matchAll(re)) {
    if (!m[0]) break;
    out.push(s.slice(i, m.index), el("mark", {}, m[0]));
    i = m.index + m[0].length;
  }
  out.push(s.slice(i));
  return out;
}

// what a log's card says under its name
function cardLine(src, now) {
  if (!src) return [el("span", { class: "muted" }, "no lines yet")];
  if (src.error) return [el("span", { style: "color: var(--bad)" }, "can't read it")];
  if (src.light === "red") return [el("span", { style: "color: var(--bad)" }, src.checkText || "not running")];
  if (src.name !== "crowdsec" && src.lastActivity && now - src.lastActivity > QUIET) return [el("span", { style: "color: var(--warn)" }, "no lines for " + ago(src.lastActivity, now))];
  const l = lightOf(src, now);
  return [el("span", { class: "muted" }, (src.checkText || l.state) + " · " + (src.lastActivity ? agoText(src.lastActivity, now) : src.name === "crowdsec" ? "no alerts yet" : "no lines yet"))];
}

export default async function logs(main, r) {
  main.append(el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Logs"),
    el("p", { class: "muted" }, "The logs bouncer reads. A dot flashes blue when new lines arrive.")));
  const box = el("div", { class: "col", style: "gap: 16px" }, loading());
  main.append(box);
  let files, health, p;
  try { [files, health, p] = await Promise.all([api("GET", "/api/v1/logs"), api("GET", "/api/v1/health"), prefs()]); } catch (e) { box.replaceChildren(failed(e)); return; }
  if (!files.length) { box.replaceChildren(el("p", { class: "card empty" }, "bouncer reads no logs.")); return; }
  const name = [r.parts[1], p.logName].find((n) => files.some((f) => f.name === n)) || files[0].name;

  const mem = visit.now;
  const st = { lines: [], kinds: [], cc: {}, cursor: "", plain: p.logView !== "raw", follow: true, shown: Math.max(STEP, mem.rows || 0), open: new Set(), cache: new Map(), q: "", counted: false, polling: false, due: false };
  let stopped = false;
  const timers = [];

  // the logs, as tabs
  const tabs = el("div", { role: "tablist", "aria-label": "Logs", class: "g4 logtabs" + (files.length === 5 ? " n5" : "") });
  const drawTabs = () => {
    const now = health.now || Date.now() / 1000;
    const srcs = Object.fromEntries((health.sources || []).map((s) => [s.name, s]));
    fill(tabs, ...files.map((f) => {
      const on = f.name === name, src = srcs[f.name];
      const l = src ? lightOf(src, now) : { cls: "dot d-ok", state: "running" };
      return el("button", { type: "button", role: "tab", id: "tab-" + f.name, "aria-selected": on, "aria-controls": "logpanel", tabindex: on ? 0 : -1, title: src ? l.why : null,
        class: "card pad", style: "text-align: left; cursor: pointer; color: var(--tx); font: inherit" + (on ? "; border-color: var(--ac); box-shadow: 0 0 0 1px var(--ac)" : ""),
        onclick: () => pick(f.name), onkeydown: (e) => {
          const i = files.indexOf(f), d = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
          if (d) { e.preventDefault(); pick(files[(i + d + files.length) % files.length].name, true); }
        } },
      el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap" }, el("span", { class: l.cls }), el("span", { class: "mono", style: "font-weight: 600" }, f.name),
        el("span", { class: "visually-hidden" }, l.state)),
      el("div", { class: "small says" }, cardLine(src, now)));
    }));
    says.replaceChildren(...cardLine(srcs[name], now)); // on a phone the tabs have only names
  };
  const pick = (n, focus) => {
    if (n === name) return;
    setPref("logName", n);
    if (focus) document.getElementById("tab-" + n)?.focus();
    go("logs/" + n);
  };

  // what the page should know about reading: stuck, or sites without a route
  const notes = el("div", { class: "col", style: "gap: 10px" });
  const drawNotes = () => {
    const now = health.now || Date.now() / 1000, out = [];
    const note = (text, bad) => el("div", { role: "status", class: "card pad row", style: "gap: 10px; border-color: transparent; background: var(--" + (bad ? "bads" : "acs") + ")" },
      el("span", { class: "small", style: "flex: 1 1 260px" + (bad ? "; color: var(--bad)" : "") }, text));
    if (health.loopAt && now - health.loopAt > 120) out.push(note("bouncer stopped reading logs at " + hm(health.loopAt) + ".", true));
    if (health.routingDown) {
      const until = health.routingDown + 900;
      out.push(note(`Your sites had no route at ${hm(health.routingDown)}, probably Pangolin restarting. Unknown names ${now < until ? "wait" : "waited"} until ${hm(until)} before counting as evidence.`));
    }
    notes.replaceChildren(...out);
    notes.hidden = !out.length;
  };

  // the log
  const f = () => files.find((x) => x.name === name);
  const sub = el("span", { class: "small muted" }), says = el("span", { class: "small mob" });
  const big = el("div", {});
  const drawSize = () => {
    const x = f();
    if (x.error) sub.replaceChildren(el("span", { style: "color: var(--bad)" }, `Can't read ${x.file}: ${x.error}`));
    else if (name === "crowdsec") sub.replaceChildren("CrowdSec's alerts, from its database · only what its web firewall blocked counts as evidence");
    else sub.replaceChildren(bytes(x.size) + (x.rotated.length ? ` · ${plural(x.rotated.length, "older file")} · ${bytes(x.total)} in all` : " · no older files"));
    sub.title = x.rotated.map((o) => o.file).join(", ");
    big.hidden = x.total < BIG;
    big.replaceChildren(...[x.total >= BIG ? el("p", { class: "card pad small", role: "status", style: "background: var(--warns); border-color: transparent; color: var(--warn)" },
      `This log takes ${bytes(x.total)} on disk. ` + (name === "traefik" ? "Set up rotation below to keep it small." : "Check how the server rotates it.")) : null].filter(Boolean));
  };
  const plural = (n, one) => num(n) + " " + one + (n === 1 ? "" : "s");
  const seg = el("div", { class: "seg", role: "radiogroup", "aria-label": "View" });
  const drawSeg = () => seg.replaceChildren(...[[true, "Plain"], [false, "Raw"]].map(([v, l]) =>
    el("button", { type: "button", role: "radio", "aria-checked": v === st.plain, class: v === st.plain ? "on" : null, title: v ? "Each line as a short sentence; open one for the raw line" : name === "crowdsec" ? "Each alert's data" : "The lines as they are",
      onclick: () => { if (st.plain === v) return; st.plain = v; st.shown = STEP; setPref("logView", v ? "plain" : "raw"); drawSeg(); drawLines(); } }, l)));
  const follow = el("button", { type: "button", class: "btn s", "aria-pressed": "true", onclick: () => {
    st.follow = !st.follow;
    drawFollow();
    if (st.follow) poll();
  } });
  const drawFollow = () => {
    follow.setAttribute("aria-pressed", st.follow);
    follow.replaceChildren(el("span", { class: st.follow ? "dot d-ok d-new" : "dot d-off" }), "Follow");
  };
  const download = el("button", { type: "button", class: "btn s", title: "The lines kept here, as they are", onclick: () => {
    const url = URL.createObjectURL(new Blob([st.lines.join("\n") + "\n"], { type: "text/plain" }));
    const a = el("a", { href: url, download: name + ".log" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } }, "Download");
  let typing;
  const filter = el("input", { class: "in", type: "search", "aria-label": "Filter lines", placeholder: phone() ? "Address, name or path" : "Filter: address, name, path or status", autocomplete: "off", ...asTyped, style: "flex: 1 1 240px",
    oninput: (e) => { clearTimeout(typing); typing = setTimeout(() => { st.q = e.target.value.trim(); st.shown = STEP; drawLines(); }, 200); } });
  const counted = el("input", { type: "checkbox", style: "width: 18px; height: 18px; accent-color: var(--ac)", onchange: (e) => { st.counted = e.target.checked; st.shown = STEP; drawLines(); } });
  const list = el("div", { class: "mono", style: "font-size: 12.5px; line-height: 1.5", "aria-live": "off" }, loading());
  const fileName = f().file;
  const section = el("section", { id: "logpanel", role: "tabpanel", "aria-labelledby": "tab-" + name, class: "card" },
    el("div", { class: "hd", style: "flex-wrap: wrap" },
      el("div", { class: "col", style: "gap: 2px; min-width: 0" }, el("h2", { class: "mono wrap" }, name + (fileName ? " · " + fileName : "")), says, sub),
      el("div", { class: "row", style: "gap: 8px" }, seg, follow, download)),
    el("div", { class: "row", style: "gap: 10px; padding: 12px 18px; border-bottom: 1px solid var(--ln)" }, filter,
      name === "crowdsec" ? null : el("label", { class: "row small", style: "gap: 6px; min-height: 44px" }, counted, "Only lines that counted")),
    list);

  const rotate = el("details", { class: "card pad" },
    el("summary", { class: "rest", style: "font-weight: 600", "data-keep": "rotate" }, "Rotate Traefik's log"),
    el("div", { class: "col", style: "gap: 10px; margin-top: 10px" },
      el("p", { class: "small" }, "Traefik writes its access log without end. Let the server's logrotate keep it small: save this as ", el("code", {}, "/etc/logrotate.d/traefik"),
        " on the server, with the path to your Traefik log folder. It rotates daily, or sooner once the log passes 100 MB when logrotate runs, and keeps 7 compressed copies. ",
        el("code", {}, "copytruncate"), " empties the file in place, so Traefik needs no restart, and bouncer carries on reading from the start."),
      el("pre", { class: "raw", style: "margin: 0; overflow-x: auto" }, "/path/to/pangolin/config/traefik/logs/access.log {\n    daily\n    maxsize 100M\n    rotate 7\n    compress\n    delaycompress\n    missingok\n    notifempty\n    copytruncate\n}"),
      el("p", { class: "small muted" }, "Check it with ", el("code", {}, "logrotate -d /etc/logrotate.d/traefik"), ". sshd's and UFW's logs are rotated by the system already, and Pangolin rotates its own.")));
  if (name === "traefik" && f().total >= BIG) rotate.open = true;

  // ---- the lines
  const named = (names) => { // a new resource name also goes into the lines already read
    if (JSON.stringify(names || {}) === JSON.stringify(st.names || {})) return;
    st.names = names; st.cache.clear();
  };
  const items = () => {
    if (st.cache.size > 3 * KEEP) st.cache.clear(); // each line is parsed once, not on every draw
    return st.lines.map((l, i) => {
      let it = st.cache.get(l);
      if (!it) { it = PlainLog.parse(name, l, st.names); st.cache.set(l, it); }
      return st.kinds[i] ? { ...it, kind: st.kinds[i] } : it;
    });
  };
  const home = () => new Set((shell.summary?.home || []).flatMap((h) => h.addrs || []));
  const country = (ip) => { const c = st.cc[ip]; return c && c !== "??" ? c : ""; };
  const more = (g) => g.n < 2 ? "" : g.countable ? "×" + g.n + (g.last > g.t ? " in " + span(g.last - g.t) : "") : g.n + " lines";
  const words = (g) => [g.tag, g.ip, country(g.ip), g.text, more(g), g.kind ? kindWord(g.kind) : ""].join(" ");
  const tagColor = (g) => {
    const s = +g.tag;
    if (s) return s >= 400 ? "var(--bad)" : s >= 300 ? "var(--tx2)" : "var(--ok)";
    return { good: "var(--ok)", bad: "var(--bad)", block: "var(--bad)", flag: "var(--warn)", restart: "var(--warn)" }[g.mark] || "var(--tx2)";
  };

  function plainRow(g, re, mine) {
    const first = st.lines[g.lines[0]], open = st.open.has(first);
    const who = !g.ip ? null : mine.has(g.ip) ? el("span", { class: "muted", title: g.ip }, "you")
      : /^[\d.]+(\/\d+)?$|:/.test(g.ip) ? el("a", { href: addrHref(g.ip) }, marked(g.ip, re), country(g.ip) ? el("span", { class: "muted" }, " " + country(g.ip)) : null) : el("span", {}, marked(g.ip, re));
    return el("div", { class: "col", style: "gap: 0", "data-first": first },
      el("div", { class: "li lg", style: g.parsed ? null : "color: var(--tx2)" },
        el("span", { class: "muted nowrap" }, hms(g.t)), who,
        el("button", { type: "button", "aria-expanded": open, title: open ? "Hide the raw line" : "Show the raw line", "data-k": first,
          onclick: () => { open ? st.open.delete(first) : st.open.add(first); drawLines(); } },
        marked(g.text, re), g.n > 1 ? el("span", { class: "muted" }, " ", more(g)) : null),
        g.tag ? el("span", { style: "color: " + tagColor(g) }, marked(g.tag, re)) : null,
        g.kind ? chip(kindWord(g.kind), certainRules.has(g.kind) ? "bad" : "warn") : null),
      open ? el("div", { class: "raw", style: "padding: 8px 18px; white-space: pre-wrap; overflow-wrap: anywhere; border-bottom: 1px solid var(--ln); background: var(--sf2)" },
        g.lines.map((i, j) => [j ? "\n" : "", ...marked(st.lines[i], re)])) : null);
  }

  function drawLines() {
    const re = st.q ? new RegExp(st.q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "giu") : null;
    const hit = (s) => { re.lastIndex = 0; return re.test(s); };
    let rows;
    if (st.plain) {
      let groups = PlainLog.group(items());
      if (st.counted) groups = groups.filter((g) => g.kind);
      if (re) groups = groups.filter((g) => hit(words(g)) || g.lines.some((i) => hit(st.lines[i])));
      groups.reverse();
      const mine = home();
      rows = { total: groups.length, els: groups.slice(0, st.shown).map((g) => plainRow(g, re, mine)) };
    } else {
      let idx = st.lines.map((_, i) => i);
      if (st.counted) idx = idx.filter((i) => st.kinds[i]);
      if (re) idx = idx.filter((i) => hit(st.lines[i]));
      idx.reverse();
      rows = { total: idx.length, els: idx.slice(0, st.shown).map((i) =>
        el("div", { class: "li", "data-first": st.lines[i], style: "padding-top: 5px; padding-bottom: 5px; white-space: pre-wrap; overflow-wrap: anywhere; display: block" }, marked(st.lines[i], re))) };
    }
    // keep the keyboard, and the line you are reading, where they were when lines come in
    const focused = list.contains(document.activeElement) ? document.activeElement.dataset.k : undefined;
    const top = (x) => x.getBoundingClientRect().top, at = (first) => [...list.children].find((x) => x.dataset.first === first);
    const reading = top(list) < 0 ? [...list.children].find((x) => x.getBoundingClientRect().bottom > 70 && x.dataset.first) : null, was = reading && top(reading);
    list.replaceChildren(...rows.els, rows.total > st.shown
      ? el("div", { class: "li", style: "justify-content: center; font-family: var(--sans, inherit)" },
        el("button", { type: "button", class: "btn", style: "width: 100%", onclick: () => { mem.rows = st.shown += STEP; drawLines(); } }, `Show more (${num(rows.total - st.shown)} older)`))
      : ""); // null would show as a word here
    if (!rows.total) list.replaceChildren(el("p", { class: "empty", style: "font-family: inherit" }, st.q || st.counted ? "No line matches." : "No lines yet."));
    if (focused !== undefined) [...list.querySelectorAll("button[data-k]")].find((b) => b.dataset.k === focused)?.focus({ preventScroll: true });
    const still = reading && at(reading.dataset.first);
    if (still) scrollBy(0, top(still) - was);
  }

  async function poll() {
    if (stopped || !st.cursor || st.polling || !st.follow || document.hidden) return;
    st.polling = true;
    const cursor = st.cursor;
    try {
      const x = await api("GET", "/api/v1/logs/lines?name=" + encodeURIComponent(name) + "&after=" + encodeURIComponent(cursor));
      if (stopped || st.cursor !== cursor) return;
      st.cursor = x.cursor;
      if (x.lines.length) {
        // kinds stay in step with lines: one per line, cut at the same place
        st.kinds = st.kinds.concat(x.kinds || x.lines.map(() => "")).slice(-KEEP);
        st.lines = st.lines.concat(x.lines).slice(-KEEP);
        Object.assign(st.cc, x.countries || {}); named(x.resources);
        st.due = true;
      }
      // while you read further down or select something, new lines wait: they would push it away
      if (st.due && st.follow && list.getBoundingClientRect().top >= 0 && !selecting(list)) { st.due = false; drawLines(); }
    } catch { /* the dots show when bouncer doesn't answer */ } finally { st.polling = false; }
  }

  drawTabs(); drawNotes(); drawSize(); drawSeg(); drawFollow();
  box.replaceChildren(...[tabs, notes, big, name === "crowdsec" ? blocksCard() : null, section, name === "traefik" ? rotate : null].filter(Boolean));
  try {
    const x = await api("GET", "/api/v1/logs/lines?name=" + encodeURIComponent(name));
    if (stopped) return;
    st.lines = x.lines; st.kinds = x.kinds || []; st.cc = x.countries || {}; named(x.resources); st.cursor = x.cursor;
    drawLines();
  } catch (e) { list.replaceChildren(el("p", { class: "empty", style: "color: var(--bad); font-family: inherit" }, e.message)); }

  timers.push(setInterval(poll, 2000));
  timers.push(setInterval(async () => {
    if (document.hidden) return;
    try { health = await api("GET", "/api/v1/health"); if (!stopped) { drawTabs(); drawNotes(); } } catch { /* next time */ }
  }, 2000));
  timers.push(setInterval(async () => { // sizes
    if (document.hidden) return;
    try { const n = await api("GET", "/api/v1/logs"); if (!stopped && n.some((x) => x.name === name)) { files = n; drawSize(); } } catch { /* next time */ }
  }, 30000));
  return () => { stopped = true; timers.forEach(clearInterval); clearTimeout(typing); };
}

import "./plainlog.js"; // CrowdSec's scenarios in plain words (window.PlainLog)
import { el, api, num, when, ago, addr, addrHref, resultChip, card, searchIcon, loading, failed, go, asTyped } from "./lib.js";
import { modeOf, lightOf } from "./app.js";
import { fill, selecting } from "./move.js";
import { needsYou } from "./words.js";

const kindWords = { probe: "probe", exploit: "exploit string", agent: "scanner tool", nohost: "unknown name", trapname: "trap name", web: "web error", login: "failed login", scan: "port knock", ssh: "SSH", crowdsec: "CrowdSec", waf: "CrowdSec" };
export const kindWord = (k) => kindWords[k] || k;

// what one event was, in a line
export const eventLine = (e) => e.kind === "scan" ? "closed port " + e.detail : e.kind === "ssh" ? "failed login as " + e.detail : e.kind === "crowdsec" || e.kind === "waf" ? window.PlainLog.crowdsecSays(e.detail) : e.detail;

// an address or range as typed: it opens its page; anything else searches the bans
const looksLikeAddr = (t) => /^[0-9.]+(\/\d+)?$/.test(t) && t.split(".").length === 4 || /^[0-9a-f:]+(\/\d+)?$/i.test(t) && t.includes(":");

function finder() {
  const input = el("input", { type: "search", "aria-label": "Find an address", placeholder: "Find an address, owner or country", ...asTyped, style: "border: 0; outline: 0; background: transparent; color: var(--tx); font: inherit; flex: 1; min-width: 0" });
  return el("form", { role: "search", class: "desk", onsubmit: (e) => {
    e.preventDefault();
    const t = input.value.trim();
    if (!t) return;
    if (looksLikeAddr(t)) location.hash = addrHref(t);
    else go("bans", new URLSearchParams({ q: t }));
  } }, el("label", { class: "in", style: "display: flex; align-items: center; gap: 8px; width: 300px" }, searchIcon(), input));
}

// what CrowdSec does next to bouncer, when it is read: its own numbers, none of
// them in bouncer's counts
function crowdsecCard(c) {
  if (!c) return "";
  const n = c.bans + c.captchas, many = (x, one) => num(x) + " " + one + (x === 1 ? "" : one.endsWith("s") ? "es" : "s");
  const line = (label, value) => el("div", { class: "row small", style: "justify-content: space-between; flex-wrap: nowrap" }, el("span", { class: "muted" }, label), el("span", { style: "text-align: right" }, value));
  return el("section", { "aria-labelledby": "csec", class: "card pad col" },
    el("div", { class: "row", style: "justify-content: space-between" }, el("h2", { id: "csec" }, "CrowdSec"), el("a", { class: "small", href: "#/activity?kind=crowdsec" }, "Its alerts")),
    c.error ? el("p", { class: "small", style: "color: var(--bad)" }, c.error) : [
      line("Alerts in 24 h", c.alerts24h ? many(c.alerts24h, "alert") + " · " + many(c.addresses24h, "address") : "none"),
      line("Blocks now", n ? many(c.bans, "ban") + " · " + many(c.captchas, "captcha") : "nobody"),
      n ? line("Banned by bouncer too", num(c.both) + " of " + num(n)) : null,
      n ? el("a", { class: "small solo", href: "#/logs/crowdsec" }, "Whom it blocks") : null,
      el("p", { class: "small muted" }, "Not part of bouncer's own counts.")]);
}

// the lights' meaning, under the logs
const legend = () => el("div", { class: "li small muted", style: "gap: 14px" },
  [["d-ok", "running"], ["d-bad", "down or unreadable"], ["d-off", "not checked"]].map(([d, t]) => el("span", { class: "row", style: "gap: 6px" }, el("span", { class: "dot " + d }), t)),
  el("span", { class: "row", style: "gap: 6px" }, el("span", { class: "dot", style: "background: #4C8DFF" }), "new lines"));

export default async function overview(main) {
  const sub = el("p", { class: "muted" });
  const head = el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
    el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Overview"), sub),
    el("div", { class: "row", style: "gap: 10px" }, finder()));
  const needs = el("div", { style: "display: contents" }), today = el("section", { "aria-label": "Today", class: "g4" });
  const live = el("div", {}, loading()), logs = el("div", {}), csec = el("div", { style: "display: contents" }), owners = el("div", {});
  main.append(head, needs, today, el("div", { class: "split" }, live, el("div", { class: "col", style: "gap: 16px" }, logs, csec, owners)));
  let lastDecision = 0, protects = "";
  const drawSub = () => { sub.textContent = [protects, lastDecision ? "last decision " + when(lastDecision) : ""].filter(Boolean).join(" · "); };

  async function draw() {
    const [s, ended] = await Promise.all([api("GET", "/api/v1/summary"),
      api("GET", "/api/v1/bans?offset=0&limit=1&state=ended&hours=24").then((x) => x.total).catch(() => null)]);
    const m = modeOf(s);
    const home = (s.home || []).find((h) => h.addrs && h.addrs.length);
    protects = home ? "Home connection " + home.addrs.join(", ") + " is protected" : m.note;
    drawSub();

    const items = needsYou(s);
    fill(needs, items.length ? el("section", { class: "card", "aria-labelledby": "needs", style: "border-color: var(--warn)" },
      el("div", { class: "hd" }, el("h2", { id: "needs" }, "Needs you"), el("span", { class: "chip c-warn" }, items.length)),
      items.map(({ what, kind, say, href, label, main }) => el("div", { class: "li need" },
        el("span", { class: "chip c-" + kind }, what), el("span", { class: "wrap", style: "flex: 1 1 260px" }, say),
        href ? el("a", { class: "btn s" + (main ? " p" : ""), href, rel: href.startsWith("http") ? "noopener" : null }, label) : null))) : "");

    const d = s.droppedToday || {};
    const tile = (label, value, note, href, good) => el(href ? "a" : "div", { class: "card pad", href, style: "color: var(--tx); text-decoration: none" },
      el("div", { class: "muted small" }, label), el("div", { style: "font-size: 28px; font-weight: 700; margin-top: 2px" }, num(value)),
      el("div", { class: "small" + (good ? "" : " muted"), style: good ? "color: var(--ok)" : null }, note));
    fill(today,
      tile("Banned now", s.banned, num(s.newBans24h) + " new in 24 h" + (ended === null ? "" : " · " + num(ended) + " ended"), "#/bans", true),
      tile("Watching", s.watching, "evidence below 100", "#/activity?result=watching"),
      tile("Spared today", s.sparedToday, "people with bot evidence", "#/activity?result=spared"),
      tile("Dropped today", (d.ban || 0) + (d.country || 0) + (d.scan || 0), `${num(d.ban)} bans · ${num(d.country)} countries`, "#/stats"));

    fill(logs, card("Logs read", el("a", { href: "#/logs", class: "small" }, "Open logs"),
      (s.sources || []).map((src) => {
        const l = lightOf(src, s.now);
        const quiet = src.light === "green" && src.lastActivity && s.now - src.lastActivity > 3 * 3600;
        const last = !src.lastActivity ? "no lines yet" : ago(src.lastActivity, s.now) === "now" ? "now" : ago(src.lastActivity, s.now) + " ago";
        return el("a", { class: "li log", href: "#/logs/" + encodeURIComponent(src.name), title: l.why, style: "color: var(--tx); text-decoration: none" },
          el("span", { class: l.cls }), el("span", { class: "visually-hidden" }, l.state + ":"), el("span", { class: "mono" }, src.name),
          el("span", { class: "small wrap says" + (quiet ? "" : " muted"), style: quiet ? "color: var(--warn)" : null },
            quiet ? el("span", { class: "why" }, "no lines for " + ago(src.lastActivity, s.now)) : [el("span", { class: "why" }, src.error || src.checkText || l.state), el("span", { class: "desk" }, " · "), el("span", { class: src.lastActivity ? "nowrap" : null }, last)]));
      }), legend()));
    fill(csec, crowdsecCard(s.crowdsec));
  }

  async function drawLive() {
    try {
      const [a, dec] = await Promise.all([api("GET", "/api/v1/activity?offset=0&limit=8"), api("GET", "/api/v1/activity?limit=1").catch(() => null)]);
      if (dec && dec.decisions && dec.decisions[0]) { lastDecision = dec.decisions[0].time; drawSub(); }
      fill(live, card("Live", el("span", { class: "row", style: "gap: 6px" }, el("span", { class: "dot d-ok d-new", "aria-hidden": "true" }), el("a", { href: "#/activity", class: "small" }, "All activity")),
        a.items.length ? a.items.map((e) => el("a", { class: "li ev", href: addrHref(e.ip), style: "color: var(--tx); text-decoration: none" },
          el("span", { class: "mono muted at" }, when(e.time)),
          el("span", { class: "mono ip" }, addr(e.ip)),
          el("span", { class: "wrap what" }, kindWord(e.kind) + " · " + eventLine(e)),
          resultChip(e.result, e.score))) : el("p", { class: "empty" }, "Nothing seen yet.")));
    } catch (e) { live.replaceChildren(failed(e)); }
  }

  async function drawOwners() {
    try {
      const st = await api("GET", "/api/v1/stats?hours=24");
      const rows = (st.owners || []).slice(0, 5).map((o) => [o.owner, o.addresses, "var(--ac)"]);
      if (st.homeAddrs) rows.push(["Home and mobile networks", st.homeAddrs, "var(--warn)"]);
      if (st.unknownAddrs) rows.push(["Owner unknown", st.unknownAddrs, "var(--ln2)"]);
      const top = Math.max(1, ...rows.map((r) => r[1]));
      owners.replaceChildren(el("section", { "aria-labelledby": "own", class: "card pad col" },
        el("h2", { id: "own" }, "Who runs the attackers, 24 h"),
        rows.length ? rows.map(([name, n, color]) => el("div", {},
          el("div", { class: "row small", style: "justify-content: space-between; flex-wrap: nowrap" }, el("span", { class: "wrap" }, name), el("span", { class: "muted" }, num(n), el("span", { class: "visually-hidden" }, n === 1 ? " address" : " addresses"))),
          el("div", { class: "meter", style: "margin-top: 4px", "aria-hidden": "true" }, el("i", { style: `width: ${Math.max(2, Math.round(100 * n / top))}%; background: ${color}` }))))
          : el("p", { class: "small muted" }, "No attackers in 24 hours.")));
    } catch (e) { owners.replaceChildren(failed(e)); }
  }

  await Promise.all([drawLive(), draw().catch((e) => { main.append(failed(e)); }), drawOwners()]);
  const t = setInterval(() => { if (!selecting(main)) { drawLive(); draw().catch(() => {}); } }, 10000);
  return () => clearInterval(t);
}

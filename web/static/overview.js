import { el, api, num, when, ago, addr, addrHref, resultChip, card, searchIcon, loading, failed, toast, confirmDo, go } from "./lib.js";
import { modeOf, lightOf } from "./app.js";

const kindWords = { probe: "probe", exploit: "exploit string", agent: "scanner tool", nohost: "unknown name", trapname: "trap name", web: "web error", login: "failed login", scan: "port knock", ssh: "SSH" };
export const kindWord = (k) => kindWords[k] || k;

// what one event was, in a line
export const eventLine = (e) => e.kind === "scan" ? "closed port " + e.detail : e.kind === "ssh" ? "failed login as " + e.detail : e.detail;

// an address or range as typed: it opens its page; anything else searches the bans
const looksLikeAddr = (t) => /^[0-9.]+(\/\d+)?$/.test(t) && t.split(".").length === 4 || /^[0-9a-f:]+(\/\d+)?$/i.test(t) && t.includes(":");

function finder() {
  const input = el("input", { type: "search", "aria-label": "Find an address", placeholder: "Find an address, owner or country", style: "border: 0; outline: 0; background: transparent; color: var(--tx); font: inherit; flex: 1; min-width: 0" });
  return el("form", { role: "search", class: "desk", onsubmit: (e) => {
    e.preventDefault();
    const t = input.value.trim();
    if (!t) return;
    if (looksLikeAddr(t)) location.hash = addrHref(t);
    else go("bans", new URLSearchParams({ q: t }));
  } }, el("label", { class: "in", style: "display: flex; align-items: center; gap: 8px; width: 300px" }, searchIcon(), input));
}

// the lights' meaning, under the logs
const legend = () => el("div", { class: "li small muted", style: "gap: 14px" },
  [["d-ok", "running"], ["d-bad", "down or unreadable"], ["d-off", "not checked"]].map(([d, t]) => el("span", { class: "row", style: "gap: 6px" }, el("span", { class: "dot " + d }), t)),
  el("span", { class: "row", style: "gap: 6px" }, el("span", { class: "dot", style: "background: #4C8DFF" }), "new lines"));

export default async function overview(main) {
  const sub = el("p", { class: "muted" }), seg = el("div", { class: "seg", role: "radiogroup", "aria-label": "Everything" });
  const head = el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
    el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Overview"), sub),
    el("div", { class: "row", style: "gap: 10px" }, finder(), seg));
  const needs = el("div", { style: "display: contents" }), today = el("section", { "aria-label": "Today", class: "g4" });
  const live = el("div", {}, loading()), logs = el("div", {}), owners = el("div", {});
  main.append(head, needs, today, el("div", { class: "split" }, live, el("div", { class: "col", style: "gap: 16px" }, logs, owners)));
  let lastDecision = 0;

  async function setMode(mode) {
    const go = async () => {
      try { await api("PUT", "/api/v1/modes", { scope: "all", mode }); toast(mode === "enforce" ? "Enforcing" : mode === "watch" ? "Watching: nothing is banned" : "Off: the firewall table is removed"); await draw(); } catch (e) { toast(e.message, true); }
    };
    if (mode === "off") confirmDo("Turn bouncer off? It removes its firewall table and bans nothing until you turn it on.", "Turn off", go);
    else go();
  }

  async function draw() {
    const [s, ended] = await Promise.all([api("GET", "/api/v1/summary"),
      api("GET", "/api/v1/bans?offset=0&limit=1&state=ended&hours=24").then((x) => x.total).catch(() => null)]);
    const m = modeOf(s), cur = s.off ? "off" : s.dryRun ? "watch" : "enforce";
    const home = (s.home || []).find((h) => h.addrs && h.addrs.length);
    sub.textContent = [home ? "Home connection " + home.addrs.join(", ") + " is protected" : m.note, lastDecision ? "last decision " + when(lastDecision) : ""].filter(Boolean).join(" · ");
    seg.replaceChildren(...[["off", "Off"], ["watch", "Watch"], ["enforce", "Enforce"]].map(([v, l]) =>
      el("button", { type: "button", role: "radio", "aria-checked": v === cur, class: v === cur ? "on" : null, onclick: () => v !== cur && setMode(v) }, l)));

    const items = [];
    if (s.reviews) items.push(["Review", "warn", (s.reviews === 1 ? "1 address has" : num(s.reviews) + " addresses have") + " bot evidence and person signs. Nothing happens until you decide.", "#/review", "Review them", true]);
    if (s.update && s.update.available) items.push(["Update", "info", `bouncer ${s.update.latest} is out. You run ${s.version}.`, s.update.url, "What changed"]);
    for (const src of s.sources || []) if (src.light === "red") items.push(["Logs", "mute", `${src.name}: ${src.error || src.checkText}`, "#/logs/" + encodeURIComponent(src.name), "Open the " + src.name + " log"]);
    if (s.firewall && s.firewall.error) items.push(["Firewall", "bad", s.firewall.error, null, null]);
    needs.replaceChildren(items.length ? el("section", { class: "card", "aria-labelledby": "needs", style: "border-color: var(--warn)" },
      el("div", { class: "hd" }, el("h2", { id: "needs" }, "Needs you"), el("span", { class: "chip c-warn" }, items.length)),
      items.map(([what, kind, text, href, label, main]) => el("div", { class: "li" },
        el("span", { class: "chip c-" + kind }, what), el("span", { class: "wrap", style: "flex: 1 1 260px" }, text),
        href ? el("a", { class: "btn s" + (main ? " p" : ""), href, rel: href.startsWith("http") ? "noopener" : null }, label) : null))) : "");

    const d = s.droppedToday || {};
    const tile = (label, value, note, href, good) => el(href ? "a" : "div", { class: "card pad", href, style: "color: var(--tx); text-decoration: none" },
      el("div", { class: "muted small" }, label), el("div", { style: "font-size: 28px; font-weight: 700; margin-top: 2px" }, num(value)),
      el("div", { class: "small" + (good ? "" : " muted"), style: good ? "color: var(--ok)" : null }, note));
    today.replaceChildren(
      tile("Banned now", s.banned, num(s.newBans24h) + " new in 24 h" + (ended === null ? "" : " · " + num(ended) + " ended"), "#/bans", true),
      tile("Watching", s.watching, "evidence below 100", "#/activity?result=watching"),
      tile("Spared today", s.sparedToday, "people with bot evidence", "#/activity?result=spared"),
      tile("Dropped today", (d.ban || 0) + (d.country || 0) + (d.scan || 0), `${num(d.ban)} bans · ${num(d.country)} countries`, "#/stats"));

    logs.replaceChildren(card("Logs read", el("a", { href: "#/logs", class: "small" }, "Open logs"),
      (s.sources || []).map((src) => {
        const l = lightOf(src, s.now);
        const quiet = src.light === "green" && src.lastActivity && s.now - src.lastActivity > 3 * 3600;
        return el("a", { class: "li", href: "#/logs/" + encodeURIComponent(src.name), title: l.why, style: "color: var(--tx); text-decoration: none; flex-wrap: nowrap" },
          el("span", { class: l.cls }), el("span", { class: "visually-hidden" }, l.state + ":"), el("span", { class: "mono" }, src.name), el("span", { class: "sp" }),
          el("span", { class: "small wrap" + (quiet ? "" : " muted"), style: (quiet ? "color: var(--warn); " : "") + "text-align: right; min-width: 0" },
            quiet ? "no lines for " + ago(src.lastActivity, s.now) : (src.error || src.checkText || l.state) + " · " + (!src.lastActivity ? "no lines yet" : ago(src.lastActivity, s.now) === "now" ? "now" : ago(src.lastActivity, s.now) + " ago")));
      }), legend()));
  }

  async function drawLive() {
    try {
      const [a, dec] = await Promise.all([api("GET", "/api/v1/activity?offset=0&limit=8"), api("GET", "/api/v1/activity?limit=1").catch(() => null)]);
      if (dec && dec.decisions && dec.decisions[0]) lastDecision = dec.decisions[0].time;
      live.replaceChildren(card("Live", el("span", { class: "row", style: "gap: 6px" }, el("span", { class: "dot d-ok d-new", "aria-hidden": "true" }), el("a", { href: "#/activity", class: "small" }, "All activity")),
        a.items.length ? a.items.map((e) => el("a", { class: "li", href: addrHref(e.ip), style: "color: var(--tx); text-decoration: none" },
          el("span", { class: "mono muted", style: "width: 44px" }, when(e.time)),
          el("span", { class: "mono", style: "flex: 0 0 128px; overflow-wrap: anywhere" }, addr(e.ip)),
          el("span", { class: "wrap", style: "flex: 1 1 200px" }, kindWord(e.kind) + " · " + eventLine(e)),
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
          : el("p", { class: "small muted" }, "Nothing seen in 24 hours.")));
    } catch (e) { owners.replaceChildren(failed(e)); }
  }

  await drawLive();
  try { await draw(); } catch (e) { main.append(failed(e)); }
  drawOwners();
  const t = setInterval(() => { drawLive(); draw().catch(() => {}); }, 10000);
  return () => clearInterval(t);
}

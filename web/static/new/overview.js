import { el, api, num, when, ago, addr, place, addrLink, resultChip, card, loading, failed, toast, confirmDo } from "./lib.js";
import { modeOf, lightOf } from "./app.js";

const kindWords = { probe: "probe", exploit: "exploit string", agent: "scanner tool", nohost: "unknown name", trapname: "trap name", web: "web error", login: "failed login", scan: "port knock", ssh: "SSH" };
export const kindWord = (k) => kindWords[k] || k;

// what one event was, in a line
export const eventLine = (e) => e.kind === "scan" ? "closed port " + e.detail : e.kind === "ssh" ? "failed login as " + e.detail : e.detail;

export default async function overview(main) {
  const head = el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" });
  const needs = el("div", {}), today = el("section", { "aria-label": "Today", class: "g4" });
  const live = el("div", {}, loading()), logs = el("div", {}), nets = el("div", {});
  main.append(head, needs, today, el("div", { class: "split" }, live, el("div", { class: "col", style: "gap: 16px" }, logs, nets)));

  async function setMode(mode) {
    const go = async () => {
      try { await api("PUT", "/api/v1/modes", { scope: "all", mode }); toast(mode === "enforce" ? "Enforcing" : mode === "watch" ? "Watching: nothing is banned" : "Off: the firewall table is removed"); await draw(); } catch (e) { toast(e.message, true); }
    };
    if (mode === "off") confirmDo("Turn bouncer off? It removes its firewall table and bans nothing until you turn it on.", "Turn off", go);
    else go();
  }

  async function draw() {
    const s = await api("GET", "/api/v1/summary");
    const m = modeOf(s), cur = s.off ? "off" : s.dryRun ? "watch" : "enforce";
    const home = (s.home || []).find((h) => h.addrs && h.addrs.length);
    head.replaceChildren(
      el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Overview"),
        el("p", { class: "muted" }, home ? "Home connection " + home.addrs.join(", ") + " is never banned" : m.note)),
      el("div", { class: "seg", role: "radiogroup", "aria-label": "Everything" }, [["off", "Off"], ["watch", "Watch"], ["enforce", "Enforce"]].map(([v, l]) =>
        el("button", { type: "button", role: "radio", "aria-checked": v === cur, class: v === cur ? "on" : null, onclick: () => v !== cur && setMode(v) }, l))));

    const items = [];
    if (s.reviews) items.push(["Review", (s.reviews === 1 ? "1 address has" : num(s.reviews) + " addresses have") + " bot evidence and person signs. Nothing happens until you decide.", "#/review", "Review them"]);
    if (s.update && s.update.available) items.push(["Update", `bouncer ${s.update.latest} is out. You run ${s.version}.`, s.update.url, "What changed"]);
    for (const src of s.sources || []) if (src.light === "red") items.push(["Logs", `${src.name}: ${src.error || src.checkText}`, "/#logs", "Open the log"]);
    if (s.firewall && s.firewall.error) items.push(["Firewall", s.firewall.error, null, null]);
    needs.replaceChildren(items.length ? el("section", { class: "card", "aria-labelledby": "needs", style: "border-color: var(--warn)" },
      el("div", { class: "hd" }, el("h2", { id: "needs" }, "Needs you"), el("span", { class: "chip c-warn" }, items.length)),
      items.map(([what, text, href, label]) => el("div", { class: "li" },
        el("span", { class: "chip c-warn" }, what), el("span", { class: "wrap", style: "flex: 1 1 260px" }, text),
        href ? el("a", { class: "btn s", href, rel: href.startsWith("http") ? "noopener" : null }, label) : null))) : "");

    const sum = (o) => Object.values(o || {}).reduce((a, b) => a + b, 0);
    const tile = (label, value, note, href) => el(href ? "a" : "div", { class: "card pad col", href, style: "gap: 4px; color: var(--tx)" },
      el("span", { class: "small muted" }, label), el("b", { style: "font-size: 26px; line-height: 1.1" }, num(value)), el("span", { class: "small muted" }, note));
    today.replaceChildren(
      tile("Banned now", s.banned, num(s.newBans24h) + " new in 24 h", "#/bans"),
      tile("Waiting for you", s.reviews, "reviews", "#/review"),
      tile("Seen in 24 h", sum(s.events24h), "events", "#/activity"),
      tile("Dropped", sum(s.dropped), `${num(s.dropped?.ban)} bans · ${num(s.dropped?.country)} countries`, null));

    logs.replaceChildren(card("Logs read", el("a", { href: "/#logs", class: "small" }, "Open logs"),
      (s.sources || []).map((src) => {
        const l = lightOf(src, s.now);
        return el("div", { class: "li", style: "flex-wrap: nowrap" }, el("span", { class: l.cls }), el("span", { class: "visually-hidden" }, l.state),
          el("div", { class: "col", style: "gap: 0; min-width: 0" }, el("span", { class: "mono" }, src.name), el("span", { class: "small muted wrap" }, (src.error || src.checkText || l.state) + " · " + ago(src.lastActivity, s.now))));
      })));
  }

  async function drawLive() {
    try {
      const a = await api("GET", "/api/v1/activity?offset=0&limit=8");
      live.replaceChildren(card("Live", el("a", { href: "#/activity", class: "small" }, "All activity"),
        a.items.length ? a.items.map((e) => el("div", { class: "li", style: "flex-wrap: nowrap; align-items: flex-start" },
          el("span", { class: "small muted nowrap", style: "width: 64px" }, when(e.time)),
          el("div", { class: "col", style: "gap: 2px; flex: 1; min-width: 0" }, addrLink(e.ip),
            el("span", { class: "small wrap" }, kindWord(e.kind) + " · " + eventLine(e))),
          resultChip(e.result, e.score))) : el("p", { class: "empty" }, "Nothing seen yet.")));
    } catch (e) { live.replaceChildren(failed(e)); }
  }

  async function drawNets() {
    try {
      const st = await api("GET", "/api/v1/stats?hours=24");
      const top = (st.topNets || []).slice(0, 6);
      nets.replaceChildren(card("Busiest networks, 24 h", null,
        top.length ? top.map((n) => el("a", { class: "li", href: "#/activity?q=" + encodeURIComponent(n.key.replace(/\.0\/24$/, ".").replace(/::\/\d+$/, ":")), style: "color: var(--tx); flex-wrap: nowrap" },
          el("span", { class: "mono", style: "flex: 1" }, addr(n.key)), el("span", { class: "small muted" }, place(n.country)), el("b", {}, num(n.count)))) : el("p", { class: "empty" }, "Nothing yet.")));
    } catch (e) { nets.replaceChildren(failed(e)); }
  }

  try { await draw(); } catch (e) { main.append(failed(e)); }
  drawLive();
  drawNets();
  const t = setInterval(() => { drawLive(); draw().catch(() => {}); }, 10000);
  return () => clearInterval(t);
}

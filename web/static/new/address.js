import { el, api, num, when, ago, ends, addr, addrHref, chip, place, stamp, card, pager, rowsFor, setPref, go, loading, failed, toast, confirmDo } from "./lib.js";
import { kindWord, eventLine } from "./overview.js";
import { seg } from "./bans.js";

const stateChip = { banned: ["banned", "bad"], review: ["waiting for review", "warn"], watching: ["watching", "info"], ended: ["ban ended", "mute"], pardoned: ["pardoned", "mute"] };

export default async function address(main, r) {
  const target = r.parts[1] || "";
  const q = r.q, view = q.get("view") || "lines";
  const limit = await rowsFor("Address");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  main.append(loading());
  let a;
  try { a = await api("GET", `/api/v1/address?network=${encodeURIComponent(target)}&offset=${(page - 1) * limit}&limit=${limit}`); } catch (e) { main.replaceChildren(failed(e)); return; }
  main.replaceChildren();
  const n = a.network, banned = a.ban && a.ban.active, here = "address/" + encodeURIComponent(addr(n));
  const reload = () => window.dispatchEvent(new HashChangeEvent("hashchange"));
  const act = (label, cls, fn) => el("button", { type: "button", class: "btn " + cls, onclick: fn }, label);
  const call = async (what, method, path, body, done) => { try { await api(method, path, body); toast(done); reload(); } catch (e) { toast(e.message, true); } };

  const st = a.case ? stateChip[a.case.state] : null;
  const actions = [];
  if (banned) {
    actions.push(act("Unban", "", () => call("unban", "DELETE", "/api/v1/bans?network=" + encodeURIComponent(n), undefined, "Unbanned " + addr(n))));
    if (a.ban.source === "rule") actions.push(act("Wrong ban: a person", "d", () => confirmDo(`Unban ${addr(n)} and treat it as a person for 90 days?`, "It's a person", () => call("wrong", "POST", "/api/v1/bans/wrong", { network: n }, "Unbanned; it counts as a person for 90 days"))));
  } else if (!a.never.listed && !a.coveredBy) {
    actions.push(act("Ban", "p", () => call("ban", "POST", "/api/v1/bans", { network: n, note: "by hand", expires: null }, "Banned " + addr(n))));
  }
  if (!a.never.listed) actions.push(act("Never ban", "", () => confirmDo(`Never ban ${addr(n)}? Any ban on it is lifted.`, "Never ban", () => call("allow", "POST", "/api/v1/allow", { network: n, note: "from its page" }, addr(n) + " is never banned now"))));
  if (a.range && a.range.network !== n && !a.coveredBy) actions.push(act("Ban the " + (a.range.network.includes(":") ? "/48" : "/24"), "", () => confirmDo(`Ban everything around ${addr(n)}?`, "Ban", () => call("widen", "POST", "/api/v1/bans", { network: n, widen: true, note: "the range of " + addr(n), expires: null }, "Banned the range"))));

  main.append(el("header", { class: "col", style: "gap: 8px" },
    el("a", { href: "#/bans", class: "small" }, "‹ Bans"),
    el("div", { class: "row", style: "gap: 10px" }, el("h1", { class: "mono wrap", style: "font-size: 22px; font-weight: 700" }, addr(n)), !banned && a.coveredBy ? chip("banned with its range", "bad") : st ? chip(st[0], st[1]) : chip("nothing yet", "mute"),
      a.hosting ? chip("hosting", "mute") : null, a.never.listed ? chip("never banned: " + a.never.kind, "ok") : null),
    el("p", { class: "muted" }, place(a.owner, a.country) || "Owner unknown"),
    a.coveredBy ? el("p", {}, "Inside the banned range ", el("a", { href: addrHref(a.coveredBy), class: "mono" }, a.coveredBy), ".") : null,
    el("div", { class: "row", style: "gap: 8px" }, actions)));

  // why: the new engine's last judgement, else the ban's reason
  const j = a.judgement;
  const signs = (title, list, none) => el("div", { class: "col", style: "gap: 6px" }, el("h3", {}, title),
    list && list.length ? el("div", { class: "row", style: "gap: 6px" }, list.map((s) => chip(s, title.startsWith("Bot") ? "mute" : "ok"))) : el("p", { class: "small muted" }, none));
  const why = j ? card(j.result === "ban" || banned ? "Why it was banned" : "How it's judged", el("span", { class: "chip c-" + (j.score >= 100 ? "bad" : "info") }, `${num(j.score)} of 100` + (j.certain ? " · certain" : "")),
    el("div", { class: "pad col" },
      el("p", { class: "wrap" }, j.why),
      el("div", { class: "col", style: "gap: 6px" }, el("h3", {}, "Bot evidence"), (j.evidence || []).map((e) => el("div", { class: "row small", style: "gap: 8px; flex-wrap: nowrap" },
        el("span", { class: "wrap", style: "flex: 1" }, e.reason), el("span", { class: "muted nowrap" }, e.certain ? "certain" : `${e.count} of ${e.need}`)))),
      signs("Bot signs", j.bot, "None."),
      signs("Person signs", [...(j.strong || []).map((s) => "strong: " + s), ...(j.weak || [])], "None. No logins, no known apps, no answered pages, not a regular visitor.")))
    : card(banned ? "Why it was banned" : "What it did", null, el("div", { class: "pad col" },
      el("p", { class: "wrap" }, a.coveredBy && !banned ? "Banned as part of " + a.coveredBy + ". Open the range to see why." : a.ban ? a.ban.reason || a.ban.note || "banned by hand" : a.coveredBy ? "Banned as part of " + a.coveredBy + ". Open the range to see why." : a.case ? `Score ${a.case.score}: below 100, nothing happens yet.` : "bouncer hasn't judged this address."),
      a.protected ? el("p", { class: "small", style: "color: var(--warn)" }, "Not applied: " + a.protected) : null));

  // timeline: its log lines a page at a time, or its decisions
  const lines = a.events;
  const timeline = card("Timeline", seg("Show", [["lines", "Log lines"], ["decisions", "Decisions"]], view, (v) => { const x = new URLSearchParams(); if (v !== "lines") x.set("view", v); go(here, x); }),
    view === "decisions"
      ? (a.history.length || a.decisions.length ? [...a.history.map((h) => ({ t: h.at, what: h.to, why: h.reason + (h.by ? " · " + h.by : "") })), ...a.decisions.map((d) => ({ t: d.time, what: d.applied ? "banned" : "would ban", why: d.reason }))]
        .sort((x, y) => y.t - x.t).map((x) => el("div", { class: "li", style: "align-items: flex-start; flex-wrap: nowrap" },
          el("span", { class: "small muted nowrap", style: "width: 84px" }, when(x.t)), chip(x.what, x.what === "banned" ? "bad" : "mute"), el("span", { class: "small wrap", style: "flex: 1" }, x.why)))
        : el("p", { class: "empty" }, "No decisions yet."))
      : [lines.total ? lines.items.map((e) => el("details", { class: "li", style: "display: block" },
        el("summary", { class: "row", style: "gap: 10px; flex-wrap: nowrap; cursor: pointer" },
          el("span", { class: "small muted nowrap" }, stamp(e.time)),
          chip(kindWord(e.kind), "mute"), el("span", { class: "small wrap mono", style: "flex: 1" }, eventLine(e)), el("span", { class: "small muted" }, e.source)),
        el("div", { class: "raw", style: "margin-top: 8px" }, e.raw || "(no raw line kept)"))) : el("p", { class: "empty" }, "No log lines kept for it (30 days)."),
      lines.total > lines.limit || page > 1 ? pager({ total: lines.total, offset: lines.offset, limit, list: "Log lines",
        onPage: (p) => { const x = new URLSearchParams(); if (p > 1) x.set("page", p); go(here, x); },
        onRows: async (v) => { await setPref("rowsAddress", v); go(here, new URLSearchParams()); } }) : null]);

  // the ban, its range, and the never-ban list
  const side = [];
  if (a.ban) {
    const b = a.ban;
    const endIn = el("select", { class: "in", "aria-label": "Change the end date" }, [["", "Change the end date"], ["1", "1 day from now"], ["7", "7 days from now"], ["30", "30 days from now"], ["365", "1 year from now"], ["0", "For good"]].map(([v, l]) => el("option", { value: v }, l)));
    endIn.addEventListener("change", () => {
      if (!endIn.value) return;
      const d = parseInt(endIn.value, 10);
      call("end", "PUT", "/api/v1/bans", { network: n, note: b.note, expires: d ? Math.floor(Date.now() / 1000) + d * 86400 : null }, "End date changed");
    });
    const note = el("textarea", { class: "in", rows: 2, style: "padding: 8px 12px; min-height: 60px", "aria-label": "Your note" }, b.note || "");
    side.push(card("Ban", null, el("div", { class: "pad col" },
      el("dl", { class: "kv" },
        el("div", {}, el("dt", {}, "Since"), el("dd", {}, when(b.created))),
        el("div", {}, el("dt", {}, "Ends"), el("dd", {}, banned ? ends(b.expires) : b.unbanned ? "pardoned " + when(b.unbanned) : "ended")),
        el("div", {}, el("dt", {}, "Strike"), el("dd", {}, b.strikes ? b.strikes + " of 3" : "—")),
        el("div", {}, el("dt", {}, "Length"), el("dd", {}, a.case?.length || (b.source === "manual" ? "by hand" : "rule"))),
        el("div", {}, el("dt", {}, "Packets dropped"), el("dd", {}, num(a.blocked?.packets))),
        el("div", {}, el("dt", {}, "Last dropped"), el("dd", {}, a.blocked?.last ? ago(a.blocked.last) + " ago" : "never"))),
      banned ? endIn : null,
      banned ? el("label", { class: "f" }, "Your note", note, el("button", { type: "button", class: "btn s", style: "align-self: flex-start", onclick: () => call("note", "PUT", "/api/v1/bans", { network: n, note: note.value, expires: b.expires }, "Note saved") }, "Save note")) : null)));
  }
  if (a.range && a.range.network !== n && !a.coveredBy) side.push(card("Its network", null, el("div", { class: "pad col", style: "gap: 6px" },
    el("span", { class: "mono" }, a.range.network),
    el("span", {}, `${num(a.range.banned)} banned here. At a hosting provider, ${a.range.need} make a range ban.`),
    el("div", { class: "meter", "aria-hidden": "true" }, el("i", { style: `width: ${Math.min(100, 100 * a.range.banned / Math.max(1, a.range.need))}%; background: var(--warn)` })),
    el("span", { class: "small muted" }, "Addresses you unbanned or called a wrong ban don't count."))));
  side.push(card("Never ban", null, el("div", { class: "pad" }, el("p", { class: "small" }, a.never.listed ? `On the list (${a.never.kind}): ${a.never.why}` : "Not on the list."))));

  main.append(el("div", { class: "split" }, el("div", { class: "col", style: "gap: 16px" }, why, timeline), el("div", { class: "col", style: "gap: 16px" }, side)));
}

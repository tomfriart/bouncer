import { el, api, num, when, ago, ends, addr, addrHref, chip, icon, place, stamp, card, pager, rowsFor, setPref, go, loading, failed, toast, confirmDo, plural, reload, later, visit, plainClick, ruleWords } from "./lib.js";
import { banLength, nextLength, told, low } from "./words.js";
import { kindWord, eventLine } from "./overview.js";
import { seg, banKind } from "./bans.js";
import { addressCard } from "./crowdsec.js";

const stateChip = { banned: ["banned", "bad"], review: ["waiting for review", "warn"], watching: ["watching", "info"], ended: ["ban ended", "mute"], pardoned: ["pardoned", "mute"] };

// what it did when there is no ban and no case: never banned, too little to
// decide on, or nothing at all
function quiet(a) {
  if (a.never && a.never.listed) return "Never banned: " + a.never.why + ". Its log lines are kept, nothing counts against it.";
  const n = (a.events && a.events.total) || 0;
  if (n) return `${plural(n, "log line")} from it, too few to count as evidence (or too long ago). Nothing happened.`;
  return "Nothing from this address in the logs bouncer keeps.";
}

// Unban asks whether it was a person: only that answer teaches bouncer something
function askPerson(n, no, yes) {
  const answer = (label, cls, fn) => el("button", { type: "button", class: "btn" + cls, style: "flex: 1 1 0; min-height: 44px", onclick: () => { d.close(); fn(); } }, label);
  const d = el("dialog", { "aria-labelledby": "wph", style: "width: min(480px, calc(100vw - 24px))" }, el("div", { class: "pad col", style: "gap: 14px" },
    el("div", { class: "row", style: "justify-content: space-between; flex-wrap: nowrap" }, el("h2", { id: "wph", class: "wrap", style: "font-size: 17px" }, `Was ${addr(n)} a person?`),
      el("button", { type: "button", class: "btn q", "aria-label": "Cancel", style: "width: 44px; min-height: 44px; padding: 0; margin: -8px -8px -8px 0; flex: none", onclick: () => d.close() }, icon("M6 6l12 12M18 6 6 18", 18))),
    el("ul", { class: "small", style: "margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px" },
      el("li", {}, el("b", {}, "Yes:"), " unbanned, and it counts as a person for 90 days. What it asked for stops counting against anyone."),
      el("li", {}, el("b", {}, "No:"), " unbanned, and bouncer learns nothing.")),
    el("div", { class: "row", style: "gap: 8px; flex-wrap: nowrap" }, answer("No, just unban", "", no), answer("Yes, a person", " p", yes))));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
}

export default async function address(main, r) {
  const target = r.parts[1] || "";
  const q = r.q, view = q.get("view") || "all";
  const limit = await rowsFor("Address");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  main.append(loading());
  let a;
  try { a = await api("GET", `/api/v1/address?network=${encodeURIComponent(target)}&offset=${(page - 1) * limit}&limit=${limit}`); } catch (e) { main.replaceChildren(failed(e)); return; }
  main.replaceChildren();
  const n = a.network, banned = a.ban && a.ban.active, here = "address/" + encodeURIComponent(addr(n));
  const act = (label, cls, fn) => el("button", { type: "button", class: "btn " + cls, onclick: fn }, label);
  const call = async (what, method, path, body, done) => { try { await api(method, path, body); toast(done); reload(); } catch (e) { toast(e.message, true); } };

  // a short ban can end while you decide
  const unban = async () => {
    try { await api("DELETE", "/api/v1/bans?network=" + encodeURIComponent(n)); toast("Unbanned " + addr(n)); } catch (e) { e.status === 404 ? toast("That ban was over already.") : toast(e.message, true); }
    reload();
  };
  const person = () => call("wrong", "POST", "/api/v1/bans/wrong", { network: n }, (banned ? "Unbanned; it" : addr(n)) + " counts as a person for 90 days");

  const st = a.case ? stateChip[a.case.state] : null;
  const mayBePerson = a.ban && a.ban.source === "rule" && a.ban.rule !== "range"; // bouncer judged this one address
  const actions = [];
  if (banned) actions.push(act("Unban", "d", () => mayBePerson ? askPerson(n, unban, person) : unban()));
  else if (!a.never.listed && !a.coveredBy) {
    actions.push(act("Ban", "p", () => confirmDo(`Ban ${addr(n)}${/:.*\/128$/.test(n) ? " and the rest of its /64" : ""} for good? You can set an end date afterwards.`, "Ban", () => call("ban", "POST", "/api/v1/bans", { network: n, note: "by hand", expires: null }, "Banned " + addr(n)))));
  }
  if (!banned && mayBePerson && a.ban.unbanned > Date.now() / 1000 - 30 * 86400 && (!a.never.listed || a.never.kind === "regular")) {
    actions.push(act("It was a person", "", () => confirmDo(`Was ${addr(n)} a person? It counts as one for 90 days, and what it asked for stops counting against anyone.`, "Yes, a person", person)));
  }
  if (!a.never.listed) actions.push(act("Never ban", "", () => confirmDo(a.coveredBy ? `Never ban ${addr(n)}? This unbans the whole range ${addr(a.coveredBy)} it is part of.` : `Never ban ${addr(n)}? Any ban on it is lifted.`, "Never ban", () => call("allow", "POST", "/api/v1/allow", { network: n, note: "from its page" }, addr(n) + " is never banned now"))));
  if (a.range && a.range.network !== n && !a.coveredBy) actions.push(act("Ban the " + (a.range.network.includes(":") ? "/48" : "/24"), "", () => confirmDo(`Ban the whole ${a.range.network.includes(":") ? "/48" : "/24 (256 addresses)"} around ${addr(n)}, for good? You can set an end date afterwards.`, "Ban", () => call("widen", "POST", "/api/v1/bans", { network: n, widen: true, note: "the range of " + addr(n), expires: null }, "Banned the range"))));

  // back to the list you came from, at the place where you were
  const from = visit.now.from;
  main.append(el("a", { href: from?.hash || "#/" + (from ? "" : "bans"), class: "small solo back", onclick: (e) => { if (plainClick(e)) visit.like = from?.id || ""; } }, "‹ " + (from?.title || "Bans")),
    el("header", { class: "row", style: "justify-content: space-between; align-items: flex-start" },
      el("div", { class: "col", style: "gap: 6px; min-width: 0" },
        el("h1", { class: "mono wrap", style: "font-size: 24px" }, addr(n)),
        el("div", { class: "row", style: "gap: 8px" }, !banned && a.coveredBy ? chip("banned with its range", "bad") : st ? chip(st[0], st[1]) : chip("nothing yet", "mute"),
          a.hosting ? chip("hosting", "mute") : a.shared ? chip("shared network", "mute") : null, a.never.listed ? chip("never banned: " + a.never.kind, "ok") : null,
          el("span", { class: "small muted" }, place(a.owner, a.country) || "Owner unknown")),
        a.coveredBy ? el("p", { class: "small" }, "Inside the banned range ", el("a", { href: addrHref(a.coveredBy), class: "mono" }, a.coveredBy), ".") : null),
      el("div", { class: "row", style: "gap: 8px" }, actions)));

  // why: the new engine's last judgement, else the ban's reason
  const j = a.judgement;
  const meter = (score, certain) => {
    const sc = Math.max(0, Math.min(100, score || 0)), color = sc >= 100 ? (certain ? "var(--bad)" : "var(--warn)") : "var(--ac)";
    return el("div", {}, el("div", { class: "row small", style: "justify-content: space-between" }, el("span", {}, "Bot evidence"),
      el("span", { style: "font-weight: 600" }, `${num(score)} of 100` + (sc >= 100 ? (certain ? " · certain" : " · uncertain") : ""))),
    el("div", { class: "meter", style: "margin-top: 6px", role: "meter", "aria-label": "Bot evidence", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": sc }, el("i", { style: `width: ${sc}%; background: ${color}` })));
  };
  const box = (bg, color, parts) => el("div", { class: "card pad", style: `box-shadow: none; background: var(--${bg}); border-color: transparent` }, parts);
  const list = (items) => el("ul", { class: "small", style: "margin: 6px 0 0; padding-left: 18px" }, items.map((x) => el("li", { class: "wrap" }, x)));
  const kind = (e) => j.evidence.some((x) => x !== e && x.rule === e.rule) ? e.reason : low(ruleWords[e.rule] || e.rule); // ports and knocks are both port scans
  const why = j ? el("section", { class: "card pad col", "aria-labelledby": "why", style: "gap: 14px" },
    el("h2", { id: "why" }, j.result === "ban" || banned ? "Why it was banned" : "How it's judged"),
    meter(j.score, j.certain),
    j.why ? el("p", { class: "small wrap muted" }, j.why) : null,
    el("div", { class: "g2" },
      box("bads", "bad", [el("h3", { style: "color: var(--bad)" }, "Bot evidence"),
        (j.evidence || []).length ? list(j.evidence.map((e) => [kind(e), ": ", e.certain ? "certain" : `${num(e.count)}\u00a0of\u00a0${num(e.need)}`])) : el("p", { class: "small muted", style: "margin-top: 6px" }, "None."),
        el("h3", { style: "color: var(--bad); margin-top: 10px" }, "Bot signs"),
        (j.bot || []).length ? list(j.bot) : el("p", { class: "small muted", style: "margin-top: 6px" }, "None.")]),
      (j.strong || []).length || (j.weak || []).length
        ? box("oks", "ok", [el("h3", { style: "color: var(--ok)" }, "Person signs"), list([...(j.strong || []).map((x) => [el("b", {}, "strong:"), " ", x]), ...(j.weak || [])])])
        : box("sf2", "tx2", [el("h3", {}, "Person signs"), el("p", { class: "small muted", style: "margin-top: 6px" }, "None. No logins, no known apps, no answered pages, not a regular visitor.")])))
    : el("section", { class: "card pad col", "aria-labelledby": "why", style: "gap: 14px" },
      el("h2", { id: "why" }, banned ? "Why it was banned" : "What it did"),
      a.ban && a.ban.source === "rule" ? meter(100, banKind(a.ban).textContent === "certain") : a.case && !a.ban && !a.coveredBy ? meter(a.case.score, false) : null,
      el("p", { class: "wrap" }, a.coveredBy ? "Banned as part of " + addr(a.coveredBy) + ". Open the range to see why." : a.ban ? a.ban.reason || a.ban.note || "banned by hand" : a.case ? `Evidence ${a.case.score}: below 100, nothing happens yet.` : quiet(a)),
      a.protected && (a.ban || a.case) ? el("p", { class: "small", style: "color: var(--warn)" }, "Not applied: " + a.protected) : null);

  // timeline: all of it, its decisions, or its log lines; log lines come a page at a time
  const lines = a.events;
  const toView = (v, p) => { const x = new URLSearchParams(); if (v !== "all") x.set("view", v); if (p > 1) x.set("page", p); go(here, x); };
  const decisions = told(a.history, a.decisions);
  const decRow = (x) => el("div", { class: "li line", style: "align-items: flex-start" },
    el("span", { class: "mono muted small at" }, stamp(x.t)), chip(x.what, { banned: "bad", review: "warn", watching: "info", "would ban": "warn" }[x.what] || "mute"),
    el("span", { class: "wrap", style: "flex: 1 1 240px" }, x.say, x.why ? el("div", { class: "small muted" }, x.why) : null));
  const lineRow = (e) => el("details", { class: "li", style: "display: block" },
    el("summary", { class: "row line", style: "align-items: flex-start; cursor: pointer", "data-keep": e.time + " " + (e.raw || e.detail) },
      el("span", { class: "mono muted small at" }, stamp(e.time)), chip(e.source || kindWord(e.kind), "mute"),
      el("span", { class: "mono small wrap", style: "flex: 1 1 240px" }, kindWord(e.kind) + " · " + eventLine(e))),
    el("div", { class: "raw", style: "margin-top: 8px" }, e.raw || "(no raw line kept)"));
  const lastPage = lines.offset + lines.items.length >= lines.total;
  const span = lines.items.length ? [lines.items[lines.items.length - 1].time, lines.items[0].time] : [0, Infinity];
  // in All, a page of log lines shows the decisions of its time; the first page also the newer ones, the last the older
  const inSpan = (t) => (lastPage || t >= span[0]) && (page === 1 || t <= span[1]);
  let rowsOf;
  if (view === "decisions") rowsOf = decisions.length ? decisions.map(decRow) : el("p", { class: "empty" }, "No decisions yet.");
  else if (view === "lines") rowsOf = lines.total ? lines.items.map(lineRow) : el("p", { class: "empty" }, "No log lines kept for it (30 days).");
  else {
    const all = [...decisions.filter((x) => inSpan(x.t)).map((x) => ({ t: x.t, row: decRow(x), d: 1 })), ...lines.items.map((e) => ({ t: e.time, row: lineRow(e), d: 0 }))]
      .sort((x, y) => y.t - x.t || y.d - x.d);
    rowsOf = all.length ? all.map((x) => x.row) : el("p", { class: "empty" }, "Nothing yet.");
  }
  const timeline = card("Timeline", seg("Show", [["all", "All"], ["decisions", "Decisions"], ["lines", "Log lines"]], view, (v) => toView(v, 1)),
    rowsOf,
    view !== "decisions" && (lines.total > lines.limit || page > 1) ? pager({ total: lines.total, offset: lines.offset, limit, list: "Log lines",
      onPage: (p) => toView(view, p),
      onRows: async (v) => { await setPref("rowsAddress", v); toView(view, 1); } }) : null);

  // the ban, its range, and the never-ban list
  const side = [];
  if (a.ban) {
    const b = a.ban;
    const endIn = el("select", { class: "in", "aria-label": "Change the end date" }, [["", "Change the end date"], ["1", "1 day from now"], ["7", "7 days from now"], ["30", "30 days from now"], ["365", "1 year from now"], ["0", "For good"]].map(([v, l]) => el("option", { value: v }, l)));
    endIn.addEventListener("change", () => {
      if (!endIn.value) return;
      const d = parseInt(endIn.value, 10);
      call("end", "PUT", "/api/v1/bans", { network: n, note: saved, expires: d ? Math.floor(Date.now() / 1000) + d * 86400 : null }, "End date changed");
    });
    const l = a.length || { step: 0, minutes: b.expires ? (b.expires - b.created) / 60 : 0 };
    const len = banLength(l, a.case?.length === "hand" || b.source === "manual"), last = a.blocked?.last ? ago(a.blocked.last) : "never";
    const kv = (k, v) => el("div", {}, el("dt", {}, k), el("dd", {}, v));
    side.push(card("Ban", null, el("div", { class: "pad col" },
      el("dl", { class: "kv", style: "margin: 0" },
        kv("Since", when(b.created)),
        kv("Ends", banned ? ends(b.expires) : ((a.case?.state === "pardoned" ? "pardoned " : "ended ") + when(b.unbanned)).trim()),
        b.strikes && !a.length && !a.shared ? kv("Strike", b.strikes + " of 3" + (a.hosting && b.rule !== "range" && b.strikes < 3 ? " (then for good)" : "")) : null,
        kv("Length", l.waiting ? el("a", { href: "#/review" }, len) : len),
        a.length ? kv("If it does it again", nextLength(l)) : null,
        kv("Packets dropped", num(a.blocked?.packets)),
        kv("Last dropped", /^\d/.test(last) ? last + " ago" : last)),
      a.shared && b.source === "rule" ? el("p", { class: "small muted" }, "Many people browse through this network (Private Relay, WARP), so its bans stay short.")
        : a.length ? el("p", { class: "small muted" }, "Starts over after 30 quiet days.") : null,
      banned ? endIn : null)));
  }
  const cs = addressCard(a.crowdsec);
  if (cs) side.push(cs);
  if (a.range && a.range.network !== n && !a.coveredBy) side.push(card("Its network", null, el("div", { class: "pad col", style: "gap: 6px" },
    el("p", { class: "small" }, el("span", { class: "mono" }, a.range.network), a.owner ? " · " + a.owner : ""),
    el("div", { class: "small row", style: "justify-content: space-between" }, el("span", {}, "Banned in this " + a.range.network.replace(/^[^/]*/, "")),
      el("span", { style: "font-weight: 600" }, num(a.range.banned) + (a.range.need ? ` of ${num(a.range.need)} for a range ban` : ""))),
    a.range.need ? el("div", { class: "meter", "aria-hidden": "true" }, el("i", { style: `width: ${Math.min(100, 100 * a.range.banned / Math.max(1, a.range.need))}%; background: var(--warn)` })) : null,
    a.range.need ? el("span", { class: "small muted" }, "Addresses you unbanned or called a wrong ban don't count.") : null)));
  // your note, kept when you leave the box
  let saved = a.note || "";
  const note = el("textarea", { class: "in", "aria-label": "Note", rows: 3, placeholder: "Only you see this", "data-typed": "note", style: "padding: 10px 12px; resize: vertical" }, saved);
  note.addEventListener("change", async () => {
    try { await api("PUT", "/api/v1/address/note", { network: n, note: note.value }); saved = note.value; toast(note.value ? "Note saved" : "Note removed"); } catch (e) { toast(e.message, true); note.value = saved; }
  });
  side.push(el("section", { class: "card pad col", "aria-labelledby": "note" }, el("h2", { id: "note" }, "Your note"), note));
  side.push(card("Never ban", null, el("div", { class: "pad" }, el("p", { class: "small" }, a.never.listed ? `On the list (${a.never.kind}): ${a.never.why}` : "Not on the list."))));

  main.append(el("div", { class: "split" }, el("div", { class: "col", style: "gap: 16px" }, why, timeline), el("div", { class: "col", style: "gap: 16px" }, side)));

  // a ban of a minute is soon over: then draw the page again, unless you are in the middle of something
  if (!banned || !a.ban.expires || a.ban.expires - Date.now() / 1000 > 86400) return;
  return later("address", Math.max(0, a.ban.expires * 1000 - Date.now()) + 2000);
}

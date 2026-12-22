import { el, api, num, when, agoText, addr, place, addrHref, chip, card, pager, rowsFor, setPref, go, loading, failed, toast, certainRules, reload, phone } from "./lib.js";
import { goPage } from "./bans.js";
import { lenShort, banFor } from "./words.js";

const verdictChip = { person: ["spared", "ok"], bot: ["banned", "bad"] };
const youChip = { person: ["you: a person", "ok"], bot: ["you: banned", "bad"] };

const list = (items) => el("ul", { class: "small", style: "margin: 6px 0 0; padding-left: 18px" }, items.map((x) => el("li", { class: "wrap" }, x)));
const tint = (bg, color, title, items) => el("div", { style: `background: var(--${bg}); border-radius: 10px; padding: 10px 12px` },
  el("h3", { style: `color: var(--${color})` }, title), items.length ? list(items) : el("p", { class: "small muted", style: "margin-top: 6px" }, "None"));

// what it asked for, the same request once with a count
function asked(reqs) {
  const seen = new Map();
  for (const x of reqs) {
    const k = x.detail || `${x.host} ${x.path}` + (x.status && x.status < 400 ? " (answered)" : x.status ? " · " + x.status : "");
    seen.set(k, (seen.get(k) || 0) + 1);
  }
  return [...seen].map(([k, n]) => n > 1 ? `${k} (${n}×)` : k);
}
// three of them, the others on a click
function askedFor(lines, key) {
  const first = lines.length > 4 ? lines.slice(0, 3) : lines, row = (l) => el("div", {}, l);
  return el("div", {}, el("h3", {}, "Asked for"),
    el("div", { class: "mono", style: "font-size: 12px; background: var(--sf2); border-radius: 8px; padding: 8px 10px; margin-top: 6px; line-height: 1.7; overflow-wrap: anywhere" }, first.map(row),
      lines.length > first.length ? el("details", {}, el("summary", { class: "rest", "data-keep": key }, `and ${lines.length - first.length} more`), lines.slice(first.length).map(row)) : null));
}

function reviewCard(c, decide) {
  // one from before 0.28 has no score, and doesn't say if it waits with short bans
  const s = c.signs || {}, sure = s.certain ?? certainRules.has(c.rule), waits = s.wait ?? !sure;
  const id = "rv" + c.id, lines = asked(c.requests || []), why = c.why || s.why || c.reason;
  return el("article", { class: "card pad col", "aria-labelledby": id, style: "gap: 14px" },
    el("div", { class: "row", style: "justify-content: space-between; align-items: flex-start; flex-wrap: nowrap" },
      el("div", { class: "col", style: "gap: 3px; min-width: 0" }, el("h2", { id }, el("a", { href: addrHref(c.network), class: "mono wrap", style: "font-size: 17px" }, addr(c.network))),
        el("span", { class: "small muted" }, place(c.owner, c.country, c.hosting ? "hosting" : c.owner ? "home" : null) || "owner unknown")),
      el("span", { class: "small muted nowrap" }, agoText(c.created))),
    el("p", { class: "wrap" }, /[.!?]$/.test(why) ? why : why + "."),
    el("div", { class: "row small", style: "gap: 6px" }, waits
      ? [c.soFar.length ? [el("span", { class: "muted" }, "So far"), c.soFar.map((m) => chip(lenShort(m)))] : null,
        el("span", { class: "muted" }, c.soFar.length ? "next" : "Next"), chip(lenShort(c.nextMinutes), "warn")]
      : el("span", { class: "muted" }, "Not banned until you decide.")),
    el("div", {}, el("div", { class: "row small", style: "justify-content: space-between" }, el("span", {}, "Bot evidence"), el("span", { style: "font-weight: 600" }, num(s.score || 100) + (sure ? " · certain" : " · uncertain"))),
      el("div", { class: "meter", style: "margin-top: 6px", "aria-hidden": "true" }, el("i", { style: `width: 100%; background: var(--${sure ? "bad" : "warn"})` }))),
    el("div", { class: "g2", style: "gap: 10px" },
      tint("oks", "ok", "Person signs", (s.personSigns || []).map((p, i) => i < s.strong ? [el("b", {}, "strong:"), " ", p] : p)),
      tint("bads", "bad", "Bot evidence", [c.reason, ...(s.botSigns || [])].filter(Boolean))),
    lines.length ? askedFor(lines, id) : null,
    el("div", { class: "row", style: "gap: 8px" },
      el("button", { type: "button", class: "btn d", style: "flex: 1 1 120px", onclick: () => decide(c, "ban") }, "Ban " + banFor(c.nextMinutes)),
      el("button", { type: "button", class: "btn g", style: "flex: 1 1 120px", onclick: () => decide(c, "person") }, "It's a person"),
      el("a", { class: "btn q", href: addrHref(c.network) }, "Open address")));
}

let decided = 0; // when you decided last

export default async function review(main, r) {
  const q = r.q;
  const limit = await rowsFor("Review");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  main.append(el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Review"),
    el("p", { class: "muted" }, "bouncer isn't sure about these, and their next ban lasts a day or longer. Until you decide, each new try gets 10 minutes.")));
  const box = el("div", { class: "col", style: "gap: 16px" }, loading());
  main.append(box);
  let data;
  try { data = await api("GET", `/api/v1/review?offset=${(page - 1) * limit}&limit=${limit}`); } catch (e) { box.replaceChildren(failed(e)); return; }
  if (!(data.items || []).length && data.total > 0 && page > 1) { // the last one on this page was decided: show the last page left
    const n = new URLSearchParams(), last = Math.ceil(data.total / limit);
    if (last > 1) n.set("page", last);
    go("review", n);
    return;
  }

  const decide = async (c, decision) => {
    if (performance.now() - decided < 600) return; // the second half of a double click: the next card is there by then
    decided = performance.now();
    try {
      await api("POST", "/api/v1/review", { network: c.network, decision });
      toast(decision === "ban" ? `Banned ${addr(c.network)} ${banFor(c.nextMinutes)}` : addr(c.network) + " counts as a person for 90 days");
    } catch (e) {
      toast(e.message, true);
      if (e.status !== 404) return; // 404: decided meanwhile
    }
    reload();
  };

  const cards = data.items.map((c) => reviewCard(c, decide));
  box.replaceChildren(...[
    ...(cards.length ? [el("div", { class: "g2" }, cards)] : [el("p", { class: "card empty" }, "Nothing waits for you.")]),
    data.total > limit || page > 1 ? el("div", { class: "card" }, pager({ total: data.total, offset: data.offset, limit, list: "Reviews", exportHref: "/api/v1/review?export=csv",
      onPage: (p) => goPage("review", p, phone()), onRows: async (v) => { await setPref("rowsReview", v); goPage("review", 1); } })) : null,
    card("Decided lately", el("span", { class: "small muted" }, "7 days"),
      (data.decided || []).length ? data.decided.map((d) => {
        const v = (d.mode === "you" ? youChip : verdictChip)[d.verdict] || [d.verdict, "mute"];
        return el("a", { class: "li ev", href: addrHref(d.network), style: "color: var(--tx); align-items: flex-start; --at: 72px; --ip: 150px; --what: 260px" },
          el("span", { class: "small muted nowrap at" }, when(d.time)), el("span", { class: "mono ip" }, addr(d.network)),
          chip(v[0], v[1]), el("span", { class: "small wrap what" }, d.why));
      }) : el("p", { class: "empty" }, "Nothing decided in 7 days."))].filter(Boolean));
}

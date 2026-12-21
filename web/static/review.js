import { el, api, when, ago, addr, place, addrHref, chip, card, pager, rowsFor, setPref, go, loading, failed, toast } from "./lib.js";

const verdictChip = { person: ["spared", "ok"], bot: ["banned", "bad"] };
const youChip = { person: ["you: a person", "ok"], bot: ["you: banned", "bad"] };

export default async function review(main, r) {
  const q = r.q;
  const limit = await rowsFor("Review");
  const page = Math.max(1, parseInt(q.get("page"), 10) || 1);
  main.append(el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Review"),
    el("p", { class: "muted" }, "These have bot evidence and person signs. Nothing happens to them until you decide.")));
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

  const decide = async (n, decision) => {
    try {
      await api("POST", "/api/v1/review", { network: n, decision });
      toast(decision === "ban" ? "Banned " + addr(n) : addr(n) + " counts as a person for 90 days");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    } catch (e) { toast(e.message, true); }
  };

  const certain = new Set(["probe", "exploit", "trap", "trapname", "sshuser", "range", "stray"]);
  const list = (items) => el("ul", { class: "small", style: "margin: 6px 0 0; padding-left: 18px" }, items.map((x) => el("li", { class: "wrap" }, x)));
  const tint = (bg, color, title, items, none) => el("div", { style: `background: var(--${bg}); border-radius: 10px; padding: 10px 12px` },
    el("h3", { style: `color: var(--${color})` }, title), items.length ? list(items) : el("p", { class: "small muted", style: "margin-top: 6px" }, none));
  // what it asked for, the same request once with a count
  const asked = (reqs) => {
    const seen = new Map();
    for (const x of reqs) {
      const k = x.detail || `${x.host} ${x.path}` + (x.status && x.status < 400 ? " (answered)" : x.status ? " · " + x.status : "");
      seen.set(k, (seen.get(k) || 0) + 1);
    }
    return [...seen].map(([k, n]) => n > 1 ? `${k} (${n}×)` : k);
  };
  const cards = data.items.map((c) => {
    const s = c.signs || {};
    const person = s.personSigns || [], bot = s.botSigns || [], sure = certain.has(c.rule);
    const id = "rv" + c.id, lines = asked(c.requests || []);
    return el("article", { class: "card pad col", "aria-labelledby": id, style: "gap: 14px" },
      el("div", { class: "row", style: "justify-content: space-between; align-items: flex-start; flex-wrap: nowrap" },
        el("div", { class: "col", style: "gap: 3px; min-width: 0" }, el("h2", { id }, el("a", { href: addrHref(c.network), class: "mono wrap", style: "font-size: 17px" }, addr(c.network))),
          el("span", { class: "small muted" }, place(c.owner, c.country, c.hosting ? "hosting" : c.owner ? "home" : null) || "owner unknown")),
        el("span", { class: "small muted nowrap" }, ago(c.created) + " ago")),
      el("p", { class: "wrap" }, c.why || s.why || c.reason),
      el("div", {}, el("div", { class: "row small", style: "justify-content: space-between" }, el("span", {}, "Bot evidence"), el("span", { style: "font-weight: 600" }, "100 · " + (sure ? "certain" : "uncertain"))),
        el("div", { class: "meter", style: "margin-top: 6px", "aria-hidden": "true" }, el("i", { style: `width: 100%; background: var(--${sure ? "bad" : "warn"})` }))),
      el("div", { class: "g2", style: "gap: 10px" },
        tint("oks", "ok", "Person signs", person.map((p) => !/^a known client|answer/i.test(p) ? [el("b", {}, "strong:"), " ", p] : p), "None"),
        tint("bads", "bad", "Bot evidence", [c.reason, ...bot].filter(Boolean), "None")),
      lines.length ? el("div", {}, el("h3", {}, "Asked for"),
        el("p", { class: "mono", style: "font-size: 12px; background: var(--sf2); border-radius: 8px; padding: 8px 10px; margin-top: 6px; line-height: 1.7; overflow-wrap: anywhere" },
          lines.slice(0, 8).flatMap((l, i) => i ? [el("br"), l] : [l]), lines.length > 8 ? [el("br"), `and ${lines.length - 8} more`] : null)) : null,
      el("div", { class: "row", style: "gap: 8px" },
        el("button", { type: "button", class: "btn d", style: "flex: 1 1 120px", onclick: () => decide(c.network, "ban") }, "Ban"),
        el("button", { type: "button", class: "btn g", style: "flex: 1 1 120px", onclick: () => decide(c.network, "person") }, "It's a person"),
        el("a", { class: "btn q", href: addrHref(c.network) }, "Open address")));
  });
  box.replaceChildren(...[
    ...(cards.length ? [el("div", { class: "g2" }, cards)] : [el("p", { class: "card empty" }, "Nothing waits for you.")]),
    data.total > limit || page > 1 ? el("div", { class: "card" }, pager({ total: data.total, offset: data.offset, limit, list: "Reviews", exportHref: "/api/v1/review?export=csv",
      onPage: (p) => { const n = new URLSearchParams(); if (p > 1) n.set("page", p); go("review", n); },
      onRows: async (v) => { await setPref("rowsReview", v); go("review", new URLSearchParams()); } })) : null,
    card("Decided lately", el("span", { class: "small muted" }, "7 days"),
      (data.decided || []).length ? data.decided.map((d) => {
        const v = (d.mode === "you" ? youChip : verdictChip)[d.verdict] || [d.verdict, "mute"];
        return el("a", { class: "li", href: addrHref(d.network), style: "color: var(--tx); align-items: flex-start" },
          el("span", { class: "small muted nowrap", style: "width: 72px" }, when(d.time)), el("span", { class: "mono", style: "width: 150px" }, addr(d.network)),
          chip(v[0], v[1]), el("span", { class: "small wrap", style: "flex: 1 1 260px" }, d.why));
      }) : el("p", { class: "empty" }, "Nothing decided in 7 days."))].filter(Boolean));
}

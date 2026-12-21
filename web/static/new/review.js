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

  const decide = async (n, decision) => {
    try {
      await api("POST", "/api/v1/review", { network: n, decision });
      toast(decision === "ban" ? "Banned " + addr(n) : addr(n) + " counts as a person for 90 days");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
    } catch (e) { toast(e.message, true); }
  };

  const cards = data.items.map((c) => {
    const s = c.signs || {};
    const person = s.personSigns || [], bot = s.botSigns || [];
    const id = "rv" + c.id;
    return el("section", { class: "card", "aria-labelledby": id },
      el("div", { class: "hd", style: "align-items: flex-start" },
        el("div", { class: "col", style: "gap: 2px; min-width: 0" }, el("h2", { id, class: "mono" }, addr(c.network)),
          el("span", { class: "small muted" }, place(c.owner, c.country, c.hosting ? "hosting" : null))),
        el("span", { class: "small muted nowrap" }, ago(c.created) + " ago")),
      el("div", { class: "pad col" },
        el("p", { class: "wrap" }, c.why || s.why || c.reason),
        el("div", { class: "g2" },
          el("div", { class: "col", style: "gap: 6px" }, el("h3", {}, "Bot evidence"), el("span", { class: "small wrap" }, c.reason),
            bot.length ? el("div", { class: "row", style: "gap: 6px" }, bot.map((b) => chip(b, "mute"))) : null),
          el("div", { class: "col", style: "gap: 6px" }, el("h3", {}, "Person signs"),
            person.length ? el("div", { class: "row", style: "gap: 6px" }, person.map((p) => chip(p, "ok"))) : el("span", { class: "small muted" }, "None"))),
        c.requests.length ? el("div", { class: "col", style: "gap: 6px" }, el("h3", {}, "Asked for"),
          c.requests.slice(0, 8).map((x) => el("div", { class: "small mono wrap" }, x.detail || `${x.host} ${x.path}` + (x.status ? " · " + x.status : "") + (x.status && x.status < 400 ? " (answered)" : ""))),
          c.requests.length > 8 ? el("span", { class: "small muted" }, `and ${c.requests.length - 8} more`) : null) : null,
        el("div", { class: "row", style: "gap: 8px" },
          el("button", { type: "button", class: "btn d", onclick: () => decide(c.network, "ban") }, "Ban"),
          el("button", { type: "button", class: "btn g", onclick: () => decide(c.network, "person") }, "It's a person"),
          el("a", { class: "btn q", href: addrHref(c.network) }, "Open address"))));
  });
  box.replaceChildren(...[
    ...(cards.length ? cards : [el("p", { class: "card empty" }, "Nothing waits for you.")]),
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

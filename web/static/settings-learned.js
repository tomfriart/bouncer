// Settings › Learned: what bouncer worked out from what people here do, each with its undo.
import { el, api, toast, num, when, stamp, chip, pager, rowsFor, setPref, ruleWords } from "./lib.js";
import { settingsForm, check, line, head } from "./settings-kit.js";
import { putSettings } from "./settings.js";
import { limitHint, changeSays, taughtBy } from "./words.js";

const names = { nohost: ruleWords.nohost, nohostOwn: ruleWords.owndomain, web: ruleWords.web, burst: ruleWords.burst };
const day = (t) => when(t).replace(/^\d\d:\d\d$/, "today");

export async function learned() {
  const [s, first, rows] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/learned"), rowsFor("Learned")]);
  let d = first, shown = rows, offset = 0; // the page of Normal here
  const f = settingsForm(async () => { await putSettings({ learnLimits: nightly.cb.checked }, "learned limits"); });
  const nightly = check("Adjust these limits every night", s.learnLimits);
  f.field("learnLimits", () => String(nightly.cb.checked), (v) => { nightly.cb.checked = v === "true"; });

  // a button does it at once; bouncer answers what is left, and the button in its place gets the focus
  const act = (label, about, body, said) => el("button", { type: "button", class: "btn s", "aria-label": label + " " + about, onclick: async (e) => {
    const box = e.currentTarget.closest("[data-list]"), at = [...box.querySelectorAll(".li button")].indexOf(e.currentTarget);
    try { d = await api("POST", "/api/v1/learned", body); } catch (err) { toast(err.message, true); return; }
    toast(said);
    draw();
    const left = box.querySelectorAll(".li button");
    left[Math.min(at, left.length - 1)]?.focus();
  } }, label);
  const empty = (text) => el("p", { class: "empty" }, text);
  const what = (mono, small, button) => el("div", { class: "li" }, el("div", { class: "col", style: "gap: 2px; flex: 1 1 260px; min-width: 0" }, el("span", { class: "mono wrap" }, mono), el("span", { class: "small muted wrap" }, small)), button);

  const limitRow = (l) => {
    const name = names[l.rule] || l.rule, yours = l.now === l.yours; // so is an undone one
    return line(name, limitHint(l), el("span", { class: "row", style: "flex-wrap: nowrap" },
      el("span", { class: "row", style: "gap: 8px; flex-wrap: nowrap" }, yours ? [el("span", {}, num(l.yours)), el("span", { class: "small muted" }, "yours")]
        : [el("span", { class: "muted" }, num(l.yours)), el("span", { class: "muted", role: "img", "aria-label": "now" }, "→"), chip(num(l.now), "ok")]),
      !yours ? act("Undo", name, { action: "undo", rule: l.rule }, `${name}: back to ${num(l.yours)}.`)
        : l.held && s.learnLimits ? act("Let it learn", name, { action: "learn", rule: l.rule }, `${name}: learns again from tonight on.`) : null));
  };
  const normalRow = (x) => what(x.host + " " + x.page, taughtBy(x, day), act("Forget", x.host + " " + x.page, { action: "forget", host: x.host, page: x.page }, "Forgotten: it counts again."));
  const patternRow = (x) => what(x.pattern, x.who === "everyone" ? `browsers and search engines ask any site for it, dropped ${day(x.at)}`
    : ["matched ", el("span", { class: "mono", style: "font-size: 12px" }, x.page), ` on ${x.host}, ${day(x.at)}`],
    act("Put back", x.pattern, { action: "back", pattern: x.pattern }, x.pattern + " is on the probe list again."));
  const changeRow = (c) => el("div", { class: "li", style: "align-items: flex-start" }, el("span", { class: "small muted", style: "width: 92px" }, stamp(c.at)),
    el("span", { class: "small wrap", style: "flex: 1 1 240px" }, changeSays(c.rule === "nohostOwn" ? "Unknown names, your domains" : names[c.rule] || c.rule, c)));

  const box = Object.fromEntries(["limits", "normal", "patterns", "changes"].map((k) => [k, el("div", { "data-list": k })]));
  const draw = () => {
    box.limits.replaceChildren(...(d.limits.length ? d.limits.map(limitRow) : [empty("These four rules are off.")]));
    offset = Math.min(offset, Math.max(0, Math.ceil(d.normal.length / shown) - 1) * shown);
    box.normal.replaceChildren(...(d.normal.length ? d.normal.slice(offset, offset + shown).map(normalRow) : [empty("Nothing yet. bouncer looks every night at what your people ask for.")]),
      d.normal.length > shown ? pager({ total: d.normal.length, offset, limit: shown, list: "Normal here", onPage: (p) => { offset = (p - 1) * shown; draw(); },
        onRows: async (n) => { shown = n; offset = 0; draw(); await setPref("rowsLearned", n); } }) : "");
    box.patterns.replaceChildren(...(d.patterns.length ? d.patterns.map(patternRow) : [empty("None dropped.")]));
    box.changes.replaceChildren(...(d.changes.length ? d.changes.map(changeRow) : [empty("No changes in 30 days.")]));
  };
  draw();
  f.form.append(
    el("section", { class: "card", "aria-labelledby": "lim" },
      head("lim", "Limits", "Worked out every night at 04:00 from what your people do. A change that would have banned someone you know in the last 30 days is dropped."),
      el("div", { class: "li" }, nightly.box), box.limits),
    el("section", { class: "card", "aria-labelledby": "nor" },
      head("nor", "Normal here", "Requests your people make that your sites refuse. They count against nobody. Forgotten after 90 days without use."), box.normal),
    el("section", { class: "card", "aria-labelledby": "pat" },
      head("pat", "Dropped probe patterns", "bouncer found these by itself, but people ask for the pages they match."), box.patterns),
    el("section", { class: "card", "aria-labelledby": "chg" }, head("chg", "Changes", null, el("span", { class: "small muted" }, "30 days")), box.changes));
  return f;
}

import { el, api, num, plural, when, chip, phone, card, confirmDo, searchIcon, loading, failed, toast, later, asTyped, reload as reloadIf } from "./lib.js";

const reload = () => reloadIf("lists");
const box18 = "width: 18px; height: 18px; accent-color: var(--ac)";

async function blocklists() {
  let r;
  try { r = await api("GET", "/api/v1/blocklists"); } catch (e) { return failed(e); }
  const fw = r.firewall || {};
  const sw = async (l, on, input) => {
    try {
      await api("PUT", "/api/v1/blocklists", { id: l.id, on });
      toast(on ? l.name + " is on. It is fetched and used in the background." : l.name + " is off.");
      later("lists", 1500);
    } catch (e) { input.checked = !on; toast(e.message, true); }
  };
  const onBox = (l, size) => {
    const i = el("input", { type: "checkbox", checked: l.on, "aria-label": l.name + " on", style: size, onchange: (e) => sw(l, e.target.checked, i) });
    return i;
  };
  const del = (l) => l.builtin ? null : el("button", { type: "button", class: "btn s", "aria-label": "Remove " + l.name, onclick: () => confirmDo(`Remove ${l.name}?`, "Remove", async () => {
    try { await api("DELETE", "/api/v1/blocklists?id=" + l.id); toast("Removed " + l.name); reload(); } catch (e) { toast(e.message, true); }
  }) }, "Remove");
  const state = (l) => l.error ? el("span", { style: "color: var(--bad)" }, "failed: " + l.error + (l.updated ? "; last good " + when(l.updated) : ""))
    : l.updated ? when(l.updated) + " · daily" : l.on ? "fetching…" : "never";

  const table = el("div", { class: "desk scroll" }, el("table", { class: "t" },
    el("thead", {}, el("tr", {},
      el("th", { scope: "col", style: "width: 8%" }, "On"), el("th", { scope: "col", style: "width: 36%" }, "List"),
      el("th", { scope: "col", style: "width: 14%" }, "Networks"), el("th", { scope: "col", style: "width: 14%" }, "Dropped"),
      el("th", { scope: "col", style: "width: 20%" }, "Updated"), el("th", { scope: "col", style: "width: 8%" }, el("span", { class: "visually-hidden" }, "Remove")))),
    el("tbody", {}, r.lists.map((l) => el("tr", {},
      el("td", {}, onBox(l, box18)),
      el("td", { class: "wrap" }, l.name, l.builtin ? [" ", chip("default")] : null, el("div", { class: "small muted mono" }, l.url.replace(/^https?:\/\//, ""))),
      el("td", {}, l.on && l.updated ? num(l.entries) : el("span", { class: "muted" }, "–")),
      el("td", { class: l.on ? null : "muted" }, l.on ? num(l.dropped) : "off"),
      el("td", { class: l.error ? "wrap" : "muted" }, state(l)),
      el("td", {}, del(l)))))));
  const mob = el("div", { class: "mob", style: "flex-direction: column" }, r.lists.map((l) => el("label", { class: "li", style: "flex-wrap: nowrap; min-height: 44px; box-sizing: border-box" },
    onBox(l, "width: 20px; height: 20px; accent-color: var(--ac); flex: none"),
    el("div", { class: "col", style: "gap: 2px; flex: 1; min-width: 0" }, el("b", {}, l.name),
      l.error ? el("span", { class: "small wrap", style: "color: var(--bad)" }, "failed: " + l.error)
        : el("span", { class: "small muted" }, l.on ? (l.updated ? plural(l.entries, "network") + " · " + num(l.dropped) + " dropped" : "fetching…") : "off")),
    del(l))));

  const url = el("input", { class: "in mono", type: "url", required: true, placeholder: "https://…", "data-typed": "url" });
  const nm = el("input", { class: "in", required: true, maxlength: 80, "data-typed": "name" });
  const add = el("form", { class: "row", style: "gap: 10px; padding: 14px 18px; border-top: 1px solid var(--ln); align-items: flex-end", "aria-label": "Add a blocklist", onsubmit: async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/api/v1/blocklists", { name: nm.value.trim(), url: url.value.trim() });
      toast("Added " + nm.value.trim() + ". It is fetched and used in the background.");
      e.target.reset(); // sent: nothing of it to keep
      later("lists", 2500);
    } catch (err) { toast(err.message, true); }
  } },
  el("label", { class: "f", style: "flex: 2 1 260px" }, "Address of a list", url), el("label", { class: "f", style: "flex: 1 1 160px" }, "Name", nm),
  el("button", { type: "submit", class: "btn" }, "Add list"));

  const head = el("span", { class: "row facts" },
    fw.error ? el("span", { class: "small", style: "color: var(--bad)" }, fw.error)
      : el("span", { class: "small muted" }, plural(fw.entries || 0, "network") + (fw.applied ? " · updated " + when(fw.applied) : " · not written yet")),
    el("button", { type: "button", class: "btn s", onclick: async () => {
      try { await api("POST", "/api/v1/blocklists/refresh"); toast("Fetching all lists. This can take a minute."); later("lists", 5000); } catch (e) { toast(e.message, true); }
    } }, "Fetch now"));
  return card("Blocklists", head, r.lists.length ? [table, mob] : el("p", { class: "empty" }, "No lists yet."), add);
}

async function countries() {
  let list, s, sv;
  try {
    [list, s, sv] = await Promise.all([api("GET", "/api/v1/countries"), api("GET", "/api/v1/settings"), api("GET", "/api/v1/services").catch(() => null)]);
  } catch (e) { return failed(e); }
  let chosen = s.countries || [];
  const mode = s.countryMode === "allow" ? "allow" : "block";
  const nameOf = (c) => list.find((x) => x.code === c)?.name || c;
  const save = async (next, nextMode, done) => {
    try {
      const r = await api("PUT", "/api/v1/settings", { countries: next, countryMode: nextMode });
      if (!r?.warning) toast(done);
      if (next.length > chosen.length) find.value = ""; // added: nothing of it to keep
      reload();
    } catch (e) { toast(e.message, true); }
  };
  const blockAll = (c, m) => m === "allow" && c.length;

  const pickMode = (m) => {
    if (m === mode) return;
    const q = m === "allow"
      ? (chosen.length ? `Allow new connections only from ${names(chosen)}, and block every other country?` : "Only allow the countries you pick? With none picked, nothing is blocked.")
      : (chosen.length ? `Block new connections from ${names(chosen)}, and let every other country in?` : "Block the countries you pick?");
    confirmDo(q, m === "allow" ? "Only allow these" : "Block these", () => save(chosen, m, m === "allow" ? "Only these countries are let in now." : "These countries are blocked now."));
  };
  const names = (cs) => cs.length > 8 ? cs.length + " countries" : cs.map(nameOf).join(", ");
  const seg = el("div", { class: "seg", role: "radiogroup", "aria-label": "Country mode" }, [["block", "Block these"], ["allow", "Only allow these"]].map(([v, l]) =>
    el("button", { type: "button", role: "radio", "aria-checked": v === mode, class: v === mode ? "on" : null, onclick: () => pickMode(v) }, l)));

  const addC = (c) => {
    if (chosen.includes(c)) return;
    const next = [...chosen, c];
    const go = () => save(next, mode, mode === "allow" ? nameOf(c) + " is let in now." : nameOf(c) + " is blocked now.");
    if (mode === "allow" && !chosen.length) confirmDo(`Allow new connections only from ${nameOf(c)}, and block every other country?`, "Only allow it", go);
    else go();
  };
  const rmC = (c) => {
    const next = chosen.filter((x) => x !== c);
    save(next, mode, mode === "allow" ? (next.length ? nameOf(c) + " is blocked now." : "No country is picked. Nothing is blocked.") : nameOf(c) + " isn't blocked now.");
  };

  const matches = el("div", { class: "row", style: "gap: 6px; display: none", "aria-live": "polite" });
  const find = el("input", { "aria-label": "Add a country", placeholder: "Add a country", autocomplete: "off", ...asTyped, "data-typed": "country", disabled: !list.length,
    style: "border: 0; outline: 0; background: transparent; color: var(--tx); font: inherit; flex: 1; min-width: 0",
    oninput: () => draw(), onkeydown: (e) => {
      if (e.key !== "Enter") return;
      e.preventDefault();
      const first = hits()[0];
      if (first) addC(first.code);
    } });
  const hits = () => {
    const t = find.value.trim().toLowerCase();
    if (!t) return [];
    return list.filter((c) => !chosen.includes(c.code) && (c.name.toLowerCase().includes(t) || c.code.toLowerCase() === t))
      .sort((a, b) => a.name.toLowerCase().startsWith(t) === b.name.toLowerCase().startsWith(t) ? 0 : a.name.toLowerCase().startsWith(t) ? -1 : 1).slice(0, 8);
  };
  const draw = () => {
    const h = hits();
    matches.style.display = find.value.trim() ? "" : "none";
    matches.replaceChildren(...h.map((c) => el("button", { type: "button", class: "btn s", onclick: () => addC(c.code) }, "+ " + c.name)),
      find.value.trim() && !h.length ? el("span", { class: "small muted" }, "No country matches.") : "");
  };

  const chips = chosen.length ? el("div", { class: "row", style: "gap: 8px" }, chosen.map((c) =>
    el("span", { class: "chip c-mute", style: "font-size: 13px; padding: 4px 6px 4px 12px" }, nameOf(c),
      el("button", { type: "button", class: "btn q s", "aria-label": "Remove " + nameOf(c), style: phone() ? "min-height: 40px; width: 40px; padding: 0" : "min-height: 28px; width: 28px; padding: 0", onclick: () => rmC(c) }, "×"))),
  chosen.length > 1 ? el("button", { type: "button", class: "btn q s", style: phone() ? "min-height: 40px" : null, onclick: () => confirmDo("Remove every country? Nothing is blocked by country then.", "Remove all", () => save([], mode, "No country is picked. Nothing is blocked.")) }, "Remove all") : null)
    : el("p", { class: "small muted" }, "No country picked. Nothing is blocked by country.");

  // services country blocking does not apply to, with their ports
  const off = (sv?.services || []).filter((x) => !x.country).map((x) => {
    const over = new Set((x.overridden || []).map((o) => o.port));
    return { name: x.name, ports: [...(x.ports || []), ...(x.gone || [])].filter((p) => !over.has(p)) };
  }).filter((x) => x.ports.length);

  return card("Countries", seg, el("div", { class: "pad col" },
    list.length ? null : el("p", { class: "small", style: "color: var(--warn)" }, "The country list appears once the country database is downloaded."),
    el("label", { class: "in", style: "display: flex; align-items: center; gap: 8px" }, searchIcon(), find), matches,
    chips,
    el("p", { class: "small muted" }, (blockAll(chosen, mode) ? "Every other country is blocked. " : "") + "Applies to services with Country blocks on. Your home and allowed addresses get through from anywhere."),
    off.length && chosen.length ? el("p", { class: "small muted" }, "Open to every country, as Country blocks is off: " + off.map((x) => `${x.name} (${x.ports.join(", ")})`).join("; ") + ". ",
      el("a", { href: "#/services" }, "Services")) : null));
}

export default async function lists(main) {
  main.append(el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Blocklists & countries"),
    el("p", { class: "muted" }, "Networks dropped before any evidence. Never-ban entries are always left out.")));
  const box = el("div", { class: "col", style: "gap: 20px" }, loading());
  main.append(box);
  const [a, b] = await Promise.all([blocklists(), countries()]);
  box.replaceChildren(a, b);
}

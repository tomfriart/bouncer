// Settings › Detection (how sure before banning) and Probes and traps (certain evidence).
import { el, api, toast, num, plural, when, chip, fold } from "./lib.js";
import { settingsForm, segIn, numIn, listIn, lines, check, line, head, modeSel, stack } from "./settings-kit.js";
import { putSettings } from "./settings.js";
import { lenWords } from "./words.js";

// levelCount is a count at a level, as bouncer works it out: careful twice the
// default, strict half of it (at least 1)
const levelCount = (n, level) => level === "careful" ? n * 2 : level === "strict" ? Math.max(1, Math.floor(n / 2)) : n;
const levels = [["careful", "Careful"], ["normal", "Normal"], ["strict", "Strict"]];
const cats = [["web", "Web", "error answers, unknown names, refused bursts"], ["logins", "Logins", "failed logins at your apps and Pangolin"],
  ["ssh", "SSH", "failed SSH logins"], ["firewall", "Firewall", "knocks on closed ports"]];
// the rows of Advanced: category, its name, evidence, setting, window unit
const allRows = [
  ["web", "Web", "Error answers", "web"], ["web", "Web", "Unknown names", "nohost"], ["web", "Web", "Unknown names under your domains", "nohostOwn"],
  ["web", "Web", "Refused bursts", "burst", "seconds"], ["logins", "Logins", "Failed logins", "login"], ["ssh", "SSH", "Failed SSH logins", "ssh"],
  ["firewall", "Firewall", "Closed ports tried", "scanPorts"], ["firewall", "Firewall", "Closed-port knocks", "scanEvents"],
  ["", "Any", "Range: banned in one /24", "range", "days"],
  ["", "CrowdSec", "Blocked by CrowdSec", "waf"],
];
// a row's count and window as stored: burst counts seconds, range is rangeIPs in rangeDays
const read = (s, key) => key === "range" ? { count: s.rangeIPs, win: s.rangeDays } : key === "burst" ? { count: s.burst.count, win: s.burst.seconds } : { count: s[key].count, win: s[key].minutes };
const limits = { burst: [1000, 60], range: [256, 365] };

const modeKind = { enforce: "bad", watch: "info", off: "mute" };
const modeName = { enforce: "Enforce", watch: "Watch", off: "Off" };

export async function detection() {
  const [sum, s, lv, m, d] = await Promise.all([api("GET", "/api/v1/summary"), api("GET", "/api/v1/settings"), api("GET", "/api/v1/settings/levels"), api("GET", "/api/v1/modes"), api("GET", "/api/v1/settings/defaults")]);
  const rows = allRows.filter((r) => r[3] !== "waf" || sum.crowdsec); // only when it is read
  const rules = m.rules || {};
  const ins = {}, modes = {}, worth = {}, segs = {}, custom = {};
  const f = settingsForm(async (ch) => {
    const body = {};
    for (const [, , , key] of rows) {
      if (!ch.has(key)) continue;
      const c = Number(ins[key].count.value), w = Number(ins[key].win.value);
      if (key === "range") { body.rangeIPs = c; body.rangeDays = w; } else if (key === "burst") body.burst = { count: c, seconds: w }; else body[key] = { count: c, minutes: w };
    }
    if (ch.has("botSigns")) body.botSigns = bot.get();
    if (ch.has("webCodes")) body.webCodes = codes.value.split(",").map((x) => x.trim()).filter(Boolean).map(Number);
    if (Object.keys(body).length) await putSettings(body, "detection");
    const changedModes = rows.map((r) => r[3]).filter((k) => ch.has("mode:" + k));
    for (const k of changedModes) await api("PUT", "/api/v1/modes", { scope: "rule:" + k, mode: modes[k].value });
    if (!Object.keys(body).length) toast("Saved detection.");
  });

  // the level a category's rows are at now; "custom" when they match none
  const levelOf = (cat) => {
    const mine = rows.filter((r) => r[0] === cat);
    for (const [l] of levels) {
      if (mine.every(([, , , key]) => {
        const def = read(d, key);
        return Number(ins[key].count.value) === levelCount(def.count, l) && Number(ins[key].win.value) === def.win;
      })) return l;
    }
    return "custom";
  };
  const showLevel = (cat) => {
    const l = levelOf(cat);
    segs[cat].set(l);
    custom[cat].style.display = l === "custom" ? "" : "none";
  };
  const showWorth = (key) => {
    const c = Number(ins[key].count.value);
    worth[key].textContent = key === "range" ? "hosting only" : c > 0 ? num(Math.round(10000 / c) / 100) + " each" : "off";
  };

  const tbody = el("tbody", {});
  let group = "";
  for (const [cat, catName, name, key, unit] of rows) {
    const v = read(s, key), [maxC, maxW] = limits[key] || [100000, 10080];
    const count = numIn(v.count, name + " count", 0, maxC), win = numIn(v.win, name + (unit ? " " + unit : " minutes"), 1, maxW);
    ins[key] = { count, win };
    f.field(key, () => count.value + "/" + win.value, (x) => { [count.value, win.value] = x.split("/"); showWorth(key); }, cat || key);
    modes[key] = modeSel(name + " mode", rules[key] || "enforce");
    f.field("mode:" + key, () => modes[key].value, (x) => { modes[key].value = x; }, "mode:" + key);
    worth[key] = el("td", { class: "muted" });
    const onNum = () => { showWorth(key); if (cat) showLevel(cat); };
    count.addEventListener("input", onNum);
    win.addEventListener("input", onNum);
    tbody.append(el("tr", { "data-group": catName === group ? null : catName }, el("td", { class: "muted" }, catName), el("td", {}, name), el("td", {}, modes[key]), el("td", {}, count),
      el("td", { "data-label": unit ? unit[0].toUpperCase() + unit.slice(1) : null }, unit ? el("span", { class: "row", style: "gap: 6px; flex-wrap: nowrap" }, win, el("span", { class: "small muted desk" }, unit)) : win), worth[key]));
    group = catName;
    showWorth(key);
  }

  const levelRows = cats.map(([id, name, hint]) => {
    const cur = (lv.find((x) => x.id === id) || {}).level || "custom";
    segs[id] = segIn(name, levels, cur, (l) => {
      for (const [cat, , , key] of rows) {
        if (cat !== id) continue;
        const def = read(d, key);
        ins[key].count.value = levelCount(def.count, l);
        ins[key].win.value = def.win;
        showWorth(key);
      }
      custom[id].style.display = "none";
    });
    custom[id] = chip("Custom", "info");
    custom[id].style.display = cur === "custom" ? "" : "none";
    return line(name, hint, el("span", { class: "row lvl" }, custom[id], segs[id]));
  });
  const bot = segIn("Bot signs", [["less", "Less"], ["normal", "Normal"], ["more", "More"]], s.botSigns || "normal");
  f.field("botSigns", bot.get, bot.set);
  const codes = el("input", { class: "in mono", value: (s.webCodes || []).join(", "), "aria-label": "Error answers: status codes", placeholder: "400, 403, 404", autocomplete: "off", style: "flex: 1 1 200px; max-width: 320px" });
  f.field("webCodes", () => codes.value.replace(/\s/g, ""), (v) => { codes.value = v.split(",").join(", "); }, "webCodes");
  // undo puts the numbers back: the levels follow
  f.form.addEventListener("change", (e) => { if (e.target === f.form) for (const [id] of cats) showLevel(id); });

  const adv = el("div", {},
    el("div", { class: "scroll" }, stack(el("table", { class: "t exact" },
      el("thead", {}, el("tr", {}, [["Category", 12], ["Evidence", 30], ["Mode", 18], ["Count", 13], ["Minutes", 15], ["Worth", 12]].map(([h, w]) => el("th", { scope: "col", style: `width: ${w}%` }, h)))),
      tbody))),
    el("label", { class: "li small", style: "gap: 8px" }, el("span", { style: "flex: 1 1 260px" }, "Error answers are these status codes, when they are more than the answered requests of that address"), codes),
    el("div", { class: "li small muted", style: "display: block" }, "Unknown names under your domains also make 100 at twice their count within 24 hours."),
    s.learnLimits ? el("div", { class: "li small muted", style: "display: block" }, "Every night bouncer adjusts the four web counts to what people here do. What counts now is in ", el("a", { href: "#/settings/learned" }, "Learned"), ".") : null);
  const toggle = fold("advanced", adv, ["Show", "Hide"], "btn s");

  const certain = [["probe", "probe paths"], ["exploit", "exploit strings"], ["agent", "scanner tools"], ["trap", "trap ports"], ["trapName", "trap names"], ["sshUser", "unused SSH users"], ["stray", "stray pages"]];
  f.form.append(
    el("section", { class: "card", "aria-labelledby": "how" },
      head("how", "How sure before banning", "Certain evidence always bans. This is for the uncertain kinds."),
      levelRows,
      el("div", { class: "li small muted", style: "display: block" }, `These bans start at ${lenWords(s.unsureMinutes[0])} and last longer each time an address comes back. With no clear sign either way, bouncer asks you before one of a day or longer. `, el("a", { href: "#/settings/lengths" }, "Ban lengths")),
      line("Bot signs", "how much a hosting network, no HTTP/2, a tool's User-Agent or a fake browser name weighs", bot)),
    el("section", { class: "card", "aria-labelledby": "adv" },
      head("adv", "Advanced: exact counts", "This many in this many minutes make 100. A changed number sets its category to Custom.", toggle), adv),
    el("section", { class: "card pad col", "aria-labelledby": "certain" },
      el("h2", { id: "certain" }, "Certain evidence"),
      el("p", { class: "small muted" }, "One is enough: probe paths, exploit strings, scanner tools, trap ports and names, unused SSH users, stray pages on the bare IP. Each can be set to Watch or Off."),
      el("div", { class: "row small", style: "gap: 8px" }, certain.map(([k, n]) => chip(n + ": " + modeName[rules[k] || "enforce"], modeKind[rules[k] || "enforce"]))),
      el("a", { href: "#/settings/traps", class: "small solo" }, "Change in Probes and traps")));
  return f;
}

// ---- Probes and traps
const certainRows = [
  ["probe", "Probe paths", "requests for a probe path"], ["exploit", "Exploit strings", "requests with an exploit string"],
  ["agent", "Scanner tools", "requests from a scanner tool's User-Agent"], ["trap", "Trap ports", "connections to a trap port that isn't one of your services"],
  ["trapName", "Trap names", "requests for a trap name"], ["sshUser", "Unused SSH users", "logins as an unused user name"],
  ["stray", "Stray pages", "a page asked of the bare IP or a name that isn't yours (anything but /, favicon, robots, sitemap and /.well-known)"],
];

export async function traps() {
  const [s, m, g] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/modes"), api("GET", "/api/v1/suggestions").catch(() => null)]);
  const rules = m.rules || {};
  const ins = {}, modes = {};
  const f = settingsForm(async (ch) => {
    const body = {};
    for (const [key] of certainRows) if (ins[key] && ch.has(key)) body[key] = { count: Number(ins[key].count.value), minutes: Number(ins[key].win.value) };
    for (const [k, l] of Object.entries(ls)) if (ch.has(k)) body[k] = lines(l.ta, k === "exploits");
    if (ch.has("learnAuto")) body.learnAuto = learn.cb.checked;
    if (Object.keys(body).length) await putSettings(body, "probes and traps");
    for (const [key] of certainRows) if (ch.has("mode:" + key)) await api("PUT", "/api/v1/modes", { scope: "rule:" + key, mode: modes[key].value });
    if (!Object.keys(body).length) toast("Saved probes and traps.");
  });

  const tbody = el("tbody", {});
  for (const [key, name, what] of certainRows) {
    modes[key] = modeSel(name + " mode", rules[key] || "enforce");
    f.field("mode:" + key, () => modes[key].value, (x) => { modes[key].value = x; });
    let count = null, win = null;
    if (s[key]) {
      count = numIn(s[key].count, name + " count", 0, 100000);
      win = numIn(s[key].minutes, name + " minutes", 1, 10080);
      ins[key] = { count, win };
      f.field(key, () => count.value + "/" + win.value, (x) => { [count.value, win.value] = x.split("/"); });
    }
    tbody.append(el("tr", {}, el("td", {}, el("b", {}, name), el("div", { class: "small muted wrap" }, what)), el("td", {}, modes[key]),
      count ? el("td", {}, count) : el("td", { class: "small muted" }, "one"), win ? el("td", {}, win) : el("td", { class: "small muted" }, "any time")));
  }

  const ls = {
    probePaths: listIn(f, "probePaths", "Probe paths, one per line", s.probePaths, "/path matches the start, *.ext the end, anything else matches anywhere.", { rows: 8 }),
    exploits: listIn(f, "exploits", "Exploit strings, one per line", s.exploits, "Matched anywhere in the path and query, after decoding.", { rows: 8 }),
    agents: listIn(f, "agents", "Scanner tools, one per line", s.agents, "Matched anywhere in the User-Agent.", { rows: 8 }),
    trapPorts: listIn(f, "trapPorts", "Trap ports, one per line", s.trapPorts, "Like 23/tcp or 8000-8010/tcp: ports nobody has a reason to try here.", { rows: 8 }),
    trapNames: listIn(f, "trapNames", "Trap names, one per line", s.trapNames, "Names nobody has a reason to ask for. *.test.example.com covers every name under it. To catch bots, the name needs DNS pointing here and a certificate of its own: bots read new certificates.", { rows: 4, placeholder: "test.example.com" }),
    sshUsers: listIn(f, "sshUsers", "Unused SSH user names, one per line", s.sshUsers, "Only counts when the user doesn't exist on this server.", { rows: 6 }),
  };
  const learn = check("Add suggested probe patterns by themselves: only hidden files and scanner targets such as .env or .sql, 5 at a time", !!s.learnAuto);
  f.field("learnAuto", () => String(learn.cb.checked), (v) => { learn.cb.checked = v === "true"; });
  const recent = (g?.learned || []).slice(-5).reverse();

  // trap names from the certificate logs: asks crt.sh through bouncer, so only on a click
  const found = el("ul", { class: "small col", style: "margin: 0; padding-left: 18px; gap: 6px; display: none" });
  const find = el("button", { type: "button", class: "btn s", disabled: !(s.ownDomains || []).length, onclick: async () => {
    find.disabled = true;
    find.textContent = "Searching… (can take a minute)";
    try {
      const { names } = await api("POST", "/api/v1/traps/suggest", {});
      const ok = names.filter((n) => n.suggest), why = {};
      for (const n of names.filter((x) => !x.suggest)) why[n.why] = (why[n.why] || 0) + 1;
      found.replaceChildren(...ok.map((n) => {
        const add = el("button", { type: "button", class: "btn s", onclick: () => {
          const ta = ls.trapNames.ta, have = lines(ta);
          if (!have.includes(n.name)) { ta.value = [...have, n.name].join("\n"); ta.dispatchEvent(new Event("input", { bubbles: true })); }
          add.disabled = true;
          add.textContent = "Added: save to use it";
        } }, "Add");
        return el("li", {}, el("span", { class: "mono" }, n.name), ` (certificate ended ${when(n.until)}) `, add);
      }));
      const skipped = Object.entries(why).map(([w, c]) => `${c} ${w}`).join(", ");
      const note = (ok.length ? "" : "No unused names found. ") + (skipped ? `Left out: ${skipped}.` : "");
      if (note) found.append(el("li", { class: "muted" }, note));
      found.style.display = "flex";
    } catch (e) { toast(e.message, true); }
    find.disabled = false;
    find.textContent = "Find unused names";
  } }, "Find unused names");

  // suggested probe patterns, learned from banned scanners; Add and Never act at once
  const sugg = (g?.suggestions || []);
  const suggBox = sugg.length ? el("section", { class: "card", "aria-labelledby": "sgh" },
    head("sgh", "Suggested probe patterns", "Paths that banned scanners from at least 3 networks asked for, that none of your users asked for and none of your sites answered. Add one to ban the next scanner that asks for it at once."),
    sugg.map((x) => {
      const row = el("div", { class: "li" },
        el("div", { class: "col", style: "gap: 2px; flex: 1 1 260px; min-width: 0" }, el("span", { class: "mono" }, x.pattern),
          el("span", { class: "small muted wrap" }, (x.examples.length > 1 || x.examples[0] !== x.pattern ? x.examples.join(", ") + (x.examples.length < 3 ? "" : ", …") + " · " : "") +
            `asked by ${plural(x.addresses, "banned scanner")} from ${plural(x.networks, "network")}, last ${when(x.last)}`)),
        el("span", { class: "row", style: "gap: 4px; flex-wrap: nowrap" }, el("button", { type: "button", class: "btn s", "aria-label": "Add " + x.pattern, onclick: () => learnAct(x.pattern, "add", row) }, "Add"),
          el("button", { type: "button", class: "btn s q", "aria-label": "Never suggest " + x.pattern, onclick: () => learnAct(x.pattern, "never", row) }, "Never suggest")));
      return row;
    })) : null;
  const learnAct = async (pattern, action, row) => {
    try {
      await api("POST", "/api/v1/suggestions", { pattern, action });
      if (action === "add") {
        // saved already: the list and its first value both take it, so it isn't a change to save
        const { ta, fld } = ls.probePaths;
        ta.value = (ta.value.trimEnd() ? ta.value.trimEnd() + "\n" : "") + pattern;
        fld.init = fld.init ? fld.init + "\n" + pattern : pattern;
        f.update();
        toast(`${pattern} is on the probe list.`);
      } else toast(`${pattern} won't be suggested again.`);
      row.remove();
      if (suggBox && !suggBox.querySelector(".li")) suggBox.remove();
    } catch (e) { toast(e.message, true); }
  };

  f.form.append(...[suggBox,
    el("section", { class: "card", "aria-labelledby": "cth" },
      head("cth", "Certain evidence", "One is enough: nobody does these by accident. Off keeps the numbers for later."),
      el("div", { class: "scroll" }, stack(el("table", { class: "t" },
        el("thead", {}, el("tr", {}, [["Evidence", 46], ["Mode", 20], ["Count", 16], ["Minutes", 18]].map(([h, w]) => el("th", { scope: "col", style: `width: ${w}%` }, h)))), tbody)))),
    el("section", { class: "card", "aria-labelledby": "wbh" }, head("wbh", "Web"),
      el("div", { class: "pad col", style: "gap: 14px" },
        el("div", { class: "g2" }, el("div", { class: "col", style: "gap: 6px" }, ls.probePaths.box,
          recent.length ? el("span", { class: "small muted" }, "Added by themselves lately: " + recent.map((x) => `${x.pattern} (${when(x.time)})`).join(", ")) : null),
        ls.exploits.box),
        el("div", { class: "g2" }, ls.agents.box, el("div", { class: "col", style: "gap: 8px" }, ls.trapNames.box,
          el("div", { class: "row small", style: "gap: 4px 10px" }, find, el("span", { class: "muted" }, "in the certificate logs")), (s.ownDomains || []).length ? null : el("span", { class: "small muted" }, "Add your domains in Your sites and apps to look them up."), found)),
        learn.box)),
    el("section", { class: "card", "aria-labelledby": "pth" }, head("pth", "Ports and SSH"),
      el("div", { class: "pad g2" }, ls.trapPorts.box, ls.sshUsers.box)),
  ].filter(Boolean));
  return f;
}

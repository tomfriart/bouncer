// Settings: one page per part, each saves on its own. #/settings/<page>
import { el, api, toast, num, plural, when, go, confirmDo, loading, failed, addr, leave, reload } from "./lib.js";
import { settingsForm, segIn, numIn, listIn, lines, check, head, stack } from "./settings-kit.js";
import { detection, traps } from "./settings-detect.js";
import { learned } from "./settings-learned.js";
import { lenWords, nth, units, unitWord, splitLength, toMinutes, mostOf } from "./words.js";
import { shell, lightOf } from "./app.js";

const pages = [
  ["enforcement", "Enforcement", enforcement], ["detection", "Detection", detection], ["lengths", "Ban lengths", lengths], ["learned", "Learned", learned],
  ["sites", "Your sites and apps", sites], ["traps", "Probes and traps", traps], ["owners", "Network owners", owners],
  ["alerts", "Alerts", alerts], ["logs", "Logs read", logs],
];

export default async function settings(main, r) {
  const cur = pages.find((p) => p[0] === r.parts[1]) || pages[0];
  const nav = el("nav", { "aria-label": "Settings pages", class: "desk col", style: "gap: 2px; width: 200px; flex: none" },
    pages.map(([id, name]) => el("a", { href: "#/settings/" + id, "aria-current": id === cur[0] ? "page" : null,
      style: "padding: 8px 12px; border-radius: 8px; " + (id === cur[0] ? "background: var(--acs); color: var(--ac); font-weight: 600" : "color: var(--tx)") }, name)));
  const pick = el("select", { class: "in mob", "aria-label": "Settings page", onchange: (e) => go("settings/" + e.target.value) },
    pages.map(([id, name]) => el("option", { value: id, selected: id === cur[0] }, name)));
  const box = el("div", { class: "col", style: "gap: 16px; flex: 1; min-width: 0" }, loading());
  main.append(el("header", { class: "col", style: "gap: 4px" }, el("h1", {}, "Settings"), el("p", { class: "muted" }, "Each page saves on its own.")),
    pick, el("div", { class: "row", style: "align-items: flex-start; gap: 24px; flex-wrap: nowrap" }, nav, box));

  let f;
  try {
    f = await cur[2]();
  } catch (e) { box.replaceChildren(failed(e)); return; }
  const notice = await newerDefaults();
  box.replaceChildren(...[notice, f.form].filter(Boolean));
  main.append(f.bar);
  f.update();
  // leaving the page with changes not saved asks first
  const warn = (e) => { if (f.dirty()) e.preventDefault(); };
  window.addEventListener("beforeunload", warn);
  leave.dirty = f.dirty; // and moving to another screen or settings page too
  return () => { window.removeEventListener("beforeunload", warn); if (leave.dirty === f.dirty) leave.dirty = null; }; // the next one can have set its own
}

// put sends a settings change and says what it did
export async function putSettings(body, what) {
  const r = await api("PUT", "/api/v1/settings", body);
  toast(r.banned ? `Saved ${what}. The rules added ${plural(r.banned, "ban")}.` : `Saved ${what}.`);
  return r;
}

// ---- Enforcement: Off, Watch or Enforce for everything
const allText = {
  off: "Nothing is banned. The firewall table is removed and stays removed, also after a restart, until you turn it on. Logs are still read.",
  watch: "Lists what it would ban and drops nothing. Bans you add by hand and the blocklists still take effect.",
  enforce: "Bans what it finds. Bans you add by hand and the blocklists always take effect.",
};
async function enforcement() {
  const m = await api("GET", "/api/v1/modes");
  const all = m.all || { mode: "enforce" };
  const what = el("p", { class: "small muted" }, allText[all.mode]);
  const f = settingsForm(async () => {
    const to = seg.get();
    const apply = async () => {
      const r = await api("PUT", "/api/v1/modes", { scope: "all", mode: to });
      toast(to === "off" ? "Turned off. The firewall table is removed." : to === "watch" ? "Watching: nothing is banned." : "Enforcing: " + (r.banned ? plural(r.banned, "address", "addresses") + " banned now." : "bans what it finds."));
      f.rebase();
      reload();
    };
    if (to === "off") confirmDo("Turn bouncer off? Its firewall table is removed: no bans, no blocklists and no country blocking until you turn it on again.", "Turn off", () => apply().catch((e) => toast(e.message, true)));
    else if (to === "enforce") confirmDo("Start enforcing? The rules start banning addresses right away.", "Enforce", () => apply().catch((e) => toast(e.message, true)));
    else await apply();
    return false;
  });
  const seg = segIn("Everything", [["off", "Off"], ["watch", "Watch"], ["enforce", "Enforce"]], all.mode, (v) => { what.textContent = allText[v]; });
  f.field("all", seg.get, (v) => { seg.set(v); what.textContent = allText[v]; });
  f.form.append(
    el("section", { class: "card", "aria-labelledby": "enh" }, head("enh", "Everything", "One switch for all of bouncer. Each rule and each service has its own too; the strictest one applies."),
      el("div", { class: "li" }, el("div", { class: "col", style: "gap: 4px; flex: 1 1 260px" }, what,
        all.since ? el("span", { class: "small muted" }, "Since " + when(all.since)) : null), seg),
      el("div", { class: "li small links" }, el("a", { href: "#/settings/detection" }, "Rules for uncertain evidence"),
        el("a", { href: "#/settings/traps" }, "Rules for certain evidence"), el("a", { href: "#/services" }, "Services"))),
    el("section", { class: "card pad col", "aria-labelledby": "rmh" },
      el("h2", { id: "rmh" }, "Remove bouncer"),
      el("p", { class: "small muted" }, "bouncer changes one thing on this server by itself: its firewall table, ", el("code", { class: "mono" }, "inet bouncer"), ". It stays in place when the container stops, so bans keep working through a restart. Off removes it."),
      el("p", { class: "small" }, "To remove bouncer completely, run the uninstall script on the server, in the folder with ", el("code", { class: "mono" }, "bouncer.yml"), ". It asks before each step and backs up every file it changes:"),
      el("pre", { class: "raw", style: "margin: 0; padding: 10px 12px; background: var(--sf2); border-radius: 8px; overflow-x: auto; white-space: pre" },
        "curl -fsSLO https://raw.githubusercontent.com/tomfriart/bouncer/main/uninstall.sh\nless uninstall.sh\nsudo sh uninstall.sh"),
      el("p", { class: "small muted" }, "It stops and removes the container, deletes the firewall table, removes the UFW rules for this page, reverts the Traefik access log and Pangolin failed-login settings made for bouncer, and deletes ", el("code", { class: "mono" }, "bouncer-data"), ", ", el("code", { class: "mono" }, "bouncer.yml"), " and the image.")));
  return f;
}

// ---- Ban lengths
async function lengths() {
  const s = await api("GET", "/api/v1/settings");
  const keys = ["firstDays", "secondDays", "homeFirstDays", "homeSecondDays"];
  const f = settingsForm(async (ch) => {
    const body = {};
    if (times.some((x) => ch.has(x.key))) body.unsureMinutes = times.map((x) => x.minutes());
    if (ch.has("escalate")) body.escalate = esc.cb.checked;
    for (const k of keys) if (ch.has(k)) body[k] = Number(ins[k].value);
    await putSettings(body, "ban lengths");
  });

  // uncertain evidence: a length per time, as a number and a unit
  const times = s.unsureMinutes.map((min, i, all) => {
    const name = nth(i + 1) + " time" + (i === all.length - 1 ? " and later" : ""), key = "time" + i;
    const n = numIn("", name + ", length", 1);
    const unit = el("select", { class: "in", "aria-label": name + ", unit", style: "flex: 1; min-width: 0" }, units.map((u) => el("option", { value: u })));
    const fit = () => { n.max = mostOf(unit.value); for (const o of unit.options) o.textContent = unitWord(o.value, n.value); };
    const show = (m) => { const x = splitLength(m); n.value = x.n; unit.value = x.unit; fit(); };
    n.addEventListener("input", fit);
    unit.addEventListener("change", fit);
    show(min);
    const minutes = () => toMinutes(n.value, unit.value);
    f.field(key, () => String(minutes()), (v) => show(Number(v)));
    return { key, n, minutes, box: el("label", { class: "f" }, name, el("span", { class: "row len", style: "gap: 6px; flex-wrap: nowrap" }, n, unit)) };
  });
  // the browser says it at the field when you save, like its other checks
  const order = () => times.forEach((x, i) => x.n.setCustomValidity(i && x.minutes() < times[i - 1].minutes() ? `At least as long as the ${nth(i)} time.` : ""));
  f.form.addEventListener("input", order);
  f.form.addEventListener("change", order);
  const least = lenWords(s.unsureMinutes[0]).replace(/^1 /, "a ");

  // certain evidence: strikes
  const ins = {};
  const days = (k, label) => {
    ins[k] = numIn(s[k], label, 1, 3650);
    f.field(k, () => ins[k].value, (v) => { ins[k].value = v; });
    return el("span", { class: "row", style: "gap: 6px; flex-wrap: nowrap" }, ins[k], el("span", { class: "small muted desk" }, "days"));
  };
  const esc = check("These bans end, and last longer each time an address comes back", s.escalate);
  f.field("escalate", () => String(esc.cb.checked), (v) => { esc.cb.checked = v === "true"; endState(); });
  const endState = () => { for (const i of Object.values(ins)) i.disabled = !esc.cb.checked; };
  esc.cb.addEventListener("change", endState);
  const inDays = (k, label, n) => el("td", { "data-label": `Strike ${n}, days` }, days(k, label));
  const table = stack(el("table", { class: "t strikes" },
    el("thead", {}, el("tr", {}, el("th", { scope: "col", style: "width: 34%" }, "Network"), ["Strike 1", "Strike 2", "Strike 3"].map((h) => el("th", { scope: "col", style: "width: 22%" }, h)))),
    el("tbody", {},
      el("tr", {}, el("td", {}, el("b", {}, "Home and mobile"), el("div", { class: "small muted" }, "people may share it later")),
        inDays("homeFirstDays", "Home strike 1 days", 1), inDays("homeSecondDays", "Home strike 2 days", 2), el("td", { class: "muted small" }, "as strike 2")),
      el("tr", {}, el("td", {}, el("b", {}, "Hosting"), el("div", { class: "small muted" }, "servers, clouds, VPNs")),
        inDays("firstDays", "Hosting strike 1 days", 1), inDays("secondDays", "Hosting strike 2 days", 2), el("td", {}, el("span", { class: "small", style: "font-weight: 600" }, "for good"))),
      el("tr", {}, el("td", {}, el("b", {}, "Shared by many people"), el("div", { class: "small muted" }, "iCloud Private Relay, Cloudflare WARP")),
        el("td", {}, el("span", { class: "small" }, "as home")), el("td", { class: "muted small" }, "as strike 1"), el("td", { class: "muted small" }, "as strike 1")),
      el("tr", {}, el("td", {}, el("b", {}, "A range (/24)"), el("div", { class: "small muted" }, "bans under a day don't count towards it")),
        el("td", {}, el("span", { class: "small" }, "as home")), el("td", { class: "muted small" }, "same"), el("td", { class: "muted small" }, "same")))));
  endState();
  f.form.append(
    el("section", { class: "card", "aria-labelledby": "unc" },
      head("unc", "Uncertain evidence", `Counts that add up, like many different unknown names. A mistake costs a person ${least}; a bot that keeps coming back climbs.`),
      el("div", { class: "pad g3 lens" }, times.map((x) => x.box)), // three in a row, fewer where they don't fit
      el("div", { class: "li small muted" }, "Starts over after 30 quiet days. With no clear sign either way, bouncer asks you in Review before a ban of a day or longer.")),
    el("section", { class: "card", "aria-labelledby": "cer" },
      head("cer", "Certain evidence", "One is enough, like asking for /.env. Each new ban of the same address is the next strike."),
      el("div", { class: "li" }, esc.box),
      el("div", { class: "scroll" }, table),
      el("div", { class: "li small muted" }, "Changing these updates the bans that are on now, except end dates you set by hand. Bans you add by hand never end unless you give them an end date.")));
  return f;
}

// ---- Your sites and apps
async function sites() {
  const s = await api("GET", "/api/v1/settings");
  const f = settingsForm(async (ch) => {
    const body = {};
    for (const [k, l] of Object.entries(ls)) if (ch.has(k)) body[k] = lines(l.ta);
    await putSettings(body, "your sites and apps");
  });
  const ls = {
    ownDomains: listIn(f, "ownDomains", "Your domains, one per line", s.ownDomains, "Unknown names under these have a higher bar: people mistype a name or open an old bookmark. Covers every name under them.", { rows: 3, placeholder: "example.com" }),
    webIgnore: listIn(f, "webIgnore", "Paths that never count as web errors or probes, one per line", s.webIgnore, "/path matches the start, *.ext the end, anything else matches anywhere.", { rows: 8 }),
    catchAll: listIn(f, "catchAll", "Catch-all routers, one per line", s.catchAll, "Traefik router names that answer requests for unknown sites. A request no router took always counts, and Pangolin's own are known.", { rows: 3 }),
  };
  f.form.append(el("section", { class: "card", "aria-labelledby": "sih" },
    head("sih", "Your sites and apps", "What is yours, so it never counts against the people using it."),
    el("div", { class: "pad col", style: "gap: 14px" }, ls.ownDomains.box, ls.webIgnore.box, ls.catchAll.box)),
  el("p", { class: "small muted" }, "The ports of your apps are on ", el("a", { href: "#/services" }, "Services"), "."));
  return f;
}

// ---- Network owners: what is never banned from these settings
async function owners() {
  const [s, a] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/allow").catch(() => null)]);
  const f = settingsForm(async () => { await putSettings({ protect: lines(p.ta) }, "protected networks"); });
  const p = listIn(f, "protect", "Addresses, networks and host names, one per line", s.protect, "Host names are looked up every few minutes, like a dynamic DNS name.", { rows: 5, placeholder: "198.51.100.0/24" });
  const env = (a?.protected || []).filter((x) => x.why === "the PROTECT setting").map((x) => addr(x.network));
  f.form.append(
    el("section", { class: "card", "aria-labelledby": "owh" },
      head("owh", "Protected networks", "Never banned or blocked, on top of your home connection and private ranges."),
      el("div", { class: "pad col", style: "gap: 10px" }, p.box,
        env.length ? el("p", { class: "small muted" }, "From the container's PROTECT setting: " + env.join(", ") + ".") : null)),
    el("section", { class: "card", "aria-labelledby": "ow2" }, head("ow2", "Elsewhere"),
      el("a", { class: "li", href: "#/never", style: "color: var(--tx)" }, el("div", { class: "col", style: "gap: 2px; flex: 1" }, el("b", {}, "Never ban"), el("span", { class: "small muted" }, "allowed addresses, mail providers, people and regular visitors"))),
      el("a", { class: "li", href: "#/lists", style: "color: var(--tx)" }, el("div", { class: "col", style: "gap: 2px; flex: 1" }, el("b", {}, "Blocklists & countries"), el("span", { class: "small muted" }, "networks dropped before any evidence"))),
      el("a", { class: "li", href: "#/settings/detection", style: "color: var(--tx)" }, el("div", { class: "col", style: "gap: 2px; flex: 1" }, el("b", {}, "Bot signs"), el("span", { class: "small muted" }, "how much a hosting network weighs, in Detection")))));
  return f;
}

// ---- Alerts
async function alerts() {
  const [n, s] = await Promise.all([api("GET", "/api/v1/notify"), api("GET", "/api/v1/settings")]);
  const f = settingsForm(async (ch) => {
    const body = {};
    for (const [k, i] of Object.entries(ins)) if (i.value.trim()) body[k] = i.value.trim();
    if (Object.keys(body).length) await api("PUT", "/api/v1/notify", body);
    if (ch.has("update")) await api("PUT", "/api/v1/settings", { noUpdateCheck: !upd.cb.checked });
    toast("Saved alerts.");
  });
  const inp = (k, label, more) => {
    const i = el("input", { class: "in mono", autocomplete: "off", ...more });
    f.field(k, () => i.value.trim(), (v) => { i.value = v; });
    return { i, box: el("label", { class: "f" }, label, i) };
  };
  const discord = inp("discordURL", "Discord webhook", { type: "url", placeholder: n.discord ? "saved · leave empty to keep it" : "https://discord.com/api/webhooks/…" });
  const ntfy = inp("ntfyURL", "ntfy topic (optional)", { type: "url", placeholder: n.ntfy ? "saved · leave empty to keep it" : "https://ntfy.example.com/bouncer" });
  const token = inp("ntfyToken", "ntfy access token (optional)", { type: "password", placeholder: n.ntfyToken ? "saved · leave empty to keep it" : "" });
  const ins = { discordURL: discord.i, ntfyURL: ntfy.i, ntfyToken: token.i };
  const upd = check("a new version is out (asks GitHub 4 times a day)", !s.noUpdateCheck);
  f.field("update", () => String(upd.cb.checked), (v) => { upd.cb.checked = v === "true"; });

  const name = { ntfy: "ntfy", discord: "Discord" };
  const act = async (path, ch, done) => { try { await api("POST", path, { channel: ch }); toast(done); } catch (e) { toast(e.message, true); } };
  const channel = (ch, set, state) => el("div", { class: "row small", style: "gap: 8px" },
    el("span", { class: "muted", style: "flex: 1 1 200px" }, state),
    set ? [el("button", { type: "button", class: "btn s", onclick: () => act("/api/v1/notify/summary", ch, `Sent the summary of the last 24 hours to ${name[ch]}.`) }, "Send the summary now"),
      el("button", { type: "button", class: "btn s d", onclick: () => confirmDo(`Remove the ${name[ch]} alert address?`, "Remove", async () => {
        try { await api("PUT", "/api/v1/notify", ch === "ntfy" ? { ntfyURL: "", ntfyToken: "" } : { discordURL: "" }); toast("Removed."); f.rebase(); reload(); } catch (e) { toast(e.message, true); }
      }) }, "Remove")] : null);
  const test = async () => {
    const chans = ["discord", "ntfy"].filter((c) => n[c]);
    if (!chans.length) { toast("Save an address first.", true); return; }
    const sent = [], failed = [];
    for (const c of chans) {
      try { await api("POST", "/api/v1/notify/test", { channel: c }); sent.push(name[c]); } catch (e) { failed.push(`${name[c]}: ${e.message}`); }
    }
    toast([sent.length ? `Sent a test alert to ${sent.join(" and ")}.` : "", ...failed].filter(Boolean).join(" "), failed.length > 0);
  };
  f.form.append(el("section", { class: "card", "aria-labelledby": "al" },
    el("div", { class: "hd" }, el("h2", { id: "al" }, "Alerts"), el("button", { type: "button", class: "btn s", onclick: test, disabled: !n.discord && !n.ntfy }, "Send a test")),
    el("div", { class: "pad col", style: "gap: 14px" },
      el("p", { class: "small muted" }, "A message goes out when a log can't be read, the firewall table can't be written or your home name stops resolving, right away for a ban of a day or longer that may hit a person, and a summary every morning. Saved addresses are never shown again."),
      discord.box, channel("discord", n.discord, n.discord ? "The Discord webhook is set up." : "Discord is not set up."),
      ntfy.box, token.box, channel("ntfy", n.ntfy, n.ntfy ? `ntfy is set up (${n.ntfyHost}${n.ntfyToken ? ", with a token" : ""}).` : "ntfy is not set up."),
      el("fieldset", { style: "border: 0; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 10px" },
        el("legend", { class: "small", style: "font-weight: 600; margin-bottom: 8px; padding: 0" }, "Also send a message when"), upd.box))));
  return f;
}

// ---- Logs read
async function logs() {
  const [s, files, sum] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/logs").catch(() => []), shell.summary || api("GET", "/api/v1/summary")]);
  const f = settingsForm(async (ch) => {
    const body = {};
    if (ch.has("scanRate")) body.scanRate = Number(rate.value);
    if (ch.has("scanBurst")) body.scanBurst = Number(burst.value);
    await putSettings(body, "port scan logging");
  });
  const rate = numIn(s.scanRate, "Connections a minute per address", 1, 1000, { class: "in n s" });
  const burst = numIn(s.scanBurst, "Burst", 1, 5000, { class: "in n s" });
  f.field("scanRate", () => rate.value, (v) => { rate.value = v; });
  f.field("scanBurst", () => burst.value, (v) => { burst.value = v; });
  const size = (b) => b >= 1 << 30 ? (b / (1 << 30)).toFixed(1) + " GB" : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + " MB" : b >= 1024 ? Math.round(b / 1024) + " kB" : num(b) + " B";
  const byName = Object.fromEntries((files || []).map((x) => [x.name, x]));
  f.form.append(
    el("section", { class: "card", "aria-labelledby": "lgh" },
      head("lgh", "Logs read", "Where bouncer finds its evidence. Which files are read comes from the container's settings.", el("a", { class: "btn s", href: "#/logs" }, "Open logs")),
      (sum.sources || []).map((src) => {
        const l = lightOf(src, sum.now), file = byName[src.name];
        return el("div", { class: "li file", style: "align-items: flex-start" },
          el("span", { class: l.cls, style: "margin-top: 6px" }), el("span", { class: "visually-hidden" }, l.state),
          el("div", { class: "col", style: "gap: 2px; flex: 1 1 220px; min-width: 0" }, el("b", { class: "mono" }, src.name),
            el("span", { class: "small muted wrap" }, l.why), file?.error ? el("span", { class: "small", style: "color: var(--bad)" }, file.error) : null),
          file ? el("span", { class: "small muted nowrap" }, el("span", { class: "mono" }, file.file), " · " + size(file.total)) : null);
      })),
    el("section", { class: "card", "aria-labelledby": "psh" }, head("psh", "Port scan logging", "The firewall logs connections to closed ports. A limit keeps one busy address from filling the log."),
      el("div", { class: "li small most" }, el("span", {}, "Log at most"), rate, el("span", {}, "connections a minute per address, in bursts of up to"), burst)));
  return f;
}

// ---- newer defaults, offered while the saved settings hold the old values.
// Each item has an id; "Keep mine" dismisses the ids shown (kept in the
// browser), so a later version's changes are still offered.
const OLD_DEFAULTS = [
  { id: "login10", old: (s) => s.login.count === 5 && s.login.minutes === 15, set: () => ({ login: { count: 10, minutes: 15 } }), text: () => "Failed logins: 5 → 10 within 15 minutes" },
  { id: "no401", old: (s) => (s.webCodes || []).join() === "400,401,403,404", set: () => ({ webCodes: [400, 403, 404] }), text: () => "Web errors: 401 no longer counts (apps with an expired login retry it)" },
  { id: "range5", old: (s) => s.rangeIPs === 3, set: () => ({ rangeIPs: 5 }), text: () => "Bad range: 3 → 5 banned addresses in one /24" },
  { id: "first30", old: (s) => s.firstDays === 90, set: () => ({ firstDays: 30 }), text: () => "First ban: 90 → 30 days. Bans in their first step now are shortened too: those older than 30 days end." },
];
const LIST_DEFAULTS = [["probePaths", "Probe patterns"], ["webIgnore", "Never web errors (also never probes)"], ["exploits", "Exploit strings"], ["agents", "Scanner tools"]];
function dueDefaults(s, d) {
  const items = localStorage.getItem("bouncer.keepDefaults") ? [] : OLD_DEFAULTS.filter((x) => x.old(s));
  if (d) {
    if (d.probe && s.probe.count > d.probe.count) {
      items.push({ id: "probe" + d.probe.count, set: () => ({ probe: { count: d.probe.count, minutes: s.probe.minutes } }),
        text: () => `Probes: ${s.probe.count} → ${d.probe.count} within ${s.probe.minutes} minutes. Nobody asks for these paths by accident.` });
    }
    for (const [k, name] of LIST_DEFAULTS) {
      const have = new Set((s[k] || []).map((x) => x.toLowerCase()));
      const miss = (d[k] || []).filter((x) => !have.has(x.toLowerCase()));
      if (!miss.length) continue;
      const some = miss.slice(0, 4).join(", ") + (miss.length > 4 ? ", …" : "");
      items.push({ id: k + ":" + miss.join("\n"), set: () => ({ [k]: (s[k] || []).concat(miss) }),
        text: () => `${name}: add ${plural(miss.length, "new entry", "new entries")} (${some}). Yours stay.` });
    }
  }
  let dismissed;
  try { dismissed = new Set(JSON.parse(localStorage.getItem("bouncer.dismissedDefaults") || "[]")); } catch { dismissed = new Set(); }
  return items.filter((x) => !dismissed.has(x.id));
}
async function newerDefaults() {
  let due;
  try {
    const [s, d] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/settings/defaults").catch(() => null)]);
    due = dueDefaults(s, d);
  } catch { return null; }
  if (!due.length) return null;
  const box = el("section", { class: "card", "aria-labelledby": "ndh", style: "border-color: var(--warn)" },
    head("ndh", "Newer defaults", "Newer versions of bouncer changed these. An update never changes saved settings, so yours still hold the old values."),
    el("ul", { class: "pad small", style: "margin: 0; padding-left: 36px; display: flex; flex-direction: column; gap: 4px" }, due.map((x) => el("li", {}, x.text()))),
    el("div", { class: "li", style: "justify-content: flex-end; gap: 8px" },
      el("button", { type: "button", class: "btn", onclick: () => {
        let old = [];
        try { old = JSON.parse(localStorage.getItem("bouncer.dismissedDefaults") || "[]"); } catch { /* start over */ }
        localStorage.setItem("bouncer.dismissedDefaults", JSON.stringify([...new Set([...old, ...due.map((x) => x.id)])]));
        box.remove();
      } }, "Keep mine"),
      el("button", { type: "button", class: "btn p", onclick: async () => {
        try {
          await putSettings(Object.assign({}, ...due.map((x) => x.set())), "the new values");
          reload();
        } catch (e) { toast(e.message, true); }
      } }, "Use the new values")));
  return box;
}


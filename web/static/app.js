"use strict";
// bouncer page: plain JS, no dependencies. Every value from the server goes
// through esc() before it reaches innerHTML.

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtN = (n) => (n ?? 0).toLocaleString("en-GB");
// one address shows as itself (203.0.113.5), a range with its size (203.0.113.0/24)
const fmtNet = (n) => { n = String(n ?? ""); return n.replace(n.includes(":") ? /\/128$/ : /\/32$/, ""); };
// the same inside a text, such as a stored "on the allowlist (203.0.113.5/32)"
const fmtNets = (s) => String(s ?? "").replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\/32\b/g, "$1").replace(/([0-9a-f]*:[0-9a-f:.]*)\/128\b/gi, "$1");

// fixed kind → colour slot order (never cycled)
// new kinds are appended, so the colours of the older ones stay
const KIND_ORDER = ["scan", "ssh", "probe", "web", "login", "exploit", "agent", "nohost", "trapname"];
const KIND_NAMES = { scan: "port scan", ssh: "SSH login", probe: "probe", web: "web error", login: "failed login",
  exploit: "exploit string", agent: "scanner tool", nohost: "no matching site", trapname: "trap name", wouldblock: "let through, bouncer off" };
const slot = (k) => { const i = KIND_ORDER.indexOf(k); return "s" + (i < 0 ? 8 : i + 1); };
const kindName = (k) => KIND_NAMES[k] || k;
const RULE_NAMES = { scan: "port scan", ssh: "SSH", probe: "probe", web: "web errors", login: "failed login", range: "bad range",
  trap: "trap port", nohost: "no matching site", exploit: "exploit string", agent: "scanner tool", sshuser: "unused user name", multi: "several kinds", owndomain: "unknown name under your domains", trapname: "trap name", burst: "burst", stray: "page on an unknown site" };
const ruleName = (r) => RULE_NAMES[r] || r;

const state = { bans: [], summary: null, tab: "activity" };
state.act = { plain: true, viewSet: false, open: new Set(), cache: new Map(), a: null, kind: "" };

async function api(method, path, body) {
  const opt = { method, headers: {} };
  if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch { /* not json */ }
  if (!r.ok) throw new Error((data && data.error) || r.status + " " + r.statusText);
  if (data && data.warning) toast(data.warning, true);
  return data;
}

let toastTimer;
function toast(msg, err = false) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast" + (err ? " err" : "");
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.hidden = true), err ? 7000 : 3500);
}

// ---- time
const pad = (n) => String(n).padStart(2, "0");
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function fmtTime(ts, withYear = false) {
  if (!ts) return "–";
  const d = new Date(ts * 1000);
  const y = withYear || d.getFullYear() !== new Date().getFullYear() ? " " + d.getFullYear() : "";
  return `${d.getDate()} ${MONTHS[d.getMonth()]}${y} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function fmtDate(ts) {
  const d = new Date(ts * 1000);
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}
function ago(ts) {
  if (!ts) return "–";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 90) return "just now";
  if (s < 5400) return Math.round(s / 60) + " min ago";
  if (s < 129600) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}
function dateToTs(v) { // yyyy-mm-dd → end of that local day
  if (!v) return null;
  const [y, m, d] = v.split("-").map(Number);
  return Math.floor(new Date(y, m - 1, d, 23, 59, 59).getTime() / 1000);
}
function tsToDate(ts) {
  if (!ts) return "";
  const d = new Date(ts * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

const stamp = (c) => `<span class="stamp${!c || c === "??" ? " unknown" : ""}" title="country">${esc(c && c !== "??" ? c : "··")}</span>`;

// ---- tabs
// the open tab is in the page address (#services), so a refresh or the back button keeps it
const TABS = ["activity", "stats", "bans", "review", "logs", "services", "allow", "blocklists", "settings"];
// push: a click on a tab adds a history entry; opening the page or Back only
// corrects the address, so Back always leaves the page in the end
function showTab(name, push = false) {
  if (!TABS.includes(name)) name = "activity";
  state.tab = name;
  const want = name === "activity" ? "" : name; // the first tab has no #
  if (location.hash.slice(1) !== want) {
    const url = location.pathname + location.search + (want ? "#" + want : "");
    if (push) history.pushState(null, "", url); else history.replaceState(null, "", url);
  }
  $$(".tabs button").forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === name));
  $$(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + name));
  if (name === "stats") loadStats();
  if (name === "activity") loadActivity();
  if (name === "allow") { loadAllow(); loadMail(); }
  if (name === "services") loadServices();
  if (name === "settings") { loadSettings(); loadEnvProtect(); loadNotify(); }
  if (name === "blocklists") { loadBlocklists(); loadCountries(); }
  if (name === "bans") loadBans();
  if (name === "review") loadReview();
  if (name === "logs") loadLogs();
}
$$(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab, true)));
window.addEventListener("popstate", () => showTab(location.hash.slice(1)));
$$("[data-goto]").forEach((b) => b.addEventListener("click", () => {
  showTab(b.dataset.goto, true);
  if (b.dataset.scroll) $("#" + b.dataset.scroll).scrollIntoView({ behavior: "smooth" });
}));

// ---- summary
// a dot per log: green while the program behind it runs, red when it doesn't
// or its log can't be read, grey until checked; it flashes blue on new lines
function sourceDot(x) {
  if (x.error) return ["red", "Can't read the log: " + x.error];
  if (x.check === "down") return ["red", x.checkText + (x.checkSince ? ` (since ${fmtTime(x.checkSince)})` : "")];
  if (x.check === "ok" || (x.check === "none" && x.polled)) {
    const last = x.lastActivity ? `Last line ${ago(x.lastActivity)}.` : "No new lines since bouncer started.";
    return ["green", (x.checkText ? x.checkText.replace(/\.?$/, ". ") : "") + last];
  }
  return ["grey", "Not checked yet."];
}
function renderSources(h, live = false) {
  const now = h.now || Date.now() / 1000;
  state.reads = state.reads || {};
  const box = $("#sources");
  const list = h.sources || [];
  // the dots are built once and then changed in place: rebuilding them every
  // 2 s would take the keyboard focus away and drop clicks
  const names = list.map((x) => x.name).join(",");
  if (box.dataset.names !== names) {
    box.dataset.names = names;
    box.innerHTML = list.map((x) => {
      // a dot opens its log on the Logs tab (the firewall's NFLOG has no file)
      const tag = x.name === "nflog" ? "span" : "button";
      const attrs = x.name === "nflog" ? "" : ` type="button" data-log="${esc(x.name)}"`;
      return `<${tag} class="src"${attrs}><i class="dot grey" aria-hidden="true"></i>${esc(x.name)}<span class="sr"></span></${tag}>`;
    }).join("") + `<span class="srcnote"></span>`;
  }
  const els = box.querySelectorAll(".src");
  list.forEach((x, i) => {
    const [st, why] = sourceDot(x);
    // only the health poll counts new lines: a late summary or a restart never flashes
    const fresh = live && state.reads[x.name] !== undefined && x.reads > state.reads[x.name];
    if (live) state.reads[x.name] = x.reads;
    const el = els[i], dot = el.querySelector(".dot");
    el.title = why;
    el.querySelector(".sr").textContent = ": " + why;
    dot.className = "dot " + st;
    if (fresh) {
      void dot.offsetWidth; // restart the flash
      dot.classList.add("blink");
    }
  });
  const stalled = h.loopAt && now - h.loopAt > 120
    ? `<span class="bad">bouncer stopped reading logs at ${esc(fmtTime(h.loopAt))}</span>` : "";
  const lost = state.nflogDropped
    ? `<span class="muted small" title="The firewall log came faster than bouncer could read it">${fmtN(state.nflogDropped)} log messages lost</span>` : "";
  if ("routingDown" in h) state.routingDown = h.routingDown; // only the health answer carries it
  const routing = state.routingDown
    ? `<span class="bad" title="Traefik found no route for a site of yours: Pangolin is probably restarting. Its visitors would look like someone guessing names.">Your sites had no route at ${esc(fmtTime(state.routingDown))}. Bans for unknown names wait until 15 minutes after.</span>` : "";
  box.querySelector(".srcnote").innerHTML = stalled + routing + lost;
}
async function loadHealth() {
  try {
    renderSources(await api("GET", "/api/v1/health"), true);
  } catch {
    // bouncer doesn't answer: no dot may stay green
    $$("#sources .dot").forEach((d) => { d.className = "dot grey"; });
    $$("#sources .src").forEach((s) => { s.title = "bouncer is not answering."; });
  }
}

function renderHealth(s) {
  const home = (s.home || []).map((h) => {
    const addr = h.addrs?.length ? h.addrs.join(", ") : "unknown";
    const when = h.error ? `<span class="bad">lookup failing: ${esc(h.error)}</span>` : `updated ${esc(ago(h.lastOK))}`;
    return `Home: <b>${esc(addr)}</b> (${when})`;
  });
  $("#homeLine").innerHTML = home.join(" · ") || "No home name set; only PROTECT and the allowlist are protected.";
  state.nflogDropped = s.nflogDropped;
  renderSources(s);
}

async function loadSummary() {
  try {
    const s = await api("GET", "/api/v1/summary");
    state.summary = s;
    $("#version").textContent = `bouncer ${s.version}.`;
    $("#reviewCount").hidden = !s.reviews;
    $("#reviewCount").textContent = s.reviews || "";
    $("#cBans").textContent = fmtN(s.banned);
    $("#cNew").textContent = fmtN(s.newBans24h);
    $("#cEvents").textContent = fmtN(Object.values(s.events24h || {}).reduce((a, b) => a + b, 0));
    $("#cDropped").textContent = fmtN(s.dropped?.ban);
    const last = s.lastCheck
      ? ` Last check ${esc(fmtTime(s.lastCheck))}` + (s.dryRun ? "." : s.lastNewBans ? `: added ${fmtN(s.lastNewBans)} ${s.lastNewBans === 1 ? "ban" : "bans"}.` : ": nothing new to ban.")
      : " First check is running.";
    $("#status").innerHTML = (s.dryRun ? "Rules are in dry run." : "Rules are enforcing.") + last;
    if (state.lastSeenCheck && s.lastCheck !== state.lastSeenCheck && s.lastNewBans && !s.dryRun) {
      toast(`The rules added ${fmtN(s.lastNewBans)} ${s.lastNewBans === 1 ? "ban" : "bans"}.`);
      if (state.tab === "bans") loadBans();
    }
    state.lastSeenCheck = s.lastCheck;
    renderHealth(s);
    $("#noAgent").hidden = !s.traefikNoAgent;
    const u = s.update;
    $("#updateBanner").hidden = !u?.available;
    if (u?.available) {
      $("#updateTitle").textContent = `bouncer ${u.latest} is available`;
      $("#updateText").innerHTML = `You run ${esc(s.version)}. Update the container when it suits you.` + (u.url ? ` <a href="${esc(u.url)}" rel="noreferrer" target="_blank">What changed</a>` : "");
    }
    loadNewPorts();
    const fw = s.firewall || {};
    $("#fwBanner").hidden = !fw.error;
    $("#fwText").textContent = fw.error ? `${fw.error} (since ${fmtTime(fw.errorAt)}). The previous table stays in place.` : "";
    $("#dry").hidden = !s.dryRun || s.off;
    $("#offBanner").hidden = !s.off;
    state.off = s.off;
    renderPower();
    $("#dryText").textContent = s.pending
      ? `The rules found ${fmtN(s.pending)} addresses or ranges they would ban. Look through them, then start enforcing.`
      : "The rules have not found anything to ban yet.";
  } catch (e) {
    $("#status").innerHTML = '<span class="bad">bouncer is not answering:</span> ' + esc(e.message);
  }
}
$("#enforce").addEventListener("click", async () => {
  const n = state.summary ? state.summary.pending : 0;
  if (!confirm(`Start enforcing? ${n} addresses or ranges will be blocked now. You can unban any of them afterwards.`)) return;
  const btn = $("#enforce");
  btn.disabled = true;
  btn.textContent = "Adding bans…";
  try {
    const r = await api("PUT", "/api/v1/settings", { dryRun: false });
    toast(`Enforcing. Added ${fmtN(r.banned)} ${r.banned === 1 ? "ban" : "bans"}.`);
    await loadSummary();
    showTab("bans");
  } catch (e) { toast(e.message, true); }
  btn.disabled = false;
  btn.textContent = "Start enforcing";
});

// ---- ban list
// ---- services with bouncer off: the reminder at the top, and on the Ban
// list what their traffic would ban and who got through
async function loadOff() {
  try {
    const o = await api("GET", "/api/v1/off");
    const names = o.services.map((s) => `${s.name} (${s.ports.join(", ")})`);
    $("#svcOffBanner").hidden = !o.services.length;
    $("#svcOffText").textContent = o.services.length
      ? `Banned and blocked addresses can reach ${names.join("; ")}. Their traffic bans nobody until you turn bouncer on again on the Services tab.` : "";
    // only while bouncer is off for a service: once it is on for all, the
    // section goes, also with what got through earlier that day
    $("#svcOff").hidden = !o.services.length;
    $("#svcOffList").textContent = o.services.length ? "Off for " + names.join("; ") + "." : "";
    $("#offBanTable tbody").innerHTML = o.wouldBan.map((d) => `<tr data-net="${esc(d.network)}">
      <td>${stamp(d.country)}${esc(fmtNet(d.network))}</td><td>${esc(ruleName(d.rule))}</td><td>${esc(d.reason)}</td><td>${esc((d.services || []).join(", "))}</td></tr>`).join("")
      || `<tr><td colspan="4" class="muted">Nothing.</td></tr>`;
    $("#offNoLog").hidden = o.logging;
    $("#offBlockTable tbody").innerHTML = o.wouldBlock.map((b) => `<tr data-net="${esc(b.ip)}">
      <td>${stamp(b.country)}${esc(b.ip)}</td><td>${esc(b.by.join(", "))}</td><td>${esc(b.services.join(", "))}</td>
      <td class="num">${fmtN(b.count)}</td><td title="${esc(fmtTime(b.last, true))}">${esc(ago(b.last))}</td></tr>`).join("")
      || `<tr><td colspan="5" class="muted">Nobody.</td></tr>`;
  } catch { /* shown again on the next refresh */ }
}
["#offBanTable", "#offBlockTable"].forEach((t) => $(t + " tbody").addEventListener("click", (ev) => {
  const tr = ev.target.closest("tr[data-net]");
  if (tr) openDetail(tr.dataset.net);
}));

async function loadBans() {
  try {
    state.bans = await api("GET", "/api/v1/bans");
    renderBans();
  } catch (e) { toast(e.message, true); }
  loadPending();
  loadOff();
}

function sourceLabel(b) {
  const s = b.source === "rule" ? ruleName(b.rule) : b.source === "manual" ? "by hand" : b.source;
  return `<span class="tag perm">${esc(s)}</span>`;
}
const kindsText = (k) => Object.entries(k || {}).sort((a, b) => b[1] - a[1]).map(([x, n]) => `${fmtN(n)} ${kindName(x)}`).join(", ");

function renderBans() {
  const src = $("#fSource").value, rule = $("#fRule").value, q = $("#fText").value.trim().toLowerCase();
  const age = Number($("#fAge").value), since = Date.now() / 1000 - age;
  const rows = state.bans.filter((b) =>
    (!src || b.source === src) && (!rule || b.rule === rule) && (!age || b.created >= since) &&
    (!q || [b.network, b.country, b.owner, b.reason, b.note].join(" ").toLowerCase().includes(q)));
  state.shown = rows;
  $("#banCount").textContent = `${fmtN(rows.length)} of ${fmtN(state.bans.length)}`;
  // lifting everything at once only once a filter narrows the list
  const narrowed = src || rule || age || q;
  $("#unbanShown").hidden = !narrowed || !rows.length;
  $("#unbanShown").textContent = `Unban all ${fmtN(rows.length)} shown`;
  const tb = $("#banTable tbody");
  if (!rows.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted">${state.bans.length ? "Nothing matches these filters." : "No bans yet. Add one above, or wait for the rules."}</td></tr>`;
    return;
  }
  tb.innerHTML = rows.map((b) => {
    const ends = b.expires ? fmtTime(b.expires) : "never";
    const step = b.strikes ? `<div class="muted">${esc(nth(b.strikes))} ban</div>` : "";
    const cov = b.coveredBy ? `<div class="muted">inside ${esc(b.coveredBy)}</div>` : "";
    const prot = b.protected ? `<div class="bad">not applied: ${esc(fmtNets(b.protected))}</div>` : "";
    const blk = `<div class="muted small">${b.blocked ? `blocked ${fmtN(b.blocked)} packet${b.blocked === 1 ? "" : "s"}, last ${esc(ago(b.lastBlocked))}` : "blocked nothing yet"}</div>`;
    return `<tr data-net="${esc(b.network)}" class="${b.coveredBy ? "covered" : ""}">
      <td>${stamp(b.country)}<span class="net">${esc(fmtNet(b.network))}</span>${sourceLabel(b)}${b.owner ? `<div class="muted small">${esc(b.owner)}</div>` : ""}</td>
      <td>${esc(b.reason)}${cov}${prot}${blk}</td>
      <td class="num">${fmtN(b.events)}</td>
      <td class="small">${esc(kindsText(b.kinds))}</td>
      <td title="${esc(fmtTime(b.lastSeen, true))}">${esc(ago(b.lastSeen))}</td>
      <td>${esc(ends)}${step}</td>
      <td>${esc(b.note)}</td>
      <td class="actions"><button class="small" data-act="edit">Change</button><button class="small danger" data-act="unban">Unban</button></td></tr>`;
  }).join("");
}
["#fSource", "#fRule", "#fAge", "#fText"].forEach((s) => $(s).addEventListener("input", renderBans));
// export and import of the ban list (a bouncer export, or one address per line)
$("#banExport").addEventListener("click", () => { location.href = "/api/v1/bans/export"; });
$("#banImport").addEventListener("click", () => $("#banImportFile").click());
$("#banImportFile").addEventListener("change", async (ev) => {
  const file = ev.target.files[0];
  ev.target.value = "";
  if (!file) return;
  try {
    const body = { name: file.name, text: await file.text() };
    if (!body.text.trim().startsWith("{")) {
      const d = prompt(`${file.name} is a plain list. How many days should its addresses stay banned?`, "30");
      if (d === null) return;
      body.days = Number(d.trim());
      if (!Number.isInteger(body.days) || body.days < 1 || body.days > 3650) { toast("Give a whole number of days, from 1 to 3650.", true); return; }
    }
    const p = await api("POST", "/api/v1/bans/import", body);
    const why = p.skipped.slice(0, 5).map((x) => `\n  ${fmtNet(x.network)}: ${x.why}`).join("") + (p.skippedCount > 5 ? `\n  and ${fmtN(p.skippedCount - 5)} more` : "");
    const skip = p.skippedCount ? `\n\n${fmtN(p.skippedCount)} skipped:${why}` : "";
    if (!p.added && !p.extended) { alert(`Nothing to import from ${file.name}.${skip}`); return; }
    if (!confirm(`Import ${file.name}? ${fmtN(p.added)} new ${p.added === 1 ? "ban" : "bans"}, ${fmtN(p.extended)} made longer.${skip}`)) return;
    const r = await api("POST", "/api/v1/bans/import", { ...body, apply: true });
    toast(`Imported: ${fmtN(r.added)} new, ${fmtN(r.extended)} made longer.`);
    loadBans();
  } catch (e) { toast(e.message, true); }
});

$("#unbanShown").addEventListener("click", async () => {
  const nets = (state.shown || []).map((b) => b.network);
  if (!nets.length) return;
  if (!confirm(`Unban the ${fmtN(nets.length)} ${nets.length === 1 ? "ban" : "bans"} shown? bouncer bans them again only if they attack again.`)) return;
  const btn = $("#unbanShown");
  btn.disabled = true;
  try {
    const r = await api("POST", "/api/v1/bans/unban", { networks: nets });
    toast(`Unbanned ${fmtN(r.unbanned)}.` + (r.missing ? ` ${fmtN(r.missing)} had already ended.` : ""));
    loadBans(); loadSummary();
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; }
});

$("#banTable tbody").addEventListener("click", (ev) => {
  const tr = ev.target.closest("tr[data-net]");
  if (!tr) return;
  const net = tr.dataset.net;
  const b = state.bans.find((x) => x.network === net);
  const act = ev.target.closest("button")?.dataset.act;
  if (act === "unban") unban(net);
  else if (act === "edit") openEdit(b);
  else openDetail(net);
});

async function addBan(network, expires, note) {
  try {
    const r = await api("POST", "/api/v1/bans", { network, expires, note });
    toast(`Banned ${fmtNet(r.ban.network)}.`);
    loadBans(); loadSummary();
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

$("#addBan").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  if (await addBan(f.network.value.trim(), dateToTs(f.until.value), f.note.value.trim())) f.reset();
});

async function unban(net) {
  if (!confirm(`Unban ${fmtNet(net)}? bouncer bans it again only if it attacks again.`)) return;
  try {
    await api("DELETE", "/api/v1/bans?network=" + encodeURIComponent(net));
    toast(`Unbanned ${fmtNet(net)}.`);
    closeDrawer(); loadBans(); loadSummary();
  } catch (e) { toast(e.message, true); }
}

// edit dialog
let editing = null;
function openEdit(b) {
  editing = b;
  const f = $("#editForm");
  $("#eNet").textContent = fmtNet(b.network);
  f.until.value = tsToDate(b.expires);
  f.note.value = b.note || "";
  f.widen.checked = false;
  $("#editDlg").returnValue = ""; // Esc keeps the last value: never an earlier "save"
  const v6 = b.network.includes(":");
  const bits = Number(b.network.split("/")[1]);
  const wideBits = v6 ? 48 : 24;
  f.widen.disabled = bits <= wideBits;
  $("#eWiden").textContent = bits <= wideBits ? `Already a /${bits}` : `Widen to the whole /${wideBits}`;
  $("#editDlg").showModal();
}
// Cancel is not a submit button, so Enter in the form saves
$("[data-close=editDlg]").addEventListener("click", () => $("#editDlg").close("cancel"));
$("#editDlg").addEventListener("close", async () => {
  if ($("#editDlg").returnValue !== "save" || !editing) return;
  const f = $("#editForm");
  if (f.widen.checked && !confirm(`Ban the whole range around ${fmtNet(editing.network)}? That blocks every address in it.`)) return;
  try {
    // the date field has no time of day: an unchanged date keeps the end exactly
    // (and the ban's length rules), a new one ends that day
    const expires = f.until.value === tsToDate(editing.expires) ? editing.expires ?? null : dateToTs(f.until.value);
    const r = await api("PUT", "/api/v1/bans", { network: editing.network, expires, note: f.note.value.trim(), widen: f.widen.checked });
    toast(f.widen.checked ? `Widened to ${fmtNet(r.ban.network)}.` : `Saved changes to ${fmtNet(r.ban.network)}.`);
    closeDrawer(); loadBans();
  } catch (e) { toast(e.message, true); }
});

async function dismissProtected(tr) {
  try {
    await api("POST", "/api/v1/pending/dismiss", { network: tr.dataset.net });
    tr.remove();
    $("#protHits").hidden = !$("#protTable tbody tr");
  } catch (e) { toast(e.message, true); }
}

// would-ban lists: dry run, and protected hits
async function loadPending() {
  try {
    const p = await api("GET", "/api/v1/pending");
    const dry = state.summary && state.summary.dryRun;
    $("#pending").hidden = !dry || !p.wouldBan.length;
    $("#pendingTable tbody").innerHTML = p.wouldBan.map((d) =>
      `<tr data-net="${esc(d.network)}"><td class="net">${esc(fmtNet(d.network))}</td><td>${esc(ruleName(d.rule))}</td><td>${esc(d.reason)}</td><td>${esc(fmtTime(d.time))}</td></tr>`).join("");
    $("#protHits").hidden = !p.protected.length;
    $("#protTable tbody").innerHTML = p.protected.map((d) =>
      `<tr data-net="${esc(d.network)}"><td class="net">${esc(fmtNet(d.network))}</td><td>${esc(ruleName(d.rule))}</td><td>${esc(d.reason)}</td><td>would ban, protected: ${esc(fmtNets(d.protected))}</td><td class="actions"><button class="small" data-act="dismiss">Dismiss</button></td></tr>`).join("");
  } catch (e) { toast(e.message, true); }
}
["#pendingTable", "#protTable"].forEach((t) => $(t + " tbody").addEventListener("click", (ev) => {
  const tr = ev.target.closest("tr[data-net]");
  if (tr && ev.target.closest("[data-act=dismiss]")) { dismissProtected(tr); return; }
  if (tr) openDetail(tr.dataset.net);
}));

// ---- details drawer
const evLine = (e, mark) => `<li class="${mark ? "evidence" : ""}"><time>${esc(fmtTime(e.time, true))}</time>` +
  `<span class="tag ${slot(e.kind)}">${esc(kindName(e.kind))}</span> <code>${esc(e.detail)}</code> <span class="muted">${esc(e.source)}</span>` +
  (e.raw ? `<div class="raw">${esc(e.raw)}</div>` : "") + `</li>`;

async function openDetail(net) {
  const dr = $("#drawer");
  $("#dTitle").textContent = fmtNet(net);
  $("#dBody").innerHTML = '<p class="muted">Loading…</p>';
  dr.hidden = false;
  $("#dClose").focus();
  try {
    const d = await api("GET", "/api/v1/bans/detail?network=" + encodeURIComponent(net));
    const row = state.bans.find((b) => b.network === d.network);
    const b = d.ban && d.ban.active ? d.ban : null;
    const evIDs = new Set(d.evidence.map((e) => e.id));
    const evs = d.events;
    const kinds = {};
    evs.forEach((e) => (kinds[e.kind] = (kinds[e.kind] || 0) + 1));
    let html = `<dl>
      <dt>Country</dt><dd>${stamp(d.country)}</dd>
      ${d.owner ? `<dt>Network</dt><dd>${esc(d.owner)}</dd>` : ""}
      ${d.ban && d.ban.active ? `<dt>Blocked</dt><dd>${d.blocked && d.blocked.packets ? `${fmtN(d.blocked.packets)} packets, last ${esc(fmtTime(d.blocked.last, true))}` : "nothing yet"}</dd>` : ""}
      <dt>Status</dt><dd>${b ? (b.expires ? "banned until " + esc(fmtTime(b.expires, true)) : "banned for good") + (b.strikes ? ` (${nth(b.strikes)} ban)` : "") : "not banned"}${d.protected ? ` <span class="bad">protected: ${esc(fmtNets(d.protected))}</span>` : ""}</dd>
      ${b ? `<dt>Why</dt><dd>${esc(b.reason)}</dd><dt>Banned by</dt><dd>${esc(b.source === "rule" ? "the " + ruleName(b.rule) + " rule" : "you, by hand")} on ${esc(fmtTime(b.created, true))}</dd>` : ""}
      ${b && b.note ? `<dt>Note</dt><dd>${esc(b.note)}</dd>` : ""}
      ${d.ban && !d.ban.active && d.ban.unbanned ? `<dt>Unbanned</dt><dd>${esc(fmtTime(d.ban.unbanned, true))}</dd>` : ""}
      <dt>Seen</dt><dd>${evs.length ? esc(fmtTime(evs[evs.length - 1].time, true)) + " to " + esc(fmtTime(evs[0].time, true)) : "nothing stored"}</dd>
      <dt>Events</dt><dd>${fmtN(evs.length)}${evs.length ? " (" + esc(kindsText(kinds)) + ")" : ""}</dd>
    </dl>`;
    html += `<div class="acts">`;
    if (b) html += `<button data-act="edit">Change</button><button class="danger" data-act="unban">Unban</button><button data-act="wrong" title="Unban it, mark it as a person and count the mistake against its rule">Wrong ban: it's a person</button>`;
    else if (!d.protected) html += `<button data-act="keep">Ban</button>`;
    html += `</div>`;
    if (d.evidence.length) html += `<h3>Evidence for the ban</h3><ul class="evs">` + d.evidence.map((e) => evLine(e, true)).join("") + `</ul>`;
    if (d.decisions?.length) {
      html += `<h3>Rule decisions</h3><ul class="evs">` + d.decisions.map((x) =>
        `<li><time>${esc(fmtTime(x.time))}</time>${esc(ruleName(x.rule))}: ${esc(x.reason)}${x.protected ? ` <span class="muted">(protected: ${esc(fmtNets(x.protected))})</span>` : x.applied ? "" : ' <span class="muted">(dry run)</span>'}</li>`).join("") + `</ul>`;
    }
    html += `<h3>All events (${evs.length >= 1000 ? "newest 1,000" : fmtN(evs.length)})</h3>`;
    html += `<ul class="evs">` + (evs.map((e) => evLine(e, evIDs.has(e.id))).join("") || '<li class="muted">No events stored.</li>') + `</ul>`;
    $("#dBody").innerHTML = html;
    $("#dBody .acts").addEventListener("click", (ev) => {
      const act = ev.target.closest("button")?.dataset.act;
      if (act === "edit") openEdit(row || { network: d.network, expires: b.expires, note: b.note });
      if (act === "unban") unban(d.network);
      if (act === "wrong") wrongBan(d.network);
      if (act === "keep") addBan(d.network, null, "").then((ok) => ok && openDetail(d.network));
    });
  } catch (e) { $("#dBody").innerHTML = `<p class="bad">${esc(e.message)}</p>`; }
}
function closeDrawer() { $("#drawer").hidden = true; }
$("#dClose").addEventListener("click", closeDrawer);
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("#editDlg").open) closeDrawer(); });

// ---- statistics
const tip = $("#tip");
function showTip(ev, html) {
  tip.innerHTML = html;
  tip.hidden = false;
  const x = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8);
  const y = Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 8);
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
const hideTip = () => (tip.hidden = true);

function niceMax(v) {
  if (v <= 5) return 5;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return v;
}

// stacked (or grouped) daily bars; series: [{key, cls, values[]}]
function barChart(el, days, series, { stacked = true } = {}) {
  const W = 900, H = 220, L = 40, B = 22, T = 8, R = 4;
  const n = days.length;
  const totals = days.map((_, i) => stacked ? series.reduce((a, s) => a + s.values[i], 0) : Math.max(...series.map((s) => s.values[i])));
  const max = niceMax(Math.max(1, ...totals));
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const bw = (W - L - R) / n;
  const gap = Math.min(2, bw * 0.25);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(el.getAttribute("aria-label") || "chart")}">`;
  for (let k = 0; k <= 4; k++) {
    const v = (max / 4) * k, yy = y(v);
    svg += `<line class="grid" x1="${L}" x2="${W - R}" y1="${yy}" y2="${yy}"/><text x="${L - 6}" y="${yy + 4}" text-anchor="end">${fmtN(v)}</text>`;
  }
  const every = Math.ceil(n / 8);
  days.forEach((d, i) => {
    const x0 = L + i * bw;
    if (i % every === 0) svg += `<text x="${x0 + bw / 2}" y="${H - 6}" text-anchor="middle">${esc(d.length > 10 ? d.slice(11) : d.slice(8) + " " + MONTHS[Number(d.slice(5, 7)) - 1])}</text>`;
    if (stacked) {
      let acc = 0;
      const segs = series.filter((s) => s.values[i] > 0);
      segs.forEach((s, j) => {
        const y1 = y(acc), y2 = y(acc + s.values[i]);
        const top = j === segs.length - 1;
        const h = Math.max(0, y1 - y2 - (j > 0 ? 2 : 0));
        svg += `<rect class="f${s.cls}" x="${x0 + gap / 2}" y="${y2}" width="${Math.max(1, bw - gap)}" height="${Math.max(1, h)}" rx="${top ? Math.min(2, bw / 4) : 0}"/>`;
        acc += s.values[i];
      });
    } else {
      const w = (bw - gap) / series.length;
      series.forEach((s, j) => {
        if (!s.values[i]) return;
        svg += `<rect class="f${s.cls}" x="${x0 + gap / 2 + j * w}" y="${y(s.values[i])}" width="${Math.max(1, w - 1)}" height="${Math.max(1, y(0) - y(s.values[i]))}" rx="${Math.min(2, w / 4)}"/>`;
      });
    }
    svg += `<rect class="hit" data-i="${i}" x="${x0}" y="${T}" width="${bw}" height="${H - T - B}"/>`;
  });
  svg += `</svg>`;
  el.innerHTML = svg;
  el.onmousemove = (ev) => {
    const i = ev.target.dataset?.i;
    if (i === undefined) return hideTip();
    const rows = series.filter((s) => s.values[i]).map((s) => `<tr><td><i class="sw ${s.cls}"></i> ${esc(s.key)}</td><td>${fmtN(s.values[i])}</td></tr>`).join("");
    showTip(ev, `<b>${esc(fmtDay(days[i]))}</b>` + (rows ? `<table>${rows}</table>` : "<div>nothing</div>"));
  };
  el.onmouseleave = hideTip;
}
// "2026-12-17" → "17 Dec 2026"; an hour "2026-12-17 13:00" → "13:00, 17 Dec"
function fmtDay(d) {
  if (d.length > 10) return `${d.slice(11)}, ${Number(d.slice(8, 10))} ${MONTHS[Number(d.slice(5, 7)) - 1]}`;
  return `${Number(d.slice(8))} ${MONTHS[Number(d.slice(5, 7)) - 1]} ${d.slice(0, 4)}`;
}
function table(days, series) {
  return `<table><thead><tr><th>${days[0]?.length > 10 ? "Hour" : "Day"}</th>${series.map((s) => `<th class="num">${esc(s.key)}</th>`).join("")}</tr></thead><tbody>` +
    days.map((d, i) => series.some((s) => s.values[i]) ? `<tr><td>${esc(fmtDay(d))}</td>${series.map((s) => `<td class="num">${fmtN(s.values[i])}</td>`).join("")}</tr>` : "").reverse().join("") + `</tbody></table>`;
}
function hbars(el, items, label, cls = () => "s1") {
  if (!items?.length) { el.innerHTML = '<li class="muted">Nothing in this period.</li>'; return; }
  const max = Math.max(...items.map((x) => x.count));
  el.innerHTML = items.map((x) => `<li><span class="k">${label(x)}</span><span class="v">${fmtN(x.count)}</span><span class="b ${cls(x)}" style="width:${Math.max(1, (x.count / max) * 100)}%"></span></li>`).join("");
}

// ---- the page's choices bouncer keeps (period, Activity filter, log), read
// once per page load
let prefsReady = null;
const touched = new Set(); // choices made on this page before the saved ones came
function getPrefs() {
  prefsReady ||= api("GET", "/api/v1/prefs").catch(() => {
    prefsReady = null; // bouncer didn't answer: ask again on the next load
    return {};
  }).then((p) => {
    state.prefs = p;
    const pick = (sel, v) => {
      if (!touched.has(sel) && v !== undefined && [...$(sel).options].some((o) => o.value === v)) $(sel).value = v;
    };
    pick("#days", p.statsPeriod);
    pick("#aKind", p.activityKind);
    return p;
  });
  return prefsReady;
}
async function savePref(key, value) {
  touched.add({ statsPeriod: "#days", activityKind: "#aKind" }[key] || key);
  try {
    state.prefs = await api("PUT", "/api/v1/prefs", { [key]: value });
  } catch (e) { toast("Couldn't save that choice: " + e.message, true); }
}

async function loadStats() {
  try {
    await getPrefs();
    const p = $("#days").value;
    const s = await api("GET", "/api/v1/stats?" + (p === "24h" ? "hours=24" : "days=" + p));
    const per = s.unit === "hour" ? "hour" : "day";
    $("#attHead").textContent = `Attempts per ${per}, by kind`;
    $("#banHead").textContent = `New bans per ${per}`;
    $("#portsHead").textContent = s.unit === "hour" ? "Closed ports tried" : "Closed ports tried (7 days)";
    const days = s.perDay.map((d) => d.day);
    const present = KIND_ORDER.filter((k) => s.perDay.some((d) => d.byKind[k]));
    const series = present.map((k) => ({ key: kindName(k), cls: slot(k), values: s.perDay.map((d) => d.byKind[k] || 0) }));
    $("#legend").innerHTML = series.map((x) => `<span><i class="sw ${x.cls}"></i>${esc(x.key)}</span>`).join("");
    barChart($("#attChart"), days, series);
    $("#attTable").innerHTML = table(days, series);
    const banSeries = [{ key: "new bans", cls: "s1", values: s.perDay.map((d) => d.bans) }];
    barChart($("#banChart"), days, banSeries, { stacked: false });
    $("#banDayTable").innerHTML = table(days, banSeries);
    const total = series.reduce((a, x) => a + x.values.reduce((p, q) => p + q, 0), 0);
    $("#statsNote").textContent = `${fmtN(total)} attempts from ${fmtN(s.uniqueIPs)} addresses`;
    hbars($("#topIPs"), s.topIPs, (x) => stamp(x.country) + esc(x.key));
    hbars($("#topNets"), s.topNets, (x) => stamp(x.country) + esc(x.key));
    hbars($("#topPorts"), s.ports, (x) => `<code>${esc(x.key)}</code>`);
    hbars($("#topPaths"), s.paths, (x) => `<code>${esc(x.key)}</code>`);
    hbars($("#topUsers"), s.users, (x) => `<code>${esc(x.key)}</code>`);
    hbars($("#topCountries"), s.topCountries, (x) => stamp(x.key) + (x.key === "??" ? "unknown" : ""));
    hbars($("#topKinds"), s.kinds, (x) => esc(kindName(x.key)), (x) => slot(x.key));
    $("#suggestBox").hidden = !s.suggest?.length;
    $("#suggest").innerHTML = (s.suggest || []).map((x) =>
      `<li><code>${esc(x.port)}</code> <span class="muted">${fmtN(x.addresses)} addresses</span> <button class="small" data-port="${esc(x.port)}">Add as service</button></li>`).join("");
  } catch (e) { toast(e.message, true); }
}
$("#days").addEventListener("change", () => { loadStats(); savePref("statsPeriod", $("#days").value); });
$$("[data-table]").forEach((b) => b.addEventListener("click", () => {
  const t = $("#" + b.dataset.table);
  t.hidden = !t.hidden;
  b.textContent = t.hidden ? "Show as table" : "Hide table";
}));

// ---- activity
async function loadActivity() {
  try {
    const p = await getPrefs();
    const kind = $("#aKind").value;
    const q = kind && kind !== "decision" ? "&kind=" + encodeURIComponent(kind) : "";
    const a = await api("GET", "/api/v1/activity?limit=300" + q);
    // the view picked last time, once (not when the saved choices didn't come)
    if (!state.act.viewSet && !touched.has("activityView") && p?.activityView !== undefined) {
      state.act.viewSet = true;
      setActView(p.activityView !== "raw");
    }
    state.act.a = a;
    state.act.kind = kind;
    renderActivity();
  } catch (e) { toast(e.message, true); }
}
function renderActivity() {
  const { a, kind } = state.act;
  if (!a) return;
  const items = [
    ...(kind && kind !== "decision" ? [] : a.decisions.map((d) => ({
      time: d.time, decision: true,
      html: `<span class="what">${d.protected ? "Protected" : d.applied ? "Banned" : "Would ban"}</span><span class="msg"><span class="net">${esc(fmtNet(d.network))}</span>: ${esc(d.reason)} (${esc(ruleName(d.rule))})${d.protected ? ` <span class="muted">${esc(fmtNets(d.protected))}</span>` : ""}</span>`,
    }))),
    ...(kind === "decision" ? [] : a.events.map((e) => ({ time: e.time, event: e }))),
  ].sort((x, y) => y.time - x.time).slice(0, 300);
  const rows = state.act.plain ? actFold(items) : items;
  $("#feed").innerHTML = rows.map((x) => {
    const html = x.decision ? x.html : state.act.plain ? actPlainRow(x) : actRawRow(x.event);
    return `<li class="${x.decision ? "decision" : ""}"><time>${esc(fmtTime(x.time))}</time>${html}</li>`;
  }).join("") || '<li class="muted">Nothing yet.</li>';
}
function actTag(e) { return `<span class="what"><span class="tag ${slot(e.kind)}">${esc(kindName(e.kind))}</span></span>`; }
function actRawRow(e) {
  return actTag(e) + `<span class="msg">${stamp(e.country)}<span class="net">${esc(e.ip)}</span> <code>${esc(e.detail)}</code> <span class="muted">${esc(e.source)}</span>${e.raw ? ` <span class="raw">${esc(e.raw)}</span>` : ""}</span>`;
}

// ---- the plain view of Activity: each event as the short sentence the Logs
// tab gives its line (bouncer's own summary when the line isn't known), runs
// from one address folded; a click shows the raw lines
function actParse(e) {
  const c = state.act.cache;
  if (c.size > 2000) c.clear();
  const k = e.source + "\n" + e.raw;
  let it = c.get(k);
  if (!it) { it = e.raw ? PlainLog.parse(e.source, e.raw) : { parsed: false }; c.set(k, it); }
  return it.parsed ? it : { tag: "", text: e.detail, key: "" };
}
function actFold(items) {
  const out = [];
  for (const x of items) {
    if (x.decision) { out.push(x); continue; }
    const e = x.event, it = actParse(e);
    const key = [e.kind, e.ip, e.source, it.key || it.tag + " " + it.text].join("|");
    const prev = out[out.length - 1];
    if (prev && !prev.decision && prev.key === key) {
      prev.events.push(e);
      continue;
    }
    out.push({ time: e.time, key, it, events: [e] });
  }
  return out;
}
function actPlainRow(g) {
  const e = g.events[0], n = g.events.length;
  const span = e.time - g.events[n - 1].time;
  const more = n > 1 ? `×${n}` + (span > 0 ? ` in ${plainSpan(span)}` : "") : "";
  const open = state.act.open.has(e.id);
  const text = (g.it.tag ? `<span class="pg">${esc(g.it.tag)}</span> ` : "") + `<span class="px">${esc(g.it.text)}</span>` +
    (more ? ` <span class="pn">${esc(more)}</span>` : "");
  const raws = open ? `<span class="raw plraw">${g.events.map((x) => esc(x.raw || x.detail)).join("\n")}</span>` : "";
  return actTag(e) + `<span class="msg">${stamp(e.country)}<span class="net">${esc(e.ip)}</span> ` +
    `<button type="button" class="apl" data-id="${esc(e.id)}" aria-expanded="${open}" title="Show the raw line">${text}</button>` +
    ` <span class="muted">${esc(e.source)}</span>${raws}</span>`;
}
$("#feed").addEventListener("click", (ev) => {
  const b = ev.target.closest("button.apl");
  if (!b) return;
  const id = Number(b.dataset.id);
  if (state.act.open.has(id)) state.act.open.delete(id); else state.act.open.add(id);
  renderActivity();
});
function setActView(plain) {
  state.act.plain = plain;
  $("#actPlain").setAttribute("aria-pressed", plain);
}
$("#actPlain").addEventListener("click", () => {
  setActView(!state.act.plain);
  renderActivity();
  savePref("activityView", state.act.plain ? "plain" : "raw");
});
$("#aKind").addEventListener("change", () => { loadActivity(); savePref("activityKind", $("#aKind").value); });

// ---- allowlist
// a host name's line under it: what it resolved to, or why the lookup fails
function allowAddrs(x) {
  if (x.error) return `<div class="small bad">lookup failing: ${esc(x.error)}${x.addrs?.length ? `; still allowed: ${esc(x.addrs.join(", "))}` : ""}</div>`;
  if (x.addrs?.length) return `<div class="small muted">→ ${esc(x.addrs.join(", "))}, checked ${esc(ago(x.checked))}</div>`;
  if (x.network.includes("/") || /^[\d.:]+$/.test(x.network)) return "";
  return '<div class="small muted">not looked up yet</div>';
}
async function loadAllow() {
  try {
    const a = await api("GET", "/api/v1/allow");
    $("#allowTable tbody").innerHTML = a.list.map((x) =>
      `<tr><td class="net">${esc(fmtNet(x.network))}${allowAddrs(x)}</td><td>${esc(x.note)}</td><td class="actions"><button class="small danger" data-net="${esc(x.network)}">Remove</button></td></tr>`).join("") ||
      '<tr><td colspan="3" class="muted">The allowlist is empty.</td></tr>';
    $("#protList tbody").innerHTML = a.protected.map((x) => `<tr><td class="net">${esc(fmtNet(x.network))}</td><td>${esc(x.why)}</td></tr>`).join("");
  } catch (e) { toast(e.message, true); }
}
$("#addAllow").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    const r = await api("POST", "/api/v1/allow", { network: f.network.value.trim(), note: f.note.value.trim() });
    toast(`Added ${fmtNet(r.network)} to the allowlist.` + (r.unbanned?.length ? ` Unbanned ${r.unbanned.map(fmtNet).join(", ")}.` : ""));
    f.reset(); loadAllow(); loadSummary();
  } catch (e) { toast(e.message, true); }
});
$("#allowTable").addEventListener("click", async (ev) => {
  const net = ev.target.closest("button")?.dataset.net;
  if (!net || !confirm(`Remove ${fmtNet(net)} from the allowlist? It can be banned again after that.`)) return;
  try { await api("DELETE", "/api/v1/allow?network=" + encodeURIComponent(net)); toast(`Removed ${fmtNet(net)} from the allowlist.`); loadAllow(); }
  catch (e) { toast(e.message, true); }
});

// ---- settings
const THRESHOLDS = ["scanPorts", "scanEvents", "ssh", "probe", "web", "login", "trap", "sshUser", "exploit", "agent", "nohost", "nohostOwn", "multi", "trapName"];
const NUMBERS = ["rangeIPs", "rangeDays", "firstDays", "secondDays", "homeFirstDays", "homeSecondDays", "scanRate", "scanBurst"];
// textareas, one entry per line; exploit strings keep their spaces (";cat ")
const LISTS = ["probePaths", "webIgnore", "trapPorts", "sshUsers", "agents", "catchAll", "ownDomains", "protect", "exploits", "trapNames"];
// ---- newer defaults, offered while the saved settings hold the old values.
// Each item has an id; "Keep mine" dismisses the ids shown, so a later
// version's changes are still offered.
const OLD_DEFAULTS = [ // 0.5 (dismissed all at once before 0.8.3: "bouncer.keepDefaults")
  { id: "login10", old: (s) => s.login.count === 5 && s.login.minutes === 15, set: () => ({ login: { count: 10, minutes: 15 } }),
    text: () => "Failed logins: 5 → 10 within 15 minutes" },
  { id: "no401", old: (s) => (s.webCodes || []).join() === "400,401,403,404", set: () => ({ webCodes: [400, 403, 404] }),
    text: () => "Web errors: 401 no longer counts (apps with an expired login retry it)" },
  { id: "range5", old: (s) => s.rangeIPs === 3, set: () => ({ rangeIPs: 5 }), text: () => "Bad range: 3 → 5 banned addresses in one /24" },
  { id: "first30", old: (s) => s.firstDays === 90, set: () => ({ firstDays: 30 }), text: () => "First ban: 90 → 30 days, then a year, then for good. Bans in their first step now are shortened too: those older than 30 days end." },
];
// list entries a newer version added that the saved list lacks; they are
// added to the owner's own entries, never in place of them
const LIST_DEFAULTS = [
  ["probePaths", "Probe patterns"], ["webIgnore", "Never web errors (also never probes)"],
  ["exploits", "Exploit strings"], ["agents", "Scanner tools"],
];
function missingFrom(s, d, k) {
  const have = new Set((s[k] || []).map((x) => x.toLowerCase()));
  return (d[k] || []).filter((x) => !have.has(x.toLowerCase()));
}
function dueDefaults(s, d) {
  const items = localStorage.getItem("bouncer.keepDefaults") ? [] : OLD_DEFAULTS.filter((x) => x.old(s));
  if (d) {
    if (d.probe && s.probe.count > d.probe.count) {
      items.push({ id: "probe" + d.probe.count, set: () => ({ probe: { count: d.probe.count, minutes: s.probe.minutes } }),
        text: () => `Probes: ${s.probe.count} → ${d.probe.count} within ${s.probe.minutes} minutes. Nobody asks for these paths by accident.` });
    }
    for (const [k, name] of LIST_DEFAULTS) {
      const miss = missingFrom(s, d, k);
      if (!miss.length) continue;
      const some = miss.slice(0, 4).join(", ") + (miss.length > 4 ? ", …" : "");
      items.push({ id: k + ":" + miss.join("\n"), set: () => ({ [k]: (s[k] || []).concat(miss) }),
        text: () => `${name}: add ${fmtN(miss.length)} new ${miss.length === 1 ? "entry" : "entries"} (${some}). Yours stay.` });
    }
  }
  const dismissed = new Set(JSON.parse(localStorage.getItem("bouncer.dismissedDefaults") || "[]"));
  return items.filter((x) => !dismissed.has(x.id));
}
function offerDefaults(s, d) {
  const due = dueDefaults(s, d);
  $("#newDefaults").hidden = !due.length;
  $("#newDefaultsList").innerHTML = due.map((x) => `<li>${esc(x.text())}</li>`).join("");
  $('.tabs button[data-tab="settings"]').classList.toggle("due", due.length > 0);
  $('.tabs button[data-tab="settings"]').title = due.length ? "Newer defaults to look at" : "";
  state.dueDefaults = due;
}
// on page load too, so the Settings tab shows it has something to offer
async function checkDefaults() {
  try {
    const [s, d] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/settings/defaults").catch(() => null)]);
    offerDefaults(s, d);
    loadSuggestions();
  } catch { /* the Settings tab shows errors */ }
}
$("#useDefaults").addEventListener("click", async () => {
  try {
    await api("PUT", "/api/v1/settings", Object.assign({}, ...state.dueDefaults.map((x) => x.set())));
    toast("Saved the new values.");
    loadSettings();
  } catch (e) { toast(e.message, true); }
});
$("#keepDefaults").addEventListener("click", () => {
  const dismissed = JSON.parse(localStorage.getItem("bouncer.dismissedDefaults") || "[]");
  localStorage.setItem("bouncer.dismissedDefaults", JSON.stringify([...new Set([...dismissed, ...state.dueDefaults.map((x) => x.id)])]));
  $("#newDefaults").hidden = true;
  $('.tabs button[data-tab="settings"]').classList.remove("due");
});

// each rule's sentence starts with a switch; a rule switched off keeps its
// numbers, greyed out, for when it is switched on again
for (const p of $$("#settings p[data-rule]")) {
  const cb = document.createElement("input");
  cb.type = "checkbox";
  cb.className = "rule-on";
  cb.dataset.rule = p.dataset.rule;
  cb.checked = true;
  cb.title = "Use this rule";
  cb.setAttribute("aria-label", "Use this rule: " + p.textContent.trim().replace(/\s+/g, " ").slice(0, 60));
  cb.addEventListener("change", () => ruleState(p, cb.checked));
  p.prepend(cb, " ");
}
function ruleState(p, on) {
  p.classList.toggle("off", !on);
  for (const i of $$("input:not(.rule-on)", p)) i.disabled = !on;
}

// suggested probe patterns, learned from banned scanners
async function loadSuggestions() {
  try {
    const g = await api("GET", "/api/v1/suggestions");
    $("#learnBox").hidden = !g.suggestions.length;
    $("#learnList").innerHTML = g.suggestions.map((s) => {
      const ex = s.examples.length > 1 || s.examples[0] !== s.pattern ? ` <span class="muted">(${esc(s.examples.join(", "))}${s.examples.length < 3 ? "" : ", …"})</span>` : "";
      return `<li><code>${esc(s.pattern)}</code>${ex} <span class="muted">asked by ${fmtN(s.addresses)} banned scanners from ${fmtN(s.networks)} networks, last ${esc(fmtTime(s.last))}</span>
        <button class="small" type="button" data-learn="add" data-pattern="${esc(s.pattern)}">Add</button><button class="small" type="button" data-learn="never" data-pattern="${esc(s.pattern)}">Never suggest</button></li>`;
    }).join("");
    const recent = g.learned.slice(-5).reverse();
    $("#learnedLine").hidden = !recent.length;
    $("#learnedLine").textContent = recent.length ? "Added by themselves lately: " + recent.map((x) => `${x.pattern} (${fmtTime(x.time)})`).join(", ") : "";
  } catch (e) { toast(e.message, true); }
}
$("#learnList").addEventListener("click", async (ev) => {
  const b = ev.target.closest("button[data-learn]");
  if (!b) return;
  try {
    await api("POST", "/api/v1/suggestions", { pattern: b.dataset.pattern, action: b.dataset.learn });
    if (b.dataset.learn === "add") {
      // keep the form in step, so saving it doesn't drop the new pattern
      const t = $("#settings").probePaths;
      t.value = (t.value.trimEnd() ? t.value.trimEnd() + "\n" : "") + b.dataset.pattern;
      toast(`${b.dataset.pattern} is on the probe list.`);
    } else toast(`${b.dataset.pattern} won't be suggested again.`);
    b.closest("li").remove();
    $("#learnBox").hidden = !$("#learnList li");
  } catch (e) { toast(e.message, true); }
});

async function loadSettings() {
  try {
    const [s, d] = await Promise.all([api("GET", "/api/v1/settings"), api("GET", "/api/v1/settings/defaults").catch(() => null)]);
    offerDefaults(s, d);
    loadSuggestions();
    const f = $("#settings");
    for (const k of THRESHOLDS) { f[k + ".count"].value = s[k].count; f[k + ".minutes"].value = s[k].minutes; }
    for (const k of NUMBERS) f[k].value = s[k];
    f["burst.count"].value = s.burst.count; f["burst.seconds"].value = s.burst.seconds;
    for (const k of LISTS) f[k].value = (s[k] || []).join("\n");
    f.webCodes.value = (s.webCodes || []).join(", ");
    f.dryRun.checked = s.dryRun;
    f.escalate.checked = s.escalate;
    for (const r of f.querySelectorAll('input[name="triage"]')) r.checked = r.value === (s.triage || "trial");
    f.updateCheck.checked = !s.noUpdateCheck;
    f.learnAuto.checked = !!s.learnAuto;
    const off = new Set(s.rulesOff || []);
    for (const cb of $$("#settings .rule-on")) {
      cb.checked = !off.has(cb.dataset.rule);
      ruleState(cb.closest("p"), cb.checked);
    }
  } catch (e) { toast(e.message, true); }
}
$("#settings").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const body = { dryRun: f.dryRun.checked, escalate: f.escalate.checked, learnAuto: f.learnAuto.checked, noUpdateCheck: !f.updateCheck.checked, triage: f.querySelector('input[name="triage"]:checked')?.value || "trial",
    webCodes: f.webCodes.value.split(",").map((x) => x.trim()).filter(Boolean).map(Number) };
  for (const k of LISTS) body[k] = f[k].value.split("\n").filter((x) => x.trim());
  for (const k of THRESHOLDS) body[k] = { count: Number(f[k + ".count"].value), minutes: Number(f[k + ".minutes"].value) };
  for (const k of NUMBERS) body[k] = Number(f[k].value);
  body.burst = { count: Number(f["burst.count"].value), seconds: Number(f["burst.seconds"].value) };
  body.rulesOff = $$("#settings .rule-on").filter((cb) => !cb.checked).map((cb) => cb.dataset.rule);
  if (state.summary?.dryRun && !body.dryRun && !confirm("Turn off dry run? The rules will start blocking addresses right away.")) return;
  try {
    const r = await api("PUT", "/api/v1/settings", body);
    toast(r.banned ? `Saved settings. The rules added ${fmtN(r.banned)} ${r.banned === 1 ? "ban" : "bans"}.` : "Saved settings.");
    loadSettings(); loadSummary();
  }
  catch (e) { toast(e.message, true); }
});

// ---- services
const FOUND = { forward: "found in the firewall", listening: "listening", manual: "added by you" };
const MAIL_PORTS = "25/tcp, 110/tcp, 143/tcp, 465/tcp, 587/tcp, 993/tcp, 995/tcp, 4190/tcp";
state.services = [];
async function loadServices() {
  try {
    const r = await api("GET", "/api/v1/services");
    state.services = r.services;
    const rd = r.read || {};
    $("#svcRead").textContent = rd.listed
      ? `Read ${rd.natRules} NAT rules: ${rd.forwarded} forwarded ports. Listening on this server: ${rd.listening} ports.` +
        (rd.forwarded ? "" : " No forwarded port was found: if this server forwards ports, add them below.")
      : "The NAT rules couldn't be read yet. Listening ports are still found.";
    $("#svcError").hidden = !r.error;
    $("#svcError").textContent = r.error ? `Finding services failed: ${r.error}. The last ports found stay open.` : "";
    $("#svcTable tbody").innerHTML = r.services.map((s) => {
      const manual = s.source === "manual";
      const ports = manual
        ? `<input data-act="ports" value="${esc((s.ports || []).join(", "))}" aria-label="Ports of ${esc(s.name)}">`
        : esc((s.ports || []).join(", "));
      const gone = s.gone?.length ? `<div class="muted small">not found now, kept open for a day: ${esc(s.gone.join(", "))}</div>` : "";
      const over = (s.overridden || []).map((o) => `<div class="muted small">${esc(o.port)}: the switches of ${esc(o.by)} apply</div>`).join("");
      return `<tr data-id="${esc(s.id)}">
        <td><input data-act="name" value="${esc(s.name)}" aria-label="Name of ${esc(s.name)}"></td>
        <td>${ports}${gone}${over}</td>
        <td class="muted">${esc(FOUND[s.source] || s.source)}</td>
        <td><input type="checkbox" data-act="bouncer" ${s.bouncer ? "checked" : ""} aria-label="bouncer for ${esc(s.name)}">${s.bouncer ? "" : `<div class="bad small">off since ${esc(fmtTime(s.offSince))}</div>`}</td>
        <td><input type="checkbox" data-act="country" ${s.country ? "checked" : ""} aria-label="Country blocking for ${esc(s.name)}"></td>
        <td><input type="checkbox" data-act="lists" ${s.lists ? "checked" : ""} aria-label="Blocklists for ${esc(s.name)}"></td>
        <td class="actions">${manual ? '<button class="small danger" data-act="del">Remove</button>' : ""}</td></tr>`;
    }).join("") || '<tr><td colspan="7" class="muted">No services found yet. Add one below.</td></tr>';
  } catch (e) { toast(e.message, true); }
}
async function saveService(tr) {
  const s = state.services.find((x) => x.id === tr.dataset.id);
  if (!s) return;
  const body = { id: s.id, name: $("[data-act=name]", tr).value.trim(), country: $("[data-act=country]", tr).checked, lists: $("[data-act=lists]", tr).checked,
    bouncer: $("[data-act=bouncer]", tr).checked };
  const p = $("[data-act=ports]", tr);
  if (p) body.ports = p.value;
  try { await api("PUT", "/api/v1/services", body); toast(`Saved ${body.name || "the service"}.`); }
  catch (e) { toast(e.message, true); }
  loadServices(); loadNewPorts();
}
$("#svcTable tbody").addEventListener("change", (ev) => {
  const tr = ev.target.closest("tr[data-id]");
  if (!tr || !ev.target.dataset.act) return;
  if (ev.target.dataset.act === "bouncer") {
    const s = state.services.find((x) => x.id === tr.dataset.id);
    const name = s ? s.name : "this service";
    const ok = ev.target.checked
      ? confirm(`Turn bouncer on for ${name}? Bans, blocklists and country blocking apply to it again. Its traffic from while it was off never leads to a ban.`)
      : confirm(`Turn bouncer off for ${name}? Banned and blocked addresses can then reach it, and its traffic only shows what it would ban, until you turn bouncer on again.`);
    if (!ok) { ev.target.checked = !ev.target.checked; return; }
  }
  saveService(tr).then(loadOff);
});
$("#svcTable tbody").addEventListener("click", async (ev) => {
  const tr = ev.target.closest("tr[data-id]");
  if (!tr || ev.target.dataset.act !== "del") return;
  const s = state.services.find((x) => x.id === tr.dataset.id);
  if (!confirm(`Remove the service ${s ? s.name : ""}? Its ports count as closed again, unless they are found.`)) return;
  try { await api("DELETE", "/api/v1/services?id=" + encodeURIComponent(tr.dataset.id)); toast("Service removed."); }
  catch (e) { toast(e.message, true); }
  loadServices();
});
$("#addSvc").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    await api("POST", "/api/v1/services", { name: f.name.value.trim(), ports: f.ports.value, country: f.country.checked, lists: f.lists.checked, bouncer: f.bouncer.checked });
    toast(`Added ${f.name.value.trim()}.`);
    f.reset();
    loadServices(); loadNewPorts();
  } catch (e) { toast(e.message, true); }
});
$("#mailPreset").addEventListener("click", () => {
  const f = $("#addSvc");
  f.name.value = f.name.value || "Mail";
  f.ports.value = MAIL_PORTS;
  f.country.checked = false;
  f.lists.checked = true;
});
$("#suggest").addEventListener("click", (ev) => {
  const port = ev.target.dataset.port;
  if (!port) return;
  showTab("services", true);
  const f = $("#addSvc");
  f.ports.value = port;
  f.name.focus();
  f.scrollIntoView({ behavior: "smooth" });
});

// new found ports: ask once whether country blocking applies
async function loadNewPorts() {
  try {
    const r = await api("GET", "/api/v1/services");
    state.newPorts = r.new || [];
    $("#newPorts").hidden = !state.newPorts.length;
    $("#newPortsText").textContent = state.newPorts.length
      ? `${state.newPorts.join(", ")}. Country blocking applies to them now. Exempt them, so people in blocked countries can still reach them?`
      : "";
  } catch { /* the summary line shows when bouncer doesn't answer */ }
}
async function answerPorts(exempt) {
  try {
    await api("POST", "/api/v1/services/answer", { ports: state.newPorts, exempt });
    toast(exempt ? "Exempted from country blocking." : "Country blocking stays on for them.");
  } catch (e) { toast(e.message, true); }
  loadNewPorts();
  if (state.tab === "services") loadServices();
}
$("#exemptPorts").addEventListener("click", () => answerPorts(true));
$("#keepPorts").addEventListener("click", () => answerPorts(false));

// what the container's PROTECT setting protects (read only here)
async function loadEnvProtect() {
  try {
    const a = await api("GET", "/api/v1/allow");
    const env = a.protected.filter((x) => x.why === "the PROTECT setting").map((x) => fmtNet(x.network));
    $("#envProtect").textContent = env.length ? `From the container's PROTECT setting: ${env.join(", ")}.` : "";
  } catch (e) { toast(e.message, true); }
}

// ---- countries
state.countries = [];
state.chosen = [];
async function loadCountries() {
  try {
    const [list, s, sv] = await Promise.all([api("GET", "/api/v1/countries"), api("GET", "/api/v1/settings"), api("GET", "/api/v1/services").catch(() => null)]);
    state.countries = list;
    state.countryOff = sv ? countryOff(sv.services) : [];
    state.chosen = s.countries || [];
    $("#countries").countryMode.value = s.countryMode || "block";
    $("#cState").textContent = list.length ? "" : "The country list appears once the country database is downloaded.";
    renderCountries();
  } catch (e) { toast(e.message, true); }
}
// services country blocking does not apply to, with their ports (a found port a
// manual service overrides goes by that service)
function countryOff(services) {
  return services.filter((s) => !s.country).map((s) => {
    const over = new Set((s.overridden || []).map((o) => o.port));
    return { name: s.name, ports: [...(s.ports || []), ...(s.gone || [])].filter((p) => !over.has(p)) };
  }).filter((s) => s.ports.length);
}
const countryName = (c) => state.countries.find((x) => x.code === c)?.name || c;
function renderCountries() {
  const allow = $("#countries").countryMode.value === "allow";
  $("#cHelp").textContent = allow
    ? "Allow new connections only from these countries; block the rest, except to services where country blocking is off (Services tab). Your home connection, the allowlist and protected networks are never blocked. With no country chosen, nothing is blocked."
    : "Block new connections from these countries, except to services where country blocking is off (Services tab). Your home connection, the allowlist and protected networks are never blocked.";
  const off = state.countryOff || [];
  $("#cExempt").hidden = !off.length || !state.chosen.length;
  $("#cExempt").textContent = off.length
    ? `Country blocking is off for these services, so they stay open to every country: ${off.map((s) => `${s.name} (${s.ports.join(", ")})`).join("; ")}. Change this on the Services tab.`
    : "";
  $("#chosen").innerHTML = state.chosen.length
    ? state.chosen.map((c) => `<span class="tag">${esc(countryName(c))} <button type="button" class="link" data-rm="${esc(c)}" aria-label="Remove ${esc(countryName(c))}">remove</button></span>`).join("")
    : '<span class="muted">No country chosen. Nothing is blocked.</span>';
  const q = $("#cFind").value.trim().toLowerCase();
  const shown = state.countries.filter((c) => !q || c.name.toLowerCase().includes(q) || c.code.toLowerCase() === q);
  $("#cList").innerHTML = shown.map((c) =>
    `<label class="check"><input type="checkbox" value="${esc(c.code)}" ${state.chosen.includes(c.code) ? "checked" : ""}> ${esc(c.name)} <span class="muted small">${esc(c.code)}</span></label>`).join("");
}
$("#cFind").addEventListener("input", renderCountries);
$("#countries").addEventListener("change", (ev) => { if (ev.target.name === "countryMode") renderCountries(); });
// select all: every country the search shows (all of them when it is empty)
$("#cAll").addEventListener("click", () => {
  for (const x of $$("#cList input")) if (!state.chosen.includes(x.value)) state.chosen.push(x.value);
  renderCountries();
});
$("#cNone").addEventListener("click", () => { state.chosen = []; renderCountries(); });
$("#cList").addEventListener("change", (ev) => {
  const c = ev.target.value;
  state.chosen = ev.target.checked ? [...state.chosen, c] : state.chosen.filter((x) => x !== c);
  renderCountries();
});
$("#chosen").addEventListener("click", (ev) => {
  const c = ev.target.dataset.rm;
  if (!c) return;
  state.chosen = state.chosen.filter((x) => x !== c);
  renderCountries();
});
$("#countries").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const mode = $("#countries").countryMode.value;
  const names = state.chosen.length > 8 ? `${state.chosen.length} countries` : state.chosen.map(countryName).join(", ");
  const ask = mode === "allow"
    ? `Allow new connections only from ${names}, and block every other country? Services with country blocking off stay reachable.`
    : `Block new connections from ${names}? Services with country blocking off stay reachable.`;
  if (state.chosen.length && !confirm(ask)) return;
  try {
    const r = await api("PUT", "/api/v1/settings", { countries: state.chosen, countryMode: mode });
    toast(r.warning || (state.chosen.length ? "Saved countries." : "No country is chosen now. Nothing is blocked."));
    loadCountries();
  } catch (e) { toast(e.message, true); }
});

// ---- turn off / on
function renderPower() {
  $("#powerState").textContent = state.off
    ? "bouncer is turned off: its firewall table is removed and stays removed, also after a restart."
    : "bouncer is on: its firewall table is in place.";
  for (const b of $$("#remove [data-power]")) b.hidden = (b.dataset.power === "off") === !!state.off;
}
document.addEventListener("click", async (ev) => {
  const p = ev.target.closest("[data-power]")?.dataset.power;
  if (!p) return;
  if (p === "off" && !confirm("Turn bouncer off? Its firewall table is removed: no bans, no blocklists and no country blocking until you turn it on again.")) return;
  try {
    const r = await api("POST", "/api/v1/power", { on: p === "on" });
    state.off = r.off;
    toast(r.off ? "Turned off. The firewall table is removed." : "Turned on. The firewall table is written again.");
    loadSummary();
  } catch (e) { toast(e.message, true); }
});

// ---- mail providers (allowed only while this server receives mail)
async function loadMail() {
  try {
    const m = await api("GET", "/api/v1/mailproviders");
    $("#mailState").textContent = m.active
      ? "This server receives mail (25/tcp is a service). The networks the providers below send mail from, taken from their SPF records and checked daily, are never banned or blocked."
      : "This server receives no mail (25/tcp isn't a service), so mail providers aren't allowed in. The switches take effect once it does.";
    $("#mailTable tbody").innerHTML = m.providers.map((p) => `<tr>
      <td><input type="checkbox" data-mail="${esc(p.id)}" ${p.on ? "checked" : ""} aria-label="Allow ${esc(p.name)}"></td>
      <td>${esc(p.name)}</td>
      <td>${p.on ? fmtN(p.networks) : '<span class="muted">off</span>'}</td>
      <td>${p.error ? `<span class="bad">${esc(p.error)}</span>` : p.updated ? esc(ago(p.updated)) : '<span class="muted">not yet</span>'}</td></tr>`).join("");
  } catch (e) { toast(e.message, true); }
}
$("#mailTable").addEventListener("change", async (ev) => {
  const id = ev.target.dataset.mail;
  if (!id) return;
  try {
    await api("PUT", "/api/v1/mailproviders", { id, on: ev.target.checked });
    toast(ev.target.checked ? "Allowed. Its networks are looked up now." : "No longer allowed.");
    setTimeout(loadMail, 3000);
  } catch (e) { toast(e.message, true); loadMail(); }
});
$("#mailRefresh").addEventListener("click", async () => {
  try { await api("POST", "/api/v1/mailproviders/refresh"); toast("Looking them up."); setTimeout(loadMail, 4000); }
  catch (e) { toast(e.message, true); }
});

// ---- blocklists
async function loadBlocklists() {
  try {
    const r = await api("GET", "/api/v1/blocklists");
    const fw = r.firewall;
    
    $("#fwStatus").innerHTML = fw.error
      ? `<span class="err">${esc(fw.error)}</span>`
      : fw.applied
        ? `The firewall drops new connections from ${fmtN(fw.entries)} networks on the blocklists. Last written ${esc(fmtTime(fw.applied))}.`
        : "The firewall table has not been written yet.";
    $("#blTable tbody").innerHTML = r.lists.map((l) => `<tr data-id="${l.id}">
      <td><input type="checkbox" data-act="on" ${l.on ? "checked" : ""} aria-label="Use ${esc(l.name)}"></td>
      <td><b>${esc(l.name)}</b>${l.builtin ? ' <span class="tag">default</span>' : ""}<div class="muted">${esc(l.url)}</div>${l.error ? `<div class="err">Last fetch failed: ${esc(l.error)}</div>` : ""}</td>
      <td class="num">${l.updated ? fmtN(l.entries) : "–"}</td>
      <td>${l.updated ? esc(ago(l.updated)) : l.on ? "fetching…" : "–"}</td>
      <td class="num">${fmtN(l.dropped)}</td>
      <td class="actions">${l.builtin ? "" : '<button class="small danger" data-act="del">Remove</button>'}</td></tr>`).join("");
  } catch (e) { $("#fwStatus").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
}
$("#blTable tbody").addEventListener("click", async (ev) => {
  const tr = ev.target.closest("tr[data-id]");
  const act = ev.target.dataset.act;
  if (!tr || !act) return;
  const id = Number(tr.dataset.id);
  try {
    if (act === "on") {
      await api("PUT", "/api/v1/blocklists", { id, on: ev.target.checked });
      toast(ev.target.checked ? "List switched on. It is fetched and applied in the background." : "List switched off.");
    } else if (act === "del") {
      if (!confirm("Remove this list?")) return;
      await api("DELETE", "/api/v1/blocklists?id=" + id);
      toast("List removed.");
    }
  } catch (e) { toast(e.message, true); }
  setTimeout(loadBlocklists, 1500);
});
$("#addList").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  try {
    await api("POST", "/api/v1/blocklists", { name: f.name.value.trim(), url: f.url.value.trim() });
    toast("List added. It is fetched and applied in the background.");
    f.reset();
  } catch (e) { toast(e.message, true); }
  setTimeout(loadBlocklists, 2500);
});
$("#blRefresh").addEventListener("click", async () => {
  try { await api("POST", "/api/v1/blocklists/refresh"); toast("Fetching all lists. This can take a minute."); }
  catch (e) { toast(e.message, true); }
  setTimeout(loadBlocklists, 5000);
});

// ---- alerts
async function loadNotify() {
  try {
    const n = await api("GET", "/api/v1/notify");
    $("#ntfyState").textContent = n.ntfy ? `ntfy is set up (${n.ntfyHost}${n.ntfyToken ? ", with a token" : ""}).` : "ntfy is not set up.";
    $("#discordState").textContent = n.discord ? "The Discord webhook is set up." : "Discord is not set up.";
  } catch (e) { toast(e.message, true); }
}
$("#notify").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const f = ev.target, body = {};
  for (const k of ["ntfyURL", "ntfyToken", "discordURL"]) if (f[k].value.trim()) body[k] = f[k].value.trim();
  if (!Object.keys(body).length) { toast("Nothing to save: fill in an address first.", true); return; }
  try { await api("PUT", "/api/v1/notify", body); f.reset(); toast("Saved alerts."); loadNotify(); }
  catch (e) { toast(e.message, true); }
});
$("#notify").addEventListener("click", async (ev) => {
  const t = ev.target.dataset.test, c = ev.target.dataset.clear, sm = ev.target.dataset.summary;
  try {
    if (t) { await api("POST", "/api/v1/notify/test", { channel: t }); toast(`Sent a test alert to ${t === "ntfy" ? "ntfy" : "Discord"}.`); }
    if (sm) { await api("POST", "/api/v1/notify/summary", { channel: sm }); toast(`Sent the summary of the last 24 hours to ${sm === "ntfy" ? "ntfy" : "Discord"}.`); }
    if (c) {
      if (!confirm(`Remove the ${c === "ntfy" ? "ntfy" : "Discord"} alert address?`)) return;
      await api("PUT", "/api/v1/notify", c === "ntfy" ? { ntfyURL: "", ntfyToken: "" } : { discordURL: "" });
      toast("Removed."); loadNotify();
    }
  } catch (e) { toast(e.message, true); }
});

// ---- logs: each log's raw lines, live, and its size on disk
const LOG_KEEP = 2000; // lines kept in the view
const BIG = 1 << 30; // a log with its copies above this gets a warning
state.log = { name: "", cursor: "", lines: [], paused: false, files: [], gen: 0, opening: false, polling: false,
  kinds: [], cc: {}, plain: true, viewSet: false, open: new Set(), cache: new Map() };
function fmtBytes(n) {
  if (n < 1024) return `${n} bytes`;
  const u = ["KB", "MB", "GB", "TB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}
function renderLogPick() {
  const dots = Object.fromEntries((state.summary?.sources || []).map((x) => [x.name, sourceDot(x)[0]]));
  $("#logPick").innerHTML = state.log.files.map((f) =>
    `<button type="button" data-log="${esc(f.name)}" aria-pressed="${f.name === state.log.name}"><i class="dot ${dots[f.name] || "grey"}" aria-hidden="true"></i>${esc(f.name)}</button>`).join("");
}
function renderLogSize() {
  const f = state.log.files.find((x) => x.name === state.log.name);
  if (!f) { $("#logSize").textContent = "bouncer reads no logs."; return; }
  if (f.error) { $("#logSize").innerHTML = `<span class="bad">Can't read ${esc(f.file)}: ${esc(f.error)}</span>`; }
  else {
    const old = f.rotated.length
      ? ` With ${f.rotated.length} older ${f.rotated.length === 1 ? "copy" : "copies"} (${f.rotated.map((r) => esc(r.file)).join(", ")}): ${fmtBytes(f.total)} in all.`
      : " No older copies next to it.";
    $("#logSize").innerHTML = `<code>${esc(f.file)}</code> is ${fmtBytes(f.size)}.${old}`;
  }
  $("#logBig").hidden = f.total < BIG;
  $("#logBigText").textContent = `This log takes ${fmtBytes(f.total)} on disk.` +
    (f.name === "traefik" ? " Set up rotation below to keep it small." : " Check how the server rotates it.");
  if (f.name === "traefik" && f.total >= BIG) $("#rotate").open = true;
}
// markText: s escaped, with what re matches marked (matched on the text
// itself, so a highlight never shifts)
function markText(s, re) {
  if (!re) return esc(s);
  re.lastIndex = 0; // matchAll starts where the last test() stopped
  let out = "", i = 0;
  for (const m of s.matchAll(re)) {
    out += esc(s.slice(i, m.index)) + "<mark>" + esc(m[0]) + "</mark>";
    i = m.index + m[0].length;
  }
  return out + esc(s.slice(i));
}
function renderLogLines() {
  const el = $("#logLines");
  const atEnd = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  const q = $("#logFilter").value.trim();
  const re = q ? new RegExp(q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "giu") : null;
  const hit = (s) => { re.lastIndex = 0; return re.test(s); };
  let html;
  if (state.log.plain) {
    const groups = PlainLog.group(plainItems());
    const shown = re ? groups.filter((g) => hit(plainString(g)) || g.lines.some((i) => hit(state.log.lines[i]))) : groups;
    html = shown.map((g) => plainRow(g, re)).join("");
  } else {
    const shown = re ? state.log.lines.filter(hit) : state.log.lines;
    html = shown.map((l) => markText(l, re)).join("\n");
  }
  el.classList.toggle("plain", state.log.plain);
  el.innerHTML = html || `<span class="muted">${q ? "No line matches." : "No lines yet."}</span>`;
  if (atEnd) el.scrollTop = el.scrollHeight;
}

// ---- the plain view: each line as a short sentence (plainlog.js); a click
// shows the raw lines behind it
const PLAIN_MARK = { bad: "✗", good: "✓", block: "⛔", flag: "⚑", restart: "↻", info: "·", none: " " };
function plainItems() {
  const { name, lines, kinds, cache } = state.log;
  if (cache.size > 3 * LOG_KEEP) cache.clear(); // each line is parsed once, not on every render
  return lines.map((l, i) => {
    const key = name + "\n" + l;
    let it = cache.get(key);
    if (!it) { it = PlainLog.parse(name, l); cache.set(key, it); }
    return kinds[i] ? { ...it, kind: kinds[i] } : it;
  });
}
function plainTime(t) {
  if (t === null || t === undefined) return "";
  const d = new Date(t * 1000);
  const hms = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  return d.toDateString() === new Date().toDateString() ? hms
    : d.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + hms;
}
function plainSpan(s) { return s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.round(s / 3600)} h`; }
function plainMore(g) {
  if (g.n < 2) return "";
  if (g.countable) return `×${g.n}` + (g.last > g.t ? ` in ${plainSpan(g.last - g.t)}` : "");
  return `▸ ${g.n} lines`;
}
function plainWho(g) {
  if (!g.ip) return "";
  const c = state.log.cc[g.ip];
  return g.ip + (c && c !== "??" ? ` (${c})` : "");
}
const plainKind = (g) => (g.kind ? "counts as " + kindName(g.kind) : "");
function plainString(g) { return [g.tag, plainWho(g), g.text, plainMore(g), plainKind(g)].join(" "); }
function plainRow(g, re) {
  const first = state.log.lines[g.lines[0]];
  const open = state.log.open.has(first);
  const cls = ["pl", "m-" + g.mark, g.parsed ? "" : "unknown", g.kind ? "hit" : ""].filter(Boolean).join(" ");
  const part = (c, s) => (s ? `<span class="${c}">${markText(s, re)}</span>` : "");
  const row = `<button type="button" class="${cls}" data-first="${esc(first)}" aria-expanded="${open}" title="Show the raw line">` +
    `<span class="pt">${esc(plainTime(g.t))}</span><span class="pm" aria-hidden="true">${PLAIN_MARK[g.mark] || " "}</span>` +
    part("pg", g.tag) + part("pw", plainWho(g)) + part("px", g.text) + part("pn", plainMore(g)) + part("pk", plainKind(g)) + "</button>";
  return open ? row + `<span class="plraw">${g.lines.map((i) => markText(state.log.lines[i], re)).join("\n")}</span>` : row;
}
$("#logLines").addEventListener("click", (ev) => {
  const b = ev.target.closest("button.pl");
  if (!b) return;
  const k = b.dataset.first;
  if (state.log.open.has(k)) state.log.open.delete(k); else state.log.open.add(k);
  renderLogLines();
});
function setLogView(plain) {
  state.log.plain = plain;
  $("#logPlain").setAttribute("aria-pressed", plain);
}
$("#logPlain").addEventListener("click", () => {
  setLogView(!state.log.plain);
  renderLogLines();
  savePref("logView", state.log.plain ? "plain" : "raw");
});

async function loadLogs() {
  try {
    const [files, p] = await Promise.all([api("GET", "/api/v1/logs"), getPrefs()]);
    state.log.files = files;
    // the view picked last time, once (not when the saved choices didn't come)
    if (!state.log.viewSet && !touched.has("logView") && p.logView !== undefined) {
      state.log.viewSet = true;
      setLogView(p.logView !== "raw");
    }
    if (!files.some((f) => f.name === state.log.name)) {
      const saved = files.find((f) => f.name === p.logName); // the log opened last time
      await openLog((saved || files[0])?.name || "");
    }
    else if (!state.log.cursor && !state.log.opening) await openLog(state.log.name); // its last open failed: try again
    renderLogPick();
    renderLogSize();
  } catch (e) { toast(e.message, true); }
}
// gen changes with every open: an answer for an earlier open is dropped, even
// for the same log picked again
async function openLog(name) {
  const gen = ++state.log.gen;
  state.log.name = name;
  state.log.lines = [];
  state.log.kinds = [];
  state.log.cc = {};
  state.log.open.clear();
  state.log.cursor = "";
  state.log.opening = true;
  renderLogPick();
  renderLogSize();
  if (!name) { state.log.opening = false; renderLogLines(); return; }
  try {
    const r = await api("GET", "/api/v1/logs/lines?name=" + encodeURIComponent(name));
    if (state.log.gen !== gen) return; // another open came after
    state.log.lines = r.lines;
    state.log.kinds = r.kinds || [];
    state.log.cc = r.countries || {};
    state.log.cursor = r.cursor;
    renderLogLines();
    $("#logLines").scrollTop = $("#logLines").scrollHeight;
  } catch (e) {
    if (state.log.gen === gen) $("#logLines").innerHTML = `<span class="bad">${esc(e.message)}</span>`;
  } finally {
    if (state.log.gen === gen) state.log.opening = false;
  }
}
// one poll at a time: a slow answer never makes the next one read the same lines
async function pollLog() {
  const { name, cursor, gen } = state.log;
  if (!name || !cursor || state.log.polling) return;
  state.log.polling = true;
  try {
    const r = await api("GET", "/api/v1/logs/lines?name=" + encodeURIComponent(name) + "&after=" + encodeURIComponent(cursor));
    if (state.log.gen !== gen || state.log.cursor !== cursor) return;
    state.log.cursor = r.cursor;
    if (r.lines.length) {
      // kinds stay in step with lines: one per line, cut at the same place
      state.log.kinds = state.log.kinds.concat(r.kinds || r.lines.map(() => "")).slice(-LOG_KEEP);
      state.log.lines = state.log.lines.concat(r.lines).slice(-LOG_KEEP);
      Object.assign(state.log.cc, r.countries || {});
      if (!state.log.paused) renderLogLines();
    }
  } catch { /* the dots show when bouncer doesn't answer */ }
  finally { state.log.polling = false; }
}
$("#logPick").addEventListener("click", (ev) => {
  const b = ev.target.closest("button[data-log]");
  // the same log again: open it anew (also after a failed open)
  if (b) { openLog(b.dataset.log); savePref("logName", b.dataset.log); }
});
$("#logFilter").addEventListener("input", renderLogLines);
$("#logPause").addEventListener("click", () => {
  state.log.paused = !state.log.paused;
  $("#logPause").setAttribute("aria-pressed", state.log.paused);
  $("#logPause").textContent = state.log.paused ? "Resume" : "Pause";
  if (!state.log.paused) pollLog();
});
// a dot at the top opens its log
$("#sources").addEventListener("click", (ev) => {
  const s = ev.target.closest(".src[data-log]");
  if (!s) return;
  if (s.dataset.log !== state.log.name) { openLog(s.dataset.log); savePref("logName", s.dataset.log); }
  showTab("logs", true);
});
$("#rotateRule").textContent = `/path/to/pangolin/config/traefik/logs/access.log {
    daily
    maxsize 100M
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}`;

// ---- start
(async () => {
  await loadSummary();
  showTab(location.hash.slice(1));
  checkDefaults();
  loadOff();
  setInterval(() => {
    if (document.hidden) return;
    loadSummary();
    loadOff();
    if (state.tab === "activity") loadActivity();
  }, 10000);
  setInterval(() => { if (!document.hidden) loadHealth(); }, 2000);
  setInterval(() => { if (!document.hidden && state.tab === "logs" && !state.log.paused) pollLog(); }, 2000);
  setInterval(() => { if (!document.hidden && state.tab === "logs") loadLogs(); }, 30000); // sizes
  setInterval(() => { if (!document.hidden && state.tab === "bans" && $("#drawer").hidden) loadBans(); }, 60000);
})();

// 1 → "1st", 2 → "2nd": the step of an escalating rule ban
function nth(n) {
  const s = n % 100 >= 11 && n % 100 <= 13 ? "th" : ({ 1: "st", 2: "nd", 3: "rd" }[n % 10] || "th");
  return n + s;
}


// Trap names: names scanners know from the certificate logs that nobody uses
$("#trapFind").addEventListener("click", async (ev) => {
  const btn = ev.target, ul = $("#trapFound");
  btn.disabled = true;
  btn.textContent = "Searching crt.sh… (can take a minute)";
  try {
    const { names } = await api("POST", "/api/v1/traps/suggest", {});
    const ok = names.filter((n) => n.suggest);
    const why = {};
    names.filter((n) => !n.suggest).forEach((n) => (why[n.why] = (why[n.why] || 0) + 1));
    ul.replaceChildren();
    for (const n of ok) {
      const li = document.createElement("li");
      const add = document.createElement("button");
      add.type = "button";
      add.className = "small";
      add.textContent = "Add";
      add.addEventListener("click", () => {
        const ta = $("#settings").trapNames, list = ta.value.split("\n").map((x) => x.trim()).filter(Boolean);
        if (!list.includes(n.name)) ta.value = [...list, n.name].join("\n");
        add.disabled = true;
        add.textContent = "Added: save to use it";
      });
      li.append(`${n.name} (certificate expired ${fmtTime(n.until)}) `, add);
      ul.append(li);
    }
    const skipped = Object.entries(why).map(([w, c]) => `${c} ${w}`).join(", ");
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = (ok.length ? "" : "No unused names found. ") + (skipped ? `Left out: ${skipped}.` : "");
    if (li.textContent) ul.append(li);
    ul.hidden = false;
  } catch (e) { toast(e.message, true); }
  btn.disabled = false;
  btn.textContent = "Find unused names in the certificate logs";
});

// Review tab: what Triage couldn't tell, and what it did
async function wrongBan(net) {
  if (!confirm(`Unban ${fmtNet(net)} and mark it as a person? Its rule gets a wrong ban on its count.`)) return;
  try {
    await api("POST", "/api/v1/bans/wrong", { network: net });
    toast(`Unbanned ${fmtNet(net)}, marked as a person.`);
    closeDrawer(); loadBans(); loadSummary();
  } catch (e) { toast(e.message, true); }
}
const VERDICTS = { bot: "bot", person: "person", unsure: "to review" };
function signList(list) {
  return list?.length ? "<ul>" + list.map((x) => `<li>${esc(x)}</li>`).join("") + "</ul>" : '<p class="muted">none</p>';
}
async function loadReview() {
  let r;
  try { r = await api("GET", "/api/v1/review"); } catch (e) { $("#reviewCards").innerHTML = `<p class="bad">${esc(e.message)}</p>`; return; }
  const c = r.counts || {};
  const n = (k, one, many) => `${fmtN(c[k] || 0)} ${c[k] === 1 ? one : many}`;
  const sum = `banned ${n("bot", "bot", "bots")}, spared ${n("person", "person", "people")} and sent ${n("unsure", "address", "addresses")} here`;
  $("#triageMode").innerHTML = r.mode === "on" ? `Triage is on. In the last 7 days it ${sum}.`
    : r.mode === "trial" ? `Triage is in trial: it decides nothing, it notes what it would do. In the last 7 days it would have ${sum}. Turn it on in Settings, under Enforcement.`
    : "Triage is off: the rules ban as they always did. Turn it on in Settings, under Enforcement.";
  $("#triageLogTitle").textContent = r.mode === "trial" ? "What Triage would have done, last 7 days" : "What Triage did, last 7 days";
  $("#reviewCards").innerHTML = r.open.length ? r.open.map((x) => {
    const s = x.signs || {};
    const where = [x.country, x.owner ? `${x.owner} (${x.hosting ? "hosting network" : "home or mobile network"})` : ""].filter(Boolean).join(" · ");
    const reqs = x.requests.map((q) => q.detail ? `<tr><td>${esc(fmtTime(q.time))}</td><td colspan="5">${esc(q.detail)}</td></tr>`
      : `<tr><td>${esc(fmtTime(q.time))}</td><td>${esc(q.host)}</td><td>${esc((q.method ? q.method + " " : "") + q.path)}</td><td>${q.status || ""}</td><td>${esc(q.proto || "")}</td><td>${esc(q.ua || "none")}</td></tr>`).join("");
    return `<article class="review-card" data-net="${esc(x.network)}">
      <h3>${esc(fmtNet(x.network))}</h3>
      <p class="muted">${esc(where)}${where ? " · " : ""}since ${esc(fmtTime(x.created, true))}</p>
      <p>Tripped: ${esc(ruleName(x.rule))}: ${esc(x.reason)}<br>Why unsure: ${esc(x.why)}</p>
      <div class="signs"><div><h4>Person signs</h4>${signList(s.personSigns)}</div><div><h4>Bot signs</h4>${signList(s.botSigns)}</div></div>
      ${reqs ? `<div class="scroll"><table><thead><tr><th>Time</th><th>Site</th><th>Request</th><th>Answer</th><th>Protocol</th><th>User-Agent</th></tr></thead><tbody>${reqs}</tbody></table></div>` : ""}
      <div class="acts"><button class="danger" data-act="ban">Ban</button><button data-act="person">It's a person</button><button class="link" data-act="detail">All its events</button></div>
    </article>`;
  }).join("") : '<p class="muted">Nothing waiting.</p>';
  $("#triageLog tbody").innerHTML = r.log.map((e) => `<tr><td>${esc(fmtTime(e.time))}</td><td>${esc(fmtNet(e.network))}</td><td>${esc(ruleName(e.rule))}</td><td>${esc(VERDICTS[e.verdict] || e.verdict)}</td><td>${esc(e.why)}</td></tr>`).join("")
    || '<tr><td colspan="5" class="muted">Nothing yet.</td></tr>';
  $("#peopleList").innerHTML = r.people.map((p) => `<li data-net="${esc(p.network)}">${esc(fmtNet(p.network))} <span class="muted">${esc(p.why)}, until ${esc(fmtTime(p.until, true))}</span> <button class="small" data-act="unmark">Remove</button></li>`).join("")
    || '<li class="muted">None.</li>';
  const w = Object.entries(r.wrongBans || {}).sort((a, b) => b[1] - a[1]);
  $("#wrongList").innerHTML = w.map(([rule, n]) => `<li>${esc(ruleName(rule))}: ${fmtN(n)}</li>`).join("") || '<li class="muted">None.</li>';
}
$("#reviewCards").addEventListener("click", async (ev) => {
  const act = ev.target.closest("button")?.dataset.act;
  const net = ev.target.closest("[data-net]")?.dataset.net;
  if (!act || !net) return;
  if (act === "detail") { openDetail(net); return; }
  if (act === "ban" && !confirm(`Ban ${fmtNet(net)}?`)) return;
  try {
    await api("POST", "/api/v1/review", { network: net, decision: act });
    toast(act === "ban" ? `Banned ${fmtNet(net)}.` : `${fmtNet(net)} is marked as a person for 90 days.`);
    loadReview(); loadSummary();
  } catch (e) { toast(e.message, true); }
});
$("#peopleList").addEventListener("click", async (ev) => {
  const net = ev.target.closest("[data-net]")?.dataset.net;
  if (ev.target.dataset.act !== "unmark" || !net) return;
  try { await api("DELETE", "/api/v1/people?network=" + encodeURIComponent(net)); loadReview(); } catch (e) { toast(e.message, true); }
});

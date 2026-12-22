import { el, api, num, when, ago, addr, addrHref, place, chip, card, pager, phone, confirmDo, loading, failed, toast, asTyped } from "./lib.js";
import { fill } from "./move.js";

const MODES = [["off", "Off"], ["watch", "Watch"], ["enforce", "Enforce"]];
const FOUND = { forward: "found in the firewall", listening: "listening", manual: "added by you" };
const MAIL_PORTS = "25/tcp, 110/tcp, 143/tcp, 465/tcp, 587/tcp, 993/tcp, 995/tcp, 4190/tcp";
const STRICT = { off: 0, watch: 1, enforce: 2 };
const box18 = "width: 18px; height: 18px; accent-color: var(--ac)";

// "80/tcp", "443/tcp", "51820/udp" as people read them: "tcp 80, 443 · udp 51820"
export function portsText(ports) {
  const by = new Map();
  for (const p of ports || []) {
    const [n, proto] = String(p).split("/");
    if (!by.has(proto)) by.set(proto, []);
    by.get(proto).push(n);
  }
  return [...by].map(([proto, ns]) => `${proto} ${ns.join(", ")}`).join(" · ");
}

// every port a service's switch covers: the ones found now and the ones kept for a day
const allPorts = (s) => [...(s.ports || []), ...(s.gone || [])];

// a service's mode: the strictest of its ports (one port Off makes it Off)
function modeOfService(s, ports) {
  let m = "enforce";
  for (const p of allPorts(s)) {
    const pm = (ports[p] && ports[p].mode) || "enforce";
    if (STRICT[pm] < STRICT[m]) m = pm;
  }
  return m;
}

// the port settings closed ports are judged by
function trapGroups(st) {
  return portsText(st.trapPorts || []);
}

function serviceDialog(s, done) {
  const add = !s;
  const manual = add || s.source === "manual";
  const name = el("input", { class: "in", required: true, maxlength: 100, autocomplete: "off", value: s ? s.name : "", placeholder: "Mail" });
  const ports = manual ? el("input", { class: "in mono", required: true, autocomplete: "off", ...asTyped, value: s ? (s.ports || []).join(", ") : "", placeholder: "25/tcp, 465/tcp, 8000-8010/tcp" }) : null;
  const country = el("input", { type: "checkbox", checked: s ? s.country : true, style: box18 });
  const lists = el("input", { type: "checkbox", checked: s ? s.lists : true, style: box18 });
  let mode = "enforce";
  const modeSeg = add ? el("div", { class: "seg", role: "radiogroup", "aria-labelledby": "sdm", style: "align-self: flex-start" }) : null;
  const drawSeg = () => modeSeg.replaceChildren(...MODES.map(([v, l]) => el("button", { type: "button", role: "radio", "aria-checked": v === mode, class: v === mode ? "on" : null, onclick: () => { mode = v; drawSeg(); } }, l)));
  if (add) drawSeg();
  const hid = "sdh" + Math.random().toString(36).slice(2, 6);
  const d = el("dialog", { "aria-labelledby": hid }, el("form", { class: "pad col", method: "dialog", onsubmit: async (e) => {
    e.preventDefault();
    const body = { name: name.value.trim(), country: country.checked, lists: lists.checked };
    if (ports) body.ports = ports.value;
    try {
      if (add) {
        body.bouncer = mode === "enforce";
        const r = await api("POST", "/api/v1/services", body);
        if (mode === "off") for (const p of r.service.ports || []) await api("PUT", "/api/v1/modes", { scope: "port:" + p, mode: "off" });
        toast("Added " + body.name);
      } else {
        body.id = s.id;
        await api("PUT", "/api/v1/services", body);
        toast("Saved " + (body.name || "the service"));
      }
      d.close(); done();
    } catch (err) { toast(err.message, true); }
  } },
  el("h2", { id: hid }, add ? "Add a service" : "Edit " + s.name),
  el("label", { class: "f" }, "Name", name),
  ports ? el("label", { class: "f" }, "Ports", ports, el("span", { class: "small muted", style: "font-weight: 400" }, "Like 25/tcp, or a range like 8000-8010/tcp. Separate with commas.")) :
    el("div", { class: "col small", style: "gap: 4px" }, el("b", {}, "Ports"), el("span", { class: "mono" }, portsText(allPorts(s))), el("span", { class: "muted" }, "Found by bouncer, so they can't be changed here.")),
  add ? el("button", { type: "button", class: "btn s", style: "align-self: flex-start", onclick: () => {
    if (!name.value) name.value = "Mail";
    ports.value = MAIL_PORTS; country.checked = false; lists.checked = true;
  } }, "Fill in the mail ports") : null,
  el("label", { class: "row small", style: "gap: 8px; min-height: 32px" }, country, "Country blocks apply to it"),
  el("label", { class: "row small", style: "gap: 8px; min-height: 32px" }, lists, "Blocklists apply to it"),
  add ? el("div", { class: "col", style: "gap: 6px" }, el("span", { id: "sdm", class: "small", style: "font-weight: 600" }, "Start in"), modeSeg) : null,
  el("div", { class: "row", style: "justify-content: flex-end" },
    el("button", { type: "button", class: "btn", onclick: () => d.close() }, "Cancel"),
    el("button", { class: "btn p" }, add ? "Add" : "Save"))));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
  name.focus();
  return { ports };
}

export default async function services(main, r) {
  const touch = phone() ? "min-height: 44px" : "";
  main.append(el("header", { class: "row", style: "justify-content: space-between; align-items: flex-end" },
    el("div", { class: "col", style: "gap: 4px" }, el("h1", {}, "Services"), el("p", { class: "muted" }, "What answers on this server. Each one has its own switch.")),
    el("button", { type: "button", class: "btn", onclick: () => serviceDialog(null, draw) }, "Add a service")));
  const box = el("div", { class: "col", style: "gap: 16px" }, loading());
  main.append(box);

  // the list of what got through and what would be banned keeps its page across redraws
  let wbOffset = 0, wbLimit = 15, gtOffset = 0, gtLimit = 15;

  async function draw() {
    let sv, md, off, st;
    try {
      [sv, md, off, st] = await Promise.all([api("GET", "/api/v1/services"), api("GET", "/api/v1/modes"),
        api("GET", "/api/v1/off"), api("GET", "/api/v1/settings").catch(() => null)]);
    } catch (e) { box.replaceChildren(failed(e)); return; }
    const ports = md.ports || {};
    const all = (md.all && md.all.mode) || "enforce";
    const wouldFor = (name) => (off.wouldBan || []).filter((d) => (d.services || []).includes(name)).length;
    const parts = [];

    // found ports nobody answered for yet
    if ((sv.new || []).length) {
      const answer = async (exempt) => {
        try {
          await api("POST", "/api/v1/services/answer", { ports: sv.new, exempt });
          toast(exempt ? "Exempted from country blocks" : "Country blocks stay on for them");
          draw();
        } catch (e) { toast(e.message, true); }
      };
      parts.push(el("section", { class: "card pad col", "aria-labelledby": "newp", style: "border-color: var(--warn)" },
        el("h2", { id: "newp" }, sv.new.length === 1 ? "A new open port" : "New open ports"),
        el("p", {}, el("span", { class: "mono" }, portsText(sv.new)), ". Country blocks apply to " + (sv.new.length === 1 ? "it" : "them") + " now. Exempt " + (sv.new.length === 1 ? "it" : "them") + ", so people in blocked countries can still reach " + (sv.new.length === 1 ? "it" : "them") + "?"),
        el("div", { class: "row", style: "gap: 8px" },
          el("button", { type: "button", class: "btn", onclick: () => answer(true) }, "Exempt"),
          el("button", { type: "button", class: "btn", onclick: () => answer(false) }, "Keep country blocks"))));
    }

    const rd = sv.read || {};
    const found = rd.listed
      ? `Found from ${num(rd.natRules)} NAT ${rd.natRules === 1 ? "rule" : "rules"} (${num(rd.forwarded)} forwarded) and ${num(rd.listening)} listening ${rd.listening === 1 ? "port" : "ports"}.`
      : "The NAT rules couldn't be read yet. Listening ports are still found.";
    parts.push(el("div", { class: "card pad row", style: "gap: 12px" },
      el("span", { style: "flex: 1 1 300px" }, el("b", {}, "Off"), " reads nothing for it. ", el("b", {}, "Watch"), " shows what would be banned without banning. ", el("b", {}, "Enforce"), " bans."),
      el("span", { class: "small muted" }, found + (rd.checked ? " Checked " + when(rd.checked) + "." : "")),
      all !== "enforce" ? el("p", { class: "small", style: "flex-basis: 100%; color: var(--warn)" }, all === "off" ? "bouncer is off for everything, so no service is judged now." : "Everything is on Watch, so no service bans now.") : null,
      sv.error ? el("p", { class: "small", role: "alert", style: "flex-basis: 100%; color: var(--bad)" }, `Finding services failed: ${sv.error}. The last ports found stay open.`) : null,
      rd.listed && !rd.forwarded ? el("p", { class: "small muted", style: "flex-basis: 100%" }, "No forwarded port was found. If this server forwards ports, add them as a service.") : null));

    const setMode = (s, mode) => {
      const go = async () => {
        try {
          for (const p of allPorts(s)) await api("PUT", "/api/v1/modes", { scope: "port:" + p, mode });
          toast(mode === "enforce" ? `Enforcing for ${s.name}` : mode === "watch" ? `Watching ${s.name}: nothing is banned for it` : `Off for ${s.name}`);
        } catch (e) { toast(e.message, true); }
        draw();
      };
      if (mode === "enforce") go();
      else confirmDo(mode === "off"
        ? `Turn ${s.name} off? Banned and blocked addresses can reach it, and its traffic isn't read at all.`
        : `Watch ${s.name}? Banned and blocked addresses can reach it. Its traffic only shows what would be banned.`, mode === "off" ? "Turn off" : "Watch", go);
    };
    const setSwitch = async (s, k, v) => {
      try {
        await api("PUT", "/api/v1/services", { id: s.id, name: s.name, country: k === "country" ? v : s.country, lists: k === "lists" ? v : s.lists });
        toast(`${k === "country" ? "Country blocks" : "Blocklists"} ${v ? "apply to" : "no longer apply to"} ${s.name}`);
      } catch (e) { toast(e.message, true); }
      draw();
    };
    const remove = (s) => confirmDo(`Remove ${s.name}? Its ports count as closed again, unless they are found.`, "Remove", async () => {
      try { await api("DELETE", "/api/v1/services?id=" + encodeURIComponent(s.id)); toast("Removed " + s.name); } catch (e) { toast(e.message, true); }
      draw();
    });

    const cards = (sv.services || []).map((s, i) => {
      const id = "sv" + i, mode = modeOfService(s, ports);
      const n = wouldFor(s.name);
      const note = mode === "watch"
        ? el("p", { class: "small", style: "color: var(--warn)" }, "Watch: ",
          n ? [`${n === 1 ? "1 address" : num(n) + " addresses"} would have been banned. `, el("a", { href: "#/services", onclick: (e) => { e.preventDefault(); document.getElementById("would")?.scrollIntoView({ behavior: "smooth" }); } }, "See them"), "."]
            : "nothing would have been banned yet.", s.offSince ? el("span", { class: "muted" }, ` Since ${when(s.offSince)}.`) : null)
        : mode === "off" ? el("p", { class: "small muted" }, "Off: its traffic isn't read, and banned addresses can reach it." + (s.offSince ? ` Since ${when(s.offSince)}.` : ""))
          : el("div", { class: "row small", style: "gap: 18px" },
            el("label", { class: "row", style: "gap: 6px;" + touch }, el("input", { type: "checkbox", checked: s.country, style: box18, onchange: (e) => setSwitch(s, "country", e.target.checked) }), "Country blocks"),
            el("label", { class: "row", style: "gap: 6px;" + touch }, el("input", { type: "checkbox", checked: s.lists, style: box18, onchange: (e) => setSwitch(s, "lists", e.target.checked) }), "Blocklists"));
      return el("article", { class: "card pad col", "aria-labelledby": id },
        el("div", { class: "row", style: "justify-content: space-between; align-items: flex-start" },
          el("div", { class: "col", style: "gap: 2px; min-width: 0" }, el("h2", { id, class: "wrap" }, s.name), el("span", { class: "small muted mono wrap" }, portsText(s.ports) || "no port")),
          el("span", { class: "row small muted", style: "gap: 6px" }, el("span", { class: "dot " + (s.source === "manual" ? "d-off" : "d-ok") }), FOUND[s.source] || s.source)),
        (s.gone || []).length ? el("p", { class: "small muted" }, "Not found now, kept open for a day: ", el("span", { class: "mono" }, portsText(s.gone))) : null,
        (s.overridden || []).map((o) => el("p", { class: "small muted" }, el("span", { class: "mono" }, o.port), `: the switches of ${o.by} apply`)),
        el("div", { class: "seg", role: "radiogroup", "aria-label": s.name, style: "align-self: flex-start" }, MODES.map(([v, l]) =>
          el("button", { type: "button", role: "radio", "aria-checked": v === mode, class: v === mode ? "on" : null, style: touch, onclick: () => v !== mode && setMode(s, v) }, l))),
        el("div", { class: "svc" }, note,
          el("div", { class: "row", style: "gap: 8px; flex: none" },
            el("button", { type: "button", class: "btn s", style: touch, "aria-label": "Edit " + s.name, onclick: () => serviceDialog(s, draw) }, "Edit"),
            s.source === "manual" ? el("button", { type: "button", class: "btn s d", style: touch, "aria-label": "Remove " + s.name, onclick: () => remove(s) }, "Remove") : null)));
    });
    parts.push(cards.length ? el("div", { class: "g2" }, cards) : el("p", { class: "card empty" }, "No services found yet. Add one."));

    // what services on Watch would have banned, and who got through to them
    if ((off.services || []).length || (off.wouldBan || []).length || (off.wouldBlock || []).length) {
      const wb = off.wouldBan || [], gt = off.wouldBlock || [];
      const wbBox = el("div", {}), gtBox = el("div", {});
      const page = (list, offset, limit, row, boxEl, label, set) => {
        boxEl.replaceChildren(...(list.length ? list.slice(offset, offset + limit).map(row) : [el("p", { class: "empty" }, label === "Would ban" ? "Nothing." : "Nobody.")]),
          list.length > limit ? pager({ total: list.length, offset, limit, list: label,
            onPage: (p) => { set((p - 1) * limit, limit); }, onRows: (n) => { set(0, n); } }) : "");
      };
      const wbRow = (d) => el("a", { class: "li ev", href: addrHref(d.network), style: "color: var(--tx); align-items: flex-start; --ip: 170px; --what: 260px" },
        el("span", { class: "mono ip" }, addr(d.network)),
        el("span", { class: "small wrap what" }, d.reason),
        el("span", { class: "small muted" }, place(d.country, (d.services || []).join(", "))));
      const gtRow = (b) => el("a", { class: "li ev", href: addrHref(b.ip), style: "color: var(--tx); align-items: flex-start; --ip: 170px; --what: 220px" },
        el("span", { class: "mono ip" }, addr(b.ip)),
        el("span", { class: "small wrap what" }, "stopped by " + b.by.join(", ") + (b.services.length ? " · reached " + b.services.join(", ") : "")),
        el("span", { class: "small muted nowrap" }, `${num(b.count)}× · ${ago(b.last)} ago`));
      const drawWb = (o, l) => { wbOffset = o; wbLimit = l; page(wb, o, l, wbRow, wbBox, "Would ban", drawWb); };
      const drawGt = (o, l) => { gtOffset = o; gtLimit = l; page(gt, o, l, gtRow, gtBox, "Got through", drawGt); };
      drawWb(Math.min(wbOffset, Math.max(0, wb.length - 1)), wbLimit);
      drawGt(Math.min(gtOffset, Math.max(0, gt.length - 1)), gtLimit);
      const names = (off.services || []).map((s) => `${s.name} (${portsText(s.ports)})`).join("; ");
      parts.push(el("section", { class: "card", "aria-labelledby": "would" },
        el("div", { class: "hd" }, el("h2", { id: "would" }, "Would be banned if they were on"), el("span", { class: "small muted" }, num(wb.length))),
        names ? el("p", { class: "pad small muted", style: "padding-bottom: 0" }, "Not enforcing for " + names + ". Banned and blocked addresses can reach them.") : null,
        wbBox,
        el("div", { class: "hd", style: "border-top: 1px solid var(--ln)" }, el("h3", {}, "Got through in the last day"), el("span", { class: "small muted" }, num(gt.length))),
        off.logging ? null : el("p", { class: "pad small muted" }, "Not logged: OFF_LOG_GROUP is 0."),
        gtBox));
    }

    // closed ports: traps and the rest
    if (st) {
      const scan = st.scanPorts || {};
      const scanOff = (st.rulesOff || []).includes("scanPorts") || !scan.count;
      const trapOff = (st.rulesOff || []).includes("trap");
      parts.push(card("Closed ports and traps", el("a", { href: "#/settings/traps", class: "small" }, "Change traps"),
        el("div", { class: "li small" }, el("span", { style: "flex: 0 0 64px" }, chip("trap", trapOff ? "mute" : "bad")), el("span", { class: "mono", style: "flex: 0 1 260px" }, trapGroups(st) || "none"),
          el("span", { class: "muted", style: "flex: 1 1 220px" }, trapOff ? "traps are off" : "one connection is certain evidence")),
        el("div", { class: "li small" }, el("span", { style: "flex: 0 0 64px" }, chip("closed", "mute")), el("span", { class: "mono", style: "flex: 0 1 260px" }, "every other port"),
          el("span", { class: "muted", style: "flex: 1 1 220px" }, scanOff ? "port scans are off" : `${num(scan.count)} different ports in ${num(scan.minutes)} minutes count as a scan`))));
    }
    fill(box, ...parts);
  }

  await draw();
  // a closed port the statistics suggest: #/services?add=8443/tcp opens the form with it
  const add = r.q.get("add");
  if (add) {
    const f = serviceDialog(null, draw);
    if (f.ports) f.ports.value = add;
  }
}

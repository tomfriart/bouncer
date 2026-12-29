// What CrowdSec blocks, and lifting it: on Logs › crowdsec and an address's page.
import { el, api, num, chip, card, addr, addrHref, ends, confirmDo, toast, reload } from "./lib.js";

const what = (t) => t === "ban" ? "banned" : t === "captcha" ? "gets a captcha" : t;
const why = (b) => (b.list ? "on a blocklist: " : "") + window.PlainLog.crowdsecSays(b.scenario.replace(/^crowdsecurity\//, ""));
const command = (network) => `docker exec crowdsec cscli decisions delete --value ${network}`;

// without a login for CrowdSec, or when lifting it failed (why), the command that does it
function showCommand(network, why) {
  const cmd = command(network);
  const d = el("dialog", { "aria-labelledby": "cscmd", style: "width: min(560px, calc(100vw - 24px))" }, el("div", { class: "pad col", style: "gap: 12px" },
    el("h2", { id: "cscmd", class: "wrap", style: "font-size: 17px" }, `Unblock ${addr(network)} in CrowdSec`),
    why ? el("p", { class: "small wrap", role: "alert", style: "color: var(--bad)" }, "That didn't work: " + why + (/[.?!]$/.test(why) ? "" : ".")) : null,
    el("p", { class: "small" }, why ? "This does it too, run on the server:" : "bouncer has no login for CrowdSec. Run this on the server:"),
    el("pre", { class: "raw", style: "margin: 0; white-space: pre-wrap; overflow-wrap: anywhere" }, cmd),
    el("p", { class: "small muted" }, why ? "What bouncer needs for it: " : "Or give bouncer a login, then this button does it: ", el("a", { href: "https://github.com/tomfriart/bouncer#crowdsec-optional", target: "_blank", rel: "noopener" }, "how to"), "."),
    el("div", { class: "row", style: "justify-content: flex-end; gap: 8px" },
      navigator.clipboard ? el("button", { type: "button", class: "btn", onclick: async () => { try { await navigator.clipboard.writeText(cmd); toast("Copied"); } catch { toast("Can't copy here. Select the text instead.", true); } } }, "Copy") : null,
      el("button", { type: "button", class: "btn p", onclick: () => d.close() }, "Close"))));
  d.addEventListener("close", () => d.remove());
  document.body.append(d);
  d.showModal();
}

const unblock = (b, canLift, done) => el("button", { type: "button", class: "btn s", "aria-label": "Unblock " + b.network, onclick: () => {
  if (!canLift) return showCommand(b.network);
  confirmDo(`Unblock ${b.network} in CrowdSec? It can block it again when it sees something new.`, "Unblock", async () => {
    try { await api("DELETE", "/api/v1/crowdsec/blocks?network=" + encodeURIComponent(b.network)); toast("Unblocked " + b.network + " in CrowdSec"); } catch (e) { if (e.status !== 404) return showCommand(b.network, e.message); toast("That block was over already."); }
    done();
  });
} }, "Unblock");

const STEP = 5;

// blocksCard lists whom CrowdSec blocks now, by its own findings
export function blocksCard() {
  const box = el("div", { style: "display: contents" });
  let shown = STEP;
  const load = async () => {
    let r;
    try { r = await api("GET", "/api/v1/crowdsec/blocks"); } catch { box.replaceChildren(); return; } // the log under it says why
    const draw = () => box.replaceChildren(card("Blocked by CrowdSec now", el("span", { class: "small muted" }, num(r.items.length)),
      r.items.length ? r.items.slice(0, shown).map((b) => el("div", { class: "li line" },
        el("a", { href: addrHref(b.network), class: "mono wrap" }, b.network), chip(b.type, b.type === "ban" ? "bad" : "warn"),
        el("span", { class: "small wrap", style: "flex: 1 1 200px" }, why(b), el("span", { class: "muted" }, " · ends " + ends(b.until) + (b.both ? " · banned by bouncer too" : ""))),
        unblock(b, r.canLift, load))) : el("p", { class: "empty" }, "Nobody."),
      r.items.length > shown ? el("div", { class: "li" }, el("button", { type: "button", class: "btn s", onclick: () => { shown += 50; draw(); } }, "Show more")) : null));
    draw();
  };
  load();
  return box;
}

// addressCard is what CrowdSec does with an address, on its page
export function addressCard(cs) {
  if (!cs || !cs.blocks.length) return null;
  return card("CrowdSec", null, el("div", { class: "pad col", style: "gap: 12px" }, cs.blocks.map((b) =>
    el("div", { class: "row", style: "justify-content: space-between; gap: 10px" },
      el("div", { class: "col small", style: "gap: 2px; flex: 1 1 160px; min-width: 0" }, el("span", { class: "wrap" }, el("b", {}, b.network), " " + what(b.type)),
        el("span", { class: "muted wrap" }, why(b) + " · ends " + ends(b.until))),
      unblock(b, cs.canLift, reload)))));
}

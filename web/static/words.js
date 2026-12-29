// What the pages say about how long bans last, what happened to an address and
// what was learned. No page access: web/words_test.mjs runs it with node.

export const unitWord = (unit, n) => unit + (Number(n) === 1 ? "" : "s");
const many = (n, unit) => n + " " + unitWord(unit, n);

// a ban's length: "5 minutes", "1 day", "for good" for 0; an end date picked by
// hand is rounded, as the history does it (store.LengthWords)
export function lenWords(min) {
  if (min <= 0) return "for good";
  if (min % 1440 === 0 || min > 2 * 1440) return many(Math.round(min / 1440), "day");
  if (min % 60 === 0 || min > 120) return many(Math.round(min / 60), "hour");
  return many(min, "minute");
}
export const lenShort = (min) => lenWords(min).replace(/ minutes?$/, " min");

// a length to type in: a number, and the largest unit that holds it evenly
const minutesIn = { minute: 1, hour: 60, day: 1440 };
export const units = Object.keys(minutesIn);
export function splitLength(min) {
  const unit = units.findLast((u) => min % minutesIn[u] === 0);
  return { n: min / minutesIn[unit], unit };
}
export const toMinutes = (n, unit) => n === "" ? NaN : Number(n) * minutesIn[unit];
export const mostOf = (unit) => 3650 * 1440 / minutesIn[unit]; // the server takes up to ten years

export function nth(n) {
  const t = n % 100, end = t > 10 && t < 14 ? "th" : { 1: "st", 2: "nd", 3: "rd" }[n % 10] || "th";
  return n + end;
}

// the last of the lengths for uncertain evidence stands for every time after it too
const LAST = 6;

// a ban's length as the address page says it. l is the API's length: step (0: not
// one of the short lengths) and minutes; byYou: you picked its end
export function banLength(l, byYou) {
  const len = lenWords(l.minutes);
  if (byYou) return len + ", set by you";
  if (l.waiting) return len + ", until you decide in Review";
  if (!l.step) return len;
  return `${len}, ${nth(l.step)} time` + (l.step >= LAST ? " or later" : "");
}
// and what the next try gets
export const nextLength = (l) => l.waiting ? lenWords(l.minutes) + " again" : lenWords(l.next);

// an address's history, newest first: one line per event. A rule's ban is in the
// history (how long) and in the decisions (why): the line has both.
export function told(history, decisions) {
  const left = decisions.filter((d) => d.applied);
  const rows = history.map((h) => {
    const row = { t: h.at, what: h.to, say: h.reason + (h.by ? " · " + h.by : ""), why: "" };
    const i = h.to === "banned" ? left.findIndex((d) => Math.abs(d.time - h.at) < 2) : -1;
    if (i >= 0) {
      const [d] = left.splice(i, 1);
      if (d.reason !== h.reason) row.why = d.reason;
    }
    return row;
  });
  for (const d of left) rows.push({ t: d.time, what: "banned", say: d.reason, why: "" });
  for (const d of decisions) if (!d.applied) rows.push({ t: d.time, what: "would ban", say: d.reason, why: "" });
  return rows.sort((a, b) => b.t - a.t);
}

// a name in the middle of a sentence: "Unknown names" → "unknown names", "SSH" stays
export const low = (s) => /^[A-Z]{2}/.test(s) ? s : s.slice(0, 1).toLowerCase() + s.slice(1);

// Settings › Learned: a limit (the API's), its window in whole minutes where it has them
export function limitHint(l) {
  const time = l.seconds % 60 ? many(l.seconds, "second") : many(l.seconds / 60, "minute");
  const loosens = l.rule === "web" || l.rule === "burst"; // about your own sites (engine: learn.Next)
  return `within ${time}${loosens ? ", only ever loosens" : ""} · ` + (l.days ? "most a person did: " + l.most : "nobody to learn from yet");
}
export const changeSays = (name, c) => `${name}: ${c.was} → ${c.now}. ` + (c.undone ? "You undid it." : c.most ? `No person did more than ${c.most}.` : "No person did this.");

// what showed that a normal request was a person's; day turns a time into a day in words
const teachers = { login: "from people who logged in", home: "from your home", allowed: "from an address you allow" };
export const taughtBy = (x, day) => teachers[x.who] ? `${teachers[x.who]}, last ${day(x.used)}` : "you said it was a person, " + day(x.added);

// Review: what your "ban" gives, after the word Ban or Banned
export const banFor = (min) => (min > 0 ? "for " : "") + lenWords(min);
// and Overview, about the addresses that wait there
export const unsureAbout = (n) => `bouncer isn't sure about ${n.toLocaleString("en-US")} ` + (n === 1 ? "address, and its" : "addresses, and their") + " next ban lasts a day or longer.";

// what the Overview lists under "Needs you", from the summary
export function needsYou(s) {
  const out = [];
  const own = s.crowdsec?.own || [], home = own.find((b) => b.kind === "home");
  if (home) out.push({ what: "CrowdSec", kind: "bad", say: `CrowdSec blocks your home connection (${home.network}). ` + (home.type === "captcha" ? "Your sites ask for a captcha there." : "Your sites don't open from there."), href: "#/address/" + encodeURIComponent(home.network), label: "Unblock it", main: true });
  else if (own.length) out.push({ what: "CrowdSec", kind: "warn", say: `CrowdSec blocks ${own[0].network}` + (own.length > 1 ? ` and ${own.length - 1} more` : "") + ", on your Never ban list.", href: "#/address/" + encodeURIComponent(own[0].network), label: "Look at it" });
  if (s.reviews) out.push({ what: "Review", kind: "warn", say: unsureAbout(s.reviews), href: "#/review", label: s.reviews === 1 ? "Review it" : "Review them", main: true });
  if (s.update && s.update.available) out.push({ what: "Update", kind: "info", say: `bouncer ${s.update.latest} is out. You run ${s.version}.`, href: s.update.url, label: "What changed" });
  for (const src of s.sources || []) if (src.light === "red") out.push({ what: "Logs", kind: "mute", say: `${src.name}: ${src.error || src.checkText}`, href: "#/logs/" + encodeURIComponent(src.name), label: "Open the " + src.name + " log" });
  if (s.traefikNoAgent) out.push({ what: "Logs", kind: "mute", say: "Traefik logs no User-Agent, so bouncer doesn't see scanner tools.", href: "https://github.com/tomfriart/bouncer#install", label: "How to fix it" });
  if (s.traefikNoSite) out.push({ what: "Logs", kind: "warn", say: "Traefik's log leaves out which site a request was for, so bouncer can't see requests for unknown sites.", href: "https://github.com/tomfriart/bouncer#install", label: "How to fix it" });
  if (s.firewall && s.firewall.error) out.push({ what: "Firewall", kind: "bad", say: s.firewall.error });
  return out;
}

// the map on Statistics: where its (at most four) colour steps start, at round
// numbers: 1, 5, 10, 50
export function mapSteps(max) {
  if (max < 4) return Array.from({ length: max }, (_, i) => i + 1);
  const round = (x) => { const p = 10 ** Math.floor(Math.log10(x)); return [1, 2, 5, 10].map((m) => m * p).reduce((a, b) => Math.abs(b - x) < Math.abs(a - x) ? b : a); };
  return [...new Set([1, ...[1, 2, 3].map((i) => round(max ** (i / 4)))])];
}
export const stepNames = (steps, max) => steps.map((from, i) => {
  const n = (x) => x.toLocaleString("en-US"), last = i === steps.length - 1, to = last ? max : steps[i + 1] - 1;
  return to === from ? n(from) : last ? n(from) + "+" : `${n(from)}–${n(to)}`;
});

// ports in words: "web, mail and 2 other ports"
const mailPorts = new Set(["25", "110", "143", "465", "587", "993", "995", "4190"]);
export function openTo(ports) {
  const known = new Set(), other = new Set();
  for (const p of ports) {
    const n = p.split("/")[0];
    if (n === "80" || n === "443") known.add("web"); else if (mailPorts.has(n)) known.add("mail"); else other.add(p);
  }
  const out = ["web", "mail"].filter((x) => known.has(x));
  if (other.size) out.push(other.size === 1 ? [...other][0] : other.size + (out.length ? " other" : "") + " ports");
  return out.length < 2 ? out.join("") : out.slice(0, -1).join(", ") + " and " + out[out.length - 1];
}

// letIn: country blocks let new connections from this country in
export const letIn = (b, country) => !b.on || (b.mode === "allow") === b.chosen.includes(country);

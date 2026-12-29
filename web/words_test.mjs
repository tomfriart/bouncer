// Tests for web/static/words.js: node --test web/words_test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import * as W from "./static/words.js";
import { mapSteps, stepNames, openTo, letIn, needsYou } from "./static/words.js";

test("a length in words", () => {
  const words = { 1: "1 minute", 5: "5 minutes", 90: "90 minutes", 60: "1 hour", 120: "2 hours", 1440: "1 day", 4320: "3 days", 43200: "30 days", 0: "for good" };
  for (const [min, want] of Object.entries(words)) assert.equal(W.lenWords(+min), want);
  // an end date picked by hand is rounded
  assert.equal(W.lenWords(1501), "25 hours");
  assert.equal(W.lenWords(10000), "7 days");
  assert.deepEqual([1, 10, 60, 1440, 0].map(W.lenShort), ["1 min", "10 min", "1 hour", "1 day", "for good"]);
});

test("a length to type in: a number and a unit, and back", () => {
  const split = { 1: [1, "minute"], 90: [90, "minute"], 60: [1, "hour"], 720: [12, "hour"], 1440: [1, "day"], 2160: [36, "hour"], 43200: [30, "day"] };
  for (const [min, [n, unit]] of Object.entries(split)) {
    assert.deepEqual(W.splitLength(+min), { n, unit });
    assert.equal(W.toMinutes(n, unit), +min);
  }
  assert.equal(W.toMinutes("5", "hour"), 300); // as an input gives it
  // what isn't a length yet can't pass for one
  for (const bad of ["", "x"]) assert.ok(Number.isNaN(W.toMinutes(bad, "day")), JSON.stringify(bad));
  // the longest the server takes, in each unit
  assert.deepEqual(["minute", "hour", "day"].map(W.mostOf), [5256000, 87600, 3650]);
  assert.deepEqual([1, "1", 2, "", 0].map((n) => W.unitWord("hour", n)), ["hour", "hour", "hours", "hours", "hours"]);
});

test("1st, 2nd, 3rd", () => {
  assert.deepEqual([1, 2, 3, 4, 11, 12, 13, 21, 22, 103].map(W.nth), ["1st", "2nd", "3rd", "4th", "11th", "12th", "13th", "21st", "22nd", "103rd"]);
});

test("a ban's length, and the one after it", () => {
  const l = { step: 2, minutes: 5, next: 10, waiting: false };
  assert.equal(W.banLength(l), "5 minutes, 2nd time");
  assert.equal(W.nextLength(l), "10 minutes");
  const last = { step: 6, minutes: 43200, next: 43200, waiting: false };
  assert.equal(W.banLength(last), "30 days, 6th time or later");
  assert.equal(W.nextLength(last), "30 days");
  // it waits for you: the step says nothing about this ban, and the next try gets the same
  const waits = { step: 3, minutes: 10, next: 1440, waiting: true };
  assert.equal(W.banLength(waits), "10 minutes, until you decide in Review");
  assert.equal(W.nextLength(waits), "10 minutes again");
  // your own end date isn't the step's
  assert.equal(W.banLength({ ...l, minutes: 10080 }, true), "7 days, set by you");
  assert.equal(W.banLength({ ...l, minutes: 0 }, true), "for good, set by you");
});

const hist = (at, to, reason, by = "bouncer") => ({ at, from: "", to, reason, by });
const dec = (time, reason, applied = true) => ({ time, reason, applied });

test("a ban is one line in the timeline, with its reason under it", () => {
  const rows = W.told(
    [hist(1300, "banned", "2nd time: 5 minutes"), hist(1240, "ended", "the minute was over"), hist(1180, "banned", "1st time: 1 minute")],
    [dec(1300, "12 different unknown names within 10 minutes"), dec(1180, "9 different unknown names within 10 minutes")]);
  assert.deepEqual(rows, [
    { t: 1300, what: "banned", say: "2nd time: 5 minutes · bouncer", why: "12 different unknown names within 10 minutes" },
    { t: 1240, what: "ended", say: "the minute was over · bouncer", why: "" },
    { t: 1180, what: "banned", say: "1st time: 1 minute · bouncer", why: "9 different unknown names within 10 minutes" },
  ]);
});

test("a decision without a line in the history keeps its own", () => {
  const rows = W.told(
    [hist(900, "pardoned", "unbanned", "you"), hist(500, "banned", "asked for /.env")],
    [dec(1000, "would have been one", false), dec(500, "asked for /.env"), dec(100, "an old one")]);
  assert.deepEqual(rows, [
    { t: 1000, what: "would ban", say: "would have been one", why: "" },
    { t: 900, what: "pardoned", say: "unbanned · you", why: "" },
    { t: 500, what: "banned", say: "asked for /.env · bouncer", why: "" }, // not twice
    { t: 100, what: "banned", say: "an old one", why: "" },
  ]);
});

test("each decision goes to one ban, and only to a ban", () => {
  const rows = W.told(
    [hist(61, "banned", "2nd time: 5 minutes"), hist(60, "ended", "the minute was over"), hist(60, "watching", "evidence 60"), hist(0, "banned", "1st time: 1 minute")],
    [dec(61, "second"), dec(0, "first")]);
  assert.deepEqual(rows.map((r) => [r.what, r.why]), [["banned", "second"], ["ended", ""], ["watching", ""], ["banned", "first"]]);
  // your own ban at that moment has nothing to do with a rule's
  const mine = W.told([hist(50, "banned", "for good", "you")], [dec(50, "a rule's", false)]);
  assert.deepEqual(mine.map((r) => [r.what, r.why]).sort(), [["banned", ""], ["would ban", ""]]);
  assert.deepEqual(W.told([], []), []);
});

test("a rule's name inside a sentence", () => {
  assert.equal(W.low("Unknown names under your domains"), "unknown names under your domains");
  assert.equal(W.low("SSH"), "SSH");
  assert.equal(W.low(""), "");
});

const limit = (rule, seconds, most, days = 21) => ({ rule, yours: 20, seconds, now: 5, most, days, held: false });

test("a learned limit's hint: its window, which way it may go, and what people do", () => {
  assert.equal(W.limitHint(limit("nohost", 3600, 2)), "within 60 minutes · most a person did: 2");
  assert.equal(W.limitHint(limit("nohostOwn", 60, 0)), "within 1 minute · most a person did: 0");
  assert.equal(W.limitHint(limit("web", 600, 12)), "within 10 minutes, only ever loosens · most a person did: 12");
  assert.equal(W.limitHint(limit("burst", 2, 5)), "within 2 seconds, only ever loosens · most a person did: 5");
  assert.equal(W.limitHint(limit("burst", 90, 5)), "within 90 seconds, only ever loosens · most a person did: 5");
  // a new install has seen nobody: 0 would say that people never do it
  assert.equal(W.limitHint(limit("nohost", 3600, 0, 0)), "within 60 minutes · nobody to learn from yet");
});

test("a change of a limit in a sentence", () => {
  const c = { was: 6, now: 5, most: 2, undone: false };
  assert.equal(W.changeSays("Unknown names", c), "Unknown names: 6 → 5. No person did more than 2.");
  assert.equal(W.changeSays("Error answers", { ...c, was: 40, now: 62, most: 31 }), "Error answers: 40 → 62. No person did more than 31.");
  assert.equal(W.changeSays("Unknown names", { ...c, most: 0 }), "Unknown names: 6 → 5. No person did this.");
  assert.equal(W.changeSays("Unknown names", { ...c, was: 5, now: 20, undone: true }), "Unknown names: 5 → 20. You undid it.");
});

test("who showed that a request is normal", () => {
  const x = { added: 100, used: 200 }, day = (t) => ({ 100: "21 Dec", 200: "yesterday" })[t];
  assert.equal(W.taughtBy({ ...x, who: "login" }, day), "from people who logged in, last yesterday");
  assert.equal(W.taughtBy({ ...x, who: "home" }, day), "from your home, last yesterday");
  assert.equal(W.taughtBy({ ...x, who: "allowed" }, day), "from an address you allow, last yesterday");
  assert.equal(W.taughtBy({ ...x, who: "you" }, day), "you said it was a person, 21 Dec");
});

test("a review says how long its ban is, and how many wait", () => {
  assert.deepEqual([1440, 4320, 0].map(W.banFor), ["for 1 day", "for 3 days", "for good"]);
  assert.equal(W.unsureAbout(1), "bouncer isn't sure about 1 address, and its next ban lasts a day or longer.");
  assert.equal(W.unsureAbout(1200), "bouncer isn't sure about 1,200 addresses, and their next ban lasts a day or longer.");
});

test("what needs you on the Overview", () => {
  const quiet = { version: "0.28.0", reviews: 0, sources: [{ name: "traefik", light: "green", checkText: "running" }], firewall: { error: "" } };
  assert.deepEqual(W.needsYou(quiet), []);
  const one = (s) => {
    const items = W.needsYou({ ...quiet, ...s });
    assert.equal(items.length, 1, JSON.stringify(items));
    return items[0];
  };
  assert.equal(one({ reviews: 1 }).href, "#/review");
  assert.equal(one({ reviews: 2 }).label, "Review them");
  assert.equal(one({ update: { available: true, latest: "0.28.1", url: "https://example.org/r" } }).say, "bouncer 0.28.1 is out. You run 0.28.0.");
  assert.equal(one({ sources: [{ name: "ufw", light: "red", error: "", checkText: "no such file" }] }).say, "ufw: no such file");
  assert.equal(one({ firewall: { error: "nft: no such command" } }).say, "nft: no such command");
  // the README promises this one: without it nobody sees that a rule is blind
  const ua = one({ traefikNoAgent: true });
  assert.match(ua.say, /^Traefik logs no User-Agent/);
  assert.equal(ua.href, "https://github.com/tomfriart/bouncer#install");
  // a review comes first
  assert.deepEqual(W.needsYou({ ...quiet, traefikNoAgent: true, reviews: 1 }).map((x) => x.what), ["Review", "Logs"]);
});

test("the map's colour steps start at round numbers", () => {
  assert.deepEqual(mapSteps(0), []);
  assert.deepEqual(mapSteps(1), [1]);
  assert.deepEqual(mapSteps(3), [1, 2, 3]);
  assert.deepEqual(mapSteps(164), [1, 5, 10, 50]);
  assert.deepEqual(mapSteps(3910), [1, 10, 50, 500]);
  for (let max = 1; max < 5000; max++) {
    const s = mapSteps(max);
    assert.ok(s.length <= 4 && s[0] === 1 && s.every((x, i) => x <= max && (i === 0 || x > s[i - 1])), max + ": " + s);
  }
  assert.deepEqual(stepNames([1, 5, 10, 50], 164), ["1–4", "5–9", "10–49", "50+"]);
  assert.deepEqual(stepNames([1, 2, 3], 3), ["1", "2", "3"]);
  assert.deepEqual(stepNames([1, 2, 5], 5), ["1", "2–4", "5"]);
});

test("ports open to every country, in words", () => {
  const mail = ["25/tcp", "110/tcp", "143/tcp", "465/tcp", "587/tcp", "993/tcp", "995/tcp", "4190/tcp"];
  assert.equal(openTo([]), "");
  assert.equal(openTo(["443/tcp"]), "web");
  assert.equal(openTo(["80/tcp", "443/tcp", "443/udp", ...mail]), "web and mail");
  assert.equal(openTo(["80/tcp", ...mail, "51820/udp"]), "web, mail and 51820/udp");
  assert.equal(openTo(["80/tcp", "7881/tcp", "7882/udp", "7882/udp", "443/tcp", ...mail]), "web, mail and 2 other ports");
  assert.equal(openTo(["2022/tcp"]), "2022/tcp");
  assert.equal(openTo(["2022/tcp", "8000-8010/tcp"]), "2 ports");
});

test("which countries are let in", () => {
  assert.equal(letIn({ on: true, mode: "allow", chosen: ["BE"] }, "BE"), true);
  assert.equal(letIn({ on: true, mode: "allow", chosen: ["BE"] }, "US"), false);
  assert.equal(letIn({ on: true, mode: "block", chosen: ["CN"] }, "CN"), false);
  assert.equal(letIn({ on: true, mode: "block", chosen: ["CN"] }, "US"), true);
  assert.equal(letIn({ on: false, mode: "allow", chosen: ["BE"] }, "US"), true);
});

test("CrowdSec blocking your own addresses comes first", () => {
  const own = (...o) => needsYou({ reviews: 2, crowdsec: { own: o } })[0];
  const at = (network, kind, type) => ({ network, kind, type });
  assert.match(own(at("192.0.2.8", "allowed", "ban"), at("192.0.2.7", "home", "ban")).say, /your home connection \(192\.0\.2\.7\)\. Your sites don't open/);
  assert.match(own(at("192.0.2.7", "home", "captcha")).say, /ask for a captcha/);
  assert.equal(own(at("192.0.2.8", "allowed", "ban"), at("192.0.2.9", "allowed", "ban")).say, "CrowdSec blocks 192.0.2.8 and 1 more, on your Never ban list.");
  assert.equal(own().what, "Review");
  assert.equal(needsYou({ crowdsec: null }).length, 0);
});

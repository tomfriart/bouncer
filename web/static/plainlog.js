// plainlog: turns raw log lines into short plain sentences for the Logs tab.
// Pure functions, no page access: parse(name, line, names) gives one item
// (names: Pangolin's resources by number), group()
// folds runs that belong together (a cron task's open and close, the same
// block repeated, a restart's burst). A line it doesn't know comes back with
// parsed false and is shown as it is.
(function (g) {
  "use strict";

  // ---- time
  const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
  const ISO = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:?\d\d)?\s*/;
  const SYSLOG = /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +(\d{1,2}) (\d\d):(\d\d):(\d\d)\s+/;
  // leading timestamp: [seconds, rest of the line]; no zone counts as UTC
  function leadTime(l) {
    let m = ISO.exec(l);
    if (m) {
      let z = m[4] || "Z";
      if (/^[+-]\d{4}$/.test(z)) z = z.slice(0, 3) + ":" + z.slice(3);
      const t = Date.parse(`${m[1]}T${m[2]}${m[3] || ""}${z}`);
      if (!isNaN(t)) return [Math.floor(t / 1000), l.slice(m[0].length)];
    }
    m = SYSLOG.exec(l);
    if (m) {
      const now = new Date();
      let y = now.getUTCFullYear();
      if (MONTHS[m[1]] > now.getUTCMonth() + 1) y--; // December's lines read in January
      return [Date.UTC(y, MONTHS[m[1]], +m[2], +m[3], +m[4], +m[5]) / 1000, l.slice(m[0].length)];
    }
    return [null, l];
  }

  // ---- shared bits
  const PORTS = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 111: "RPC", 123: "NTP",
    135: "Windows RPC", 137: "NetBIOS", 139: "NetBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IPsec", 587: "mail submission", 993: "IMAPS", 995: "POP3S", 1433: "MS SQL", 1521: "Oracle",
    1723: "PPTP", 1883: "MQTT", 1900: "SSDP", 2375: "Docker API", 2376: "Docker API", 3306: "MySQL", 3389: "Remote Desktop",
    5060: "SIP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP alt", 8443: "HTTPS alt", 9200: "Elasticsearch",
    11211: "memcached", 27017: "MongoDB", 51820: "WireGuard" };
  const portName = (p) => PORTS[p] || "";
  const withName = (p, proto) => `${p}/${proto}` + (portName(p) ? ` (${portName(p)})` : "");

  // query values whose name says they are secret
  const SECRET = /token|key|pass|secret|auth|code|session|sig|jwt|ticket|credential/i;
  function maskQuery(path) {
    const i = path.indexOf("?");
    if (i < 0) return path;
    return path.slice(0, i + 1) + path.slice(i + 1).split("&").map((kv) => {
      const j = kv.indexOf("=");
      return j > 0 && SECRET.test(kv.slice(0, j)) ? kv.slice(0, j + 1) + "•••" : kv;
    }).join("&");
  }
  function shortUA(ua) {
    if (!ua || ua === "-") return "no user agent";
    for (const [re, n] of [[/Edg\//, "Edge"], [/OPR\//, "Opera"], [/Firefox\//, "Firefox"], [/Chrome\//, "Chrome"],
      [/Version\/[\d.]+.*Safari\//, "Safari"]]) if (re.test(ua)) return n;
    const m = /^([^\s/;()]+)/.exec(ua);
    const s = m ? m[1] : ua;
    return s.length > 30 ? s.slice(0, 30) + "…" : s;
  }
  function dur(ns) {
    const ms = ns / 1e6;
    if (ms < 1000) return `${Math.max(0, Math.round(ms))} ms`;
    const s = ms / 1000;
    return s < 10 ? `${s.toFixed(1)} s` : `${Math.round(s)} s`;
  }
  // the address of "ip:port", "[v6]:port" or a bare address
  function hostOf(a) {
    const b = /^\[([^\]]+)\]/.exec(a);
    if (b) return b[1];
    return a.split(":").length === 2 ? a.slice(0, a.indexOf(":")) : a;
  }
  const isIP = (h) => /^[\d.]+$/.test(h) || h.includes(":");

  // ---- sshd's log (auth.log): sshd, cron, sudo, logind
  const SSH = [
    [/^Failed (password|publickey|keyboard-interactive\/pam|none) for invalid user (.*) from (\S+) port \d+/, (m) => ["bad", m[3], `wrong ${how(m[1])}, unknown user "${m[2]}"`]],
    [/^Failed (password|publickey|keyboard-interactive\/pam|none) for (\S+) from (\S+) port \d+/, (m) => ["bad", m[3], `wrong ${how(m[1])} for ${m[2]}`]],
    [/^Invalid user (.*) from (\S+) port \d+/, (m) => ["bad", m[2], `unknown user "${m[1]}"`]],
    [/^Accepted (password|publickey|keyboard-interactive\/pam) for (\S+) from (\S+) port \d+/, (m) => ["good", m[3], `${m[2]} logged in with ${m[1] === "publickey" ? "a key" : "a password"}`]],
    [/^Connection (?:closed|reset) by authenticating user (\S+) (\S+) port \d+/, (m) => ["info", m[2], `gave up before logging in (${m[1]})`, "pre:" + m[2]]],
    [/^Connection (?:closed|reset) by invalid user (.*) (\S+) port \d+/, (m) => ["info", m[2], `gave up before logging in (unknown user "${m[1]}")`, "pre:" + m[2]]],
    [/^Disconnected from (?:authenticating|invalid) user (.*) (\S+) port \d+/, (m) => ["info", m[2], `gave up before logging in (${m[1]})`, "pre:" + m[2]]],
    [/^Connection (?:closed|reset) by (\S+) port \d+/, (m) => ["info", m[1], "disconnected before logging in", "pre:" + m[1]]],
    [/^Received disconnect from (\S+) port \d+:\d+: (.*?)(?: \[preauth\])?$/, (m) => ["info", m[1], `disconnected: ${m[2]}`, "pre:" + m[1]]],
    [/^Disconnected from user (\S+) (\S+) port \d+/, (m) => ["info", m[2], `${m[1]} logged out`]],
    [/^banner exchange: Connection from (\S+) port \d+: (.*)/, (m) => ["flag", m[1], "sent something that isn't SSH"]],
    [/^Unable to negotiate with (\S+) port \d+: no matching (\S+ \S+)/, (m) => ["flag", m[1], `no common ${m[2]} (old client or scanner)`]],
    [/^error: kex_exchange_identification: (.*)/, (m) => ["flag", "", `dropped at the start: ${m[1]}`]],
    [/^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(\S+) from (\S+) port \d+/, (m) => ["bad", m[2], `too many attempts for ${m[1]}`]],
    [/^PAM (\d+) more authentication failures?;.*rhost=(\S+)(?:\s+user=(\S+))?/, (m) => ["bad", m[2], `${m[1]} more failed attempts` + (m[3] ? ` for ${m[3]}` : "")]],
    [/^pam_unix\(sshd:auth\): authentication failure;.*rhost=(\S+)(?:\s+user=(\S+))?/, (m) => ["bad", m[1], "failed attempt" + (m[2] ? ` for ${m[2]}` : "")]],
    [/^pam_unix\(sshd:session\): session opened for user (\S+?)(?:\(uid=\d+\))?(?: by|$)/, (m) => ["info", "", `session started for ${m[1]}`]],
    [/^pam_unix\(sshd:session\): session closed for user (\S+)/, (m) => ["info", "", `session ended for ${m[1]}`]],
    [/^Server listening on (\S+) port (\d+)/, (m) => ["restart", "", `listening on ${m[1]} port ${m[2]}`, "sshd-listen"]],
    [/^Received signal (\d+); terminating/, () => ["restart", "", "stopped"]],
    [/^error: PAM: Authentication failure for (?:illegal user )?(\S+) from (\S+)/, (m) => ["bad", m[2], `wrong password for ${m[1]}`]],
    [/^Postponed keyboard-interactive(?:\/pam)? for (?:invalid user )?(\S+) from (\S+) port \d+/, (m) => ["info", m[2], `${m[1]} gave a password, asked for the next step`]],
  ];
  // the two-step code module (sshd(pam_google_authenticator))
  const TWO_STEP = [
    [/^Invalid verification code for (\S+)/, (m) => ["bad", "", `wrong two-step code for ${m[1]}`]],
    [/^Accepted google_authenticator for (\S+)/, (m) => ["good", "", `${m[1]} gave the right two-step code`]],
  ];
  const how = (m) => (m === "publickey" ? "key" : m === "none" ? "login" : "password");
  const SYSL = /^(\S+)\s+([\w.\-/@()]+?)(?:\[(\d+)\])?:\s?(.*)$/;
  function sshd(rest, t) {
    const m = SYSL.exec(rest);
    if (!m) return null;
    const [, , prog, pid, msg] = m;
    if (/^sshd(-session|-auth)?(\(pam_google_authenticator\))?$/.test(prog)) {
      for (const [re, f] of prog.includes("(") ? TWO_STEP : SSH) {
        const x = re.exec(msg);
        if (x) {
          const [mark, ip, text, key] = f(x);
          return { t, mark, tag: "SSH", ip, text, key: key || "" };
        }
      }
      return { t, mark: "none", tag: "SSH", ip: "", text: msg, parsed: false };
    }
    if (prog === "CRON") {
      let x = /^pam_unix\(cron:session\): session opened for user (\S+?)(?:\(uid=\d+\))?(?: by|$)/.exec(msg);
      if (x) return { t, mark: "info", tag: "cron", ip: "", text: `task ran as ${x[1]}`, key: "cron:" + pid };
      if (/^pam_unix\(cron:session\): session closed/.test(msg)) return { t, mark: "info", tag: "cron", ip: "", text: "task ended", key: "cron:" + pid };
      x = /^\((\S+)\) CMD \((.*)\)$/.exec(msg);
      if (x) return { t, mark: "info", tag: "cron", ip: "", text: `${x[1]} ran ${x[2]}`, key: "cron:" + pid };
    }
    if (prog === "sudo") {
      // "bob : TTY=… ; USER=root ; COMMAND=…", with the reason before TTY
      // when sudo refused ("user NOT in sudoers", "3 incorrect password attempts")
      const x = /^\s*(\S+) : (?:(.*?) ; )?TTY=.*?USER=(\S+) ; COMMAND=(.*)$/.exec(msg);
      if (x && x[2]) return { t, mark: "bad", tag: "sudo", ip: "", text: `${x[1]} was refused running ${x[4]} as ${x[3]} (${x[2]})` };
      if (x) return { t, mark: "info", tag: "sudo", ip: "", text: `${x[1]} ran as ${x[3]}: ${x[4]}`, key: "sudo:" + pid };
      const y = /^pam_unix\(sudo(-i)?:session\): session opened for user (\S+?)(?:\(uid=\d+\))? by (\S+?)(?:\(uid=\d+\))?$/.exec(msg);
      if (y) return { t, mark: "info", tag: "sudo", ip: "", text: y[1] ? `${y[3]} became ${y[2]}` : `${y[3]} ran a command as ${y[2]}`, key: "sudo:" + pid };
      if (/^pam_unix\(sudo(-i)?:session\)/.test(msg)) return { t, mark: "info", tag: "sudo", ip: "", text: "session ended", key: "sudo:" + pid };
    }
    if (prog === "(systemd)" || prog === "(sd-pam)") {
      const x = /^pam_unix\(systemd-user:session\): session (opened|closed) for user (\S+?)(?:\(uid=\d+\))?(?: by|$)/.exec(msg);
      if (x) return { t, mark: "info", tag: "systemd", ip: "", text: `user services ${x[1] === "opened" ? "started" : "stopped"} for ${x[2]}` };
    }
    if (prog === "systemd-logind") {
      let x = /^New session (\S+) of user (\S+)\./.exec(msg);
      if (x) return { t, mark: "info", tag: "login", ip: "", text: `session ${x[1]} opened for ${x[2]}`, key: "logind:" + x[1] };
      x = /^(?:Session (\S+) logged out|Removed session (\S+))\./.exec(msg);
      if (x) return { t, mark: "info", tag: "login", ip: "", text: `session ${x[1] || x[2]} ended`, key: "logind:" + (x[1] || x[2]) };
    }
    return { t, mark: "none", tag: prog, ip: "", text: msg, parsed: false };
  }

  // ---- UFW's log: one packet per line
  function ufw(rest, t) {
    const a = /\[UFW (BLOCK|ALLOW|AUDIT|LIMIT BLOCK|AUDIT INVALID)\]/.exec(rest);
    if (!a) return null;
    const kv = {};
    for (const m of rest.matchAll(/\b([A-Z]+)=(\S*)/g)) if (!(m[1] in kv)) kv[m[1]] = m[2];
    const proto = (kv.PROTO || "").toLowerCase();
    const src = kv.SRC || "", spt = +kv.SPT || 0, dpt = +kv.DPT || 0;
    const flag = (f) => new RegExp(`\\s${f}(\\s|$)`).test(rest);
    const block = a[1].includes("BLOCK");
    const did = block ? "blocked" : a[1] === "ALLOW" ? "allowed" : "logged";
    let mark = block ? "block" : a[1] === "ALLOW" ? "good" : "info", text;
    if (proto === "icmp" || proto === "ipv6-icmp") {
      text = kv.TYPE === "8" || kv.TYPE === "128" ? `${did} a ping` : `${did} ICMP type ${kv.TYPE || "?"}`;
    } else if (proto === "tcp" && !(flag("SYN") && !flag("ACK"))) {
      // not the start of a connection: a late packet of one that ended
      mark = "info";
      text = `${did} a late packet from port ${spt}${portName(spt) ? ` (${portName(spt)})` : ""} to ${dpt}/tcp, not a new connection`;
    } else if (proto === "udp" && portName(spt) && !portName(dpt) && dpt >= 1024) {
      mark = "info";
      text = `${did} a late reply from port ${spt} (${portName(spt)}) to ${dpt}/udp`;
    } else {
      text = `${did} → ${withName(dpt, proto)}` + (proto === "tcp" ? ", new connection" : "");
    }
    if (kv.IN) text += ` on ${kv.IN}`;
    return { t, mark, tag: "UFW", ip: src, text, key: [a[1], src, proto, dpt, mark].join("|"), countable: true };
  }

  // ---- Traefik's access log (JSON)
  function traefik(line) {
    if (line[0] !== "{") return null;
    let j;
    try { j = JSON.parse(line); } catch { return null; }
    const ts = Date.parse(j.StartUTC || j.time || "");
    const t = isNaN(ts) ? null : Math.floor(ts / 1000);
    const st = +j.DownstreamStatus || 0;
    // ClientAddr is the connection; ClientHost may come from X-Forwarded-For
    const ip = j.ClientAddr ? hostOf(String(j.ClientAddr)) : j.ClientHost || "";
    const host = String(j.RequestHost || "").replace(/:\d+$/, "");
    const path = maskQuery(String(j.RequestPath || ""));
    const method = j.RequestMethod || "";
    // a log that leaves RouterName out still names the service that answered
    const noSite = !j.RouterName && !j.ServiceName || /@internal$/.test(j.RouterName) && st === 404;
    let text = !host && j.ServiceName ? `${method} ${path}`
      : !host ? `${method} ${path} with no site name`
      : noSite && isIP(host) ? `${method} ${path} on the bare IP`
      : `${method} ${host}${path}`;
    const bits = [];
    if (noSite && host && !isIP(host)) bits.push("no site");
    bits.push(st === 0 ? `closed after ${dur(j.Duration || 0)}` : dur(j.Duration || 0));
    bits.push(shortUA(j["request_User-Agent"]));
    text += " · " + bits.join(" · ");
    const mark = st === 0 ? "info" : st >= 500 ? "bad" : st >= 400 ? "flag" : "good";
    return { t, mark, tag: st ? String(st) : "–", ip, text, key: [ip, method, host, path, st].join("|"), countable: true };
  }

  // ---- Pangolin's log
  const PG_START = /^(Pangolin gathers anonymous usage data|Rebuild queue processor started|.* server is running on |Updated exit node |Establishing websocket connection|Starting |Migrations? )/;
  // a resource by its name, with its number in Pangolin; names: number to name
  const resource = (id, names) => names && names[id] ? `${names[id]} (resource ${id})` : `resource ${id}`;
  function pangolin(line, names) {
    const l = line.replace(/\x1b\[[0-9;]*m/g, "");
    const [t, rest] = leadTime(l);
    const m = /^\[(\w+)\]:\s?(.*)$/.exec(rest);
    if (t === null || !m) return null;
    const level = m[1].toLowerCase(), msg = m[2];
    // the last "IP: ": the email before it is whatever the visitor typed
    const ipm = [...msg.matchAll(/\bIP: ([0-9A-Fa-f:.]+?)\.?(?:\s|$)/g)].pop();
    const ip = ipm ? ipm[1] : "";
    let x = /^Username or password incorrect\. Email: (.*)\. IP: \S+$/.exec(msg);
    if (x) return { t, mark: "bad", tag: "login", ip, text: `wrong password for ${x[1]}` };
    x = /^Resource (pincode|password|code|token) incorrect\. Resource ID: (\d+)/i.exec(msg);
    if (x) return { t, mark: "bad", tag: "login", ip, text: `wrong ${x[1].toLowerCase() === "pincode" ? "PIN" : x[1].toLowerCase()} for ${resource(x[2], names)}` };
    x = /^Resource access not allowed\. Resource ID: (\d+)/.exec(msg);
    if (x) return { t, mark: "flag", tag: "access", ip, text: `not let into ${resource(x[1], names)}` };
    if (ip && /incorrect|invalid|failed/i.test(msg)) return { t, mark: "bad", tag: "login", ip, text: msg.replace(/\s*IP: \S+$/, "") };
    if (PG_START.test(msg)) return { t, mark: "restart", tag: "Pangolin", ip: "", text: "started", key: "pg-start" };
    x = /^Client added to tracking - NEWT ID: (\w+).*?Total connections: (\d+)/.exec(msg);
    if (x) return { t, mark: "good", tag: "site", ip: "", text: `connector ${x[1]} connected (${x[2]} connected)`, key: "newt:" + x[1] };
    x = /^WebSocket connection fully established and ready - NEWT ID: (\w+)/.exec(msg);
    if (x) return { t, mark: "good", tag: "site", ip: "", text: `connector ${x[1]} ready`, key: "newt:" + x[1] };
    x = /^Client (?:removed from tracking|disconnected).*?NEWT ID: (\w+)/i.exec(msg);
    if (x) return { t, mark: "info", tag: "site", ip: "", text: `connector ${x[1]} disconnected` };
    const mk = level === "error" ? "bad" : level === "warn" ? "flag" : "none";
    return { t, mark: mk, tag: level, ip, text: msg, parsed: mk !== "none" };
  }

  // ---- CrowdSec's alerts (one JSON object each, made by bouncer from its database)
  const CS = [ // what a scenario means, and what it counts
    [/^http-probing$/, "looked for pages that don't exist"],
    [/^http-sensitive-files$/, "asked for sensitive files"],
    [/^http-admin-interface-probing$/, "looked for admin pages"],
    [/^http-bad-user-agent$/, "used a scanner tool"],
    [/^http-crawl-non_statics$/, "went through pages very fast"],
    [/^http-(path-traversal-probing|w00tw00t|open-proxy)$/, "probed for a way in"],
    [/^http-(xss-prob\w+|sqli-prob\w+)$/, "tried to inject code"],
    [/^http-backdoors-attempts$/, "looked for a back door"],
    [/^http-(generic-)?(401-|403-)?bf/, "guessed passwords"],
    [/^http-dos/, "flooded the server"],
    [/^ssh-.*bf|^ssh-(cve|refused|generic)/, "guessed SSH passwords", "attempt"],
    [/^(vpatch-|generic-|appsec-generic|crs)/, "stopped by CrowdSec's web firewall"],
    [/^appsec-/, "kept hitting CrowdSec's web firewall"],
    [/cve-(\d{4}-\d+)/i, (m) => "tried a known hole, CVE-" + m[1]],
  ];
  const csName = (s) => String(s || "").replace(/^crowdsecurity\//, "");
  function csWords(name) {
    for (const [re, say, unit] of CS) { const m = re.exec(name); if (m) return [typeof say === "function" ? say(m) : say, unit || "request"]; }
    return ["", "event"];
  }
  const count = (n, unit) => n + " " + unit + (n === 1 ? "" : "s");
  function crowdsec(line) {
    let j;
    try { j = JSON.parse(line); } catch { return null; }
    if (!j || !j.scenario) return null;
    const ts = Date.parse(j.time || ""), t = isNaN(ts) ? null : Math.floor(ts / 1000);
    const tag = j.simulated ? "simulated" : j.decision ? (j.decision + " " + (j.for || "")).trim() : j.kind === "waf" ? "blocked" : "alert";
    const mark = j.simulated ? "info" : j.decision === "ban" || j.kind === "waf" ? "block" : "flag";
    const base = { t, mark, tag, ip: j.ip || "" };
    if (j.kind === "cscli") return { ...base, text: "added by hand: " + j.scenario };
    const name = csName(j.scenario), [say, unit] = csWords(name);
    const paths = (j.paths || []).map((x) => (j.site || "") + maskQuery(x));
    const what = count(j.events || 0, unit) + (paths.length ? ": " + paths.slice(0, 3).join(", ") + (paths.length > 3 ? " and more" : "") : "");
    return { ...base, text: say ? say + (j.agent ? ` (${j.agent.slice(0, 40)})` : "") + " · " + what + " · " + name : name + " · " + what };
  }
  // crowdsecSays: the same from an event's detail ("http-probing, 11 events, captcha 4h: /a, /b") or a scenario
  function crowdsecSays(detail) {
    const m = /^(.*?), (\d+) events?(?:, ([^:]+))?(?:: (.*))?$/.exec(detail);
    if (!m) return csWords(detail)[0] || detail; // only a scenario
    const [say, unit] = csWords(m[1]), end = m[3] ? " · " + m[3] : "";
    if (!say && !m[4] && m[2] === "1") return m[1] + end;
    return (say || m[1]) + " · " + count(+m[2], unit) + (m[4] ? ": " + m[4] : "") + end;
  }

  // parse: one line of the log called name
  function parse(name, line, names) {
    let it = null;
    if (name === "traefik") it = traefik(line);
    else if (name === "pangolin") it = pangolin(line, names);
    else if (name === "crowdsec") it = crowdsec(line);
    else {
      const [t, rest] = leadTime(line);
      if (t !== null) it = name === "ufw" ? ufw(rest, t) || sshd(rest, t) : sshd(rest, t);
    }
    if (!it) return { t: null, mark: "none", tag: "", ip: "", text: line, key: "", parsed: false };
    if (it.parsed === undefined) it.parsed = true;
    it.key = it.key || "";
    return it;
  }

  // group: items folded where consecutive ones share a key; each gets
  // n (lines), first and last time, and the indexes of its lines
  function group(items) {
    const out = [];
    items.forEach((it, i) => {
      const prev = out[out.length - 1];
      if (prev && it.key && prev.key === it.key) {
        prev.lines.push(i);
        prev.n++;
        if (it.t !== null) prev.last = it.t;
        if (it.kind && !prev.kind) prev.kind = it.kind;
        return;
      }
      out.push({ ...it, lines: [i], n: 1, last: it.t });
    });
    return out;
  }

  const api = { parse, crowdsecSays, group, maskQuery, shortUA, portName, leadTime };
  g.PlainLog = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);

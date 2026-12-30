# bouncer API, version 1

The page uses this API, and so can your own scripts. Every path starts with `/api/v1/`.
Requests and answers are JSON. Times are Unix seconds. A network always carries its size,
also for one address (`203.0.113.5/32`, IPv6 `/128`); the page shows one address without it.

## Who may call it

- The caller must be inside `ALLOW_NET`, judged by the connection's address. Otherwise: `403`.
- The `Host` header must be an IP address or a name in `ALLOWED_HOSTS`. Otherwise: `403`.
- The page changes things only from its own origin. A script sends a token instead:

  ```
  Authorization: Bearer <token>
  ```

  Set the token with `API_TOKEN`, or `API_TOKEN_FILE` (a file holding it). A wrong token,
  or the header while no token is set, gets `401 {"error":"wrong or missing API token"}`.
  There is no fall-back to the page check. The token never replaces `ALLOW_NET`.

```sh
curl -H "Authorization: Bearer $TOKEN" http://10.0.0.1:47233/api/v1/info
```

## Errors

Failures answer `{"error": "<what went wrong>"}` with `400` (a bad value), `401` (token),
`403` (not allowed), `404` (no such thing), `409` (already there) or `500`.
Some changes answer `200` with a `"warning"`: saved, but the firewall table was not written
yet. It is tried again within 30 seconds.

## Lists in pages

`bans`, `review`, `activity` and `neverban` answer one page when `offset` is given:
`{"items": [...], "total", "offset", "limit"}`. `limit` is 25 when left out and 200 at most. `q` searches
(case ignored), `hours` (1 to 87600) keeps the last hours. Without `offset` they answer as before.
`export=csv` sends the whole filtered list as a CSV download instead of a page. A page of `review` also has
`decided`: the last 20 of Triage's verdicts in 7 days. In a page of `activity`, an address inside a banned range
has the result `banned`.

## General

### `GET /api/v1/info`

```json
{"version": "0.2.0", "api": 1}
```

### `GET /api/v1/summary`

The header of the page: `version`, `now`, `dryRun`, `off` (turned off: no firewall table), `banned`, `newBans24h`,
`events24h` (count per kind), `pending`, `lastCheck`, `lastNewBans`, `loopAt` (when the 1 s loop last finished; old means bouncer is stuck), `sources` (each reader:
`name`, `polled`, `lastActivity`, `reads` (reads that brought lines), `lastEvent`, `events`, `error`, `errorSince` (reading the log),
`check` (`ok`, `down`, `none`: nothing to check, or empty: not checked yet), `checkText`, `checkSince`, `light`: `red` not running or unreadable, else `green`), `home` (each protected
host name: `name`, `addrs`, `lastOK`, `error`, `failingSince`), `firewall`
(`error`, `errorAt`, `applied`, `listEntries`), `dropped` (`ban`, `scan`, `country` packet
counts), `nflogDropped`, `traefikNoAgent` (Traefik logs lines but never a User-Agent), `traefikNoSite` (its log leaves out `RequestHost` or `RouterName`),
`crowdsec` (null unless `CROWDSEC` is on: `alerts24h`, `addresses24h`, `bans` and `captchas` in force now, `both`: how many of those bouncer bans too, `own`: your own addresses it blocks (`network`, `type`, `scenario`, `list`, `until`, `kind` `home` or `allowed`), `canLift`, `error`; in none of the other counts). For the Overview: `watching` (addresses with evidence below a ban now),
`sparedToday` (addresses the engine spared since midnight: bot evidence, but person signs) and `droppedToday` (`ban`, `scan`,
`country`: packets since midnight; counted from when bouncer first saw the day).

### `GET /api/v1/health`

`now`, `loopAt` and `sources` as in the summary. `routingDown`: when a site that answered in the day before last found no
route for 2 or more addresses in the last 15 minutes (Pangolin restarting; the unknown-name rules wait), 0 when none did. Cheap: the page asks for it every 2 seconds.

### `GET /api/v1/stats?days=90` or `?hours=24`

`unit` (`day`, or `hour` for `hours=24`), `perDay` (`day`: `2026-12-17`, or `2026-12-17 13:00` per hour; `byKind`, `bans`), `topIPs`, `kinds`, `ports` (last 7 days), `paths`, `users`,
`topNets`, `topCountries`, `uniqueIPs`, `owners` (who runs the attackers, the addresses and ranges a rule caught in the period; hosting providers only: `owner`, `addresses`; the 10 with most),
`homeAddrs` (attackers on other networks, homes and phones), `unknownAddrs` (owner unknown) and `suggest`: closed ports that 20 or more addresses
tried in the last day, `[{"port": "8443/tcp", "addresses": 37}]`.
For the bans made in the period: each `perDay` entry also has `bansCertain` (by a certain rule) and
`bansByHand` (the rest of `bans` were uncertain), and `byRule` (the bans by the evidence that made them, `manual` by hand); `banRules` and `banCountries` (`key`, `count`;
the rule `manual` is by hand); `reviews` (`sent` to review, and decided `bot` or `person`);
`triage` (the engine's own `bot` and `person` verdicts; its log keeps 30 days) and `wrongBans`.

### `GET /api/v1/off`

Services with bouncer off and what got through. `services`: `id`, `name`, `ports`, `offSince`.
`wouldBan`: decisions their traffic would make (as in `pending`, plus `services` and `country`).
`wouldBlock` (last 24 hours, newest first): `ip`, `country`, `by` (`its ban`, a blocklist's name,
`country blocking`), `services`, `count`, `last`. `logging`: false when `OFF_LOG_GROUP` is 0.

### `GET /api/v1/prefs`, `PUT /api/v1/prefs`

The page's choices bouncer keeps: `{"statsPeriod": "90", "activityKind": "", "activityView": "plain", "logView": "plain", "logName": ""}`.
`statsPeriod` is `24h`, `7`, `30`, `90`, `365` or `3650`; `activityView` and `logView` `plain` or `raw`; `activityKind` one of the Activity filters
(`""` for everything); `logName` a log bouncer reads (`""` for the first). PUT takes the fields to
change, checks them all before keeping any, and answers with all of them. For the new page: `theme` (`auto`, `light`
or `dark`) and the rows per list `rowsBans`, `rowsReview`, `rowsActivity`, `rowsAddress`, `rowsNever`
(`""` for the default, `25`, `50`, `100` or `200`).

### `GET /api/v1/logs`

Each log bouncer reads: `name`, `file` (the one read now), `size`, `rotated` (older copies next
to it: `file`, `size`), `total` and `error`.

### `GET /api/v1/logs/lines?name=traefik&lines=200&after=<cursor>`

`{"lines": [...], "cursor": "..."}`: the last `lines` lines (at most 1000), or with `after` the
lines written since that cursor. Pass the answer's `cursor` as the next `after`. Lines over
4000 characters are cut.
`kinds` has one entry per line: what bouncer's rules count it as (`probe`, `ssh`, …; `""`: nothing).
`countries` maps each public address in the lines to its country code. `resources` has the names of
Pangolin's resources by number (for the `pangolin` log), as Traefik's log names them.

### `GET /api/v1/activity?limit=200&kind=ssh&after=<id>`

`{"events": [...], "decisions": [...]}`. Events have `id`, `time`, `kind`, `ip`, `detail`,
`source`, `raw`, `country`. Without `after`: newest first. With `after`: events with a larger
id, oldest first; use the last id you got as the next `after`. `kind` is one of `scan`, `ssh`,
`probe`, `exploit`, `agent`, `nohost`, `web`, `login`. `limit` is at most 2000.

With `offset` (a page, see Lists in pages): events newest first without `raw`, each with `result` (what its address is now:
`banned`, `review`, `watching`, `would ban`, `ended`, `pardoned`, or empty), `score` and `worth` (what this one event adds:
100 for certain kinds, else 100 ÷ its rule's count). `kind`, `q` (address or detail), `hours` and `result` (one of `banned`, `review`,
`spared`, `watching`, `would ban`, `ended`, `pardoned`) filter. `spared`: a watched address the engine spared in the last 7 days.
`results` counts the addresses seen in the last hour by what they are now (`banned`, `review`, `spared`, `watching`, `would ban`).

### `GET /api/v1/pending`

In dry run: `{"wouldBan": [...], "protected": [...]}`, decisions the rules made but didn't apply.

### `POST /api/v1/pending/dismiss`

`{"network": "192.0.2.77"}` hides a protected row until that address or range
logs a new event. 404 when it isn't in the list.

## Triage

### `GET /api/v1/review`

`{"mode", "open": [...], "log": [...], "counts": {"bot", "person", "unsure"}, "since", "people": [...], "wrongBans": {rule: n}}`.
`open`: reviews waiting for a decision, with `network`, `created`, `rule`, `reason`, `why`, `evidence`,
`signs` (`verdict`, `why`, `personSigns`, of which the first `strong` are strong, `botSigns`, `score`, `certain`, and `wait`: false when
nothing is banned until you decide; reviews from before 0.28 lack `strong`, `score`, `certain` and `wait`), `country`, `owner`, `hosting`, `shared`, `requests`
(`time`, `host`, `path`, `method`, `status`, `proto`, `ua`), `soFar` (the bans it had on uncertain evidence, in minutes: `[1, 5, 10]`)
and `nextMinutes` (the ban your `ban` gives; 0: for good). `log`: Triage's verdicts of the last 7 days
newest first. `people`: addresses marked as people (`network`,
`why`, `until`). `wrongBans`: wrong bans per rule in the last 90 days.

### `POST /api/v1/review`

`{"network": "203.0.113.5/32", "decision": "ban" | "person"}`. `ban` bans it for `nextMinutes`; `person` lifts the short ban it
waits in, marks the address as a person for 90 days, and what it asked for stops counting. 404 when the address has no open review.

### `POST /api/v1/bans/wrong`

`{"network": "203.0.113.5/32"}`: "yes, a person". Unbans, marks the address as a person for 90 days, counts a wrong ban for
its rule, and what it asked for stops counting. Also for a ban that ended less than 30 days ago. 404 when there is none.

### `DELETE /api/v1/people?network=203.0.113.5/32`

Removes a person mark.

`GET /api/v1/summary` carries `reviews`: how many wait. Since 0.26 the engine always weighs people and bots: the `triage` setting is ignored and `engine` can only be `new`.

## Bans

### `GET /api/v1/bans`

Active bans, each with `network`, `source` (`rule` or `manual`), `rule`, `reason`, `note`,
`created`, `expires` (null: for good), `country`, `firstSeen`, `lastSeen`, `events`, `kinds`,
`coveredBy` and `protected` (why it can't be applied).

With `offset`: one page of `state` `banned` (the default), `ended` or `pardoned`, newest first by when it got there;
`q` searches the network, reason, rule, note, country and owner. `category` (`certain`, `uncertain`, `range`, `manual`: by hand)
`rule` (the evidence that made the ban: `probe`, `ssh`… or `manual`) and `network` (`hosting`, `home`: every other one) filter; each row has its `category`, `hosting` and `shared` (a network many people browse through).

### `GET /api/v1/bans/detail?network=203.0.113.5/32`

One ban with its `evidence`, `events` and `decisions`.

### `GET /api/v1/address?network=203.0.113.5&offset=0&limit=25`

Everything about one address or range:

- `network`, `country`, `owner`, `hosting`, `shared`, `blocked`, `protected`, `decisions`
- `case`: its record (`state`, `score`, `strikes`…)
- `history`, newest first: `at`, `from`, `to`, `reason` like `2nd time: 5 minutes`, `by`: `bouncer` or `you`
- `ban`, and `length` when it rests on uncertain evidence (else null): `step` (1: the first time), `minutes`, `next` (the
  minutes of the one after it) and `waiting` (each new try gets ten minutes until you decide in Review). 0 minutes: for good
- `judgement`: how the engine weighed it. While it is banned, what led to that; else the last round's. Null when nothing
  was weighed. `evidence`, `bot`, `strong`, `weak`, `result`, `score`, `certain`, `why`, and `wait`: it goes to Review and gets
  ten minutes meanwhile
- `note`: yours; a banned address's ban note until you write one
- `never`: `listed`, `kind`, `why`
- `range`: its /24 or /48 (`network`, `banned`, and `need`: that many ban the range, 0: none do); `coveredBy`: the banned range a single address lies in, or ""
- `events`: one page of its log lines (`q`, `hours`)
- `crowdsec`: null unless `CROWDSEC` is on: `blocks` on it, on a range around it or inside it, and `canLift`

### `GET /api/v1/crowdsec/blocks`

Whom CrowdSec blocks now by its own findings, newest first: `items` with `network`, `type`, `scenario`, `until`, `country` and
`both` (bouncer bans it too), and `canLift`: bouncer has a login to lift them. `404` when `CROWDSEC` is off.

### `DELETE /api/v1/crowdsec/blocks?network=203.0.113.5`

Lifts CrowdSec's block on exactly that address or range. `404` when it isn't blocked, `409` without a login
(`CROWDSEC_PASSWORD`), `424` when CrowdSec's API doesn't answer or refuses.

### `PUT /api/v1/address/note`

`{"network": "203.0.113.5", "note": "my phone?"}` keeps your note on an address (at most 2000 characters; `""` clears it). On a
banned address it is also the ban's note.

### `POST /api/v1/bans`

```json
{"network": "203.0.113.5", "expires": null, "note": "seen in the mail log", "widen": false}
```

One IPv6 address is banned with its /64, as the rules do. `widen` bans the /24 (IPv4) or /48 (IPv6) around the address. Answers `201`.
A protected address gets `400` with the reason.

### `PUT /api/v1/bans`

Same body: changes the end date or the note of an active ban.

### `DELETE /api/v1/bans?network=203.0.113.5/32`

Lifts a ban. bouncer learns nothing from it: for a person, use `POST /bans/wrong`. `404` when it isn't banned.

### `POST /api/v1/bans/unban`

`{"networks": ["203.0.113.5", "198.51.100.0/24"]}` lifts several bans at once (at most 20000), in one
table update; their strikes start over. Answers `{"unbanned": 1, "missing": 1}`: `missing` counts
those that weren't banned.

### `GET /api/v1/bans/export`

The current bans as a file: `{"bouncer": "0.12.0", "exported": 1797600000, "bans": [{"network": "203.0.113.5/32",
"reason": "...", "note": "...", "expires": 1797700000}]}`; `expires` null is for good. `?format=txt` gives one
address or range per line.

### `POST /api/v1/bans/import`

`{"name": "vps2.json", "text": "<the file>", "days": 30, "apply": false}`. `text` is an export, or a plain list (one
address or range per line; the rest of a line and `#` comments are ignored) whose bans end after `days` (1–3650,
default 30). Without `"apply": true` nothing changes. Answers `{"added": 2, "extended": 1, "skippedCount": 3,
"skipped": [{"network": "192.0.2.77/32", "why": "..."}], "applied": false}` (at most 200 skipped shown; 50000
entries, 8 MB per import). New bans are manual, reason `imported: …`, note `imported from <name>` (reason and
note cut to 200 and 500 characters); an end more than 10 years ahead becomes 10 years. An address banned already
keeps the later end. Applying is one transaction: all of it or nothing.

### `GET /api/v1/suggestions`, `POST /api/v1/suggestions`

`{"suggestions": [{"pattern": "/env.js", "addresses": 7, "networks": 6, "examples": ["/env.js"], "last": 1797600000}],
"learned": [{"pattern": "/x/", "time": 1797600000, "addresses": 4}]}`: probe patterns learned from banned scanners
(worked out every 10 minutes), and the last ones added by themselves (`learnAuto`). POST
`{"pattern": "/env.js", "action": "add"}` puts a suggestion on the probe list; `"action": "never"` keeps it from being
suggested again. 404 when it isn't suggested.

## What it learned

### `GET /api/v1/learned`

What bouncer learned from people, once a night at 04:00 and from your "yes, a person":

```json
{"limits": [{"rule": "nohost", "yours": 20, "seconds": 3600, "now": 5, "most": 2, "days": 41, "held": false}],
 "normal": [{"host": "chat.example.com", "page": "/api/ios/config", "who": "home", "added": 1797600000, "used": 1797700000}],
 "patterns": [{"pattern": "/config.js", "page": "/config.json", "host": "chat.example.com", "who": "login", "at": 1797600000, "back": false}],
 "changes": [{"at": 1797600000, "rule": "nohost", "was": 6, "now": 5, "most": 2, "undone": false}]}
```

`limits`: per rule that learns (`nohost`, `nohostOwn`, `web`, `burst`; those that are off are left out) your count (`yours`), the one in
force (`now`), the most a person did in that time and the days that shows; `held`: you undid it. `normal`: requests your people make that your
sites refuse, the last used first; they count against nobody. `patterns`: probe patterns bouncer dropped, as a person asked for `page`.
`who` says what showed that it was a person: `home`, `allowed`, `login` or `you`. `changes`: 30 days, newest first; `undone`: by you.

### `POST /api/v1/learned`

`{"action": "undo", "rule": "nohost"}` brings your count back and holds it; `"learn"` lets it learn again.
`{"action": "forget", "host": "chat.example.com", "page": "/api/ios/config"}` takes a request off the list, and
`{"action": "back", "pattern": "/config.js"}` puts a pattern back on the probe list, both for good. Answers what `GET` does. 404 when
there is no such thing.

## Allowlist

### `GET /api/v1/allow`

`{"list": [{"network", "note", "on", "until", "addrs", "checked", "error"}], "protected": [{"network", "why"}]}`: the allowlist and, read-only, what else is protected. For a host name, `addrs` holds the networks it resolved to (`/32`, IPv6 `/64`), `checked` its last good lookup and `error` why the last one failed.

### `POST /api/v1/allow`

`{"network": "198.51.100.0/24", "note": "office"}`, or a host name: `{"network": "home.example.com"}`, looked up now and every 5 minutes. Lifts any ban it overlaps. `expires` (unix seconds, optional) ends an address or range on that date; left out or null: always. A date that has passed, or a date on a host name, is a 400. An entry that ended is removed.

### `DELETE /api/v1/allow?network=198.51.100.0/24`

## Never ban

### `GET /api/v1/neverban`

`{"entries": [{"entry", "kind", "note", "until", "on", "addrs"}]}`: everything bouncer never bans, in one list. Kinds: `allowed` (the allowlist, until `until` when it has an end; PROTECT and the page's protected entries), `person` (you said so, until `until`), `home`, `mail provider` (while this server receives mail), `regular` (answered on 3 days in 30) and `reserved` (private ranges). Allowed, home, mail provider and reserved are never banned or reviewed; a person or a regular visitor is spared by the uncertain rules and goes to review on a certain one.

### `GET /api/v1/neverban?network=203.0.113.5`

`{"network", "listed", "kind", "why"}`: whether one address or range is on the list, and why.

## Off, Watch, Enforce

Every switch has three positions: `off` (nothing is banned; for everything, the firewall table is deleted), `watch` (what would be banned is listed, nothing is dropped) and `enforce`. There is one for everything (`all`), one per rule (`rule:<key>`, the keys of `rulesOff`) and one per port of a service (`port:443/tcp`). The strictest along the chain applies. For a service, Off means its traffic isn't judged at all, and nothing is listed for it; Watch lists what it would ban.

### `GET /api/v1/modes`

`{"all": {"mode", "since", "beforeOff"}, "rules": {"ssh": "enforce", …}, "ports": {"443/tcp": {"mode", "since", "onSince"}}}`

### `PUT /api/v1/modes`

`{"scope": "rule:ssh", "mode": "watch"}`. Answers `{"ok": true, "banned": n, "warning": "..."}`: Enforce for everything or for a rule runs the rules at once, and `banned` is how many bans that gave. The older switches still work and are the same switches: dry run is `all` in Watch, `POST /api/v1/power` is `all` Off (turning it on goes back to the mode before), `rulesOff` and `rulesWatch` in the settings are the rules, and a service's `bouncer` switch is its ports' Watch.

## Services

A service is a set of ports. Connections to them are never scans. Each says whether country
blocking (`country`) and blocklists (`lists`) apply to new connections to it. Bans apply to
every port.

### `GET /api/v1/services`

```json
{
  "services": [
    {"id": "fwd:10.9.0.2", "name": "Forwarded to 10.9.0.2", "source": "forward",
     "ports": ["25/tcp", "587/tcp"], "country": true, "lists": true, "gone": ["110/tcp"]}
  ],
  "new": ["25/tcp", "587/tcp"],
  "error": "",
  "read": {"listed": true, "natRules": 18, "forwarded": 12, "listening": 4, "checked": 1797843600}
}
```

`source` is `forward` (found in the NAT rules), `listening` (a socket on the host) or
`manual` (added by you). `gone`: found before, not now; they stay open for 24 hours.
`overridden` (only when set): found ports where a service you added decides the switches, as `{"port": "25/tcp", "by": "<name>"}`. `new`: found ports you haven't answered for yet. `error`: why finding services failed
(the last good result is kept).
`read`: what the last search read: whether the NAT rules could be listed, how many rules, and how many forwarded and listening ports were found. `checked`: when that search ran (unix seconds; left out before the first). Forwards written by iptables-nft (UFW, Docker) have no visible destination: their `id` is `fwd:firewall` or `fwd:docker`.

### `POST /api/v1/services`

```json
{"name": "Mail", "ports": "25/tcp, 465/tcp, 587/tcp, 8000-8010/tcp", "country": false, "lists": true}
```

Adds a service. Answers `201 {"service": {...}}`.

### `PUT /api/v1/services`

`{"id": "...", "name": "...", "country": false, "lists": true}`, and for an added service
also `"ports"`. For a found service the name and switches are kept per port, so they stay
when a forward gets a new destination.
Both take `"bouncer": false` to turn bouncer off for the service (left out: unchanged); services
in `GET /api/v1/services` carry `bouncer`, `offSince` and `onSince`.

### `DELETE /api/v1/services?id=manual:3`

Only added services. A found one answers `400`.

### `POST /api/v1/services/answer`

`{"ports": ["25/tcp", "587/tcp"], "exempt": true}`: the answer to "new forwarded ports:
exempt them from country blocking?". `exempt: false` keeps country blocking on them.

## Settings

### `GET /api/v1/settings`

All rule settings. Each rule is `{"count": n, "minutes": m}`; count 0 turns it off:
`scanPorts`, `scanEvents`, `ssh`, `probe`, `web`, `login`, `trap`, `nohost`, `exploit`,
`agent`, `sshUser`, `nohostOwn` (unknown names under `ownDomains`), `trapName` (requests for `trapNames`), `waf` (different requests CrowdSec's web firewall blocked). `burst` is `{"count": 10, "seconds": 2}` (2–1000 within 1–60 seconds, 0 off). `learnAuto` (false): add suggested probe patterns by themselves. Lists: `ownDomains`, `trapNames` (names or `*.name`), `probePaths`, `webIgnore`, `trapPorts`, `catchAll`,
`exploits`, `agents`, `sshUsers`, `webCodes`, `protect`, `countries`. `countryMode`: `block` (drop the countries) or `allow` (drop every other country). Others: `dryRun`,
`rangeIPs`, `rangeDays`, `escalate`, `firstDays`, `secondDays`, `homeFirstDays`, `homeSecondDays`, `scanRate`, `scanBurst`. `unsureMinutes` (`[1, 5, 10, 1440, 4320, 43200]`): how long the six bans on uncertain evidence last.
`learnLimits` (true): adjust the counts of unknown names, error answers and bursts every night; false leaves them as they are. `noUpdateCheck` (false): don't ask GitHub for newer versions. `rulesOff`: the rules switched off,
by setting name (`scanPorts` … `trapName`, `burst` and `range`); they keep their numbers. `botSigns`: how much each
bot sign weighs in the new engine, `less` (×1.25 each, ×2 at most), `normal` (×1.5, ×3; the default) or `more` (×1.75, ×3.5).

### `GET /api/v1/settings/levels`, `PUT /api/v1/settings/levels`

`[{"id": "web", "name": "Web", "level": "normal"}, …]` for `web`, `logins`, `ssh` and `firewall`: `careful` (twice the
default counts), `normal` (the defaults), `strict` (half, at least 1) or `custom` (a count was changed). `PUT`
`{"web": "strict"}` sets those counts, with the default minutes, and saves like `PUT /api/v1/settings`.

### `GET /api/v1/settings/defaults`

The settings a new install starts with. The page compares them with the saved settings to offer
what a newer version changed (an update never changes saved settings).

### `PUT /api/v1/settings`

Send the fields to change; the others keep their value. Checked: `ssh`, `web` and `login` need a count of at least 2; `unsureMinutes` six numbers, none lower than the one before; `trapPorts` like `23/tcp` or `8000-8010/tcp`; `webCodes`
400–599; `scanRate` 1–1000 and `scanBurst` from the rate to 5000; `protect` addresses,
networks or host names; `countries` ISO codes (`NL`); `countryMode` `block` or `allow`; `rulesOff` known rule names only. New entries of `probePaths`, `exploits`, `agents`, `webIgnore` and `protect` that match every visitor
are refused (`400`, with which one and why); those saved before stay. Answers
`{"settings": {...}, "banned": n, "warning": "..."}`.

### `POST /api/v1/traps/suggest`

Asks crt.sh for the names under the saved `ownDomains` and answers `{"names": [{"name", "until",
"expired", "suggest", "why"}]}`. `suggest` is true only for a name whose certificates all expired, not
served by Traefik within 30 days, and not a trap, a protected host name, one of the domains or `www.`;
else `why` says which: `trap`, `home connection`, `served`, `valid certificate`, `your domain`. 400
without domains; 424 when crt.sh fails. Can take a minute.

### Mail providers

- `GET /api/v1/cloudflare`: `{"on", "networks", "updated", "error"}`: whether Cloudflare's networks are never banned.
- `PUT /api/v1/cloudflare`: `{"on": true}`. Off by default.
- `GET /api/v1/mailproviders`: `{"active": bool, "providers": [{"id", "name", "on", "networks", "updated", "error"}]}`. `active`: this server receives mail (25/tcp is a service), so the networks of the providers that are on are allowed.
- `PUT /api/v1/mailproviders`: `{"id": "proton", "on": true}`. Ids: `google`, `microsoft`, `apple`, `proton`, `yahoo`, `zoho`.
- `POST /api/v1/mailproviders/refresh`: looks up every provider that is on again.

### `POST /api/v1/power`

`{"on": false}` turns bouncer off: its firewall table is deleted and stays deleted, also after a
restart, until `{"on": true}`. Logs are still read. Answers `{"off": bool}`.

### `GET /api/v1/countries`

`[{"code": "NL", "name": "Netherlands"}, ...]`, empty until the country database is downloaded.

## Blocklists

- `GET /api/v1/blocklists`: `{"lists": [{"id", "name", "url", "on", "builtin", "entries", "updated", "tried", "error", "dropped"}], "firewall": {"entries", "error", "applied"}}`
- `POST /api/v1/blocklists`: `{"name": "...", "url": "https://..."}` → `201 {"id": n}`; `409` when already added.
- `PUT /api/v1/blocklists`: `{"id": n, "on": true}`
- `DELETE /api/v1/blocklists?id=n`: only lists you added.
- `POST /api/v1/blocklists/refresh`: fetches every list that is on.

## Alerts

- `GET /api/v1/notify`: `{"ntfy": bool, "ntfyHost": "...", "ntfyToken": bool, "discord": bool}`. Secrets are never sent back.
- `PUT /api/v1/notify`: `{"ntfyURL": "...", "ntfyToken": "...", "discordURL": "..."}`; a field left out keeps its value, `""` clears it.
- `POST /api/v1/notify/test` `{"channel": "ntfy"|"discord"}`: sends "bouncer test alert" to that channel; `400` when it has no address.
- `POST /api/v1/notify/summary` `{"channel": "ntfy"|"discord"}`: sends the summary of the last 24 hours to that channel now. The morning summary still goes out as usual.

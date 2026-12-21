<p align="center"><img src="web/static/icon.svg" alt="" width="112" height="112"></p>

<h1 align="center">bouncer</h1>

Keeps repeat attackers off a VPS.

bouncer reads the server's logs: failed SSH logins, Traefik's access log,
Pangolin's failed logins, and the connections UFW blocked (UFW's log). It decides who keeps coming back and bans them in an nftables
table of its own. It can also block whole countries, except for the services
you choose. A web page, reachable only through your tunnel, shows statistics,
every ban with the reason and the log lines behind it, and lets you change
every setting. Scripts can do the same through an API.

It was made for a [Pangolin](https://github.com/fosrl/pangolin) VPS, but works on
any Linux server with nftables.

## What it does

| Rule | Default | Read from |
|---|---|---|
| **Port scan** | 5 different closed ports within 10 minutes, or 30 connections to closed ports within 60 minutes | UFW's log (`/var/log/ufw.log`) |
| **Trap port** | 1 connection to a port nobody has a reason to try here (telnet, SMB, RDP, databases…) within 60 minutes | UFW's log |
| **SSH** | 5 failed logins within 10 minutes | `/var/log/auth.log` |
| **Unused user name** | 1 login as a user that doesn't exist and is on the list (`admin`, `test`, `pi`…) within 60 minutes | `/var/log/auth.log` |
| **Probe** | 1 request for a path like `/.env` or `/wp-login.php` within 60 minutes | Traefik's access log |
| **Exploit string** | 1 request with `${jndi:`, `../`, `/etc/passwd` and the like in its path or query | Traefik's access log |
| **Scanner tool** | 1 request from zgrab, masscan, nuclei, sqlmap and the like, by User-Agent | Traefik's access log |
| **No matching site** | 2 requests within 60 minutes for a site this server doesn't have (the bare IP, someone else's domain); unknown names under *your domains*: 10 within 10 minutes | Traefik's access log |
| **Web errors** | 40 answers 400, 403 or 404 within 10 minutes, when they are more than the requests the sites answered for that address in that time | Traefik's access log |
| **Failed logins** | 10 failed logins within 15 minutes: Pangolin's, and a wrong password at Vaultwarden, Immich, Jellyfin, Overseerr, Paperless or SOGo (see below) | Pangolin's log, Traefik's access log |
| **Trap name** | 1 request for a name on your *trap names* list (`test.example.com`, or `*.test.example.com` for every name under it) | Traefik's access log |
| **Several kinds** | 2 different kinds of attack within 60 minutes (scans, SSH, probes, exploit strings, scanner tools, unknown sites) | all of the above |
| **Bad range** | 5 banned addresses in one /24 within 30 days → the whole /24, only at hosting providers | bouncer's bans |

A failed app login is a POST to the app's own login address that gets its
answer for a wrong password. Other refused requests from an app (an expired
session, say) never count as a login.

| App | Login address | Wrong password |
|---|---|---|
| Vaultwarden | `/identity/connect/token` | 400 |
| Immich | `/api/auth/login` | 401 |
| Jellyfin | `/Users/AuthenticateByName` | 401 |
| Overseerr, Jellyseerr | `/api/v1/auth/local` | 403 |
| Paperless | `/api/token/` | 400 |
| Paperless | `/accounts/login/` | 200 (the form again; a good password redirects) |
| SOGo (mailcow) | `/SOGo/connect` | 403 |

IPv6 addresses are counted and banned per /64. One web request counts once, as
the first that fits: trap name, exploit string, scanner tool, probe, no matching site, web error.

Rule bans get longer each time an address comes back. How long depends on who
runs the network (DB-IP's network-owner data):

- **Hosting providers** (Google, Amazon, DigitalOcean, OVH, Hetzner and the
  like: machines, not people): 30 days, then a year, then for good.
- **Home and mobile networks, and unknown owners:** 3 days, then 30 days each
  time, never for good. Their addresses go to someone else within days, and a
  long ban would land on that person.

Each ban counts the packets it drops (the Ban list shows "blocked 12 packets,
last 2 h ago"), so you can see which bans matter. Neighbouring bans merged into
one range share their count. On a kernel that can't count per ban the table is
written without, and nothing is shown.

A /24 is banned only at a hosting provider, and gets the short lengths: many
people can share a range. Bans you add by hand never end unless you give them
an end date.

Every number and list can be changed on the page (Settings), and each rule has a
switch in front of it: a rule switched off keeps its numbers for when you switch
it on again. A count of 0 also turns a rule off. SSH, web errors, failed logins and several kinds need at least 2.
bouncer starts in **dry run**: the rules only list what they would ban until you
press *Start enforcing*.

Never banned: private networks, loopback, 100.64.0.0/10, link-local, the
addresses and host names in `PROTECT` and on the page (Settings, Protection),
the allowlist (addresses, networks and host names), and the sending networks of
the mail providers you allow while the server receives mail (see below). A host
name, such as the dynamic DNS name of your home connection, is looked up every
5 minutes. When it moves, the old address stays
protected for 24 hours. If the lookup fails, the last known address stays
protected. Unbanning is a pardon: an address is only banned again for new
offences.

When a rule fires on a protected address, the Ban list tab shows it under
"Would be banned, but protected" for as long as the rule still fires. Dismiss a
row to hide it until that address does something new.

### Not banning legitimate visitors

The rules are strict where only attackers go, and patient where real people
and servers can make mistakes:

- **One hit is enough** for a trap port, an exploit string, a scanner tool or
  an SSH login as an unused user name: nobody does those by accident.
- **Unknown names under your domains** (Settings, Web, *Your domains*) count at
  a higher bar than the bare IP: mail servers fetch `mta-sts.<domain>`, phones
  try `autodiscover.<domain>`, people mistype a subdomain.
- **Your own sites are never unknown names.** bouncer remembers every name a
  site of yours answered for in the last 30 days (a route of its own, not
  Traefik's built-in ones; it also reads them from the end of the log at
  start). When Pangolin restarts, Traefik briefly has no routes and its visitors
  look like someone guessing names. Once 2 or more addresses ask for a site that
  answered in the day before and find no route, every unknown-name rule waits
  until 15 minutes after the last such request, and the top of the page says so.
- **Lifting many bans at once:** filter the Ban list by rule, by when it was
  banned or by text, then use *Unban all shown*.
- **Moving bans to another bouncer:** *Download list* on the Ban list saves every
  current ban (address, reason, note, end) as a file; *Import list* on the other
  bouncer reads it back. It also takes a plain list, one address or range per
  line (a comma or semicolon after it is fine), and asks how long to ban those. Before anything changes it says how many
  bans it adds and makes longer, and what it skips: protected addresses, ended
  bans and addresses already banned for at least as long. Imported bans count
  as added by hand, keep their end date, and never shorten a ban.
- **Learning probe patterns:** every 10 minutes bouncer looks at the "not
  found" paths of the last 30 days. A path becomes a suggestion (Settings, top)
  when addresses banned by a clear rule (probe, exploit string, scanner tool,
  trap port or name, SSH, port scan) asked for it from at least 3 different
  networks. A probe pattern matches every path that starts with it, so a
  suggestion must not start any path a user asked for or any of your sites
  answered (bouncer remembers answered paths since it started, and reads back
  the end of Traefik's log at start). Only files (`/env.js`) and hidden or
  deeper folders (`/.config/gcloud/`, `/app/assets/`) are suggested, never a
  bare word like `/api`. *Add* puts one on the probe list, *Never suggest*
  drops it for good. With *Add suggested probe patterns by themselves* on (off
  by default), bouncer adds up to 5 per run itself, only those that look like
  scanner targets (hidden files and folders, `.env`, `.sql`, `.bak`, `.zip`,
  `.php` and the like), and lists the last few under the probe list; the rest
  waits for you. Bans by the weaker rules (web errors, unknown names, bursts,
  ranges), and probe bans only learned patterns explain, never teach it, so it
  can't feed on its own results.
- **Remembered choices:** the Statistics period, the Activity filter and the log
  last opened are kept by bouncer, so every browser opens on them.
- **Probe patterns that match a file ending** (`*.php`, `*.zip`) count only when the
  file doesn't exist (404), so PHP apps such as Nextcloud never trip them. Paths
  on the *never web errors* list (Nextcloud's `/remote.php/dav/` by default) never
  count as probes at all: a file there can have any name.
- **401 answers don't count** as web errors: apps with an expired login retry
  them without end.
- **Trap names:** a name on the *trap names* list bans whoever asks for it,
  routed or not. Bots only ask for names they can find: give the name a DNS
  record pointing at this server (a wildcard record does) and a certificate of
  its own, for instance as a Pangolin resource. Certificates are published, and
  bots try new names within minutes. Names covered only by a wildcard
  certificate are never published, so nobody comes.
  A `*.` trap name that covers one of your sites is refused (its visitors would
  be banned); list a decoy site on its own if it only exists to be a trap.
  *Find unused names in the certificate logs* (under the list) asks crt.sh
  which names under *your domains* had certificates. It suggests only names
  whose certificates all expired and that Traefik hasn't served within 30 days,
  never a trap, a home-connection name or `www.`: scanners still know them, and
  nobody else uses them. *Add* puts one in the list; save to use it. crt.sh is
  asked only when you click.
- **Regular visitors aren't banned by mistake:** an address your sites
  answered on 3 different days within 30 days (an IPv6 /64 counts as one) is
  not banned for refused requests, bursts, failed logins, unknown names or
  several kinds of attack; an alert says so, and you can ban it by hand. Probes,
  exploit strings, scanner tools, traps, SSH and port scans still ban it. The
  days are kept in bouncer's database.
- **A probe path your site really has doesn't ban:** when your sites answered a
  path for at least two other addresses (an app's own `/admin/`, say), asking
  for it is no probe. Hidden files (`/.env`, `/.git`) always count. bouncer
  learns the answered paths from the end of Traefik's log at start, and as
  they come.
- **Someone using a site isn't banned for its errors:** web errors ban only
  when they outnumber the requests your sites answered for that address in the
  same stretch. A Plex TV asks for things the server may not have, but among
  hundreds of answers; a scanner gets almost nothing but errors. bouncer keeps
  these answers for 7 days, in memory, and reads them again from the end of
  Traefik's log when it starts.
  This makes web errors the soft rule: a scanner that also asks for pages your
  sites answer can stay below it. Probes, exploit strings, scanner tools,
  unknown names and trap names don't depend on it and ban at once.
- **Mail providers** (Allowlist tab): while the server receives mail (25/tcp is
  a service), the networks Google and Microsoft send mail from never get banned
  or blocked. They come from the providers' own SPF records and are checked
  daily. Apple iCloud, Proton, Yahoo and Zoho can be switched on. A server
  without mail ports gets none of this.
- **Nobody can name someone else.** For web requests bouncer takes the address
  that connected to Traefik (`ClientAddr`), never one a request claims in an
  `X-Forwarded-For` header. bouncer is made for sites visitors reach directly:
  behind a proxy or CDN such as Cloudflare, the address that connects is the
  proxy's, and bouncer would ban the proxy.

### Triage: people or bots

When a rule that needs a count trips (failed logins, unknown names, error
answers, refused requests, several kinds), Triage looks at what the address
did in the last 24 hours and decides. Logins and known apps are kept in the
database for that day, so a restart doesn't forget them.

- **Bot**: banned. Two or more bot signs and no answer from your sites: a
  hosting network, never HTTP/2, plain http only, a crawler or tool
  User-Agent or none, port scans or SSH tries, three or more unknown names
  under your domains. Research scanners (Censys, Shodan, Palo Alto…) are bots
  outright. A ban from signs alone gets the short (home network) lengths.
- **Person**: spared. It logged in at one of your apps, got answers from your
  sites with their page assets, is a known app or server (Matrix servers,
  Let's Encrypt, mail, calendar and the Jellyfin, Bitwarden, Home Assistant and
  Immich apps), is a regular visitor, or you marked it as a person.
- **Unsure**: left alone and put on the **Review** tab, with one alert (at
  most one every 10 minutes). You choose *Ban* or *It's a person*. If it keeps
  going, 3 times the rule's count, it is banned anyway.

With Triage on, a request that reaches none of your sites, on the bare IP or a
name that isn't yours, for anything but `/`, favicon, robots, sitemap or
`/.well-known/`, bans at once (the *stray* rule). Your own domains are left
out: a phone with an old bookmark asks those.

Settings → Enforcement has three positions: **Off** (the rules ban as before),
**Trial** (the default: the rules ban as before, and the Review tab shows what
Triage would have done) and **On**. Switch whenever you like; bans, reviews
and marks stay. *It's a person* protects an address from the uncertain rules
for 90 days in every position.

Every ban has a **Wrong ban** button: it unbans, marks the address as a
person, and counts the mistake against the rule. The Review tab lists the
counts, so you see which rule is too tight.

### The new engine

Since 0.23 a new decision engine decides; the rules above run beside it in
Watch and ban nothing. It scores the same events: certain evidence (a probe path, an exploit
string, a trap, an unused SSH user, a stray page, a range) counts 100 at once;
the rest counts 100 divided by its rule's count, ×1.5 for each bot sign (×3 at
most; the `botSigns` setting makes that less, ×1.25 up to ×2, or more, ×1.75 up to ×3.5). At 100 it bans, unless person signs say otherwise: a login, your mark or
a regular visitor sends certain evidence to review and spares the rest; a known
app or answered pages send uncertain evidence to review.

Three things differ from the rules: an address waiting for a review is never
banned for going on (only certain evidence bans it); a stray page always
counts, Triage on or not; and the Triage setting only applies when the rules
decide.

Every address where the two would decide differently is kept for 30 days. The
daily summary lists them, and `GET /api/v1/shadow?days=7` returns them all.
To let the rules decide again, at once: `PUT /api/v1/settings` with
`{"engine": "rules"}` (and `"new"` to switch back).

Every address with a score of 50 or more gets a record with its score, for the
address page to come; one that stays quiet is forgotten after 30 days.

### Going back to 0.19.1

Until the redesign is finished, every setting is also kept where 0.19.1 reads
it: the allowlist, the people you marked, the Off button, the service switches,
dry run and the rules switched off. A rule or service in Watch is off to
0.19.1. To go back, run the `0.19.1` image on the same database; what 0.19.1
doesn't know (Watch per rule, the records, the new engine) is left alone and
comes back with a newer version. Each upgrade also left a copy of the database
from before it (`bouncer.db.pre-0.20` and on).

### Services

bouncer needs to know which ports are in use: connections to them are not
scans, and each service decides whether country blocking and the blocklists
apply to it. It finds them by itself, every 5 minutes:

- **forwarded ports**, from the NAT rules UFW and Docker wrote (`nft list table ip nat`,
  read only), grouped by where they go: "Forwarded to 10.0.0.2". Rules written
  by iptables-nft (UFW's `before.rules`, Docker) don't show where they go, so
  those are grouped as "Forwarded by the firewall" and "Published by Docker";
- **listening ports** of the host itself, such as SSH: "Listening: 22/tcp".

You can add services by hand on the Services tab, with a **Mail preset** for
the usual mail ports. Per port, a service you added wins over a forward, and a
forward over a listening socket.

Your choices are kept per port, so they stay when a forward gets a new
destination. A port that disappears (a firewall reload, a recreated container)
stays open for 24 hours. When new forwarded ports turn up, the page asks once
whether to exempt them from country blocking. Ports that many addresses try
show up on the Statistics tab with *Add as service*.

Bans apply to every port, unless bouncer is off for the service.

#### bouncer off for a service

Each service has a **bouncer** switch. Turned off, nothing bouncer does applies to
that service's ports: banned addresses, blocklists and country blocking all let
connections through, while every other port stays protected. bouncer goes on
reading the service's log (sshd's for the SSH port, Traefik's and Pangolin's for
Traefik's port) and lists on the Ban list what its traffic would ban, and who got
through in the last 24 hours that a ban, a blocklist or country blocking would
have stopped. The firewall logs those (at most 6 a minute per address) to the
`OFF_LOG_GROUP` NFLOG group. Traffic from while it was off never leads to a ban,
also not after you turn bouncer on again. The top of the page says which
services have bouncer off. Both lists show only while bouncer is off for a service.

All sites behind Pangolin share Traefik's port, so bouncer can only be off for all
of them at once: the firewall can't tell which site a connection is for.

### Country blocking

On the Blocklists tab you choose countries, in one of two modes:

- **Block these countries:** new connections from them are dropped.
- **Allow only these countries:** new connections from every other country are dropped.

*Select all* and *Select none* help with long lists (*Select all* takes the
countries the search shows). Either way, services where country blocking is off
stay reachable from everywhere: forward your mail to a server at home and its
ports stay open to all, while the rest of the server is closed. Off until you
choose a country; with no country chosen nothing is blocked, in either mode.
Your home connection, the allowlist and protected networks are never blocked;
the page warns when your home address would be.

### Blocklists

bouncer can also drop new connections from public lists of known bad networks.
Switched on by default:

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), IPv4 and IPv6: hijacked and criminal networks
- [blocklist.de](https://www.blocklist.de) SSH: addresses reported for SSH attacks in the last 48 hours

Ready to switch on (off by default, they are larger):

- [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1): a combination of well-kept lists
- [CINS Army](https://cinsscore.com/#list): addresses with a poor CINS score
- [Emerging Threats compromised](https://rules.emergingthreats.net/): known compromised hosts

Add your own lists on the Blocklists tab: any URL with one address or network
per line. Lists are fetched once a day; a failed fetch keeps the last good copy.
Protected networks and the allowlist are never blocked, whatever a list says.
A service can be exempted from the blocklists.

### Alerts

Optionally bouncer sends a message to an [ntfy](https://ntfy.sh) topic or a
Discord webhook (Settings, with test buttons), once per problem: a log that
can't be read, a program behind one that stops (sshd, Traefik, UFW), a firewall table that can't be written, a
home name that stops resolving, or country blocking that can't be built. It also
says when visitors of your sites have found no route for 5 minutes (Pangolin down or
restarting), and when they find one again. A
message follows when it is fixed. It also tells you when someone logs in over
SSH from an address that hasn't in 90 days (your home connection excepted).

Bans that could hit a legitimate person or server are reported right away,
with the reason, the country, how long, and a link to the page to lift them:
failed logins, web errors, unknown names under your domains and bad
ranges. Bans for clear attacks (probes, exploit strings, scanner tools, trap
ports, port scans, SSH) only appear in the summary, sent every morning at 8
for the last 24 hours. It starts with what needs you (protected addresses that
set off a rule, problems, dry run, suggested probe patterns), then groups the
new bans by what they were after (`/wp-…` WordPress, `/boaform/…` router
logins, a scanner tool), the countries and networks they came from (Google,
DigitalOcean: DB-IP's network-owner data), and the active bans,
those that ended, how many bans blocked traffic and the packets dropped.
Nothing to say, no message. *Send
summary to Discord* (or ntfy) under Alerts sends it right away.

### Logs and their rotation

The Logs tab shows each log bouncer reads as it is written: the last 200 lines,
then new ones every 2 seconds, with a filter and a pause button. A dot at the
top of the page opens its log. Above the lines: the size of the file and of its
older copies next to it (`access.log.1`, `auth.log.2.gz`), with a warning past
1 GB. The page shows whole lines of auth.log too, so keep it behind your tunnel.

**Plain** (on by default, remembered) shows each line as a short sentence: the time
in your browser's time zone, a mark (✗ failed, ✓ worked, ⛔ blocked, ⚑ worth a look,
↻ restart), the address with its country, and what happened, such as
`✗ SSH 203.0.113.5 (CN) wrong password, unknown user "admin"`. Lines that belong
together fold into one: a cron task's open and close, the same blocked packet
repeated (`×6 in 1 s`), a Pangolin restart. A line bouncer's rules count gets a red
edge and says what it counts as. Click a line for the raw lines behind it. In the
plain view, query values whose name says they are secret (token, key, password,
session, …) show as `•••`; the raw view shows lines exactly as they are written.
Lines the plain view doesn't know are shown in grey as they are.

The **Activity** tab has the same **Plain** switch (also on by default and
remembered on its own): each event as that short sentence instead of its raw
line, with the same `•••` for secrets, and the same event from one address
repeated folds into one (`×6 in 2 min`). Click it for the raw lines. Events
whose line it doesn't know show bouncer's own summary.

bouncer only reads logs; rotating them is the server's job. sshd's and UFW's
logs are rotated by the system, and Pangolin rotates its own. Traefik's access
log grows without end: save this as `/etc/logrotate.d/traefik` on the server,
with the path to your Traefik log folder:

```
/path/to/pangolin/config/traefik/logs/access.log {
    daily
    maxsize 100M
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
```

It rotates daily, or sooner once the log passes 100 MB when logrotate runs, and
keeps 7 compressed copies. `copytruncate` empties the file in place, so Traefik
needs no restart and bouncer carries on from the start of the file. Check it
with `logrotate -d /etc/logrotate.d/traefik`.

## How it works with UFW and Docker

bouncer never runs `ufw` and never changes UFW's or Docker's rules; it only
reads the NAT rules to find forwarded ports. Everything it does is in one
table, `inet bouncer`, which it rewrites in one step from its database. Its
chain hooks in at `prerouting`, before Docker's port forwarding, so it also
covers ports Docker publishes (those bypass UFW). In order:

1. the allow set (protected networks and the allowlist) is accepted;
2. banned addresses and ranges are dropped, every packet;
3. blocklist networks are dropped, new connections only, except to services exempted from the blocklists;
4. country blocking: new connections from blocked countries (or, in allow mode, from every country not allowed) are dropped, except to services exempted from country blocking;
5. only with `NFLOG_GROUP` set: a new connection to a port that is not a service
   is logged to that NFLOG group (at most 10 per minute per address), where
   bouncer reads it as a scan. UFW still drops it as before.

By default bouncer reads scans from UFW's own log instead: every new inbound
connection UFW blocks (`[UFW BLOCK]`, TCP with SYN and UDP) counts. Leftover
packets of the server's own connections, which UFW also blocks and logs, don't.
UFW logs at its default level (`low`); check with `sudo ufw status verbose`
(`Logging: on`). Ports Docker publishes bypass UFW, so connections to them are
never scans.

The table is gone after a reboot until bouncer starts again; it writes it at
start and every 10 minutes. If bouncer stops, the last table stays in place.
To remove it by hand: `nft delete table inet bouncer`.

Outside your server bouncer connects only to: the blocklist URLs, db-ip.com
(country and network-owner data, monthly), crt.sh when you ask it for trap
names, GitHub 4 times a day to see whether a newer release is out (Settings →
Enforcement turns it off), and the ntfy or Discord address if you set one. It
sends nothing about your server but its version, in the User-Agent.

## Install

On the VPS, in the folder with Pangolin's `docker-compose.yml`:

bouncer reads log *files*. Out of the box, Traefik and Pangolin write no file
bouncer can use, so steps 2 and 3 are required: without them those rules see
nothing.

1. **SSH and UFW logs.** bouncer reads `/var/log/auth.log` and
   `/var/log/ufw.log`. On a system that only logs to the journal, install
   rsyslog: `apt install rsyslog`. Check that UFW logs: `sudo ufw status verbose`
   should say `Logging: on (low)`; if not, run `sudo ufw logging low`.
2. **Traefik access log (required for the web rules).** In
   `config/traefik/traefik_config.yml` add this block at the top level, not
   inside another block:
   ```yaml
   accessLog:
     filePath: "/var/log/traefik/access.log"
     format: json
     fields:
       headers:
         names:
           User-Agent: keep
   ```
   - `format: json` is required: bouncer can't read Traefik's `common` format.
   - `User-Agent: keep` is required for the scanner tool rule: Traefik leaves
     request headers out of its log unless they are listed. Without it the
     page warns *Traefik logs no User-Agent*.
   - The file must contain only one `accessLog:` block.

   In Pangolin's `docker-compose.yml`, mount the folder in the `traefik`
   service, so the file appears on the host:
   ```yaml
       volumes:
         - ./config/traefik/logs:/var/log/traefik
   ```
   Then `docker compose up -d` and `docker compose restart traefik` (Traefik reads
   its config only at start). Check with
   `tail -c 300 config/traefik/logs/access.log`: the line starts with `{` and
   holds `"request_User-Agent"`.

   Optional, not read by bouncer: Traefik's own log (start-up, errors) can go to
   a file in the same folder, with rotation:
   ```yaml
   log:
     level: INFO
     filePath: "/var/log/traefik/traefik.log"
     maxSize: 100
     maxBackups: 3
     maxAge: 3
     compress: true
   ```
3. **Pangolin log files (required for Pangolin's failed logins).** In
   `config/config.yml` add both lines to the `app:` block:
   ```yaml
   app:
     save_logs: true
     log_failed_attempts: true
   ```
   - `save_logs: true` makes Pangolin write its log to files in `config/logs`
     (otherwise it only prints to the container output, which bouncer can't
     read).
   - `log_failed_attempts: true` makes it log failed logins, with the address.

   Restart Pangolin: `docker compose restart pangolin`. Check with
   `ls config/logs`, and set `PANGOLIN_LOG` in `bouncer.yml` to match the file
   name; if the names carry a date, use a glob such as `/host/pangolin/*.log`
   (bouncer follows the newest file). A failed login should show a line with
   `IP:` in it; if your version writes another format, set `PANGOLIN_LOG` empty
   and open an issue with an example line.
4. **bouncer.**
   ```sh
   curl -fsSLo bouncer.yml https://raw.githubusercontent.com/tomfriart/bouncer/main/docker-compose.example.yml
   # edit LISTEN, ALLOW_NET and PROTECT, then:
   docker compose -f bouncer.yml up -d
   docker logs -f bouncer
   ```
5. **The page.** Set `LISTEN` to the server's tunnel address and allow the port
   on the tunnel interface only, e.g. `ufw allow in on wg0 to any port 47233 proto tcp`.
6. **Watch it.** Leave it in dry run for a few days. Check the Services tab:
   every port you use should be there. Check the ban list's *would be banned*
   table and the ports suggested on the Statistics tab. Then press *Start enforcing*.

### Check on your server

Some log formats can't be checked without a live server. After a few days:

- **No matching site:** a request to the server's bare IP address should show in
  Activity as *no matching site*. If Pangolin answers those with a router of its
  own, put that router's name under Settings, Web, *Catch-all routers*.
- **Scanner tools:** the page warns when Traefik logs no User-Agent (step 2).
- **Failed logins:** a wrong password on Pangolin, or on one of the apps below, should show in Activity as *failed login*.

## Configuration

bouncer has two kinds of settings. The container's **environment variables**
are read once at start: where the page listens, who may open it, where the logs
are. Everything about the rules is on the **page** (Settings and Blocklists)
and stored in the database; those take effect as soon as you save.

### Environment variables

All are optional. A variable that is set but empty counts as empty: for the
log paths that turns that reader off.

| Variable | Default | What it does |
|---|---|---|
| `LISTEN` | `:47233` | Address and port of the page and the API. Set it to the server's tunnel address, such as `10.0.0.1:47233`: bouncer runs on the host network, so `:47233` listens on every interface, the public one included. |
| `ALLOW_NET` | `10.0.0.0/8,192.168.0.0/16,fc00::/7` | Comma-separated networks whose clients may open the page and use the API. Anyone else gets 403. Set it to your tunnel, such as `10.0.0.0/24`. The default leaves out `172.16.0.0/12`, where Docker puts its containers, so a container can't reach the page; until 0.6 it was in. |
| `ALLOWED_HOSTS` | none | Comma-separated host names the page may be opened with, if you reach it by name rather than by IP address. Requests for any other name are refused (protection against DNS rebinding). IP addresses always work. |
| `PROTECT` | none | Comma-separated addresses, networks or host names that are never banned or blocked, such as `198.51.100.7, 203.0.113.0/24, home.example.net`. A host name, typically the dynamic DNS name of your home connection, is looked up every 5 minutes; its previous address stays protected for 24 hours after it moves, and the last known address stays protected while the lookup fails. More can be added on the page; these can't be removed there. A value that isn't an address, network or host name stops the start with an error. |
| `API_TOKEN` | none | Token for scripts that change things through the API (`Authorization: Bearer <token>`). Without it scripts can still read. The page itself never needs it. Use a long random string, such as the output of `openssl rand -hex 32`. |
| `API_TOKEN_FILE` | none | A file holding the token, such as a Docker secret. When set it wins over `API_TOKEN`. A missing file stops the start. |
| `OPEN_PORTS` | none | Only for updates from 0.1. bouncer finds the ports in use by itself now. If set, such as `22/tcp,443/tcp,8000-8010/tcp`, it becomes one service, "From OPEN_PORTS", on the first start. It's never added again, even after you remove that service on the page. A wrong value stops the start. |
| `SSH_LOG` | `/host/log/auth.log` | sshd's log inside the container. Empty turns the SSH reader off. |
| `TRAEFIK_LOG` | `/host/traefik/access.log` | Traefik's JSON access log inside the container. Empty turns the web rules off. |
| `PANGOLIN_LOG` | `/host/pangolin/pangolin.log` | Pangolin's log inside the container. A glob such as `/host/pangolin/*.log` follows the newest matching file. Empty: only app logins count as failed logins. |
| `UFW_LOG` | `/host/log/ufw.log` | UFW's log: blocked connections are scans. Empty turns this reader off. |
| `SSH_PORT` | `22` | The port sshd listens on. bouncer checks that something listens there, to show the sshd dot green. |
| `TRAEFIK_PORT` | `443` | The port Traefik answers HTTPS on. bouncer opens a secure connection there once a minute, without sending a request, to show the Traefik dot green. |
| `NFLOG_GROUP` | `0` (off) | Only for servers without UFW logging: an NFLOG group (such as `7`) makes bouncer's own table log new connections to closed ports and read them back as scans. With UFW's log also on, scans count twice. |
| `OFF_LOG_GROUP` | `4725` | The NFLOG group the table logs connections to, for services with bouncer off, that a ban, a blocklist or country blocking would have dropped. With `NFLOG_GROUP` set, that group is used instead. `0`: not logged (the Ban list then lists only what would be banned). |
| `NFT_BIN` | `nft` | The nft program. The image includes it; there's no reason to change this. |
| `DATA_DIR` | `/data` | Where the database (`bouncer.db`) and the country data are kept. Mount a volume here, or bans and settings are lost when the container is recreated. |
| `TZ` | `UTC` | Time zone for the morning summary (sent at 8) and the times in the container log, such as `Europe/Brussels`. The page shows times in your browser's time zone. |

Each log has a dot at the top of the page:

- **Green**: the program behind the log runs. Once a minute bouncer checks that
  sshd listens on `SSH_PORT`, that Traefik answers on `TRAEFIK_PORT`, and that
  UFW is on and logs what it blocks. None of these checks writes a line into the
  logs bouncer reads. bouncer can't see Pangolin itself: its dot is green while
  its log can be read.
- **Blue flash**: new lines came in.
- **Red**: the log can't be read, or the check failed. After 5 minutes an alert
  goes out, and another when it works again.
- **Grey**: not checked yet.

A quiet log is no problem: some logs go hours without a line. A log path that
doesn't exist yet is retried every second.

### Volumes and container settings

| In the compose file | Why |
|---|---|
| `network_mode: host` | bouncer sees real client addresses and the host's listening ports. |
| `cap_add: NET_ADMIN` | Lets it write its own nftables table and read the NAT rules and NFLOG. It changes no other table. |
| `./bouncer-data:/data` | The database: bans, settings, services, history. Before a release upgrades the database, it keeps a copy of it, once, as `bouncer.db.pre-<release>` (for example `bouncer.db.pre-0.21`). |
| `/var/log:/host/log:ro` | sshd's and UFW's logs. Mount the folder, not `auth.log` itself: logrotate replaces the file, and a file mount would keep showing the old one. |
| `./config/traefik/logs:/host/traefik:ro` | Traefik's access log. |
| `./config/logs:/host/pangolin:ro` | Pangolin's log. |

### Settings on the page

A rule's count of 0 turns it off. Its minutes are the window the count must be
reached in. These defaults apply until you change them.

**Port scans**

| Setting | Default | |
|---|---|---|
| Different closed ports | 5 within 10 minutes | an address trying many ports |
| Connections to closed ports | 30 within 60 minutes | an address trying the same closed port over and over |
| Trap ports | 1 within 60 minutes | connections to ports in the trap list that aren't a service here |
| Trap port list | telnet, SMB, RDP, VNC, databases and other ports nobody needs on this server | one per line, such as `23/tcp` or `8000-8010/tcp` |
| Log rate | 10 a minute per address, bursts of 20 | only with `NFLOG_GROUP` set: how many closed-port connections per address bouncer's table logs |

**SSH**

| Setting | Default | |
|---|---|---|
| Failed logins | 5 within 10 minutes | wrong passwords, refused keys, invalid users |
| Unused user names | 1 within 60 minutes | a login as a user that doesn't exist here and is on the list |
| Unused user name list | `admin`, `test`, `ubnt`, `oracle`, `guest`, `pi`, `user`, `postgres` and more | one per line; only counts when the user doesn't exist |

**Web** (Traefik)

| Setting | Default | |
|---|---|---|
| Probe paths | 1 within 60 minutes | requests for paths on the probe list, and requests with a made-up HTTP method (such as `ODGF`; WebDAV and CalDAV methods are real) answered 400, 403, 404, 405 or 501, also on ignored paths |
| Exploit strings | 1 within 60 minutes | requests with a string from the list in the path or query, after decoding |
| Scanner tools | 1 within 60 minutes | requests whose User-Agent contains a name from the list |
| Burst | 10 within 2 seconds | refused web requests of any kind (errors, probes, unknown names…) fired at once, when they are more than twice the answered requests of that address in that time. Scanners send a dozen in a second; people don't |
| Unknown sites | 2 within 60 minutes | requests no router took, or a catch-all router took |
| Unknown names under your domains | 10 within 10 minutes | the same, for names under *Your domains* |
| Your domains | none | domains of yours, such as `example.com`; covers every name under them |
| Trap names | 1 within 60 minutes | requests for a name on the list below |
| Trap names list | none | names nobody has a reason to ask for; `*.x` covers every name under x |
| Error answers | 40 within 10 minutes | answers with one of the error codes, when they outnumber the answered requests of that address in that time |
| Error codes | `400, 403, 404` | comma separated, 100–599 |
| Failed logins | 10 within 15 minutes | failed logins on Pangolin and the apps below |
| Probe paths list | about 150: secret files (`/.env`, `/.git`, `/.ssh`, `/.aws`, `/id_rsa`, `/wp-config`), tool settings, backups and dumps (`*.sql`, `*.zip`), `*.php` and more | `/path` matches the start, `*.ext` the end (only when the answer is 404), anything else matches anywhere |
| Never web errors | `/favicon.ico`, `/robots.txt`, `/_next/`, Nextcloud's WebDAV and share paths and more | paths whose errors are never counted, and that never count as probes |
| Exploit string list | `${jndi:`, `../`, `/etc/passwd`, `union select` and more | spaces count |
| Scanner tool list | `zgrab`, `masscan`, `nuclei`, `sqlmap` and more | |
| Catch-all routers | none | Traefik router names that answer requests for unknown sites |

**Other rules**

| Setting | Default | |
|---|---|---|
| Several kinds | 2 within 60 minutes | different kinds of attack from one address: scans, SSH, probes, exploit strings, scanner tools, unknown sites |
| Bad range | 5 banned addresses in one /24 within 30 days | bans the whole /24, only at hosting providers |

**Bans**

| Setting | Default | |
|---|---|---|
| Dry run | on | the rules only list what they would ban; press *Start enforcing* to turn it off |
| Ban lengths that grow | on | off: every rule ban is for good |
| Hosting providers: first and second ban | 30 and 365 days | the third is for good |
| Home and mobile networks: first and later bans | 3 and 30 days | never for good |

**Protection**: extra addresses, networks and host names that are never
banned, one per line, on top of `PROTECT`.

**Alerts**: an [ntfy](https://ntfy.sh) topic URL (with an optional access token)
and a Discord webhook, each with a test button.

**Services** (its own tab): the ports in use, found or added by you, each with
*Country blocking* and *Blocklists* switches. See [Services](#services).

**Blocklists** and **Countries** (Blocklists tab): which lists are on, your own
list URLs, and the countries to block. See [Blocklists](#blocklists) and
[Country blocking](#country-blocking).

### The new page

0.25 has a new page at `/new/`, next to the current one. It has the overview, bans, one page per
address, review and activity; the other screens still open the current page. Lists show 25 rows at a
time (15 on a phone); pick up to 200 under Rows. Light, dark or your system's choice: bottom left.
The new page replaces the current one in 0.26.

### Page access

The page has no login. Access is limited to `ALLOW_NET` by client address,
requests that change something must come from the page itself (or carry the API
token), and unknown host names are refused. Anyone who can reach the page from
inside `ALLOW_NET` can change bouncer, so keep `ALLOW_NET` to your tunnel.

## Turn off or remove bouncer

bouncer changes one thing on the server by itself: its firewall table,
`inet bouncer`. The table stays when the container stops or is removed, so bans
keep working through restarts and updates.

**Turn off** (Settings, *Remove bouncer*): the table is deleted and stays gone,
also after a restart, until you press *Turn on*. Logs are still read and the rules
list what they would ban, as in dry run; nothing is
banned, blocked or logged as a scan. The API does the same with
`POST /api/v1/power`.

**Remove completely:** in the folder with `bouncer.yml`, download the uninstall
script, read it, and run it:

```sh
curl -fsSLO https://raw.githubusercontent.com/tomfriart/bouncer/main/uninstall.sh
less uninstall.sh
sudo sh uninstall.sh --dry-run   # only shows what it would do
sudo sh uninstall.sh             # asks before each step
```

It asks before each of these:

1. stop and remove the container (`docker compose -f bouncer.yml down`);
2. delete the firewall table (`nft delete table inet bouncer`);
3. delete the UFW rules for the page's port (read from `LISTEN` in `bouncer.yml`);
4. remove the `accessLog` block from `config/traefik/traefik_config.yml`;
5. remove the `…:/var/log/traefik` volume line from Pangolin's `docker-compose.yml`;
6. remove `save_logs: true` and `log_failed_attempts: true` from `config/config.yml` (keep `save_logs` if you want Pangolin's log files);
7. restart Traefik and Pangolin, when 4–6 changed something;
8. delete `bouncer-data` and `bouncer.yml`;
9. remove the image.

Steps 4–6 edit the files as they are now and remove only those lines: settings
you changed later stay. Each file is first copied to
`<file>.bouncer-backup-<date>-<time>`; the script lists the backups at the end.
To undo one, copy the backup over the file and restart Traefik and Pangolin.
rsyslog is left alone: other software may use `/var/log/auth.log`.

Without the script, the whole removal by hand:

```sh
docker compose -f bouncer.yml down
sudo nft delete table inet bouncer
sudo ufw status numbered          # then: sudo ufw delete <number> for port 47233
rm -rf bouncer-data bouncer.yml
docker image rm ghcr.io/tomfriart/bouncer
```

and undo the Traefik and Pangolin changes from the install steps above.

## API

Everything the page does goes through `/api/v1`, described in
[docs/api.md](docs/api.md). A script inside `ALLOW_NET` can read without more;
to change things it sends `Authorization: Bearer <token>` with the token from
`API_TOKEN`. The token is never shown on the page.

```sh
curl -H "Authorization: Bearer $TOKEN" http://10.0.0.1:47233/api/v1/summary
```

## Versions

Images are published for amd64 and arm64 at `ghcr.io/tomfriart/bouncer`:

| Tag | Follows |
|---|---|
| `0.25.0` | exactly that release |
| `0.25` | patch releases of 0.25 (recommended while bouncer is 0.x) |
| `latest` | the newest release |

Releases follow [semantic versioning](https://semver.org). Before 1.0 a minor
version can change settings; read the release notes before updating. The
running version is shown at the bottom of the page. When a newer release is out,
the page says so at the top with a link to what changed, and you get one alert
for it. bouncer never updates itself.

## Develop

```sh
go test ./...        # Go 1.26
docker build --build-arg VERSION=dev -t bouncer:dev .
```

The log formats bouncer reads are in `readers/`: `sshd.go`, `traefik.go` and
`pangolin.go`. A new sshd, Traefik or Pangolin version could change them.

Based on [cowguard](https://github.com/tomfriart/cowguard).

## License

MIT. Country and network-owner data: [IP Geolocation by
DB-IP](https://db-ip.com), CC BY 4.0, downloaded on first start and
refreshed monthly.

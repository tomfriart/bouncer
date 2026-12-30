<p align="center"><img src="web/static/icon.svg" alt="" width="112" height="112"></p>

<h1 align="center">bouncer</h1>

Keeps repeat attackers off a VPS.

bouncer reads the server's logs: failed SSH logins, Traefik's access log,
Pangolin's failed logins, and the connections UFW blocked (UFW's log). What is
clearly an attack is banned at once. What a person could also do by mistake gets
a minute first, and longer only for who keeps coming back. Every night bouncer
learns what is normal on your server. Its bans are in an nftables table of its
own. It can also block whole countries, except for the services
you choose. A web page, reachable only through your tunnel, shows statistics,
every ban with the reason and the log lines behind it, and lets you change
every setting. Scripts can do the same through an API.

It was made for a [Pangolin](https://github.com/fosrl/pangolin) VPS, but works on
any Linux server with nftables.

## What it does

**Certain evidence: one is enough.** Nobody does these by accident.

| Rule | What it is | Read from |
|---|---|---|
| **Probe** | a request for a path like `/.env` or `/wp-login.php` | Traefik's access log |
| **Exploit string** | a request with `${jndi:`, `../`, `/etc/passwd` and the like in its path or query | Traefik's access log |
| **Scanner tool** | a request from zgrab, masscan, nuclei, sqlmap and the like, by User-Agent | Traefik's access log |
| **Stray page** | a request for a page on the bare IP address, or on a name that isn't yours, other than what browsers ask for by themselves | Traefik's access log |
| **Trap name** | a request for a name on your *trap names* list (`test.example.com`, or `*.test.example.com` for every name under it) | Traefik's access log |
| **Trap port** | a connection to a port nobody has a reason to try here (telnet, SMB, RDP, databases…) | UFW's log (`/var/log/ufw.log`) |
| **Unused user name** | an SSH login as a user that doesn't exist and is on the list (`admin`, `test`, `pi`…) | `/var/log/auth.log` |
| **Bad range** | 5 banned addresses in one /24 within 30 days → the whole /24, only at hosting providers; bans of less than a day don't count | bouncer's bans |

**Uncertain evidence: it adds up.** A person can do one of these by mistake.

| Rule | Default | Read from |
|---|---|---|
| **Unknown names** | 2 different requests within 60 minutes for a site this server doesn't have (the bare IP, someone else's domain); names under *your domains*: 10 within 10 minutes | Traefik's access log |
| **Error answers** | 40 different pages answered 400, 403 or 404 within 10 minutes, when they are more than the requests the sites answered for that address in that time | Traefik's access log |
| **Refused bursts** | 10 different refused requests within 2 seconds, when they are more than twice the answered ones | Traefik's access log |
| **Failed logins** | 10 failed logins within 15 minutes: Pangolin's, and a wrong password at Vaultwarden, Immich, Jellyfin, Overseerr, Paperless or SOGo (see below) | Pangolin's log, Traefik's access log |
| **SSH** | 5 failed logins within 10 minutes | `/var/log/auth.log` |
| **Port scan** | 5 different closed ports within 10 minutes, or 30 connections to closed ports within 60 minutes | UFW's log |

**The same request again adds nothing.** Refreshing a page, an app that retries,
or 13 rooms of a chat app are one request: a request counts by its page, with
the ids in it left out, and one for an unknown name by its name too. These never
add up either:

- what browsers ask any site for by themselves: `/`, the favicon and app icons,
  `robots.txt`, `sitemap.xml`, `/.well-known/`. On an unknown name they count
  that name once, so someone trying 50 names is still seen;
- what phones and mail programs ask for under your domains, on the names
  `autodiscover.`, `autoconfig.`, `mta-sts.` and `openpgpkey.`. Any other page
  there counts;
- the files of a page on your sites (scripts, styles, images, fonts, JSON);
- a page a site of yours answered before;
- what bouncer learned is [normal here](#what-bouncer-learns).

Hidden files such as `/.env` are never excused. Passwords are the exception:
guessing one *is* the same request again, so every failed login counts. One
wrong SSH password is one try, however many lines sshd writes about it.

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

IPv6 addresses are counted and banned per /64, also when you ban one by hand. One web request counts once, as
the first that fits: trap name, exploit string, scanner tool, failed login, probe, unknown name, error answer.

### How long a ban lasts

**On uncertain evidence** a mistake costs a person a minute. Who does something
odd again after the ban ended climbs:

| 1st time | 2nd | 3rd | 4th | 5th | 6th and later |
|---|---|---|---|---|---|
| 1 minute | 5 minutes | 10 minutes | 1 day | 3 days | 30 days |

What an address does during a ban doesn't count towards the next one. After 30
quiet days it starts over at a minute. These bans never last for good.

**On certain evidence** bans get longer each time too. How long depends on who
runs the network (DB-IP's network-owner data):

- **Hosting providers** (Google, Amazon, DigitalOcean, OVH, Hetzner and the
  like: machines, not people): 30 days, then a year, then for good.
- **Home and mobile networks, and unknown owners:** 3 days, then 30 days each
  time, never for good. Their addresses go to someone else within days, and a
  long ban would land on that person.
- **Networks many people browse through** (iCloud Private Relay and Cloudflare
  WARP): 3 days every time, as whoever comes from there next is someone else.
  Bans on uncertain evidence stop at that length too.

The two are counted apart: short bans never lead to a long one on certain
evidence. A /24 is banned only at a hosting provider, and gets the lengths of
home networks: many people can share a range. Bans you add by hand never end
unless you give them an end date.

Each ban counts the packets it drops (shown on Bans and on the address's page),
so you can see which bans matter. Neighbouring bans merged into
one range share their count. On a kernel that can't count per ban the table is
written without, and nothing is shown.

Every number and list can be changed on the page (Settings), and each rule can be
Off, on Watch (it only lists what it would ban) or on Enforce. A count of 0 also
turns a rule off. SSH, error answers and failed logins need at least 2.
bouncer starts on **Watch** (dry run): the rules only list what they would ban until you
choose *Enforce* under Settings, Enforcement.

Never banned: private networks, loopback, 100.64.0.0/10, link-local, the
addresses and host names in `PROTECT` and on the page (Settings, Network owners),
the addresses, networks and host names you allow on the Never ban page, and the sending networks of
the mail providers you allow while the server receives mail, and Cloudflare's networks if you allow
them (see below). A host
name, such as the dynamic DNS name of your home connection, is looked up every
5 minutes. When it moves, the old address stays
protected for 24 hours. If the lookup fails, the last known address stays
protected. Unbanning is a pardon: an address is only banned again for new
offences.

When a rule fires on a protected address, the Bans page shows it under
"Would be banned, but protected" for as long as the rule still fires. Dismiss a
row to hide it until that address does something new.

### Not banning legitimate visitors

The rules are strict where only attackers go, and patient where real people
and servers can make mistakes:

- **Unknown names under your domains** (Settings, Your sites and apps) count at
  a higher bar than the bare IP: people mistype a subdomain, or open an old
  bookmark. They count over 24 hours too, at twice that count, for a scanner
  that tries one every few minutes.
- **Your own sites are never unknown names.** bouncer remembers every name a
  site of yours answered for in the last 30 days (a route of its own, not
  Traefik's built-in ones; it also reads them from the end of the log at
  start). When Pangolin restarts, Traefik briefly has no routes and its visitors
  look like someone guessing names. Once 2 or more addresses ask for a site that
  answered in the day before and find no route, every unknown-name rule waits
  until 15 minutes after the last such request, and the Logs page says so.
- **Lifting many bans at once:** search the Bans page, or filter it by evidence,
  network or time, then use *Unban all*. bouncer learns nothing from that.
- **Moving bans to another bouncer:** *Import* on the Bans page has *Download this
  list*, which saves every current ban (address, reason, note, end) as a file; *Import* on the other
  bouncer reads it back. It also takes a plain list, one address or range per
  line (a comma or semicolon after it is fine), and asks how long to ban those. Before anything changes it says how many
  bans it adds and makes longer, and what it skips: protected addresses, ended
  bans and addresses already banned for at least as long. Imported bans count
  as added by hand, keep their end date, and never shorten a ban.
- **Finding probe patterns:** every 10 minutes bouncer looks at the "not
  found" paths of the last 30 days. A path becomes a suggestion (Settings, Probes and traps)
  when addresses banned by a clear rule (probe, exploit string, scanner tool,
  trap port or name, SSH, port scan) asked for it from at least 3 different
  networks. A probe pattern matches every path that starts with it, so a
  suggestion must not start any path a user asked for, any of your sites
  answered or that is normal here, nor one that browsers and search engines ask
  any site for, such as `/sitemap.xml` (bouncer remembers answered paths since it started, and reads back
  the end of Traefik's log at start). Only files (`/env.js`) and hidden or
  deeper folders (`/.config/gcloud/`, `/app/assets/`) are suggested, never a
  bare word like `/api`. *Add* puts one on the probe list, *Never suggest*
  drops it for good. With *Add suggested probe patterns by themselves* on (off
  by default), bouncer adds up to 5 per run itself, only those that look like
  scanner targets (hidden files and folders, `.env`, `.sql`, `.bak`, `.zip`,
  `.php` and the like), and lists the last few under the probe list; the rest
  waits for you. Bans by the weaker rules (error answers, unknown names, bursts,
  ranges), and probe bans only found patterns explain, never teach it, so it
  can't feed on its own results.
- **Remembered choices:** the period on Statistics, the rows per list and the log
  last opened are kept by bouncer, so every browser opens on them.
- **Probe patterns that match a file ending** (`*.php`, `*.zip`) count only when the
  file doesn't exist (404), so PHP apps such as Nextcloud never trip them. Some
  paths never count at all (Settings, Your sites and apps), Nextcloud's
  `/remote.php/dav/` by default: a file there can have any name.
- **Secret files deeper in a site:** `/.env`, `/.git`, `/.svn`, `/.hg`, `/.aws` and
  `/.ssh` also count up to three folders deep (`/office/.git/config`), when nothing
  is there (404). A path written another way (`/%2eenv`, `//.env`) is the same path.
- **Entries that would ban everyone** are refused when you save: a probe path that
  matches ordinary pages (`/`, `*.js`), a scanner tool that is in every browser's
  name (`Mozilla`), an exploit string of one or two characters. So is a protected
  network too wide to leave anyone to ban (IPv4 wider than /8, IPv6 wider than /16).
- **401 answers don't count** as error answers: apps with an expired login retry
  them without end.
- **Trap names:** a name on the *trap names* list bans whoever asks for it,
  routed or not. Bots only ask for names they can find: give the name a DNS
  record pointing at this server (a wildcard record does) and a certificate of
  its own, for instance as a Pangolin resource. Certificates are published, and
  bots try new names within minutes. Names covered only by a wildcard
  certificate are never published, so nobody comes. The check a certificate
  authority makes (`/.well-known/acme-challenge/` with its token) never counts,
  so Let's Encrypt can renew it.
  A `*.` trap name that covers one of your sites is refused (its visitors would
  be banned); list a decoy site on its own if it only exists to be a trap.
  *Find unused names in the certificate logs* (Settings, Probes and traps) asks crt.sh
  which names under *your domains* had certificates. It suggests only names
  whose certificates all expired and that Traefik hasn't served within 30 days,
  never a trap, a home-connection name or `www.`: scanners still know them, and
  nobody else uses them. *Add* puts one in the list; save to use it. crt.sh is
  asked only when you click.
- **Regular visitors aren't banned by mistake:** an address that used your
  sites on 3 different days within 30 days (an IPv6 /64 counts as one) is
  not banned on uncertain evidence; an alert says so, and you can ban it by hand. Certain
  evidence asks you first. A front page and its scripts, styles and images are
  no use: anyone gets those. The days are kept in bouncer's database.
- **A probe path your site really has doesn't ban:** when your sites answered a
  path for at least two other addresses (an app's own `/admin/`, say), asking
  for it is no probe. Hidden files (`/.env`, `/.git`) always count. A site
  that answers `/.env` with a page has one for any path, as Pangolin's dashboard
  does: there a path is only used when someone bouncer knows got it. bouncer
  learns the answered paths from the end of Traefik's log at start, and as
  they come.
- **Someone using a site isn't banned for its errors:** error answers ban only
  when they outnumber the requests your sites answered for that address in the
  same stretch. A Plex TV asks for things the server may not have, but among
  hundreds of answers; a scanner gets almost nothing but errors. bouncer keeps
  these answers for 7 days, in memory, and reads them again from the end of
  Traefik's log when it starts.
  This makes error answers the soft rule: a scanner that also asks for pages your
  sites answer can stay below it. Certain evidence and unknown names don't depend on it.
- **Mail providers** (Never ban page): while the server receives mail (25/tcp is
  a service), the networks Google and Microsoft send mail from never get banned
  or blocked. They come from the providers' own SPF records and are checked
  daily. Apple iCloud, Proton, Yahoo and Zoho can be switched on. A server
  without mail ports gets none of this.
- **Cloudflare** (Never ban page, off by default): never bans or blocks the
  networks Cloudflare publishes, looked up daily. Meant for sites behind its
  proxy, where every visitor connects from them. Attackers who come through
  Cloudflare aren't stopped either. Checks for a certificate
  (`/.well-known/acme-challenge/` with a token) never count against anyone, with
  or without this.
- **Nobody can name someone else.** For web requests bouncer takes the address
  that connected to Traefik (`ClientAddr`), never one a request claims in an
  `X-Forwarded-For` header. bouncer is made for sites visitors reach directly:
  behind a proxy or CDN such as Cloudflare, the address that connects is the
  proxy's, and bouncer would ban the proxy.

### How bouncer decides: people or bots

Every address gets a score from what it did; at 100 it is banned.

- **Certain evidence** counts 100 at once.
- **Uncertain evidence** counts 100 divided by its rule's count. With the SSH
  count at 5, each failed login adds 20.
- **Bot signs** multiply the uncertain evidence by 1.5 each, 3 at most: a
  hosting network, never HTTP/2 or plain http only on your sites, a crawler or tool User-Agent
  (and never a browser's), none at all, or a fake browser name: one that starts like
  a browser's and lacks the rest, such as a bare `Mozilla/5.0`. A sign never bans by itself. Research scanners
  (Censys, Shodan, Palo Alto…) are bots outright. *Bot signs* under Settings,
  Detection makes them weigh less (×1.25, up to ×2) or more (×1.75, up to ×3.5).
- **Person signs** change what 100 does. A strong one (it logged in at one of
  the apps above, you marked it as a person, a regular visitor) sends certain
  evidence to review and spares the rest. A weak one (a known app or server:
  Matrix servers, Let's Encrypt, mail, calendar and the Jellyfin, Bitwarden,
  Home Assistant and Immich apps; or answers from your sites with their page
  assets) sends uncertain evidence to review before a ban of a day or longer.
- **No sign either way:** error answers, failed logins at your apps, unknown
  names and bursts get the short bans at once, and go to review before one of a
  day or longer: it may be a person with an old bookmark. SSH guessing and port
  scans don't wait for you.

An address on the **Review** page is there because bouncer can't tell. While it
waits for you, each new try gets ten minutes; one with a strong person sign isn't
banned at all until you decide. One alert says so (at most one
every 10 minutes). You choose *Ban* or *It's a person*, which spares it for 90
days. Logins and known apps are kept in the database for 24 hours, so a
restart doesn't forget them.

A request that reaches none of your sites, on the bare IP or a name that isn't
yours, for anything browsers don't ask for by themselves, bans
at once (the *stray page* rule). Your own domains are left out: a phone with an old
bookmark asks those.

Every address with a score of 50 or more gets a record with its score, shown
on its page with the signs it was weighed by; one that stays quiet is forgotten after 30 days.

### What bouncer learns

Every night at 04:00 (or at the next start) bouncer looks at what people did in
the last 30 days. Settings, Learned shows all of it, each with a button to undo it.

**Who teaches it.** Only addresses that are a person beyond doubt: your home
connection, single addresses you allowed, one that logged in at one of the
apps above, and one you called a person: *Unban* asks "Was it a person?", and *Yes*
marks it for 90 days and teaches at once. *No, just unban* and *Unban all* teach
nothing. Regular visitors don't either: a patient bot can become one. A day on
which someone also did something certain teaches nothing; that is you, testing.

**What it learns:**

- **Normal here:** requests your people make that your sites refuse, such as an
  app asking for something that isn't there. They stop counting for everyone.
  Never hidden files, and never anything a proven scanner also asked for.
  Forgotten after 90 days without use.
- **Limits:** the counts of unknown names, error answers and bursts follow what
  people do: twice the most any person did, at most 3 times your own count.
  Only the two for unknown names may also go below it, never under 5. A count goes up
  at once and comes down a quarter a night at most. A change that would have
  banned someone you know in the last 30 days is dropped. *Adjust these limits every night* turns this off.
  Failed logins, SSH, ports and certain evidence never move.
- **Wrong probe patterns:** one bouncer found by itself goes when a person's
  request matches it, or when browsers and search engines ask any site for it,
  and isn't suggested again.

An attacker can't teach it to let them in: that takes your word, your home
address or a working login. Even then no count goes above 3 times yours, and a
probe pattern you put on the list yourself stays.

Statistics counts your wrong bans. The summary on Mondays tells whether it is
getting better: wrong bans, how many bans rest on certain evidence, and how many
short bans came back, next to the week before.

A database upgrade leaves a copy
of the database from before it (`bouncer.db.pre-0.28` and older ones).

### Services

bouncer needs to know which ports are in use: connections to them are not
scans, and each service decides whether country blocking and the blocklists
apply to it. It finds them by itself, every 5 minutes:

- **forwarded ports**, from the NAT rules UFW and Docker wrote (`nft list table ip nat`,
  read only), grouped by where they go: "Forwarded to 10.0.0.2". Rules written
  by iptables-nft (UFW's `before.rules`, Docker) don't show where they go, so
  those are grouped as "Forwarded by the firewall" and "Published by Docker";
- **listening ports** of the host itself, such as SSH: "Listening: 22/tcp".

You can add services by hand on the Services page; *Fill in the mail ports* does
the usual ones for you. Per port, a service you added wins over a forward, and a
forward over a listening socket.

Your choices are kept per port, so they stay when a forward gets a new
destination. A port that disappears (a firewall reload, a recreated container)
stays open for 24 hours. When new forwarded ports turn up, the page asks once
whether to exempt them from country blocking. Ports that many addresses try
show up on the Statistics page with *Add as service*.

Bans apply to every port, unless the service is on Off or Watch.

#### Off, Watch or Enforce per service

Each service has its own switch. On **Enforce** bans apply to it. On **Watch**
and **Off** nothing bouncer does applies to that service's ports: banned
addresses, blocklists and country blocking all let
connections through, while every other port stays protected.

On Watch bouncer goes on reading the service's log (sshd's for the SSH port,
Traefik's and Pangolin's for Traefik's port). The Services page lists what its
traffic would ban, and who got through in the last 24 hours that a ban, a
blocklist or country blocking would have stopped. The firewall logs those (at
most 6 a minute per address) to the `OFF_LOG_GROUP` NFLOG group. On Off its
traffic isn't read at all. Traffic from while it was on either never leads to a
ban, also not after you choose Enforce again.

All sites behind Pangolin share Traefik's port, so this goes for all
of them at once: the firewall can't tell which site a connection is for.

### Country blocking

On the Blocklists & countries page you choose countries, in one of two modes:

- **Block these countries:** new connections from them are dropped.
- **Allow only these countries:** new connections from every other country are dropped.

Either way, services where *Country blocks* is off
stay reachable from everywhere: forward your mail to a server at home and its
ports stay open to all, while the rest of the server is closed. Off until you
choose a country; with no country chosen nothing is blocked, in either mode.
Your home connection, allowed addresses and protected networks are never blocked;
the page warns when your home address would be.

The world map on Statistics shows how often each country was stopped: new
connections, counted from 0.28 on. bouncer keeps only the number per country.

### Blocklists

bouncer can also drop new connections from public lists of known bad networks.
Switched on by default:

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), IPv4 and IPv6: hijacked and criminal networks
- [blocklist.de](https://www.blocklist.de) SSH: addresses reported for SSH attacks in the last 48 hours

Ready to switch on (off by default, they are larger):

- [FireHOL level 1](https://iplists.firehol.org/?ipset=firehol_level1): a combination of well-kept lists
- [CINS Army](https://cinsscore.com/#list): addresses with a poor CINS score
- [Emerging Threats compromised](https://rules.emergingthreats.net/): known compromised hosts

Add your own lists on the same page: any URL with one address or network
per line. Lists are fetched once a day; a failed fetch keeps the last good copy.
Protected networks and allowed addresses are never blocked, whatever a list says.
A service can be exempted from the blocklists.

### Alerts

Optionally bouncer sends a message to an [ntfy](https://ntfy.sh) topic or a
Discord webhook (Settings, Alerts), once per problem: a log that
can't be read, a program behind one that stops (sshd, Traefik, UFW), a firewall table that can't be written, a
home name that stops resolving, or country blocking that can't be built. It also
says when visitors of your sites have found no route for 5 minutes (Pangolin down or
restarting), and when they find one again. A
message follows when it is fixed. It also tells you when someone logs in over
SSH from an address that hasn't in 90 days (your home connection excepted).

Bans of a day or longer that could hit a legitimate person or server are
reported right away, with the reason, the country, how long, and a link to the
page to lift them: failed logins, error answers, unknown names under your
domains and bad ranges. So is an address that waits for you in Review. Short
bans and bans for clear attacks only appear in the summary, sent every morning
at 8 for the last 24 hours. It starts with what needs you (protected addresses that
set off a rule, problems, dry run, suggested probe patterns), then groups the
new bans by what they were after (`/wp-…` WordPress, `/boaform/…` router
logins, a scanner tool), the countries and networks they came from (Google,
DigitalOcean: DB-IP's network-owner data), how many short bans there were and
how many came back, what bouncer learned last night, and the active bans,
those that ended, how many bans blocked traffic and the packets dropped.
On Mondays it ends with last week's score.
Nothing to say, no message. *Send the
summary now* under Alerts sends it right away.

### Logs and their rotation

The Logs page shows each log bouncer reads as it is written: the last 200 lines,
then new ones every 2 seconds (*Follow*), with a filter and *Only lines that
counted*. Above the lines: the size of the file and of its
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

The **Activity** page lists every event bouncer noted, newest first, with what it
was worth and what came of the address: banned, review, spared or watching. Click
one for the address's page, which has the raw lines.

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

1. the allow set (protected networks and the addresses you allowed) is accepted;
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
start and every 10 minutes. When another program deletes it (a restart of the
nftables service does), it is back within 10 seconds. If bouncer stops, the last
table stays in place. To remove it by hand, stop bouncer first
(`docker compose -f bouncer.yml down`), then `nft delete table inet bouncer`; or
choose *Off* in Settings, Enforcement.

Outside your server bouncer connects only to: the blocklist URLs, db-ip.com
(country and network-owner data, monthly), crt.sh when you ask it for trap
names, GitHub 4 times a day to see whether a newer release is out (Settings,
Alerts turns it off), and the ntfy or Discord address if you set one. It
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
   - **With CrowdSec, installed by Pangolin's installer,** there is an
     `accessLog:` block already, and it leaves out which site a request was for.
     Keep that block and add these lines under its `fields:`, `names:`:
     ```yaml
           RequestHost: keep
           RouterName: keep
           RequestScheme: keep
     ```
     Without them bouncer can't tell your sites from names you don't have, so it
     doesn't count requests for unknown names, and the page warns *Traefik's log
     leaves out which site a request was for*. Before 0.30 bouncer took every
     visitor for one of those and banned them.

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
6. **Watch it.** Leave it on Watch for a few days. Check the Services page:
   every port you use should be there. Check who would be banned (Activity,
   *Would ban*) and the ports suggested on Statistics. Then choose *Enforce* under
   Settings, Enforcement.

### CrowdSec (optional)

If you run CrowdSec next to Pangolin, bouncer can show its alerts. It reads them
from CrowdSec's own database, read-only. In
`bouncer.yml`, set both and run `docker compose -f bouncer.yml up -d`:

```yaml
    environment:
      CROWDSEC: "on"
    volumes:
      - ./config/crowdsec/db:/host/crowdsec:ro
```

- **Logs** gets a *crowdsec* tab: each alert as a short sentence, or its data
  under *Raw*. **Activity** and an address's page list the alerts too.
- **Overview** gets a *CrowdSec* card: alerts in 24 hours, whom CrowdSec blocks
  now, and how many of those bouncer bans as well.
- **What its web firewall blocked counts as evidence**: three different requests
  within an hour are enough, as uncertain evidence. So signs of a person can
  still spare an address, and the first ban lasts a minute. The count is under Settings,
  Detection, *Advanced*, where you can also set it to Watch or Off.
- Its other alerts are shown only: CrowdSec reads the same Traefik log, so
  everything would count twice. None of its alerts are in bouncer's own numbers.
- **bouncer warns you when CrowdSec blocks your home connection** (the host names
  in `PROTECT`), on Overview and by ntfy or Discord. Its community blocklist is
  included there, and only there. bouncer's Never ban list doesn't hold in CrowdSec.
- Leave `CROWDSEC` out, or set it to `"off"`, and bouncer doesn't look for CrowdSec.

#### Unblock from bouncer

*Logs*, *crowdsec* lists whom CrowdSec blocks now, and an address's page says so
too, both with **Unblock**. Without more, that button shows the command to run on
the server. To let bouncer do it, give it a login of its own:

1. In Pangolin's `docker-compose.yml`, open CrowdSec's API to the server itself.
   The `crowdsec` service has a `ports:` list already: add the line to it, a second
   `ports:` is an error. Then run `docker compose up -d crowdsec`:

   ```yaml
       ports:
         - 6060:6060 # was there already
         - 127.0.0.1:8080:8080
   ```

   Keep the `127.0.0.1`: without it the API is open to the internet. Is 8080 taken?
   Use `127.0.0.1:8089:8080` and set `CROWDSEC_API: http://127.0.0.1:8089`.
2. Make the login, with a long password of your own:
   `docker exec crowdsec cscli machines add bouncer --password 'a-long-password' -f /dev/null`
3. In `bouncer.yml`, set `CROWDSEC_PASSWORD` to that password and run
   `docker compose -f bouncer.yml up -d`.

When *Unblock* doesn't work, bouncer says why. To see what answers on that port, run
`curl -i http://127.0.0.1:8080/v1/decisions` on the server: CrowdSec says `403` and
*access forbidden*; *connection refused* means the port isn't open.

Unblocking lifts exactly that address or range. CrowdSec can block it again when
it sees something new. To keep it from ever blocking an address, use CrowdSec's own
allowlists (`cscli allowlists`).

If a CrowdSec update changes its database, bouncer says it can't read it and
works on without it. Made for CrowdSec 1.8 with its default SQLite database.

### Check on your server

Some log formats can't be checked without a live server. After a few days:

- **Unknown names:** a request to the server's bare IP address should show in
  Activity as *unknown name*. Pangolin's own routers for unknown names are known. If you
  made one yourself, put its name under Settings, Your sites and apps, *Catch-all routers*.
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
| `CROWDSEC` | off | `on` shows CrowdSec's alerts (see [CrowdSec](#crowdsec-optional)). |
| `CROWDSEC_DB` | `/host/crowdsec/crowdsec.db` | CrowdSec's database inside the container. |
| `CROWDSEC_PASSWORD` | – | The password of bouncer's login at CrowdSec, to unblock addresses there. |
| `CROWDSEC_LOGIN` | `bouncer` | The name of that login. |
| `CROWDSEC_API` | `http://127.0.0.1:8080` | Where CrowdSec's API answers. |
| `UFW_LOG` | `/host/log/ufw.log` | UFW's log: blocked connections are scans. Empty turns this reader off. |
| `SSH_PORT` | `22` | The port sshd listens on. bouncer checks that something listens there, to show the sshd dot green. |
| `TRAEFIK_PORT` | `443` | The port Traefik answers HTTPS on. bouncer opens a secure connection there once a minute, without sending a request, to show the Traefik dot green. |
| `NFLOG_GROUP` | `0` (off) | Only for servers without UFW logging: an NFLOG group (such as `7`) makes bouncer's own table log new connections to closed ports and read them back as scans. With UFW's log also on, scans count twice. |
| `OFF_LOG_GROUP` | `4725` | The NFLOG group the table logs connections to, for services on Watch, that a ban, a blocklist or country blocking would have dropped. With `NFLOG_GROUP` set, that group is used instead. `0`: not logged (the Services page then lists only what would be banned). |
| `NFT_BIN` | `nft` | The nft program. The image includes it; there's no reason to change this. |
| `DATA_DIR` | `/data` | Where the database (`bouncer.db`) and the country data are kept. Mount a volume here, or bans and settings are lost when the container is recreated. |
| `TZ` | `UTC` | Time zone for the morning summary (sent at 8), the nightly learning (at 4) and the times in the container log, such as `Europe/Brussels`. The page shows times in your browser's time zone. |

Each log has a dot on the page, under *Logs read*:

- **Green**: the program behind the log runs. Once a minute bouncer checks that
  sshd listens on `SSH_PORT`, that Traefik answers on `TRAEFIK_PORT`, and that
  UFW is on and logs what it blocks. None of these checks writes a line into the
  logs bouncer reads. bouncer can't see Pangolin or CrowdSec itself: their dots
  are green while their log can be read, and red when it can't.
- **Blue flash**: new lines came in.
- **Red**: the log can't be read, or the check failed. After 5 minutes an alert
  goes out, and another when it works again.
- **Grey**: the log is read, the program behind it isn't checked (Pangolin's), or not yet.

A quiet log is no problem: some logs go hours without a line. A log path that
doesn't exist yet is retried every second.

### Volumes and container settings

| In the compose file | Why |
|---|---|
| `network_mode: host` | bouncer sees real client addresses and the host's listening ports. |
| `cap_add: NET_ADMIN` | Lets it write its own nftables table and read the NAT rules and NFLOG. It changes no other table. |
| `./bouncer-data:/data` | The database: bans, settings, services, history. Before a release upgrades the database, it keeps a copy of it, once, as `bouncer.db.pre-<release>` (for example `bouncer.db.pre-0.28`). |
| `/var/log:/host/log:ro` | sshd's and UFW's logs. Mount the folder, not `auth.log` itself: logrotate replaces the file, and a file mount would keep showing the old one. |
| `./config/traefik/logs:/host/traefik:ro` | Traefik's access log. |
| `./config/logs:/host/pangolin:ro` | Pangolin's log. |
| `./config/crowdsec/db:/host/crowdsec:ro` | Only with `CROWDSEC` on: CrowdSec's database. Mount the folder, not the file. |

### Settings on the page

Settings has a page for each of these, and each page saves on its own. A rule's
count of 0 turns it off. Its minutes are the window the count must be
reached in. These defaults apply until you change them; an update never changes
what you saved.

**Enforcement:** Off, Watch or Enforce for all of bouncer. It starts on Watch.

**Detection:** the uncertain evidence. *How sure before banning* is Careful
(twice the default counts), Normal or Strict (half) for web, logins, SSH and the
firewall. *Bot signs* weigh less, normal or more. *Advanced* has the exact numbers:

| Setting | Default | |
|---|---|---|
| Error answers | 40 within 10 minutes | different pages refused with one of the error codes, when they outnumber the answered requests of that address in that time |
| Error answers: status codes | `400, 403, 404` | comma separated, 400–599 |
| Unknown names | 2 within 60 minutes | different requests no router took, or a catch-all router took (Pangolin's own are known; name others under *Catch-all routers*) |
| Unknown names under your domains | 10 within 10 minutes | the same, for names under *Your domains*. Twice this count within 24 hours is enough too |
| Refused bursts | 10 within 2 seconds | different refused web requests of any kind (errors, probes, unknown names…) fired at once, when they are more than twice the answered requests of that address in that time. Scanners send a dozen in a second; people don't |
| Failed logins | 10 within 15 minutes | failed logins on Pangolin and the apps above |
| Failed SSH logins | 5 within 10 minutes | wrong passwords, refused keys, invalid users; what sshd writes more about the same try counts once |
| Closed ports tried | 5 within 10 minutes | an address trying many ports |
| Closed-port knocks | 30 within 60 minutes | an address trying the same closed port over and over |
| Range: banned in one /24 | 5 within 30 days | bans the whole /24, only at hosting providers |

**Ban lengths**

| Setting | Default | |
|---|---|---|
| Uncertain evidence, 1st to 6th time | 1, 5 and 10 minutes, 1, 3 and 30 days | starts over after 30 quiet days; never for good |
| Certain evidence, hosting | 30 and 365 days | the third is for good |
| Certain evidence, home and mobile | 3 and 30 days | never for good |
| Private Relay and WARP | 3 days | the first length of home and mobile, every time; also the most for uncertain evidence |
| These bans end, and last longer each time | on | certain evidence only; off: those bans are for good |

**Learned:** the limits as they are now next to yours, what is normal here, the
probe patterns that were dropped, and what changed in the last 30 days. See
[What bouncer learns](#what-bouncer-learns).

**Your sites and apps**

| Setting | Default | |
|---|---|---|
| Your domains | none | domains of yours, such as `example.com`; covers every name under them |
| Paths that never count as web errors or probes | `/favicon.ico`, `/robots.txt`, `/_next/`, Nextcloud's WebDAV and share paths and more | `/path` matches the start, `*.ext` the end, anything else matches anywhere |
| Catch-all routers | none | Traefik router names that answer requests for unknown sites |

**Probes and traps:** the certain evidence. Each rule's count is 1 within 60
minutes, and each has its own Off, Watch or Enforce.

| List | Default | |
|---|---|---|
| Probe paths | about 150: secret files (`/.env`, `/.git`, `/.ssh`, `/.aws`, `/id_rsa`, `/wp-config`), tool settings, backups and dumps (`*.sql`, `*.zip`), `*.php` and more | `/path` matches the start, `*.ext` the end (only when the answer is 404), anything else matches anywhere. A made-up HTTP method (such as `ODGF`; WebDAV and CalDAV methods are real) answered 400, 403, 404, 405 or 501 counts too, also on ignored paths |
| Exploit strings | `${jndi:`, `../`, `/etc/passwd`, `union select` and more | matched in the path or query, after decoding; spaces count |
| Scanner tools | `zgrab`, `masscan`, `nuclei`, `sqlmap` and more | matched anywhere in the User-Agent |
| Trap names | none | names nobody has a reason to ask for; `*.x` covers every name under x |
| Trap ports | telnet, SMB, RDP, VNC, databases and other ports nobody needs on this server | one per line, such as `23/tcp` or `8000-8010/tcp`; a port that is a service here never counts |
| Unused SSH user names | `admin`, `test`, `ubnt`, `oracle`, `guest`, `pi`, `user`, `postgres` and more | one per line; only counts when the user doesn't exist |

**Network owners:** extra addresses, networks and host names that are never
banned, one per line, on top of `PROTECT`.

**Alerts:** an [ntfy](https://ntfy.sh) topic URL (with an optional access token)
and a Discord webhook, *Send a test*, *Send the summary now*, and whether to ask GitHub for new versions.

**Logs read:** which logs bouncer reads and how they are, and, only with
`NFLOG_GROUP` set, how many closed-port connections per address its table logs
(10 a minute, in bursts of 20).

**Services** (its own page): the ports in use, found or added by you, each with
Off, Watch or Enforce and its *Country blocks* and *Blocklists* switches. See [Services](#services).

**Blocklists & countries** (its own page): which lists are on, your own
list URLs, and the countries to block. See [Blocklists](#blocklists) and
[Country blocking](#country-blocking).

### The page

- **Overview:** what needs you, today's numbers and what comes in.
- **Activity**, **Logs** and **Statistics:** every event, the logs themselves, and what bouncer did over time,
  with a world map of the bans and of what country blocking stopped.
- **Bans:** who is banned, whose ban ended and who was pardoned. Each address has a page with
  why it was banned, what comes next if it does it again, its history and its log lines.
- **Review:** who bouncer isn't sure about.
- **Never ban:** the addresses, mail providers, people and regular visitors it leaves alone.
- **Services**, **Blocklists & countries** and **Settings.**

Lists show 25 rows at a time (15 on a phone). On a bigger screen you can pick up to 200 under
Rows, and *Export* saves a list as CSV. Back and a reload bring you back to where you were in a list.
Light, dark or your system's choice: bottom left. On a phone the main screens are tabs at the
bottom, the rest are under More, and a list's filters are behind one button.

Links to `/new/` and `/old/`, from before 0.28, open the page.

### Page access

The page has no login. Access is limited to `ALLOW_NET` by client address,
requests that change something must come from the page itself (or carry the API
token), and unknown host names are refused. Anyone who can reach the page from
inside `ALLOW_NET` can change bouncer, so keep `ALLOW_NET` to your tunnel.

## Turn off or remove bouncer

bouncer changes one thing on the server by itself: its firewall table,
`inet bouncer`. The table stays when the container stops or is removed, so bans
keep working through restarts and updates.

**Turn off** (Settings, Enforcement: *Off*): the table is deleted and stays gone,
also after a restart, until you choose Watch or Enforce. Logs are still read and the rules
list what they would ban, as on Watch; nothing is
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
| `0.30.0` | exactly that release |
| `0.30` | patch releases of 0.30 (recommended while bouncer is 0.x) |
| `latest` | the newest release |

Releases follow [semantic versioning](https://semver.org). Before 1.0 a minor
version can change settings; read the release notes before updating. The
running version is shown on the page, under the name. When a newer release is out,
Overview says so with a link to what changed, and you get one alert
for it. bouncer never updates itself.

## Develop

```sh
go test ./...        # Go 1.26
node --test web/plainlog_test.js web/words_test.mjs
docker build --build-arg VERSION=dev -t bouncer:dev .
```

The log formats bouncer reads are in `readers/`: `sshd.go`, `traefik.go` and
`pangolin.go`. A new sshd, Traefik or Pangolin version could change them.

Based on [cowguard](https://github.com/tomfriart/cowguard).

## License

MIT. Country and network-owner data: [IP Geolocation by
DB-IP](https://db-ip.com), CC BY 4.0, downloaded on first start and
refreshed monthly. World map: made with [Natural Earth](https://www.naturalearthdata.com)
(public domain).

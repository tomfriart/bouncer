<p align="center"><img src="web/static/icon.svg" alt="" width="112" height="112"></p>

<h1 align="center">bouncer</h1>

Keeps repeat attackers off a VPS.

bouncer reads the server's logs: failed SSH logins, Traefik's access log,
Pangolin's failed logins, and the connections its own firewall table sees to
closed ports. It decides who keeps coming back and bans them in an nftables
table of its own. It can also block whole countries, except for the services
you choose. A web page, reachable only through your tunnel, shows statistics,
every ban with the reason and the log lines behind it, and lets you change
every setting. Scripts can do the same through an API.

It was made for a [Pangolin](https://github.com/fosrl/pangolin) VPS, but works on
any Linux server with nftables.

## What it does

| Rule | Default | Read from |
|---|---|---|
| **Port scan** | 5 different closed ports within 10 minutes, or 30 connections to closed ports within 60 minutes | bouncer's own firewall log |
| **Trap port** | 1 connection to a port nobody has a reason to try here (telnet, SMB, RDP, databases…) within 60 minutes | bouncer's own firewall log |
| **SSH** | 5 failed logins within 10 minutes | `/var/log/auth.log` |
| **Unused user name** | 1 login as a user that doesn't exist and is on the list (`admin`, `test`, `pi`…) within 60 minutes | `/var/log/auth.log` |
| **Probe** | 2 requests for paths like `/.env` or `/wp-login.php` within 60 minutes | Traefik's access log |
| **Exploit string** | 1 request with `${jndi:`, `../`, `/etc/passwd` and the like in its path or query | Traefik's access log |
| **Scanner tool** | 1 request from zgrab, masscan, nuclei, sqlmap and the like, by User-Agent | Traefik's access log |
| **No matching site** | 2 requests within 60 minutes for a site this server doesn't have (a bare IP, an unknown name) | Traefik's access log |
| **Web errors** | 40 answers 400, 401, 403 or 404 within 10 minutes | Traefik's access log |
| **Pangolin login** | 5 failed logins within 15 minutes | Pangolin's log |
| **Several kinds** | 2 different kinds of attack within 60 minutes (scans, SSH, probes, exploit strings, scanner tools, unknown sites) | all of the above |
| **Bad range** | 3 banned addresses in one /24 within 30 days → the whole /24 | bouncer's bans |

IPv6 addresses are counted and banned per /64. One web request counts once, as
the first that fits: exploit string, scanner tool, probe, no matching site, web error.

Rule bans get longer each time an address comes back: the first lasts 90 days,
the second a year, the third is for good. A banned /24 starts at a year. Bans
you add by hand never end unless you give them an end date.

Every number and list can be changed on the page (Settings). A count of 0 turns
a rule off. SSH, web errors, Pangolin logins and several kinds need at least 2.
bouncer starts in **dry run**: the rules only list what they would ban until you
press *Start enforcing*.

Never banned: private networks, loopback, 100.64.0.0/10, link-local, the
addresses and host names in `PROTECT` and on the page (Settings, Protection),
and the allowlist. A host name, such as the dynamic DNS name of your home
connection, is looked up every 5 minutes. When it moves, the old address stays
protected for 24 hours. If the lookup fails, the last known address stays
protected. Unbanning is a pardon: an address is only banned again for new
offences.

### Services

bouncer needs to know which ports are in use: connections to them are not
scans, and each service decides whether country blocking and the blocklists
apply to it. It finds them by itself, every 5 minutes:

- **forwarded ports**, from the NAT rules UFW and Docker wrote (`nft list table ip nat`,
  read only), grouped by where they go: "Forwarded to 10.0.0.2";
- **listening ports** of the host itself, such as SSH: "Listening: 22/tcp".

You can add services by hand (Settings, Services), with a **Mail preset** for
the usual mail ports. Per port, a service you added wins over a forward, and a
forward over a listening socket.

Your choices are kept per port, so they stay when a forward gets a new
destination. A port that disappears (a firewall reload, a recreated container)
stays open for 24 hours. When new forwarded ports turn up, the page asks once
whether to exempt them from country blocking. Ports that many addresses try
show up on the Statistics tab with *Add as service*.

Bans always apply to every port.

### Country blocking

On the Blocklists tab you can choose countries. New connections from them are
dropped, except to services where country blocking is off: forward your mail
to a server at home and its ports stay reachable from everywhere, while the
rest of the server is closed to those countries. Off until you choose a country.
Your home connection, the allowlist and protected networks are never blocked;
the page warns when your home address is in a chosen country.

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
can't be read or has gone quiet, a firewall table that can't be written, a
home name that stops resolving, or country blocking that can't be built. A
message follows when it is fixed. It also tells you when someone logs in over
SSH from an address that hasn't in 90 days (your home connection excepted).
Every morning at 8 it sends a summary of the bans of the last 24 hours.

## How it works with UFW and Docker

bouncer never runs `ufw` and never changes UFW's or Docker's rules; it only
reads the NAT rules to find forwarded ports. Everything it does is in one
table, `inet bouncer`, which it rewrites in one step from its database. Its
chain hooks in at `prerouting`, before Docker's port forwarding, so it also
covers ports Docker publishes (those bypass UFW). In order:

1. the allow set (protected networks and the allowlist) is accepted;
2. banned networks are dropped, every packet;
3. blocklist networks are dropped, new connections only, except to services exempted from the blocklists;
4. networks of blocked countries are dropped, new connections only, except to services exempted from country blocking;
5. a new connection to a port that is not a service is logged to NFLOG group 7
   (at most 10 per minute per address), where bouncer reads it as a scan. UFW
   still drops it as before.

The table is gone after a reboot until bouncer starts again; it writes it at
start and every 10 minutes. If bouncer stops, the last table stays in place.
To remove it by hand: `nft delete table inet bouncer`.

Outside your server bouncer connects only to: the blocklist URLs, db-ip.com
(country data, monthly), and the ntfy or Discord address if you set one. It
sends nothing about your server.

## Install

On the VPS, in the folder with Pangolin's `docker-compose.yml`:

1. **SSH log.** bouncer reads `/var/log/auth.log`. On a system that only logs
   to the journal, install rsyslog: `apt install rsyslog`.
2. **Traefik access log.** In `config/traefik/traefik_config.yml` add
   ```yaml
   accessLog:
     filePath: /var/log/traefik/access.log
     format: json
     fields:
       headers:
         names:
           User-Agent: keep
   ```
   and mount `./config/traefik/logs:/var/log/traefik` in the `traefik` service.
   Restart Traefik and check that `config/traefik/logs/access.log` fills up.
   Without the `User-Agent: keep` lines the scanner tool rule sees nothing; the
   page says so.
3. **Pangolin failed logins.** In `config/config.yml` set
   ```yaml
   app:
     log_failed_attempts: true
   ```
   and restart Pangolin. Its log is in `config/logs`. Check that a failed login
   shows a line with `IP:` in it; if your version writes another format, set
   `PANGOLIN_LOG` empty and open an issue with an example line.
4. **bouncer.**
   ```sh
   curl -fsSLo bouncer.yml https://raw.githubusercontent.com/tomfriart/bouncer/main/docker-compose.example.yml
   # edit LISTEN, ALLOW_NET and PROTECT, then:
   docker compose -f bouncer.yml up -d
   docker logs -f bouncer
   ```
5. **The page.** Set `LISTEN` to the server's tunnel address and allow the port
   on the tunnel interface only, e.g. `ufw allow in on wg0 to any port 47233 proto tcp`.
6. **Watch it.** Leave it in dry run for a few days. Check Settings, Services:
   every port you use should be there. Check the ban list's *would be banned*
   table and the ports suggested on the Statistics tab. Then press *Start enforcing*.

### Check on your server

Some log formats can't be checked without a live server. After a few days:

- **No matching site:** a request to the server's bare IP address should show in
  Activity as *no matching site*. If Pangolin answers those with a router of its
  own, put that router's name under Settings, Web, *Catch-all routers*.
- **Scanner tools:** the page warns when Traefik logs no User-Agent (step 2).
- **Pangolin logins:** a failed login should show in Activity as *Pangolin login*.

## Settings

| Setting | Default | |
|---|---|---|
| `LISTEN` | `:47233` | address and port of the page; bind it to the tunnel address |
| `ALLOW_NET` | private ranges | client networks that may open the page and the API |
| `ALLOWED_HOSTS` | none | host names for the page; IP addresses always work |
| `PROTECT` | none | addresses, networks or host names that are never banned; the page can add more, not remove these |
| `API_TOKEN` | none | token for scripts using the API; see below |
| `API_TOKEN_FILE` | none | a file holding the token (wins over `API_TOKEN`) |
| `OPEN_PORTS` | none | 0.1's list of open ports: on the first start it becomes one service, "From OPEN_PORTS". Ports are found by themselves now |
| `SSH_LOG` | `/host/log/auth.log` | sshd's log; empty turns the SSH rule's reader off |
| `TRAEFIK_LOG` | `/host/traefik/access.log` | Traefik's JSON access log |
| `PANGOLIN_LOG` | `/host/pangolin/pangolin.log` | Pangolin's log; a glob such as `/host/pangolin/*.log` follows the newest file |
| `NFLOG_GROUP` | `7` | NFLOG group for the scan log; 0 turns scan detection off |
| `NFT_BIN` | `nft` | the nft program |
| `DATA_DIR` | `/data` | database and country data |

Everything else is on the page. A log that is missing is shown with a red dot
at the top of the page and retried every 10 seconds; after 5 minutes an alert
goes out.

The page has no login. Access is limited to `ALLOW_NET` by client address,
requests that change something must come from the page itself, and unknown host
names are refused (DNS rebinding).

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
| `0.2.0` | exactly that release |
| `0.2` | patch releases of 0.2 (recommended while bouncer is 0.x) |
| `latest` | the newest release |

Releases follow [semantic versioning](https://semver.org). Before 1.0 a minor
version can change settings; read the release notes before updating. The
running version is shown at the bottom of the page.

## Develop

```sh
go test ./...        # Go 1.26
docker build --build-arg VERSION=dev -t bouncer:dev .
```

The log formats bouncer reads are in `readers/`: `sshd.go`, `traefik.go` and
`pangolin.go`. A new sshd, Traefik or Pangolin version could change them.

Based on [cowguard](https://github.com/tomfriart/cowguard).

## License

MIT. Country data: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0,
downloaded on first start and refreshed monthly.

<p align="center"><img src="web/static/icon.svg" alt="" width="112" height="112"></p>

<h1 align="center">bouncer</h1>

Keeps repeat attackers off a VPS.

bouncer reads the server's logs: failed SSH logins, Traefik's access log,
Pangolin's failed logins, and the connections its own firewall table sees to
closed ports. It decides who keeps coming back and bans them in an nftables
table of its own. A web page, reachable only through your tunnel, shows
statistics, every ban with the reason and the log lines behind it, and lets you
add, change and lift bans.

It was made for a [Pangolin](https://github.com/fosrl/pangolin) VPS, but works on
any Linux server with nftables.

## What it does

| Rule | Default | Read from |
|---|---|---|
| **Port scan** | 5 different closed ports within 10 minutes, or 30 connections to closed ports within 60 minutes | bouncer's own firewall log |
| **SSH** | 5 failed logins within 10 minutes | `/var/log/auth.log` |
| **Probe** | 2 requests for paths like `/.env` or `/wp-login.php` within 60 minutes | Traefik's access log |
| **Web errors** | 40 answers 400, 401, 403 or 404 within 10 minutes | Traefik's access log |
| **Pangolin login** | 5 failed logins within 15 minutes | Pangolin's log |
| **Bad range** | 3 banned addresses in one /24 within 30 days → the whole /24 | bouncer's bans |

IPv6 addresses are counted and banned per /64.

Rule bans get longer each time an address comes back: the first lasts 90 days,
the second a year, the third is for good. A banned /24 starts at a year. Bans
you add by hand never end unless you give them an end date.

The numbers can be changed on the page (Settings). A count of 0 turns a rule
off. It starts in **dry run**: the rules only list what they would ban until you
press *Start enforcing*.

Never banned: private networks, loopback, 100.64.0.0/10, link-local, the
addresses and host names in `PROTECT`, and the allowlist. A host name in
`PROTECT`, such as the dynamic DNS name of your home connection, is looked up
every 5 minutes. When it moves, the old address stays protected for 24 hours.
If the lookup fails, the last known address stays protected. Unbanning is a
pardon: an address is only banned again for new offences.

### Blocklists

bouncer can also drop new connections from public lists of known bad networks.
Switched on by default:

- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/), IPv4 and IPv6: hijacked and criminal networks
- [blocklist.de](https://www.blocklist.de) SSH: addresses reported for SSH attacks in the last 48 hours

Add your own lists on the Blocklists tab: any URL with one address or network
per line. Lists are fetched once a day; a failed fetch keeps the last good copy.
Protected networks and the allowlist are never blocked, whatever a list says.

### Alerts

Optionally bouncer sends a message to an [ntfy](https://ntfy.sh) topic or a
Discord webhook (Settings, with test buttons), once per problem: a log that
can't be read or has gone quiet, a firewall table that can't be written, or a
home name that stops resolving. A message follows when it is fixed. Every
morning at 8 it sends a summary of the bans of the last 24 hours.

## How it works with UFW and Docker

bouncer never runs `ufw` and never touches UFW's or Docker's rules. Everything
it does is in one table, `inet bouncer`, which it rewrites in one step from its
database. Its chain hooks in at `prerouting`, before Docker's port forwarding,
so it also covers ports Docker publishes (those bypass UFW). In order:

1. the allow set (protected networks and the allowlist) is accepted;
2. banned networks are dropped, every packet;
3. blocklist networks are dropped, new connections only;
4. a new connection to a port that is not in `OPEN_PORTS` is logged to NFLOG
   group 7 (at most 10 per minute per address), where bouncer reads it as a
   scan. UFW still drops it as before.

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
   ```
   and mount `./config/traefik/logs:/var/log/traefik` in the `traefik` service.
   Restart Traefik and check that `config/traefik/logs/access.log` fills up.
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
   # edit LISTEN, ALLOW_NET, PROTECT and OPEN_PORTS, then:
   docker compose -f bouncer.yml up -d
   docker logs -f bouncer
   ```
5. **The page.** Set `LISTEN` to the server's tunnel address and allow the port
   on the tunnel interface only, e.g. `ufw allow in on wg0 to any port 47233 proto tcp`.
6. **Watch it.** Leave it in dry run for a few days. Check the ban list's *would
   be banned* table and the closed ports on the Statistics tab: a port you use
   near the top belongs in `OPEN_PORTS`. Then press *Start enforcing*.

| Setting | Default | |
|---|---|---|
| `LISTEN` | `:47233` | address and port of the page; bind it to the tunnel address |
| `ALLOW_NET` | private ranges | client networks that may open the page |
| `ALLOWED_HOSTS` | none | host names for the page; IP addresses always work |
| `PROTECT` | none | addresses, networks or host names that are never banned |
| `OPEN_PORTS` | `22/tcp,80/tcp,443/tcp,51820/udp,21820/udp` | ports this server answers on; a new connection to any other is a scan |
| `SSH_LOG` | `/host/log/auth.log` | sshd's log; empty turns the SSH rule's reader off |
| `TRAEFIK_LOG` | `/host/traefik/access.log` | Traefik's JSON access log |
| `PANGOLIN_LOG` | `/host/pangolin/pangolin.log` | Pangolin's log; a glob such as `/host/pangolin/*.log` follows the newest file |
| `NFLOG_GROUP` | `7` | NFLOG group for the scan log; 0 turns scan detection off |
| `NFT_BIN` | `nft` | the nft program |
| `DATA_DIR` | `/data` | database and country data |

A log that is missing is shown with a red dot at the top of the page and
retried every 10 seconds; after 5 minutes an alert goes out.

The page has no login. Access is limited to `ALLOW_NET` by client address,
requests that change something must come from the page itself, and unknown host
names are refused (DNS rebinding).

## Versions

Images are published for amd64 and arm64 at `ghcr.io/tomfriart/bouncer`:

| Tag | Follows |
|---|---|
| `0.1.2` | exactly that release |
| `0.1` | patch releases of 0.1 (recommended while bouncer is 0.x) |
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

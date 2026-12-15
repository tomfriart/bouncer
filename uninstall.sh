#!/bin/sh
# Removes bouncer from this server: the container, its firewall table, the UFW
# rules for its page, the Traefik and Pangolin settings made for it, its data,
# its compose file and its image. It asks before each step. Every file it
# changes is first copied to <file>.bouncer-backup-<time>.
#
# Run it with sudo in the folder with Pangolin's docker-compose.yml and
# bouncer.yml:
#
#   sudo sh uninstall.sh            ask before each step
#   sudo sh uninstall.sh --dry-run  only show what it would do
#   sudo sh uninstall.sh --yes      do every step without asking
#
# --dir <folder> runs it on another folder.

set -u

DIR=.
YES=0
DRY=0
while [ $# -gt 0 ]; do
	case "$1" in
	--yes | -y) YES=1 ;;
	--dry-run | -n) DRY=1 ;;
	--dir)
		shift
		DIR=${1:?--dir needs a folder}
		;;
	-h | --help)
		sed -n '2,15p' "$0"
		exit 0
		;;
	*)
		echo "unknown option: $1" >&2
		exit 2
		;;
	esac
	shift
done
cd "$DIR" || exit 1

STAMP=$(date +%Y%m%d-%H%M%S)
IMAGE=ghcr.io/tomfriart/bouncer
TRAEFIK_CONFIG=config/traefik/traefik_config.yml
PANGOLIN_CONFIG=config/config.yml
PANGOLIN_COMPOSE=docker-compose.yml
BACKUPS=""
RESTART=0

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }

# ask "question": yes with --yes; no in a dry run; otherwise the answer read from
# the terminal (anything but y or yes is no).
ask() {
	if [ "$DRY" = 1 ]; then
		say "   (dry run: not done)"
		return 1
	fi
	[ "$YES" = 1 ] && return 0
	printf '%s [y/N] ' "$1"
	read -r answer || answer=""
	case "$answer" in
	y | Y | yes | YES | Yes) return 0 ;;
	esac
	say "   skipped"
	return 1
}

backup() {
	cp -p "$1" "$1.bouncer-backup-$STAMP" || return 1
	BACKUPS="$BACKUPS
   $1.bouncer-backup-$STAMP"
}

# show_diff old new: what changed, when diff is there
show_diff() {
	if command -v diff >/dev/null 2>&1; then
		diff -u "$1" "$2" | sed 's/^/   /'
	fi
}

# bouncer defined in Pangolin's compose file: restarting Pangolin would start it
# again, so that has to go first
if [ -f "$PANGOLIN_COMPOSE" ] && grep -Eq '^[[:space:]]+(bouncer:|container_name:[[:space:]]*["'\'']?bouncer["'\'']?)[[:space:]]*$' "$PANGOLIN_COMPOSE"; then
	say "bouncer is defined in $PANGOLIN_COMPOSE, next to Pangolin."
	say "Remove its service from that file first, then run: docker compose up -d --remove-orphans"
	say "and run this script again. Nothing was changed."
	exit 1
fi

# without root, the firewall table and UFW rules can't even be checked
if [ "$DRY" = 0 ] && [ "$(id -u)" != 0 ]; then
	say "Run it with sudo: sudo sh uninstall.sh. Nothing was changed."
	exit 1
fi

# services in Pangolin's compose file whose block mentions Traefik's log folder
log_services() {
	[ -f "$PANGOLIN_COMPOSE" ] || return 0
	awk '
	/^[^[:space:]#]/ { top = $0; ind = 0; svc = ""; next }
	top ~ /^services:/ && /^[[:space:]]+[^[:space:]#-][^:]*:[[:space:]]*$/ {
		match($0, /^[[:space:]]+/)
		if (!ind || RLENGTH <= ind) { ind = RLENGTH; svc = $0; sub(/^[[:space:]]+/, "", svc); sub(/:[[:space:]]*$/, "", svc) }
	}
	svc != "" && /traefik\/logs|\/var\/log\/traefik/ { print svc }
	' "$PANGOLIN_COMPOSE" | sort -u
}
# other software (CrowdSec) reading Traefik's access log
OTHERS=$(log_services | grep -vx traefik | tr '\n' ' ' | sed 's/ $//')

# --- the container
step "The bouncer container"
if [ -f bouncer.yml ] && [ -n "$(docker ps -aq --filter name=^bouncer$ 2>/dev/null)" ]; then
	say "   bouncer.yml runs it: docker compose -f bouncer.yml down"
	ask "Stop and remove the container?" && docker compose -f bouncer.yml down
elif [ -n "$(docker ps -aq --filter name=^bouncer$ 2>/dev/null)" ]; then
	say "   A container named bouncer exists."
	ask "Stop and remove it?" && docker rm -f bouncer >/dev/null && say "   removed"
else
	say "   No bouncer container."
fi

# --- the firewall table (after the container: a running bouncer writes it again)
step "bouncer's firewall table (nft table inet bouncer)"
if nft list table inet bouncer >/dev/null 2>&1; then
	say "   It holds bouncer's bans, blocklists and country blocking."
	ask "Delete it?" && nft delete table inet bouncer && say "   deleted"
else
	say "   Not there."
fi

# --- UFW rules for the page
step "UFW rules for bouncer's page"
PORT=47233
if [ -f bouncer.yml ]; then
	p=$(sed -n 's/^[[:space:]]*LISTEN:[[:space:]]*["'\'']*[^"'\'' ]*:\([0-9][0-9]*\).*/\1/p' bouncer.yml | head -n 1)
	[ -n "$p" ] && PORT=$p
fi
ufw_rules() {
	# the port in the To column (the first after the number, maybe after an address)
	ufw status numbered 2>/dev/null | grep -E "^\[ *[0-9]+\] +([0-9A-Fa-f.:/]+ +)?$PORT(/tcp)?( |$)"
}
if command -v ufw >/dev/null 2>&1 && [ -n "$(ufw_rules)" ]; then
	say "   Rules for port $PORT:"
	ufw_rules | sed 's/^/   /'
	if ask "Delete these rules?"; then
		# delete from the last match, so the numbers of the others don't move
		while n=$(ufw_rules | tail -n 1 | sed -n 's/^\[ *\([0-9][0-9]*\)\].*/\1/p') && [ -n "$n" ]; do
			ufw --force delete "$n" >/dev/null || break
		done
		say "   deleted"
	fi
else
	say "   No UFW rule for port $PORT."
fi

# --- Traefik's access log, added for bouncer
step "Traefik's access log setting ($TRAEFIK_CONFIG)"
if [ -n "$OTHERS" ] && [ -f "$TRAEFIK_CONFIG" ] && grep -q '^accessLog:' "$TRAEFIK_CONFIG"; then
	say "   The $OTHERS service also reads Traefik's access log (Pangolin's CrowdSec setup does): left as it is."
elif [ -f "$TRAEFIK_CONFIG" ] && grep -q '^accessLog:' "$TRAEFIK_CONFIG"; then
	say "   Added for bouncer, if you followed its README:"
	awk 'skip && /^[^[:space:]#]/ { skip = 0 } /^accessLog:/ { skip = 1 } skip' "$TRAEFIK_CONFIG" | sed 's/^/   | /'
	if ask "Remove the accessLog block (a backup is kept)?"; then
		backup "$TRAEFIK_CONFIG" &&
			awk 'skip && /^[^[:space:]#]/ { skip = 0 } /^accessLog:/ { skip = 1 } !skip' "$TRAEFIK_CONFIG.bouncer-backup-$STAMP" >"$TRAEFIK_CONFIG" &&
			show_diff "$TRAEFIK_CONFIG.bouncer-backup-$STAMP" "$TRAEFIK_CONFIG" && RESTART=1
	fi
else
	say "   No accessLog block."
fi

# --- the volume that shows Traefik's log to bouncer
step "Traefik's log folder in $PANGOLIN_COMPOSE"
LOGLINE='/var/log/traefik[[:space:]]*$'
if [ -n "$OTHERS" ]; then
	say "   The $OTHERS service also reads Traefik's log folder (Pangolin's CrowdSec setup does): left as it is."
elif [ -f "$PANGOLIN_COMPOSE" ] && log_services | grep -qx traefik && grep -Eq -- "^[[:space:]]*-[[:space:]].*:$LOGLINE" "$PANGOLIN_COMPOSE"; then
	grep -E -- "^[[:space:]]*-[[:space:]].*:$LOGLINE" "$PANGOLIN_COMPOSE" | sed 's/^/   | /'
	if ask "Remove this volume line from the traefik service (a backup is kept)?"; then
		backup "$PANGOLIN_COMPOSE" &&
			awk -v re="^[[:space:]]*-[[:space:]].*:$LOGLINE" '
			/^[^[:space:]#]/ { top = $0; ind = 0; svc = "" }
			top ~ /^services:/ && /^[[:space:]]+[^[:space:]#-][^:]*:[[:space:]]*$/ {
				match($0, /^[[:space:]]+/)
				if (!ind || RLENGTH <= ind) { ind = RLENGTH; svc = $0; sub(/^[[:space:]]+/, "", svc); sub(/:[[:space:]]*$/, "", svc) }
			}
			!(svc == "traefik" && $0 ~ re)
			' "$PANGOLIN_COMPOSE.bouncer-backup-$STAMP" >"$PANGOLIN_COMPOSE" &&
			show_diff "$PANGOLIN_COMPOSE.bouncer-backup-$STAMP" "$PANGOLIN_COMPOSE" && RESTART=1
	fi
else
	say "   No Traefik log volume."
fi

# --- Pangolin's log files and failed-login logging, turned on for bouncer
step "Pangolin's log files and failed-login logging ($PANGOLIN_CONFIG)"
FAILLINE='^[[:space:]]*(save_logs|log_failed_attempts):[[:space:]]*true[[:space:]]*$'
if [ -f "$PANGOLIN_CONFIG" ] && grep -Eq "$FAILLINE" "$PANGOLIN_CONFIG"; then
	grep -E "$FAILLINE" "$PANGOLIN_CONFIG" | sed 's/^/   | /'
	say "   Turned on for bouncer, if you followed its README. Keep save_logs if you want Pangolin's log files."
	if ask "Remove these lines (a backup is kept)?"; then
		backup "$PANGOLIN_CONFIG" &&
			grep -Ev "$FAILLINE" "$PANGOLIN_CONFIG.bouncer-backup-$STAMP" >"$PANGOLIN_CONFIG" &&
			show_diff "$PANGOLIN_CONFIG.bouncer-backup-$STAMP" "$PANGOLIN_CONFIG" && RESTART=1
	fi
else
	say "   Not set."
fi

if [ "$RESTART" = 1 ]; then
	step "Restart Traefik and Pangolin"
	say "   The changes above take effect when Traefik and Pangolin restart."
	ask "Run 'docker compose up -d' and restart traefik and pangolin now?" &&
		docker compose -f "$PANGOLIN_COMPOSE" up -d && docker compose -f "$PANGOLIN_COMPOSE" restart traefik pangolin
fi

# --- bouncer's own files
step "bouncer's data (bouncer-data: bans, settings, history)"
if [ -d bouncer-data ]; then
	ask "Delete the bouncer-data folder?" && rm -rf -- ./bouncer-data && say "   deleted"
else
	say "   Not there."
fi

step "bouncer.yml"
if [ -f bouncer.yml ]; then
	ask "Delete bouncer.yml?" && rm -f -- ./bouncer.yml && say "   deleted"
else
	say "   Not there."
fi

step "The image ($IMAGE)"
if [ -n "$(docker image ls -q "$IMAGE" 2>/dev/null)" ]; then
	ask "Remove the image?" && docker image rm $(docker image ls -q "$IMAGE") >/dev/null && say "   removed"
else
	say "   Not there."
fi

step "rsyslog"
say "   If you installed rsyslog only for bouncer, you can remove it with"
say "   'sudo apt remove rsyslog'. This script leaves it: other software may use /var/log/auth.log."

if [ -n "$BACKUPS" ]; then
	step "Backups of the changed files"
	say "$BACKUPS" | sed '/^$/d'
	say "   To undo a change: copy the backup over the file and restart Traefik and Pangolin."
fi
say ""
say "Done."

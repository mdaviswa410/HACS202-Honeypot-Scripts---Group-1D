#!/bin/bash
# Start the exact cycle's MITM under its per-name lifecycle lock.
set -eu
. /root/hacs202_lifecycle.sh
name=${1:-}
lifecycle_lock "$name"

OUT=/root/MITM_data/$name
LIVE=/root/data_live/$name
CYCLE=$(python3 /root/cycle_state.py check "$name" 9>&-)

if lifecycle_screen "mitm_${name}" >/dev/null; then
    lifecycle_wait_child mitm "$name"
    python3 /root/cycle_state.py check "$name" --live 9>&- >/dev/null
    grep -Eq 'SSH man-in-the-middle server for .* listening on ' "$LIVE/mitm.log"
    echo "mitm_$name already listening for cycle $CYCLE"
    exit 0
else
    [ "$?" -eq 1 ] || exit 1
fi

lifecycle_mutations_allowed
lifecycle_no_orphan_mitm "$name"
bash /root/check_honeypot_ready.sh "$name" --ssh-only 9>&-
if [ -s "$LIVE/mitm.log" ] && grep -Fq 'Attacker authenticated and is inside container' "$LIVE/mitm.log"; then
    echo "REFUSED: unfinalized authenticated session; live evidence preserved." >&2
    exit 1
fi

if [ -e "$LIVE" ] || [ -L "$LIVE" ]; then
    [ -d "$LIVE" ] && [ ! -L "$LIVE" ] || exit 1
    mkdir -p /root/data_live/recovery
    keep=$(mktemp -d "/root/data_live/recovery/${name}.XXXXXX")
    mv -T "$LIVE" "$keep/live"
fi
mkdir -p "$OUT/sessions" "$OUT/login_attempts" "$OUT/logins" "$LIVE"

size() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        [ -f "$1" ] && [ ! -L "$1" ] || return 1
        stat -c %s -- "$1"
    else
        printf '0\n'
    fi
}
attempts_offset=$(size "$OUT/login_attempts/$name.txt")
logins_offset=$(size "$OUT/logins/$name.txt")
printf 'ATTEMPTS_OFF=%s\nLOGINS_OFF=%s\n' "$attempts_offset" "$logins_offset" > "$LIVE/offsets"
printf '%s\n' "$CYCLE" > "$LIVE/cycle"

lifecycle_mutations_allowed
screen -dmS "mitm_$name" /bin/bash -c \
    'exec /usr/bin/node /root/honeypots/MITM/mitm/index.js "$1" >> "$2" 2>&1' \
    mitm "${name}_mitm.js" "$LIVE/mitm.log" 8>&- 9>&-
for ((count = 0; count < 40; count++)); do
    if lifecycle_child mitm "$name" >/dev/null &&
       grep -Eq 'SSH man-in-the-middle server for .* listening on ' "$LIVE/mitm.log" 2>/dev/null; then
        touch "$LIVE/started"
        echo "mitm_$name listening for cycle $CYCLE"
        exit 0
    fi
    sleep .25 8>&- 9>&-
done
lifecycle_stop_screen mitm "$name" || true
echo "MITM startup could not be verified; inspect $LIVE/mitm.log" >&2
exit 1

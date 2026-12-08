#!/bin/bash
# usage: create_container.sh <name> <profile>
# Builds a honeypot with create_container_once.sh (the original one-shot build). Transient LXD errors
# (e.g. "websocket: bad handshake") are retried: up to 3 attempts, removing the half-built container and
# the unused cycle folder between attempts. Only if every attempt fails is THIS honeypot paused
# (/root/hacs202-recovery-required.<name>); the other honeypots keep running.
set -u
if [[ $# -ne 2 ]]; then
    printf 'usage: %s <name> <profile>\n' "$0" >&2
    exit 2
fi
case "$1" in honeypot|honeypot2|honeypot3|honeypot4) name=$1;; *) exit 2;; esac
profile=$2
source /root/hacs202_build_guard.sh
export HACS202_HONEYPOT=$name
LXC=/snap/bin/lxc
ATTEMPTS=${HACS202_BUILD_ATTEMPTS:-3}

max_cycle() { ls "/root/data/$name" 2>/dev/null | grep -E '^[0-9]+$' | sort -n | tail -n 1; }

rc=1
for attempt in $(seq 1 "$ATTEMPTS"); do
    before=$(max_cycle); before=${before:-0}
    HACS202_SUPPRESS_RECOVERY=1 /bin/bash /root/create_container_once.sh "$name" "$profile"
    rc=$?
    [ "$rc" -eq 0 ] && exit 0
    echo "Build attempt $attempt/$ATTEMPTS for $name failed (exit $rc)"

    # Cycle folders made by the failed attempt were never shown to an attacker: keep them out of the data.
    for c in $(ls "/root/data/$name" 2>/dev/null | grep -E '^[0-9]+$' | sort -n); do
        [ "$c" -gt "$before" ] || continue
        mkdir -p /root/data_live/discarded
        dest="/root/data_live/discarded/${name}_${c}_failed_build_$(date -u +%Y%m%dT%H%M%S)"
        mv "/root/data/$name/$c" "$dest" && echo "Moved unused cycle $c to $dest"
    done

    [ "$rc" -eq 2 ] && break                                   # bad arguments: retrying cannot help
    [ -e /root/hacs202-recovery-required ] && break            # a manual global pause is in effect
    [ "$attempt" -lt "$ATTEMPTS" ] || break
    if timeout -k 5s 60s "$LXC" info "$name" >/dev/null 2>&1 8>&- 9>&-; then
        if timeout -k 5s 120s "$LXC" delete "$name" --force 8>&- 9>&-; then
            echo "Deleted half-built $name; retrying in 15s"
        else
            echo "Could not delete half-built $name; not retrying"
            break
        fi
    fi
    sleep 15 8>&- 9>&-
done
build_guard_mark_recovery "Build for $name failed after $attempt attempt(s) (last exit $rc); inspect the instance before resuming" || true
exit "$rc"

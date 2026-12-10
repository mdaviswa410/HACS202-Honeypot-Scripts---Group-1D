#!/bin/bash
# HACS202 Group 1D - automatic reboot for the kernel memory leak (unreclaimable slab grows ~70 MB/h).
# Run every 5 min by hacs202-autoreboot.timer. Replaces the manual ACES power-button reboots.
#
# Reboots when: MemAvailable < 700 MB, or SUnreclaim > 2200 MB, or uptime > 24 h.
# Waits for a safe moment: no attacker inside any honeypot and every recycle loop idle
# ("listening for cycle"), so no session or container build is cut off. Gives up waiting after
# 60 min, or immediately if MemAvailable < 300 MB, and reboots anyway.
# Never reboots within 6 h of the last boot. Warns logged-in users 2 min ahead (wall).
# The honeypots come back by themselves ~3-4 min after boot (honeypot-services).
#
# ENDS:    at 11:59 PM EST on the day all 4 recycle loops stop (the honeypots are shut down).
#          It never reboots while they are stopped, since a reboot would start them again.
#          If they start again the same day, it carries on as normal.
# PAUSE:   touch /root/hacs202-autoreboot.disabled      RESUME: rm /root/hacs202-autoreboot.disabled
# TEST:    DRYRUN=1 /root/hacs202-autoreboot.sh          (logs what it would do, never reboots)
# LOG:     /root/hacs202-autoreboot.log
# REMOVE:  systemctl disable --now hacs202-autoreboot.timer
LOG=/root/hacs202-autoreboot.log
MIN_AVAIL_MB=700; MAX_UNRECL_MB=2200; MAX_UPTIME_H=24
EMERGENCY_MB=300; MIN_UPTIME_H=6; MAX_WAIT_MIN=60; WARN_SEC=120
STOPFILE=/root/hacs202-autoreboot.honeypots-stopped-on
DONEFILE=/root/hacs202-autoreboot.finished
HPS="honeypot honeypot2 honeypot3 honeypot4"

log() { echo "$(date +%s) | $(TZ=America/New_York date '+%a %b %d %I:%M:%S %p %Z') | ${DRYRUN:+[DRYRUN] }$*" >> "$LOG"; }
mem() { awk -v k="$1:" '$1==k{print int($2/1024)}' /proc/meminfo; }
uptime_h() { awk '{print int($1/3600)}' /proc/uptime; }

# prints "" when safe, else the reason it isn't
busy() {
    local n L last
    for n in $HPS; do
        L=/root/data_live/$n/mitm.log
        if [ -f "$L" ] && grep -q 'Attacker authenticated and is inside' "$L" \
           && ! grep -qE 'All authenticated connections closed|Attacker closed connection' "$L"; then
            echo "attacker inside $n"; return
        fi
        last=$(tail -n1 /root/recycle_$n.log 2>/dev/null)
        if ! grep -qE 'listening for cycle|Waiting for attacker authentication|readiness checks passed' <<<"$last"; then
            echo "$n busy ($(cut -c25-80 <<<"$last"))"; return
        fi
        if [ -f "$L" ] && grep -q 'Container locked to' "$L"; then echo "$n locked to an attacker"; return; fi
    done
}

# End date = 11:59 PM EST on the day the honeypots stopped running.
[ -e "$DONEFILE" ] && exit 0
finish() { touch "$DONEFILE"; log "auto-reboot finished: honeypots stopped on $(cat "$STOPFILE") and it is past 11:59 PM EST that day. To restart: rm $DONEFILE $STOPFILE"; exit 0; }
if [ "$(screen -ls 2>/dev/null | grep -c recycle_)" -eq 0 ]; then
    if [ ! -s "$STOPFILE" ]; then
        TZ=America/New_York date +%F > "$STOPFILE"
        log "honeypots are not running (no recycle loops) - auto-reboot ends at 11:59 PM EST $(cat "$STOPFILE") unless they start again; no reboots while they are stopped"
    fi
    [ "$(date +%s)" -gt "$(TZ=America/New_York date -d "$(cat "$STOPFILE") 23:59" +%s)" ] && finish
    exit 0
fi
if [ -s "$STOPFILE" ]; then
    [ "$(date +%s)" -gt "$(TZ=America/New_York date -d "$(cat "$STOPFILE") 23:59" +%s)" ] && finish
    log "honeypots running again (stopped since $(cat "$STOPFILE")) - auto-reboot continues"
    rm -f "$STOPFILE"
fi
[ -e /root/hacs202-autoreboot.disabled ] && exit 0

avail=$(mem MemAvailable); unrecl=$(mem SUnreclaim); up=$(uptime_h)
why=""
[ "$avail" -lt "$MIN_AVAIL_MB" ] && why="available memory ${avail} MB < ${MIN_AVAIL_MB} MB"
[ -z "$why" ] && [ "$unrecl" -gt "$MAX_UNRECL_MB" ] && why="unreclaimable memory ${unrecl} MB > ${MAX_UNRECL_MB} MB"
[ -z "$why" ] && [ "$up" -ge "$MAX_UPTIME_H" ] && why="uptime ${up} h >= ${MAX_UPTIME_H} h"
if [ -z "$why" ]; then
    [ -n "$DRYRUN" ] && log "check: avail ${avail} MB, unreclaimable ${unrecl} MB, up ${up} h - no reboot needed"
    exit 0
fi
if [ "$up" -lt "$MIN_UPTIME_H" ] && [ "$avail" -ge "$EMERGENCY_MB" ]; then
    log "would reboot ($why) but host booted only ${up} h ago - skipping"; exit 0
fi

log "reboot needed: $why (avail ${avail} MB, unreclaimable ${unrecl} MB, up ${up} h). Waiting for a safe moment."
start=$(date +%s); warned=0; lastmsg=""
while :; do
    avail=$(mem MemAvailable)
    b=$(busy)
    if [ "$avail" -lt "$EMERGENCY_MB" ]; then b=""; why="$why; EMERGENCY avail ${avail} MB"; fi
    waited=$(( ($(date +%s) - start) / 60 ))
    if [ -n "$b" ] && [ "$waited" -ge "$MAX_WAIT_MIN" ]; then
        log "no safe moment after ${waited} min (last: $b) - rebooting anyway"; b=""
    fi
    if [ -z "$b" ]; then
        if [ "$warned" = 0 ]; then
            msg="HACS202 auto-reboot in $((WARN_SEC/60)) min: $why. Honeypots restart by themselves ~4 min after boot. To pause: touch /root/hacs202-autoreboot.disabled"
            log "warning users: $msg"
            [ -z "$DRYRUN" ] && wall "$msg" 2>/dev/null
            warned=1
            [ -z "$DRYRUN" ] && sleep "$WARN_SEC"
            [ -e /root/hacs202-autoreboot.disabled ] && { log "paused by a teammate during the warning - not rebooting"; exit 0; }
            continue      # re-check that it is still safe after the warning
        fi
        log "REBOOTING: $why (waited ${waited} min, avail $(mem MemAvailable) MB, unreclaimable $(mem SUnreclaim) MB)"
        [ -n "$DRYRUN" ] && exit 0
        sync; systemctl reboot; exit 0
    fi
    [ "$b" != "$lastmsg" ] && [ -n "$DRYRUN" ] && log "not safe yet: $b"
    lastmsg=$b
    [ -n "$DRYRUN" ] && [ "$waited" -ge 1 ] && { log "dry run: stopping the wait loop after 1 min"; exit 0; }
    [ -e /root/hacs202-autoreboot.disabled ] && { log "paused by a teammate while waiting - not rebooting"; exit 0; }
    sleep 15
done

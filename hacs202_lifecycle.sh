#!/bin/bash
# Shared per-name ownership and Screen child checks.

lifecycle_lock() {
    local name=$1 path="/run/lock/hacs202-${1}.lock"
    case "$name" in honeypot|honeypot2|honeypot3|honeypot4) ;; *) return 2;; esac
    if ! [ /proc/self/fd/9 -ef "$path" ]; then
        exec 9>>"$path" || return
    fi
    flock -w 30 9 || { echo "Another controller owns $name" >&2; return 1; }
}

# Status 1 means absent. Status 2 means ambiguous or unknown.
lifecycle_screen() {
    local name=$1 output id listed_state found= rc=0
    output=$(LC_ALL=C screen -ls 8>&- 9>&- 2>&1) || rc=$?
    if [ "$rc" -ne 0 ] && [[ "$output" != *'No Sockets found'* ]]; then
        echo "Could not inspect Screen sessions" >&2
        return 2
    fi
    while read -r id listed_state; do
        if [[ "$id" =~ ^[0-9]+[.]${name}$ ]] &&
           [[ "$listed_state" == *'(Detached)' || "$listed_state" == *'(Attached)' ]]; then
            if [ -n "$found" ]; then
                echo "Multiple live Screen sessions for $name" >&2
                return 2
            fi
            found=$id
        fi
    done <<< "$output"
    [ -n "$found" ] || return 1
    printf '%s\n' "$found"
}

lifecycle_child() {
    local role=$1 name=$2 session=${3:-} screen_pid pid match= pids program
    local -a argv
    if [ -z "$session" ]; then
        session=$(lifecycle_screen "${role}_${name}") || return $?
    fi
    screen_pid=${session%%.*}
    pids=$(<"/proc/$screen_pid/task/$screen_pid/children") 2>/dev/null || return 1
    for pid in $pids; do
        argv=()
        { mapfile -d '' -t argv < "/proc/$pid/cmdline"; } 2>/dev/null || continue
        program=${argv[0]:-}
        case "$role:${program##*/}" in
            mitm:node)
                [ "${argv[1]:-}" = /root/honeypots/MITM/mitm/index.js ] &&
                    [ "${argv[2]:-}" = "${name}_mitm.js" ] || continue
                ;;
            tail:tail)
                [ "${argv[${#argv[@]}-1]}" = "/root/containers/$name/rootfs/var/log/auth.log" ] || continue
                ;;
            recycle:bash)
                [ "${argv[1]:-}" = /root/recycle_script.sh ] &&
                    [ "${argv[2]:-}" = --supervise ] && [ "${argv[3]:-}" = "$name" ] || continue
                ;;
            *) continue;;
        esac
        [ -z "$match" ] || return 2
        match=$pid
    done
    [ -n "$match" ] || return 1
    printf '%s\n' "$match"
}

lifecycle_wait_child() {
    local role=$1 name=$2 count=0 rc
    while [ "$count" -lt 20 ]; do
        if lifecycle_child "$role" "$name" >/dev/null; then
            return 0
        else
            rc=$?
            [ "$rc" -eq 1 ] || return "$rc"
        fi
        sleep .25 8>&- 9>&-
        count=$((count + 1))
    done
    echo "No verified $role process for $name" >&2
    return 1
}

lifecycle_mutations_allowed() {
    # Global marker pauses all honeypots; /root/hacs202-recovery-required.<name> only HACS202_HONEYPOT.
    local marker
    for marker in ${HACS202_RECOVERY_MARKER:-/root/hacs202-recovery-required} \
                  ${HACS202_HONEYPOT:+/root/hacs202-recovery-required.$HACS202_HONEYPOT}; do
        if [ -e "$marker" ] || [ -L "$marker" ]; then
            echo "Honeypot changes paused; inspect $marker" >&2
            return 1
        fi
    done
}

lifecycle_no_orphan_mitm() {
    local name=$1 rc
    if pgrep -f -x "(/usr/bin/)?node /root/honeypots/MITM/mitm/index[.]js ${name}_mitm[.]js" >/dev/null; then
        echo "An MITM for $name still runs outside the verified Screen child" >&2
        return 1
    else
        rc=$?
        [ "$rc" -eq 1 ]
    fi
}

lifecycle_start_tail() {
    local name=$1 rc
    if lifecycle_screen "tail_${name}" >/dev/null; then
        lifecycle_wait_child tail "$name"
        return $?
    else
        rc=$?
        [ "$rc" -eq 1 ] || return "$rc"
    fi
    lifecycle_mutations_allowed || return
    screen -dmS "tail_${name}" /bin/bash /root/copy_auth.sh "$name" 8>&- 9>&- || return
    lifecycle_wait_child tail "$name"
}

lifecycle_stop_screen() {
    local role=$1 name=$2 session pid rc count
    if session=$(lifecycle_screen "${role}_${name}"); then
        if pid=$(lifecycle_child "$role" "$name" "$session"); then
            if [ "$role" = mitm ]; then
                kill -INT "$pid" || return
                for ((count = 0; count < 80; count++)); do
                    lifecycle_child "$role" "$name" "$session" >/dev/null || break
                    sleep .25 8>&- 9>&-
                done
                if lifecycle_child "$role" "$name" "$session" >/dev/null; then
                    echo "MITM did not exit; preserving the live cycle" >&2
                    return 1
                fi
            fi
        else
            rc=$?
            [ "$rc" -eq 1 ] || return "$rc"
        fi
        if kill -0 "${session%%.*}" 2>/dev/null; then
            screen -S "$session" -X quit 8>&- 9>&- || true
        fi
        for ((count = 0; count < 20; count++)); do
            if ! kill -0 "${session%%.*}" 2>/dev/null &&
               { [ -z "${pid:-}" ] || ! kill -0 "$pid" 2>/dev/null; }; then
                return 0
            fi
            sleep .25 8>&- 9>&-
        done
        echo "Could not confirm $role shutdown for $name" >&2
        return 1
    else
        rc=$?
        [ "$rc" -eq 1 ] || return "$rc"
    fi
}

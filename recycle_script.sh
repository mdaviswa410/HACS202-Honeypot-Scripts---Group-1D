#!/bin/bash
# Honeypot Recycle Script: runs ONE cycle (wait -> watch -> extract -> reset).
# start_services.sh runs it in a loop per container: recycle_script.sh <container_name> <profile_name>
#
# A session ends on whichever comes first (design doc: logout, 10 min idle, 30 min max):
#   attacker_left    the MITM confirms all authenticated connections closed
#   idle_timeout     no new MITM activity (log lines / session recording) for IDLE_TIMEOUT seconds
#   session_timeout  SESSION_TIMEOUT seconds since the login
# Values can be overridden (e.g. for a demo) in /root/lifecycle.conf, read at the start of every cycle.

set -e

. /root/hacs202_lifecycle.sh
. /root/hacs202_build_guard.sh

if [ "${1:-}" = --supervise ]; then
    shift
    case "${1:-}" in honeypot|honeypot2|honeypot3|honeypot4) ;; *) exit 2;; esac
    while /bin/bash /root/recycle_script.sh "$@"; do
        sleep 10
    done >> "/root/recycle_$1.log" 2>&1
    echo 'STOPPED: recycler failed; inspect the log before restarting.' >> "/root/recycle_$1.log"
    exit 1
fi

# Check that a container name and profile were provided
if [ -z "$1" ] || [ -z "$2" ]; then
    echo "Usage: $0 <container_name> <profile_name>"
    exit 1
fi

# Store the provided container name and other variables
name="$1"
case "$name" in honeypot|honeypot2|honeypot3|honeypot4) ;; *) exit 2;; esac
export HACS202_HONEYPOT="$name"   # recovery markers apply per honeypot
lifecycle_lock "$name"
data_dir="/root/data"
profile="$2"
AUTH_LOG="/root/${name}_auth.log"
LIVE="/root/data_live/$name"           # this cycle's MITM stdout + offsets (see start_mitm.sh)
MITM_OUT="/root/MITM_data/$name"        # MITM sessions / login_attempts / logins (permanent)

IDLE_TIMEOUT=600
SESSION_TIMEOUT=1800
POLL=2
[ -f /root/lifecycle.conf ] && . /root/lifecycle.conf

# Timestamp every line this script prints (UTC, milliseconds)
exec > >(exec 8>&- 9>&-; while IFS= read -r line; do printf '%s [%s] %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S.%3N')" "$name" "$line"; done) 2>&1

mitm_running() {
    lifecycle_child mitm "$name" >/dev/null
}

mtime() { stat -c %Y "$1" 2>/dev/null || echo 0; }

echo "Starting recycling process for $name (idle ${IDLE_TIMEOUT}s, session ${SESSION_TIMEOUT}s)"

# 1. Create the container if it does not exist
state=$(python3 /root/cycle_state.py status "$name" 9>&-)
if [ "$state" = MISSING ]; then
    lifecycle_mutations_allowed
    [ ! -e "$LIVE" ] && [ ! -L "$LIVE" ] || { echo 'Missing instance has live evidence; recovery required' >&2; exit 1; }
    echo "Container $name does not exist. Creating it."
    build_guard_acquire
    /root/create_container.sh "$name" "$profile" 9>&-
    build_guard_release
else
    echo "Container $name exists. Continuing with recycling process."
fi

# 2. Start the container if it is stopped (case-insensitive match)
if [ "$state" = STOPPED ]; then
    python3 /root/cycle_state.py check "$name" 9>&- >/dev/null
    echo "Starting container $name..."
    build_guard_acquire
    lxc_bounded start "$name" 9>&-
    build_guard_release
    sleep 30 9>&-
fi

# Bind this controller to a completed, still-open cycle before accepting live logs.
CYCLE=$(python3 /root/cycle_state.py check "$name" 9>&-)
CYC_DIR="$data_dir/$name/$CYCLE"
if [ -e "$LIVE/mitm.log" ]; then
    python3 /root/cycle_state.py check "$name" --live 9>&- >/dev/null
fi

# 3. Start authentication log export and MITM (skipped if already running)
echo "Starting authentication log export..."
lifecycle_start_tail "$name"

# BEGIN incremental MITM log reader
# One reader per recycler keeps its file position and reads only appended bytes.
start_log_reader() {
    coproc MITM_LOG_READER {
        exec 8>&- 9>&-
        exec python3 -u /dev/fd/3 "$LIVE/mitm.log" 3<<'PY'
import os
import sys

path = sys.argv[1]
stream = None
position = 0
tail = b""
authenticated = False
closed = False
markers = (
    b"Attacker authenticated and is inside container",
    b"[Connection] All authenticated connections closed",
)

def reset():
    global position, tail, authenticated, closed
    position, tail = 0, b""
    authenticated = closed = False

try:
    for request in sys.stdin:
        if request.strip() == "quit":
            break
        if request.strip() != "poll":
            raise ValueError("invalid reader request")
        consumed = 0
        try:
            current = os.stat(path)
            if stream is not None:
                previous = os.fstat(stream.fileno())
                if (previous.st_dev, previous.st_ino) != (current.st_dev, current.st_ino):
                    stream.close()
                    stream = None
            if stream is None:
                stream = open(path, "rb", buffering=0)
                reset()
            size = os.fstat(stream.fileno()).st_size
            if size < position:
                reset()
            elif tail:
                stream.seek(position - len(tail))
                anchor = stream.read(len(tail))
                consumed += len(anchor)
                if anchor != tail:
                    reset()
            stream.seek(position)
            while position < size:
                chunk = stream.read(min(1048576, size - position))
                if not chunk:
                    break
                consumed += len(chunk)
                position += len(chunk)
                combined = tail + chunk
                authenticated = authenticated or markers[0] in combined
                closed = closed or markers[1] in combined
                tail = combined[-128:]
        except FileNotFoundError:
            if stream is not None:
                stream.close()
                stream = None
            reset()
        print("ok", int(authenticated), int(closed), consumed, flush=True)
except Exception as error:
    print("MITM log reader failed: " + type(error).__name__, file=sys.stderr)
    print("error 0 0 0", flush=True)
    sys.exit(1)
finally:
    if stream is not None:
        stream.close()
PY
    }
    LOG_READER_PID=$MITM_LOG_READER_PID
    exec {LOG_READER_IN}>&"${MITM_LOG_READER[1]}"
    exec {LOG_READER_OUT}<&"${MITM_LOG_READER[0]}"
    trap stop_log_reader EXIT
}

stop_log_reader() {
    if [ -n "${LOG_READER_PID:-}" ]; then
        kill "$LOG_READER_PID" 2>/dev/null || true
        wait "$LOG_READER_PID" 2>/dev/null || true
    fi
}

read_log_state() {
    [ -n "${LOG_READER_PID:-}" ] || start_log_reader
    local status
    if ! printf 'poll\n' >&"$LOG_READER_IN" ||
       ! IFS=' ' read -r -t 15 status LOG_AUTHENTICATED LOG_CLOSED LOG_BYTES_READ <&"$LOG_READER_OUT" ||
       [ "$status" != ok ]; then
        echo "ERROR: MITM log reader unavailable; stopping this recycler cycle." >&2
        exit 1
    fi
}

logged_in() {
    read_log_state
    [ "$LOG_AUTHENTICATED" = 1 ]
}

attacker_closed() {
    read_log_state
    [ "$LOG_CLOSED" = 1 ]
}
# END incremental MITM log reader

# Never relaunch on a cycle that already accepted an attacker.
echo "Waiting for attacker authentication"
attempts=0
until logged_in; do
    if mitm_running; then
        sleep "$POLL" 9>&-
        continue
    else
        [ "$?" -eq 1 ] || exit 1
    fi
    lifecycle_mutations_allowed
    if [ "$attempts" -ge 3 ]; then
        echo "MITM exited before authentication after $attempts launch attempts; preserving evidence" >&2
        exit 1
    fi
    attempts=$((attempts + 1))
    /root/start_mitm.sh "$name" || echo "MITM launch attempt $attempts failed"
    sleep "$((attempts * 2))" 9>&-
done
LOGIN_TS=$(date +%s)
echo "Attacker authentication detected: $(grep -m1 'Attacker authenticated' "$LIVE/mitm.log")"
grep -E 'Compromised|Auto Access' "$LIVE/mitm.log" | tail -n 3 || true

logins_offset=$(sed -n 's/^LOGINS_OFF=\([0-9][0-9]*\)$/\1/p' "$LIVE/offsets")
[[ "$logins_offset" =~ ^[0-9]+$ ]] || { echo 'Invalid live login offset' >&2; exit 1; }

# 5. Watch the session until an end condition is met
echo "Watching session (ends on logout, ${IDLE_TIMEOUT}s idle, or ${SESSION_TIMEOUT}s total)"
REASON=""
while [ -z "$REASON" ]; do
    now=$(date +%s)
    if attacker_closed; then
        REASON="attacker_left"
    elif ! mitm_running; then
        REASON="mitm_crashed"
    elif [ $((now - LOGIN_TS)) -ge "$SESSION_TIMEOUT" ]; then
        REASON="session_timeout"
    else
        last=$(mtime "$LIVE/mitm.log")
        if [ -f "$MITM_OUT/logins/$name.txt" ]; then
            candidates=$(tail -c "+$((10#$logins_offset + 1))" "$MITM_OUT/logins/$name.txt" | cut -d';' -f3)
            while IFS= read -r sid; do
                [[ "$sid" =~ ^[0-9a-f-]{36}$ ]] || continue
                changed=$(mtime "$MITM_OUT/sessions/$sid.gz")
                if [ "$changed" -gt "$last" ]; then last=$changed; fi
            done <<< "$candidates"
        fi
        [ "$last" -lt "$LOGIN_TS" ] && last=$LOGIN_TS
        if [ $((now - last)) -ge "$IDLE_TIMEOUT" ]; then
            REASON="idle_timeout"
        else
            sleep "$POLL" 9>&-
        fi
    fi
done
echo "Session ended: $REASON (session length $(( $(date +%s) - LOGIN_TS ))s)"

# Recheck before changing services or writing research data.
current_cycle=$(python3 /root/cycle_state.py check "$name" --live 9>&-)
[ "$current_cycle" = "$CYCLE" ] || { echo "Cycle changed during session" >&2; exit 1; }
lifecycle_mutations_allowed

# 6. Stop admission, close connections, and flush recordings before changing sshd.
echo "Stopping MITM and flushing recordings..."
lifecycle_stop_screen mitm "$name"
lifecycle_no_orphan_mitm "$name"
echo "Stopped the MITM."

echo "Disconnecting remaining SSH sessions in $name..."
lxc_bounded exec "$name" -T -n -- sh -c 'pkill -x sshd || [ "$?" -eq 1 ]' 9>&-

# 7. Stop authentication log export
echo "Stopping authentication log export..."
lifecycle_stop_screen tail "$name"
echo "Stopped authentication log export."

# 8. Stage required evidence before closing the manifest or removing the instance.
echo "Finalizing research data for $name..."
lifecycle_mutations_allowed
stage=$(mktemp -d "$CYC_DIR/.evidence.XXXXXX")
lxc_bounded file pull "$name/var/log/auth.log" "$stage/container_auth.log" 9>&-
python3 /root/finalize_cycle.py "$name" "$LIVE" "$MITM_OUT" "$AUTH_LOG" "$stage" 9>&-
printf '%s\n' "$REASON" > "$stage/leave_reason"
[ ! -L "$CYC_DIR/sessions" ] || exit 1
mkdir -p "$CYC_DIR/sessions"
for artifact in leave_reason mitm_stdout.log login_attempts.log logins.log container_auth.log evidence_quality.json; do
    mv -T "$stage/$artifact" "$CYC_DIR/$artifact"
done
recordings=0
for artifact in "$stage"/sessions/*.gz; do
    [ -f "$artifact" ] || continue
    mv -T "$artifact" "$CYC_DIR/sessions/${artifact##*/}"
    recordings=$((recordings + 1))
done
python3 /root/make_files.py "$name" --end --cycle "$CYCLE" --reason "$REASON" --log "$stage/${name}_auth.log" 9>&-
echo "Saved cycle $CYCLE to $CYC_DIR: config=$(cat "$CYC_DIR/config") leave_reason=$REASON sessions=$recordings"
if ! grep -Fq '"warnings": []' "$CYC_DIR/evidence_quality.json"; then
    echo "Cycle $CYCLE has recording warnings; see $CYC_DIR/evidence_quality.json"
fi
stop_log_reader
trap - EXIT
rm -r -- "$stage" "$LIVE" 9>&-

# The lock covers just the stop, delete, and replacement sequence.
build_guard_acquire
current_cycle=$(lxc_bounded config get "$name" user.hacs202.cycle 9>&-)
if [ "$current_cycle" != "$CYCLE" ]; then
    build_guard_mark_recovery "$name instance changed before replacement"
    exit 1
fi
echo "Stopping container $name..."
lxc_bounded stop "$name" --force 9>&-
echo "Deleting container $name..."
lifecycle_mutations_allowed
lxc_bounded delete "$name" 9>&-
echo "Creating replacement container $name..."
/root/create_container.sh "$name" "$profile" 9>&-
build_guard_release

echo "Recycling process completed for $name."
 

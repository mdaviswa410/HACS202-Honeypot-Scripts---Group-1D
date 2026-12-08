#!/usr/bin/env python3
"""Parse MITM honeypot session recordings into structured CSV files."""

import gzip
import argparse
import hashlib
import ipaddress
import json
import math
import posixpath
import re
import shlex
import sys
import zlib

from datetime import datetime, timezone
from pathlib import Path

import pandas as pd


# ---------------------------------------------------------------- configuration

RAW_DIR = Path("/root/MITM_data")
MANIFEST_DIR = Path("/root/data")
OUT_DIR = Path("/root/honeypots/parsed")
RECYCLE_LOG_DIR = Path('/root')

START_DIR = "/home/user"
EXCLUDE_IPS = set()
EXCLUDE_SESSION_IDS = {
    '901b3590-e551-11f1-90b0-f71162c4e57c',
    '80ef63c0-e551-11f1-b6ff-a581b4f47897',
    '7af22fc0-e551-11f1-b0be-cdf1a3cdfa06',
    '9f65b2f0-e551-11f1-8bf6-4b65528ec13d',
}

TS_FORMAT = "%Y-%m-%d %H:%M:%S.%f"

HP_FROM_PATH = re.compile(r"(honeypot\d*)", re.IGNORECASE)

TREATMENTS = ["Control", "T2", "T3", "T4"]
TREATMENT_MAP = {t.lower(): t for t in TREATMENTS}

STREAM_MARKER = "-------- Attacker Stream Below ---------"
KEYSTROKE_MARKER = "-------- Attacker Keystrokes ----------"
EXEC_OUTPUT_MARKER = "--------- Output Below -------"

EXEC_MARKER = re.compile(
    r"^Noninteractive mode attacker command:\s*(.*)$"
)

KEYSTROKE_LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+):\s?(.*)$"
)

CONTROL_TOKEN = re.compile(r"\[([A-Za-z]+)\]|(.)")
SHELL_PROMPT = re.compile(
    r"^(?P<user>[\w.-]+)@[\w.-]+:(?P<cwd>[^$#]*)(?:\$|#) ?(?P<cmd>.*)$"
)
LITERAL_PROMPT = re.compile(r"""PS1=(['"])(__[A-Za-z0-9_]+__:\$)\1""")
PROMPT_DECORATION = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[(?:[0-9;]*[mK]|\?2004[hl])"
)
SUDO_PASSWORD = re.compile(r"^\[sudo\] password for [\w.-]+:\s*$")
SUDO_DENIAL = re.compile(r"^(?:sudo: )?[\w.-]+ is not in the sudoers file(?:\.|$)")
RELEASE_KEY = re.compile(r"^(NAME|ID|VERSION_ID|DISTRIB_ID|DISTRIB_RELEASE)=.+$")

BROWSE = {"ls", "cd", "pwd", "tree"}
SEARCH = {"find", "locate", "grep", "egrep", "fgrep"}
READ = {
    "cat", "less", "more", "head", "tail", "nano",
    "vi", "vim", "strings", "xxd", "od", "bat"
}
COPY = {"cp"}
TRANSFER = {
    "scp", "sftp", "rsync", "curl", "wget",
    "nc", "ncat", "ftp", "tftp"
}
ARCHIVE = {"tar", "zip", "gzip", "7z"}

ALL_FILE_CMDS = BROWSE | SEARCH | READ | COPY | TRANSFER | ARCHIVE

FAIL_HINTS = (
    "No such file",
    "Permission denied",
    "cannot open",
    "not found",
    "Is a directory",
)

BOT_HINTS = (
    "authorized_keys",
    "ssh-rsa",
    "chmod +x",
    "/tmp/",
    "xmrig",
    "miner",
    "base64 -d",
)


# ---------------------------------------------------------------- output schemas

SESSION_COLS = [
    "session_id", "source_file", "honeypot", "cycle", "treatment",
    "attacker_ip", "start", "end", "duration_sec", "end_reason",
    "compromised", "session_type", "num_commands", "distinct_dirs",
    "study_files_read", "study_file_interactions", "study_file_attempts",
    "ordinary_file_interactions", "read_any_study_file",
    "copy_local_attempts", "exfil_attempts", "failed_study_attempts",
    "time_to_first_study_read_sec", "time_to_first_study_attempt_sec",
]
SESSION_COLS += [
    'connection_duration_sec', 'active_duration_sec', 'input_span_sec',
    'start_to_last_input_sec', 'cycle_finalized_at', 'cycle_end_reason',
    'duration_basis', 'active_time_status', 'timing_source', 'cycle_match_source',
    'command_source', 'command_count_basis', 'num_exec_requests',
    'num_submitted_input_lines', 'num_prompt_responses', 'num_commands_original',
    'num_confirmed_commands', 'shell_unavailable',
    'recording_complete', 'recording_changed_during_read', 'input_classification',
    'analysis_eligible', 'exclusion_reason', 'file_read_evidence',
    'reached_time_limit', 'first_input_at', 'last_input_at',
    'input_event_count', 'input_timing_source',
    'duration_eligible', 'idle_timeout_sec', 'idle_adjustment_sec', 'idle_timeout_source',
]

SESSION_STR = [
    "session_id", "source_file", "honeypot", "attacker_ip"
]

SESSION_INT = [
    "cycle", "num_commands", "distinct_dirs", "study_files_read",
    "study_file_interactions", "study_file_attempts",
    "ordinary_file_interactions", "copy_local_attempts",
    "exfil_attempts", "failed_study_attempts",
]

SESSION_BOOL = ["compromised", "read_any_study_file"]
SESSION_BOOL += ['shell_unavailable', 'recording_complete', 'recording_changed_during_read', 'analysis_eligible']
SESSION_BOOL += ['reached_time_limit']
SESSION_BOOL += ['duration_eligible']
SESSION_INT += ['num_exec_requests', 'num_submitted_input_lines', 'num_prompt_responses',
                'num_commands_original', 'num_confirmed_commands', 'input_event_count']

SESSION_FLOAT = [
    "duration_sec",
    "time_to_first_study_read_sec",
    "time_to_first_study_attempt_sec",
]
SESSION_FLOAT += ['connection_duration_sec', 'active_duration_sec', 'input_span_sec', 'start_to_last_input_sec']
SESSION_FLOAT += ['idle_timeout_sec', 'idle_adjustment_sec']

SESSION_CAT = ["end_reason", "session_type"]

INTERACTION_COLS = [
    "session_id", "honeypot", "treatment", "action",
    "file_type", "path", "success", "command", "ts"
]
INTERACTION_COLS += ['path_resolution', 'evidence_source']


# ---------------------------------------------------------------- basic helpers

def open_log(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "rt", encoding="utf-8", errors="replace")


def to_dt(value):
    try:
        return datetime.strptime(value, TS_FORMAT) if value else None
    except (ValueError, TypeError):
        return None


def to_utc(value):
    """Parse an ISO timestamp from a manifest."""
    if not value:
        return None

    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            result = result.replace(tzinfo=timezone.utc)
        return result.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def split_commands(cmdline):
    """Separate submitted shell fragments at top-level list and pipeline operators."""
    parts, buf, quote, escaped = [], [], None, False
    depth = 0
    redirection = False
    for i, char in enumerate(cmdline):
        follows_redirection = redirection
        redirection = False
        if escaped:
            buf.append(char)
            escaped = False
        elif char == '\\' and quote != "'":
            buf.append(char)
            escaped = True
        elif quote:
            buf.append(char)
            if char == quote:
                quote = None
        elif char in ("'", '"', "`"):
            quote = char
            buf.append(char)
        elif char == '(':
            depth += 1
            buf.append(char)
        elif char == ')':
            depth -= 1
            if depth < 0:
                return None
            buf.append(char)
        elif char in '<>':
            redirection = True
            buf.append(char)
        elif char == '&' and (follows_redirection or cmdline[i + 1:i + 2] == '>'):
            buf.append(char)
        elif char == '|' and follows_redirection:
            buf.append(char)
        elif char in ';|&' and depth == 0:
            if ''.join(buf).strip():
                parts.append(''.join(buf).strip())
            buf = []
        else:
            buf.append(char)
    if quote or depth or escaped:
        return None
    if ''.join(buf).strip():
        parts.append(''.join(buf).strip())
    return parts


# ---------------------------------------------------------------- manifest handling

def load_manifest(honeypot, session_start):
    """
    Find the manifest whose availability window contains this session.

    Expected location:
        /root/data/{honeypot}/{cycle}/manifest.json
    """

    if not honeypot or not session_start:
        return {}

    start_utc = session_start.replace(tzinfo=timezone.utc)

    hp_dir = MANIFEST_DIR / honeypot

    if not hp_dir.is_dir():
        return {}

    matches = []

    for manifest_path in hp_dir.glob("*/manifest.json"):
        try:
            manifest = json.loads(manifest_path.read_text())
        except (OSError, json.JSONDecodeError):
            continue

        available = to_utc(manifest.get("available_at"))
        ended = to_utc(manifest.get("ended_at"))

        if available is None:
            continue

        if available <= start_utc and (ended is None or start_utc <= ended):
            matches.append((available, manifest))

    if len(matches) != 1:
        return {}
    return matches[0][1]


# ---------------------------------------------------------------- command reconstruction

def course_timing(connection_seconds, reason, idle_seconds=None, idle_source='unavailable'):
    """Course attack duration, not measured CPU time or the sum of command runtimes."""
    result = {'duration_sec': None, 'active_duration_sec': None,
              'duration_eligible': False, 'idle_timeout_sec': idle_seconds,
              'idle_adjustment_sec': None, 'idle_timeout_source': idle_source,
              'duration_basis': 'unavailable', 'active_time_status': 'missing_connection_timing'}
    if connection_seconds is None or not math.isfinite(float(connection_seconds)) or connection_seconds < 0:
        return result
    if reason == 'attacker_left':
        duration = connection_seconds
        result.update(duration_basis='course_voluntary_connection_duration', idle_adjustment_sec=0.0)
    elif reason == 'idle_timeout':
        if idle_seconds is None or not math.isfinite(float(idle_seconds)) or idle_seconds <= 0:
            result['active_time_status'] = 'idle_limit_not_evidenced'
            return result
        duration = connection_seconds - idle_seconds
        if duration < 0:
            result['active_time_status'] = 'idle_limit_exceeds_connection_duration'
            return result
        result.update(duration_basis='course_connection_minus_configured_idle_limit', idle_adjustment_sec=idle_seconds)
    else:
        result['active_time_status'] = ('excluded_max_session_timeout' if reason == 'session_timeout'
                                      else 'end_reason_not_eligible')
        return result
    result.update(duration_sec=duration, active_duration_sec=duration,
                  duration_eligible=True, active_time_status='course_definition_not_command_runtime')
    return result


class IdleLimitIndex:
    """Use the limit logged during this cycle, including historical shortened tests."""
    def __init__(self, root):
        self.root, self.cache = Path(root), {}

    def lookup(self, hp, cycle, start, end):
        if not hp or cycle is None or start is None or end is None:
            return None, 'unavailable'
        if hp not in self.cache:
            records, pending = [], None
            path = self.root / ('recycle_' + hp + '.log')
            if path.is_file():
                for number, line in enumerate(path.read_text(errors='replace').splitlines(), 1):
                    stamp = re.match(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)', line)
                    if 'Starting recycling process for ' in line:
                        pending = None
                        limit = re.search(r'\(idle (\d+)s, session \d+s\)', line)
                        if stamp and limit:
                            pending = (to_utc(stamp[1]), int(limit[1]), number)
                    saved = re.search(r'Saved cycle (\d+) to ', line)
                    if saved and stamp and pending:
                        records.append((int(saved[1]), *pending, to_utc(stamp[1])))
                        pending = None
            self.cache[hp] = records
        matches = [r for r in self.cache[hp] if r[0] == int(cycle) and r[1] <= start <= end <= r[4]]
        if len(matches) != 1:
            return None, 'unavailable_or_conflicting_recycler_evidence'
        row = matches[0]
        return row[2], 'recycle_' + hp + '.log:' + str(row[3])


class EvidenceIndex:
    """Index direct cycle references once; never guess between conflicting copies."""
    def __init__(self, root, recycle_log_dir=RECYCLE_LOG_DIR):
        self.root = Path(root)
        self.idle_limits = IdleLimitIndex(recycle_log_dir)
        self.references, self.manifests, self.logs = {}, {}, {}
        for path in sorted(self.root.glob('honeypot*/*/manifest.json')):
            if not path.parent.name.isdigit():
                continue
            manifest = json.loads(path.read_text())
            key = (path.parent.parent.name, int(path.parent.name))
            if manifest.get('honeypot') != key[0] or int(manifest.get('cycle', -1)) != key[1]:
                raise ValueError('Manifest/folder identity conflict: ' + str(path))
            config = path.parent / 'config'
            if config.exists() and config.read_text().strip() != manifest.get('treatment'):
                raise ValueError('Manifest/config conflict: ' + str(path))
            manifest['_folder'] = path.parent
            self.manifests[key] = manifest
            for recording in (path.parent / 'sessions').glob('*.gz'):
                self.references.setdefault((key[0], recording.stem), set()).add(key)
            logins = path.parent / 'logins.log'
            if logins.exists():
                for line in logins.read_text(errors='replace').splitlines():
                    parts = line.split(';')
                    if len(parts) == 3 and re.fullmatch(r'[0-9a-fA-F-]{36}', parts[2]):
                        self.references.setdefault((key[0], parts[2]), set()).add(key)

    def match(self, sess, hp):
        keys = self.references.get((hp, sess['session_id']), set())
        if len(keys) == 1:
            return self.manifests[next(iter(keys))], 'direct_session_id'
        if keys:
            return {}, 'conflicting_direct_references'
        start = to_dt(sess['start'])
        candidates = []
        if start:
            start = start.replace(tzinfo=timezone.utc)
            for (name, _), manifest in self.manifests.items():
                if name != hp:
                    continue
                available, ended = to_utc(manifest.get('available_at')), to_utc(manifest.get('ended_at'))
                if available and available <= start and (ended is None or start <= ended):
                    candidates.append(manifest)
        if len(candidates) == 1:
            return candidates[0], 'unique_time_window'
        return {}, 'ambiguous_time_window' if candidates else 'unmatched'

    def log_evidence(self, manifest):
        folder = manifest.get('_folder')
        if folder is None:
            return []
        if folder in self.logs:
            return self.logs[folder]
        path = folder / 'mitm_stdout.log'
        lines = path.read_text(errors='replace').splitlines() if path.exists() else []
        blocks, pending = [], []
        overlapped = False
        for number, line in enumerate(lines):
            stamp = re.match(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)', line)
            if not stamp:
                continue
            when = to_dt(stamp[1])
            if '[LXC-Auth] Attacker authenticated and is inside container' in line:
                if pending:
                    overlapped = True
                pending.append((number, when))
            elif '[Connection] Attacker closed connection' in line and pending:
                if len(pending) == 1 and not overlapped:
                    first, auth = pending[0]
                    blocks.append({'auth': auth, 'close': when, 'lines': lines[first:number + 1]})
                pending.pop(0)
                if not pending:
                    overlapped = False
        if len(pending) == 1 and not overlapped:
            first, auth = pending[0]
            blocks.append({'auth': auth, 'close': None, 'lines': lines[first:]})
        self.logs[folder] = blocks
        return blocks

    def enrich(self, sess, manifest):
        terminal_frames = sess.pop('_terminal_frames', ())
        start = to_dt(sess['start'])
        matches = [b for b in self.log_evidence(manifest)
                   if start and abs((b['auth'] - start).total_seconds()) < 0.1]
        sess['timing_source'] = 'unavailable_or_ambiguous'
        sess['end_reason'] = 'unknown'
        recording_times = sess.get('recording_input_times', [])
        sess['input_times'] = list(recording_times)
        sess['input_timing_source'] = 'recording_keystrokes' if recording_times else 'unavailable'
        if len(matches) != 1:
            return
        block = matches[0]
        inputs, execs, stdout_input_times, exec_times = [], [], [], []
        for line in block['lines']:
            stamp = line[:23]
            when = to_dt(stamp)
            if not when:
                continue
            key = '[SHELL] Attacker Keystroke: '
            exe = '[EXEC] Noninteractive mode attacker command: '
            if key in line:
                inputs.append(stamp + ': ' + line.split(key, 1)[1])
                stdout_input_times.append(when)
            if exe in line:
                execs.append((stamp, line.split(exe, 1)[1].strip()))
                exec_times.append(when)
        if not sess['has_keystrokes'] and not any(c['mode'] == 'interactive' for c in sess['cmds']):
            recovered = reconstruct_commands(inputs)
            if recovered:
                associate_terminal_frames(recovered, terminal_frames)
                sess['cmds'].extend(recovered)
                sess['command_source'] += '+cycle_stdout'
                sess['session_type'] = 'mixed' if any(c['mode'] == 'exec' for c in sess['cmds']) else 'interactive'
        if len(execs) == len([c for c in sess['cmds'] if c['mode'] == 'exec']):
            for command, (timestamp, text) in zip([c for c in sess['cmds'] if c['mode'] == 'exec'], execs):
                if command['cmd'] == text:
                    command['ts'] = timestamp
        chosen_inputs = recording_times if recording_times else stdout_input_times
        sess['input_times'] = list(chosen_inputs) + exec_times
        sources = []
        if chosen_inputs:
            sources.append('recording_keystrokes' if recording_times else 'cycle_stdout_keystrokes')
        if exec_times:
            sources.append('cycle_stdout_exec_requests')
        sess['input_timing_source'] = '+'.join(sources) or 'unavailable'
        close = block['close']
        if close and close >= start:
            sess['end'] = close.strftime(TS_FORMAT)
            sess['timing_source'] = 'unambiguous_auth_close_log_pair'
            reason = manifest.get('end_reason', 'unknown')
            # A timeout/crash is a cycle-level fact. Do not spread it across
            # several sessions or assume its cleanup timestamp is a disconnect.
            cycle_key = (manifest.get('honeypot'), manifest.get('cycle'))
            session_count = sum(cycle_key in keys for keys in self.references.values())
            sess['end_reason'] = reason if reason == 'attacker_left' or (session_count == 1 and reason in ('idle_timeout', 'session_timeout', 'mitm_crashed')) else 'connection_closed_reason_unknown'
            if sess['end_reason'] == 'idle_timeout':
                sess['idle_timeout_sec'], sess['idle_timeout_source'] = self.idle_limits.lookup(
                    manifest.get('honeypot'), manifest.get('cycle'),
                    start.replace(tzinfo=timezone.utc), close.replace(tzinfo=timezone.utc))


def reconstruct_commands(lines):
    """
    Reconstruct shell commands from MITM timestamped keystroke entries.

    MITM printAscii encodes control characters as tokens such as:
        [CR], [Space], [DEL], [BS], [TAB]
    """

    commands = []
    buffer = ""
    tab_completion = False

    for line in lines:
        match = KEYSTROKE_LINE.match(line.strip())

        if not match:
            continue

        timestamp, chunk = match.groups()

        for token_match in CONTROL_TOKEN.finditer(chunk):
            control, character = token_match.groups()

            if character is not None:
                buffer += character
                continue

            control = control.lower()

            if control in ("cr", "lf"):
                if buffer.strip():
                    commands.append({
                        "ts": timestamp,
                        "cmd": buffer.strip(),
                        "out": [],
                        "mode": "interactive",
                        "tab_completion": tab_completion,
                    })
                buffer = ""
                tab_completion = False

            elif control in ("bs", "del"):
                buffer = buffer[:-1]

            elif control == "space":
                buffer += " "

            elif control == "tab":
                buffer += "\t"
                tab_completion = True

            # Other control tokens are not part of the shell command.

    # Do not treat an unfinished command as submitted.
    return commands


def render_prompt_line(raw):
    """Remove prompt decoration and replay trailing backspace edits."""
    text = PROMPT_DECORATION.sub('', raw)
    if any(ord(char) < 32 and char not in '\t\b' for char in text):
        return None
    displayed = []
    for char in text:
        if char == '\b':
            if displayed:
                displayed.pop()
        else:
            displayed.append(char)
    return ''.join(displayed)


def shell_terminal_frames(lines):
    """Extract shell prompt echoes and bound the intervening visible output."""
    frames, current, literal_prompt = [], None, None
    for raw in lines:
        if EXEC_MARKER.match(raw.strip()):
            current = None
            continue
        line = render_prompt_line(raw)
        standard = SHELL_PROMPT.fullmatch(line) if line is not None else None
        if standard:
            cwd = standard['cwd']
            if standard['user'] == 'user' and (cwd == '~' or cwd.startswith('~/')):
                cwd = START_DIR + cwd[1:]
            cwd = posixpath.normpath(cwd) if cwd.startswith('/') else None
            current = {'cmd': standard['cmd'].strip(), 'cwd': cwd, 'out': []}
            frames.append(current)
            assignment = LITERAL_PROMPT.fullmatch(current['cmd'])
            if assignment:
                literal_prompt = assignment[2]
        elif literal_prompt and line is not None and line.startswith(literal_prompt):
            current = {'cmd': line[len(literal_prompt):].strip(), 'cwd': None, 'out': []}
            frames.append(current)
        elif current is not None:
            current['out'].append(raw)
    return frames


def associate_terminal_frames(commands, frames):
    """Attach output only when prompt echoes align with submitted shell input."""
    matches, responses, index = [], [], 0
    for frame_index, frame in enumerate(frames):
        echoed = frame['cmd']
        if not echoed:
            continue
        if index >= len(commands):
            return
        command = commands[index]
        entered = command['cmd']
        completed = (command.get('tab_completion') and echoed.startswith(entered)
                     and len(echoed.split()) == len(entered.split()))
        if echoed != entered and not completed:
            return
        next_cwd = frames[frame_index + 1]['cwd'] if frame_index + 1 < len(frames) else None
        matches.append((command, frame, next_cwd))
        index += 1

        if not re.match(r'^sudo\s', echoed):
            continue
        password_prompts = [i for i, line in enumerate(frame['out']) if SUDO_PASSWORD.fullmatch(line)]
        if len(password_prompts) == 1 and any(
            SUDO_DENIAL.match(line) for line in frame['out'][password_prompts[0] + 1:]
        ):
            if index >= len(commands):
                return
            responses.append(commands[index])
            index += 1

    if index != len(commands):
        return
    for command, frame, next_cwd in matches:
        command.update(cmd=frame['cmd'], out=frame['out'], cwd=frame['cwd'],
                       next_cwd=next_cwd, terminal_matched=True)
    for response in responses:
        response.update(cmd='', prompt_response=True)


# ---------------------------------------------------------------- MITM recording parser

def parse_file(path: Path):
    """
    Parse one MITM gzip recording.

    Only allowlisted metadata is retained. Attacker passwords and public
    keys are deliberately never added to the parsed session.
    """

    allowed_metadata = {
        "Container SSH Server",
        "Container ID",
        "Attacker IP Address",
        "Login Method",
        "Date",
        "Session ID",
    }

    metadata = {}
    stream_lines = []
    in_stream = False
    complete = True
    before = path.stat() if path is not None else None

    def _lines(f):
        nonlocal complete
        try:
            for raw in f:
                yield raw
        except (EOFError, gzip.BadGzipFile, zlib.error):
            complete = False
            print(f"WARNING: truncated recording, kept partial data: {path}", file=sys.stderr)

    with open_log(path) as f:
        for raw in _lines(f):
            line = raw.rstrip("\r\n")

            if not in_stream:
                if line.strip() == STREAM_MARKER:
                    in_stream = True
                    continue

                if ":" in line:
                    key, value = line.split(":", 1)
                    key = key.strip()

                    if key in allowed_metadata:
                        metadata[key] = value.strip()

                continue

            stream_lines.append(line)

    # A valid recording is created after successful authentication.
    if not metadata.get("Session ID") or not metadata.get("Date"):
        return []

    keystroke_index = None

    for index, line in enumerate(stream_lines):
        if KEYSTROKE_MARKER in line:
            prefix, suffix = line.split(KEYSTROKE_MARKER, 1)
            stream_lines[index:index + 1] = ([prefix] if prefix else []) + [KEYSTROKE_MARKER, suffix]
            index += bool(prefix)
            keystroke_index = index
            break

    if keystroke_index is None:
        terminal_lines = stream_lines
        keystroke_lines = []
        has_keystrokes = False
    else:
        terminal_lines = stream_lines[:keystroke_index]
        keystroke_lines = stream_lines[keystroke_index + 1:]
        has_keystrokes = True

    # Parse noninteractive exec commands and their following output.
    exec_commands = []
    current_exec = None

    immediately_after_exec = False
    for line in terminal_lines:
        match = EXEC_MARKER.match(line.strip())

        if match:
            if current_exec is not None:
                exec_commands.append(current_exec)

            current_exec = {
                "ts": None,
                "cmd": match.group(1).strip(),
                "out": [],
                "mode": "exec",
            }
            immediately_after_exec = True

        elif current_exec is not None:
            if not (immediately_after_exec and line == EXEC_OUTPUT_MARKER):
                current_exec["out"].append(line)
            immediately_after_exec = False

    if current_exec is not None:
        exec_commands.append(current_exec)

    interactive_commands = reconstruct_commands(keystroke_lines)
    terminal_frames = shell_terminal_frames(terminal_lines)
    if interactive_commands:
        associate_terminal_frames(interactive_commands, terminal_frames)

    commands = exec_commands + interactive_commands

    if exec_commands and interactive_commands:
        session_type = "mixed"
    elif interactive_commands:
        session_type = "interactive"
    elif exec_commands:
        session_type = "exec"
    else:
        session_type = "no_commands"

    after = path.stat() if path is not None else None
    changed = bool(before and after and (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns))
    return [{
        "session_id": metadata["Session ID"],
        "start": metadata["Date"],
        "end": None,
        "ip": metadata.get("Attacker IP Address"),
        "honeypot": metadata.get("Container ID"),
        "inside": True,
        "closed": False,
        "cmds": commands,
        "session_type": session_type,
        "has_keystrokes": has_keystrokes,
        '_terminal_frames': terminal_frames if not has_keystrokes else (),
        'recording_input_times': [to_dt(match[1]) for line in keystroke_lines
                                  if (match := KEYSTROKE_LINE.match(line.strip())) and to_dt(match[1])],
        'command_source': 'recording_keystrokes' if has_keystrokes else 'recording_exec_or_empty',
        'recording_complete': complete,
        'recording_changed_during_read': changed,
        'shell_unavailable': any('This account is currently not available' in line for line in terminal_lines),
    }]


# ---------------------------------------------------------------- session analysis

def archived_read_evidence(prog, output, path, manifest):
    """Verify complete cat output or the default ten-line head prefix."""
    folder = manifest.get('_folder')
    entries = [entry for entry in manifest.get('files', []) if entry.get('path') == path]
    if folder is None or len(entries) != 1:
        return None
    name = entries[0].get('name')
    if not name or name in ('.', '..') or '/' in name or '\\' in name:
        return None
    reference = folder / 'files' / name
    try:
        raw = reference.read_bytes()
        expected = raw.decode('utf-8').replace('\r\n', '\n').replace('\r', '\n')
    except (OSError, UnicodeDecodeError):
        return None
    if hashlib.sha256(raw).hexdigest() != entries[0].get('sha256'):
        return None
    if expected.endswith('\n'):
        expected = expected[:-1]
    expected_lines = expected.split('\n')
    if prog == 'head':
        expected_lines = expected_lines[:10]
    if any(expected_lines) and output == expected_lines:
        return ('exact_head_output_matches_archived_prefix' if prog == 'head'
                else 'exact_output_matches_archived_file')
    return None


def read_evidence(command, prog, tokens, path, resolution, sess, manifest):
    """Prove read content only for a single, directly observed file reader."""
    if not (len(tokens) == 2 and prog in {'cat', 'head'}
            and not tokens[1].startswith('-')
            and sess.get('recording_complete', False)
            and not sess.get('recording_changed_during_read', False)
            and (command['mode'] == 'exec' or command.get('terminal_matched'))):
        return None
    output = command['out']
    if resolution == 'exact_path':
        return archived_read_evidence(prog, output, path, manifest)
    if prog == 'cat' and path == '/etc/*-release':
        keys = {match[1] for line in output if (match := RELEASE_KEY.fullmatch(line))}
        if {'NAME', 'ID', 'VERSION_ID'} <= keys or {'DISTRIB_ID', 'DISTRIB_RELEASE'} <= keys:
            return 'observed_os_release_fields'
    return None


def analyze_session(sess, manifest, src, hp_fallback):
    study = set(manifest.get("study_files", []))
    ordinary = set(manifest.get("ordinary_files", []))

    study_base = {posixpath.basename(p) for p in study}
    ordinary_base = {posixpath.basename(p) for p in ordinary}

    start_dt = to_dt(sess["start"])

    cwd = None
    dirs_visited = set()

    interactions = []

    first_study_read = None
    first_study_attempt = None

    commands = [command for command in sess['cmds'] if not command.get('prompt_response')]
    command_parts = [(command, split_commands(command['cmd'])) for command in commands]
    for command, parts in command_parts:
        out_text = " ".join(command["out"])
        failed = any(h.lower() in out_text.lower() for h in FAIL_HINTS)

        cmd_dt = to_dt(command["ts"])
        mode = command["mode"]

        if mode == "interactive":
            cwd = command.get('cwd')
        if not parts:
            continue

        success = False if len(parts) == 1 and failed else None
        for part in parts:
            if '$(' in part or '`' in part:
                continue
            try:
                tokens = shlex.split(part)
            except ValueError:
                continue

            if not tokens:
                continue

            prog = posixpath.basename(tokens[0])
            args = [t for t in tokens[1:] if not t.startswith("-")]

            # Track directory navigation.
            if prog == "cd":
                next_cwd = command.get('next_cwd')
                if len(parts) == 1 and not failed and next_cwd:
                    dirs_visited.add(next_cwd)
                cwd = None
            elif prog == 'pwd' and len(parts) == 1:
                reported = '\n'.join(command['out']).strip()
                if re.fullmatch(r'/[^\r\n]*', reported):
                    cwd = posixpath.normpath(reported)
                    dirs_visited.add(cwd)

            elif prog in ('ls', 'tree') and not args and cwd and not failed:
                dirs_visited.add(cwd)

            elif prog in ("ls", "tree", "find") and args:
                for arg in args:
                    if not arg.startswith('/') and cwd is None:
                        continue
                    resolved = posixpath.normpath(
                        arg if arg.startswith("/")
                        else posixpath.join(cwd, arg)
                    )

                    if resolved.startswith("/"):
                        dirs_visited.add(resolved)

            if prog not in ALL_FILE_CMDS:
                continue

            if prog in BROWSE:
                action = "browse"
            elif prog in SEARCH:
                action = "search"
            elif prog in READ:
                action = "read"
            elif prog in COPY:
                action = "copy_local"
            elif prog in TRANSFER:
                action = "transfer_direction_unknown"
            else:
                action = "archive"

            touched = []

            for arg in args:
                resolved = posixpath.normpath(arg) if arg.startswith('/') else (
                    posixpath.normpath(posixpath.join(cwd, arg)) if cwd else None)
                base = posixpath.basename(arg)
                uncertain = any(char in arg for char in '*?[$~')
                if uncertain:
                    resolved = None
                if resolved in study:
                    touched.append(('study', resolved, 'exact_path'))
                elif resolved in ordinary:
                    touched.append(('ordinary', resolved, 'exact_path'))
                elif resolved is None and not uncertain:
                    if base in study_base:
                        touched.append(('study', arg, 'basename_candidate_only'))
                    elif base in ordinary_base:
                        touched.append(('ordinary', arg, 'basename_candidate_only'))

            if not touched and action == 'read' and len(tokens) == 2 and len(args) == 1:
                arg = args[0]
                absolute = arg if arg.startswith('/') else posixpath.join(cwd, arg) if cwd else None
                if absolute and not any(char in arg for char in '*?[$~'):
                    resolution = 'exact_path'
                    path = posixpath.normpath(absolute)
                else:
                    resolution = 'literal_operand_unresolved'
                    path = arg
                file_type = 'system' if re.match(r'^/(?:etc|proc|sys|dev)/', path) else 'untracked'
                touched.append((file_type, path, resolution))

            if not touched:
                if action in ("browse", "search"):
                    interactions.append({
                        "action": action,
                        "file_type": None,
                        "path": None,
                        "success": success,
                        "command": part,
                        "ts": command["ts"],
                    })

                continue

            for file_type, resolved_path, resolution in touched:
                observed_success = success if resolution == 'exact_path' else None
                evidence_source = 'explicit_error' if observed_success is False else 'unconfirmed'
                if action == 'read' and len(parts) == 1 and len(touched) == 1:
                    verified = read_evidence(command, prog, tokens, resolved_path, resolution, sess, manifest)
                    if verified:
                        observed_success = True
                        evidence_source = verified
                interactions.append({
                    "action": action,
                    "file_type": file_type,
                    "path": resolved_path,
                    "success": observed_success,
                    "command": part,
                    "ts": command["ts"],
                    'path_resolution': resolution,
                    'evidence_source': evidence_source,
                })

                if file_type == "study":
                    if first_study_attempt is None and cmd_dt:
                        first_study_attempt = cmd_dt

                    if (
                        action == "read"
                        and observed_success is True
                        and first_study_read is None
                    ):
                        first_study_read = cmd_dt

    # ---------------------------------------------------------------- summary

    duration = None
    end_dt = to_dt(sess["end"])

    if start_dt and end_dt:
        duration = (end_dt - start_dt).total_seconds()

    time_to_first_read = None
    if first_study_read and start_dt:
        time_to_first_read = (first_study_read - start_dt).total_seconds()

    time_to_first_attempt = None
    if first_study_attempt and start_dt:
        time_to_first_attempt = (
            first_study_attempt - start_dt
        ).total_seconds()

    # Only use the connection end associated unambiguously with this session.
    end_reason = sess.get('end_reason', 'unknown')

    all_commands = " ".join(c["cmd"] for c in commands)
    countable = all(parts is not None for _, parts in command_parts)
    num_commands = sum(len(parts) for _, parts in command_parts) if countable else None
    prompt_responses = len(sess['cmds']) - len(commands)

    explored = any(
        i["action"] in ("browse", "search", "read")
        for i in interactions
    )

    if num_commands == 0:
        session_type = "no_commands"
    elif any(h in all_commands for h in BOT_HINTS) and not explored:
        session_type = "automated"
    else:
        session_type = sess["session_type"]

    study_interactions = [
        i for i in interactions if i["file_type"] == "study"
    ]

    successful_study = [
        i for i in study_interactions if i["success"] is True
    ]

    attempted_study_reads = [
        i for i in study_interactions if i["action"] == "read"
    ]

    confirmed_study_reads = [
        i for i in attempted_study_reads if i["success"] is True
    ]

    unknown_study_reads = [
        i for i in attempted_study_reads if i["success"] is None
    ]

    if confirmed_study_reads:
        read_any_study_file = True
    elif unknown_study_reads or not sess.get('recording_complete', False):
        read_any_study_file = None
    else:
        read_any_study_file = False

    honeypot = sess.get("honeypot") or manifest.get("honeypot") or hp_fallback

    session_id = sess["session_id"]

    row = {
        "session_id": session_id,
        "source_file": src,
        "honeypot": honeypot,
        "cycle": manifest.get("cycle"),
        "treatment": manifest.get("treatment"),
        "attacker_ip": sess["ip"],
        "start": sess["start"],
        "end": sess["end"],
        "duration_sec": duration,
        "end_reason": end_reason,
        "compromised": True,
        "session_type": session_type,
        "num_commands": num_commands,
        "distinct_dirs": len(dirs_visited),
        "study_files_read": len(confirmed_study_reads),
        "study_file_interactions": len(successful_study),
        "study_file_attempts": len(study_interactions),
        "ordinary_file_interactions": sum(
            1 for i in interactions
            if i["file_type"] == "ordinary" and i["success"] is True
        ),
        "read_any_study_file": read_any_study_file,
        "copy_local_attempts": sum(
            1 for i in study_interactions
            if i["action"] == "copy_local"
        ),
        "exfil_attempts": sum(
            1 for i in study_interactions
            if i["action"] == "transfer_out"
        ) if not any(i['action'] == 'transfer_direction_unknown' for i in study_interactions) else None,
        "failed_study_attempts": sum(
            1 for i in study_interactions
            if i["success"] is False
        ),
        "time_to_first_study_read_sec": time_to_first_read,
        "time_to_first_study_attempt_sec": time_to_first_attempt,
    }
    input_times = sorted(t for t in sess.get('input_times', []) if start_dt and t >= start_dt and (end_dt is None or t <= end_dt))
    excluded = []
    try:
        if not ipaddress.ip_address(sess['ip']).is_global:
            excluded.append('non_public_source_ip')
    except (ValueError, TypeError):
        excluded.append('missing_or_invalid_source_ip')
    if sess['ip'] in EXCLUDE_IPS:
        excluded.append('configured_test_ip')
    if manifest.get('treatment') not in TREATMENTS:
        excluded.append('unknown_or_ambiguous_treatment')
    if not sess.get('recording_complete', False) or sess.get('recording_changed_during_read', False):
        excluded.append('incomplete_or_changing_recording')
    if manifest.get('end_reason') == 'mitm_crashed':
        excluded.append('cycle_mitm_crashed')
    row.update({
        'connection_duration_sec': duration, 'active_duration_sec': None,
        'input_span_sec': (input_times[-1] - input_times[0]).total_seconds() if input_times else None,
        'start_to_last_input_sec': (input_times[-1] - start_dt).total_seconds() if input_times else None,
        'first_input_at': input_times[0].strftime(TS_FORMAT) if input_times else None,
        'last_input_at': input_times[-1].strftime(TS_FORMAT) if input_times else None,
        'input_event_count': len(input_times),
        'input_timing_source': sess.get('input_timing_source', 'unavailable'),
        'cycle_finalized_at': manifest.get('ended_at'), 'cycle_end_reason': manifest.get('end_reason'),
        'duration_basis': 'recorded_connection_not_active', 'active_time_status': 'not_identifiable_from_available_logs',
        'timing_source': sess.get('timing_source', 'unavailable_or_ambiguous'),
        'cycle_match_source': sess.get('cycle_match_source', 'unknown'),
        'command_source': sess.get('command_source', 'unknown'),
        'command_count_basis': 'top_level_submitted_shell_fragments' if countable else 'unsupported_shell_syntax',
        'num_exec_requests': sum(c['mode'] == 'exec' for c in sess['cmds']),
        'num_submitted_input_lines': sum(c['mode'] == 'interactive' for c in sess['cmds']),
        'num_prompt_responses': prompt_responses,
        'num_commands_original': len(sess['cmds']),
        'num_confirmed_commands': None, 'shell_unavailable': sess.get('shell_unavailable', False),
        'recording_complete': sess.get('recording_complete', False),
        'recording_changed_during_read': sess.get('recording_changed_during_read', False),
        'input_classification': 'sudo_password_response_removed' if prompt_responses else (
            'may_include_prompt_responses' if any(c['mode'] == 'interactive' for c in sess['cmds'])
            else 'exec_requests'),
        'analysis_eligible': not excluded, 'exclusion_reason': ';'.join(excluded),
        'file_read_evidence': 'confirmed_output' if confirmed_study_reads else 'unconfirmed_attempt' if unknown_study_reads else 'no_confirmed_study_read',
        'reached_time_limit': True if end_reason in ('idle_timeout', 'session_timeout') else False if end_reason == 'attacker_left' else None,
    })
    row.update(course_timing(duration, end_reason, sess.get('idle_timeout_sec'),
                             sess.get('idle_timeout_source', 'unavailable')))
    row['duration_eligible'] = row['duration_eligible'] and row['analysis_eligible']

    for interaction in interactions:
        interaction["session_id"] = session_id
        interaction["honeypot"] = honeypot
        interaction["treatment"] = manifest.get("treatment")

    return row, interactions


# ---------------------------------------------------------------- pandas normalization

def _clean_str(series):
    series = series.astype(str).str.strip()

    return series.mask(
        series.isin(["", "None", "nan", "NaN", "<NA>"])
    )

def _clean_bool(series):
    return series.map({
        True: True,
        False: False,
        "True": True,
        "False": False,
        1: True,
        0: False,
     })


def _canon_treatment(series):
    treatment = _clean_str(series).str.lower().map(TREATMENT_MAP)
    treatment = treatment.fillna("unknown")

    return pd.Categorical(
        treatment,
        categories=TREATMENTS + ["unknown"],
        ordered=True,
    )


def normalize_sessions(rows):
    df = pd.DataFrame(rows, columns=SESSION_COLS)

    for column in SESSION_STR:
        df[column] = _clean_str(df[column])

    df["treatment"] = _canon_treatment(df["treatment"])

    for column in SESSION_CAT:
        df[column] = df[column].astype("category")

    for column in ("start", "end", "first_input_at", "last_input_at"):
        df[column] = pd.to_datetime(
            df[column],
            format=TS_FORMAT,
            errors="coerce",
            utc=True,
        )

    for column in SESSION_FLOAT:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        ).astype("float64")

    for column in SESSION_INT:
        df[column] = pd.to_numeric(
            df[column], errors="coerce"
        ).astype("float64")

    for column in SESSION_BOOL:
        df[column] = _clean_bool(df[column])

    return (
        df.drop_duplicates(subset="session_id")
        .sort_values(["start", "session_id"])
        .reset_index(drop=True)
    )


def normalize_interactions(rows, sessions):
    df = pd.DataFrame(rows, columns=INTERACTION_COLS)

    for column in ("session_id", "honeypot", "path", "command"):
        df[column] = _clean_str(df[column])

    df["treatment"] = _canon_treatment(df["treatment"])

    for column in ("action", "file_type"):
        df[column] = _clean_str(df[column]).astype("category")

    df["success"] = _clean_bool(df["success"])

    df["ts"] = pd.to_datetime(
        df["ts"],
        format=TS_FORMAT,
        errors="coerce",
        utc=True,
    )

    df = df[df["session_id"].isin(sessions["session_id"])]
    df = df.drop_duplicates()

    return (
        df.sort_values(
            ["session_id", "ts"],
            na_position="last"
        )
        .reset_index(drop=True)
    )


# ---------------------------------------------------------------- exports and summaries

def export_table(df, stem, stamp):
    csv_path = OUT_DIR / f"{stem}_{stamp}.csv"

    df.to_csv(
        csv_path,
        index=False,
        date_format="%Y-%m-%dT%H:%M:%S.%fZ",
        na_rep="",
    )

    try:
        df.to_parquet(
            OUT_DIR / f"{stem}_{stamp}.parquet",
            index=False,
        )
    except (ImportError, ValueError):
        pass

    return csv_path


def summarize(sessions, by):
    """Per-group summary. Unknown read outcomes remain missing."""

    inter_only = sessions[sessions['analysis_eligible'].eq(True)].copy()

    inter_only["read_any_study_file"] = (
        inter_only["read_any_study_file"].astype("float64")
    )

    return (
        inter_only.groupby(by, observed=True)
        .agg(
            sessions=("session_id", "count"),
            study_read_rate=("read_any_study_file", "mean"),
            median_time_to_first_read=(
                "time_to_first_study_read_sec", "median"
            ),
            avg_study_interactions=("study_file_attempts", "mean"),
            exfil_attempts=("exfil_attempts", "sum"),
            avg_dirs=("distinct_dirs", "mean"),
            avg_duration=("duration_sec", "mean"),
            timed_sessions=("duration_sec", "count"),
            avg_commands=("num_commands", "mean"),
        )
        .round(3)
    )


# ---------------------------------------------------------------- main

def main():
    global RAW_DIR, MANIFEST_DIR, OUT_DIR
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--raw-dir', type=Path, default=RAW_DIR)
    cli.add_argument('--data-dir', type=Path, default=MANIFEST_DIR)
    cli.add_argument('--out-dir', type=Path, default=OUT_DIR)
    cli.add_argument('--recycle-log-dir', type=Path, default=RECYCLE_LOG_DIR)
    args = cli.parse_args()
    RAW_DIR, MANIFEST_DIR, OUT_DIR = args.raw_dir, args.data_dir, args.out_dir
    if not RAW_DIR.is_dir() or not MANIFEST_DIR.is_dir():
        cli.error('Both raw recording and cycle-data directories must exist')
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    session_rows = []
    interaction_rows = []
    evidence = EvidenceIndex(MANIFEST_DIR, args.recycle_log_dir)
    seen, skipped = {}, []

    for path in sorted(RAW_DIR.rglob("*")):
        if not (
            path.is_file()
            and path.suffix.lower() == ".gz"
        ):
            continue

        src = path.relative_to(RAW_DIR).as_posix()
        if path.stem in EXCLUDE_SESSION_IDS:
            skipped.append({'source_file': src, 'reason': 'deleted_recovery_session'})
            continue

        hp_match = HP_FROM_PATH.search(src)
        hp_fallback = hp_match.group(1).lower() if hp_match else None

        parsed = parse_file(path)
        if not parsed:
            skipped.append({'source_file': src, 'reason': 'missing_session_metadata'})
        for sess in parsed:
            if sess['session_id'] in EXCLUDE_SESSION_IDS:
                skipped.append({'source_file': src, 'reason': 'deleted_recovery_session'})
                continue
            fingerprint = hashlib.sha256(path.read_bytes()).hexdigest()
            key = sess['session_id']
            if key in seen:
                if seen[key] != fingerprint:
                    raise ValueError('Conflicting raw copies of session ' + key)
                skipped.append({'source_file': src, 'reason': 'identical_duplicate_session'})
                continue
            seen[key] = fingerprint
            hp = sess.get('honeypot') or hp_fallback
            if hp_fallback and hp and hp_fallback != hp:
                raise ValueError('Recording/path honeypot conflict: ' + src)
            manifest, match_source = evidence.match(sess, hp)
            if manifest.get('_folder'):
                copy = manifest['_folder'] / 'sessions' / path.name
                if copy.is_file() and hashlib.sha256(copy.read_bytes()).hexdigest() != fingerprint:
                    raise ValueError('Raw/cycle recording copy conflict: ' + key)
            sess['cycle_match_source'] = match_source
            evidence.enrich(sess, manifest)

            row, interactions = analyze_session(
                sess,
                manifest,
                src,
                hp_fallback,
            )

            session_rows.append(row)
            interaction_rows.extend(interactions)

    if not session_rows:
        print("No MITM sessions found. Check RAW_DIR and gzip recordings.")
        sys.exit(1)

    sessions = normalize_sessions(session_rows)

    interaction_df = normalize_interactions(
        interaction_rows,
        sessions,
    )

    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%S%fZ")

    session_path = export_table(sessions, "sessions", stamp)

    interaction_path = export_table(
        interaction_df,
        "file_interactions",
        stamp,
    )

    by_treatment = summarize(sessions, ["treatment"])

    by_honeypot = summarize(
        sessions,
        ["honeypot", "treatment"],
    )

    by_treatment.to_csv(
        OUT_DIR / f"summary_by_treatment_{stamp}.csv"
    )

    by_honeypot.to_csv(
        OUT_DIR / f"summary_by_honeypot_treatment_{stamp}.csv"
    )
    pd.DataFrame(skipped, columns=['source_file', 'reason']).to_csv(OUT_DIR / ('skipped_recordings_' + stamp + '.csv'), index=False)
    quality = {
        'parser_version': '2026-11-22-terminal-evidence', 'raw_sessions': len(sessions),
        'analysis_eligible_before_notebook_filters': int(sessions.analysis_eligible.eq(True).sum()),
        'connection_durations_available': int(sessions.connection_duration_sec.notna().sum()),
        'active_durations_available': int(sessions.active_duration_sec.notna().sum()),
        'cycle_match_sources': sessions.cycle_match_source.value_counts().to_dict(),
        'command_sources': sessions.command_source.value_counts().to_dict(),
        'excluded_recovery_session_ids': sorted(EXCLUDE_SESSION_IDS),
        'summary_population': 'all analysis_eligible session types; notebook-specific bad windows and scanner exclusions still apply',
        'duration_definition': 'course duration: voluntary connection duration; idle timeout minus evidenced configured idle limit; max timeout and ambiguous timing missing; not command runtime',
        'duration_eligible_sessions': int(sessions.duration_eligible.eq(True).sum()),
        'timing_status_counts': sessions.active_time_status.value_counts().to_dict(),
        'course_source': 'https://umd.instructure.com/courses/1410437/files/92126811 (page 2)',
        'idle_rule_note': 'Slide says idle timeout -60s; use actual historical idle limit, never assume 60s for a 600s deployment. Interpretation must be disclosed.',
        'command_definition': 'submitted top-level shell fragments; proven sudo responses excluded; execution count unavailable',
    }
    (OUT_DIR / ('quality_report_' + stamp + '.json')).write_text(json.dumps(quality, indent=2))

    unknown_treatments = int(
        (sessions["treatment"] == "unknown").sum()
    )

    missing_start = int(sessions["start"].isna().sum())

    print(f"{len(sessions)} sessions -> {session_path}")
    print(f"{len(interaction_df)} file interactions -> {interaction_path}")

    print(
        f"QC: {unknown_treatments} sessions with unknown treatment, "
        f"{missing_start} with unparseable start time, "
        f"{int((sessions['session_type'] == 'no_commands').sum())} "
        "with zero parsed commands"
    )

    print(by_treatment)


if __name__ == "__main__":
    main()

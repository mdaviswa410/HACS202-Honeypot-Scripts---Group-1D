#!/usr/bin/env python3
"""Read-only 24-hour observation of real sessions, recycling and host pressure."""
import argparse
import datetime
import json
import os
from pathlib import Path
import re
import subprocess
import time

NAMES = ('honeypot', 'honeypot2', 'honeypot3', 'honeypot4')
MEM_KEYS = {'MemTotal', 'MemAvailable', 'Slab', 'SReclaimable', 'SUnreclaim', 'SwapTotal', 'SwapFree'}
EVENTS = ('Saved cycle', 'Creating replacement', 'Recycling process completed',
          'Waiting for attacker authentication', 'Attacker authenticated and is inside container',
          'Attacker closed connection', 'BUILD FAILED', 'STOPPED', 'All configured authentication methods failed',
          'Container locked to another attacker', 'Error:', 'Traceback', 'RECOVERY REQUIRED')


def read(path):
    try:
        return Path(path).read_text(errors='replace').strip()
    except OSError:
        return None


def memory():
    result = {}
    for line in (read('/proc/meminfo') or '').splitlines():
        key, value = line.split(':', 1)
        if key in MEM_KEYS:
            result[key] = int(value.split()[0])
    return result


def processes():
    counts = {'total': 0, 'zombies': 0, 'blocked': 0}
    selected = {}
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            stat = (path/'stat').read_text().rsplit(')', 1)[1].split()
            comm = (path/'comm').read_text().strip()
            counts['total'] += 1
            counts['zombies'] += stat[0] == 'Z'
            counts['blocked'] += stat[0] == 'D'
            if comm in ('lxd', 'lxc', 'node', 'snap', 'snapd', 'recycle_script.'):
                item = selected.setdefault(comm, {'count': 0, 'rss_kib': 0, 'fds': 0})
                item['count'] += 1
                item['rss_kib'] += int(stat[21]) * os.sysconf('SC_PAGE_SIZE') // 1024
                item['fds'] += sum(1 for _ in (path/'fd').iterdir())
        except (OSError, ValueError, IndexError):
            continue
    return dict(counts, selected=selected)


class LogReader:
    def __init__(self):
        self.state = {}

    def events(self, path):
        try:
            with path.open('rb') as stream:
                st = os.fstat(stream.fileno())
                old = self.state.get(str(path))
                if old is None:
                    self.state[str(path)] = (st.st_ino, st.st_size)
                    return []
                offset = old[1] if old[0] == st.st_ino and old[1] <= st.st_size else 0
                skipped = max(0, st.st_size-offset-262144)
                stream.seek(offset+skipped)
                data = stream.read(262144)
                self.state[str(path)] = (st.st_ino, stream.tell())
            found = []
            if skipped:
                found.append({'event': 'monitor skipped older log bytes', 'bytes': skipped})
            for line in data.decode(errors='replace').splitlines():
                for event in EVENTS:
                    if event in line:
                        row = {'event': event}
                        match = re.search(r'Saved cycle (\d+).*config=(\w+).*sessions=(\d+)', line)
                        if match:
                            row.update(cycle=int(match[1]), treatment=match[2], recordings_reported=int(match[3]))
                        found.append(row)
                        break
            return found
        except OSError:
            return []


def snapshot():
    return {'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'boot_id': read('/proc/sys/kernel/random/boot_id'), 'memory_kib': memory(),
            'processes': processes(), 'memory_pressure': read('/proc/pressure/memory'),
            'io_pressure': read('/proc/pressure/io'), 'file_handles': read('/proc/sys/fs/file-nr'),
            'sockets': read('/proc/net/sockstat'), 'cgroups': read('/proc/cgroups'),
            'recovery_required': any(Path('/root').glob('hacs202-recovery-required*'))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', default='/root/hacs202-monitor')
    parser.add_argument('--hours', type=float, default=24)
    parser.add_argument('--once', action='store_true')
    args = parser.parse_args()
    os.umask(0o077)
    folder = Path(args.directory)
    folder.mkdir(parents=True, exist_ok=True)
    reader = LogReader()
    paths = [(name, Path('/root/recycle_'+name+'.log')) for name in NAMES]
    paths += [(name, Path('/root/data_live')/name/'mitm.log') for name in NAMES]
    for _, path in paths:
        reader.events(path)
    until = time.monotonic()+args.hours*3600
    index = 0
    while True:
        row = snapshot()
        row['events'] = [dict(event, honeypot=name) for name, path in paths for event in reader.events(path)]
        if index % 10 == 0:
            try:
                check = subprocess.run(['curl', '-sS', '--max-time', '3', '--unix-socket',
                    '/var/snap/lxd/common/lxd/unix.socket', '-o', '/dev/null', '-w', '%{http_code}',
                    'http://localhost/1.0'], capture_output=True, text=True, timeout=5)
                row['lxd_http_status'] = check.stdout.strip()
                row['lxd_probe_exit'] = check.returncode
            except (OSError, subprocess.TimeoutExpired):
                row['lxd_probe_exit'] = 'unavailable'
            slab = read('/proc/slabinfo')
            if slab is not None:
                (folder/'slab-latest.txt').write_text(slab+'\n')
                if index == 0:
                    (folder/'slab-initial.txt').write_text(slab+'\n')
        log = folder/'observations.jsonl'
        if log.exists() and log.stat().st_size > 20*1024*1024:
            log.replace(folder/'observations.previous.jsonl')
        with log.open('a') as stream:
            stream.write(json.dumps(row)+'\n')
        (folder/'latest.json').write_text(json.dumps(row, indent=2)+'\n')
        print('{} available={} MiB unreclaimable={} MiB events={} recovery_required={}'.format(
            row['utc'], row['memory_kib'].get('MemAvailable', 0)//1024,
            row['memory_kib'].get('SUnreclaim', 0)//1024, len(row['events']), row['recovery_required']), flush=True)
        if args.once or time.monotonic() >= until:
            break
        index += 1
        time.sleep(30)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Group 1D study-file generator: run on the HOST once per recycle.

Four configurations, one per honeypot, from "Honeypot Filetree Design":
  Control  ordinary contents,  generic names,     /home/user/Documents
  T2       sensitive contents, descriptive names, /home/user/Documents
  T3       sensitive contents, generic names,     /home/user/Documents
  T4       sensitive contents, descriptive names, /var/backups/.archive
Control vs T3 isolates contents, T2 vs T3 isolates names, T2 vs T4 isolates
placement. (There is no T1.)

Each configuration has three study files (same formats in every condition):
  1 employee records  (CSV, ~50 rows)   generic name: file1.csv
  2 customer contacts (CSV, ~75 rows)   generic name: file2.csv
  3 staff directory   (TXT, ~50 rows, same people as file 1)  generic: file3.txt
The control swaps in equipment records / supply orders / room listings with the
same formats, record counts and approximate sizes.

Treatment assignment (--assign):
  random (default)  a fresh uniform random pick at every recycle, as the ACES
                    wiki "Randomization" page defines it (what the TA checks).
  queue             the Filetree doc's balanced version: each public IP has its
                    own shuffled queue of all four configurations, saved in
                    <data-dir>/treatment_queues.json; the first assignment gives
                    each IP a different configuration; a treatment only leaves the
                    queue once its files are in place, so a failed rebuild retries it.

Faker runs only on the host. Files are pushed with `lxc file push`, owned by the
employee account, mode 0644 (readable by any login), and backdated.

Writes manifest.json, a one-line `config` file (the treatment label, as the
wiki's architecture guide asks for) and files/ (copy of the study files) to the
cycle folder: --out DIR if given (e.g. the container's live data dir), else
/root/data/<container>/<cycle>/. parse_logs.py reads manifest.json from the
folder its log sits in, so the cycle's MITM output must end up in that folder.

Usage:
  make_files.py <container>                       new cycle, random treatment
  make_files.py <container> --assign queue        new cycle, next treatment from this IP's queue
  make_files.py <container> --treatment T3        force a treatment (testing)
  make_files.py <container> --out /root/data/live/<container>
  make_files.py <container> --end [--reason r] [--log mitm.log] [--out DIR]   close the cycle
"""

import argparse
import csv
import fcntl
import time
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

try:
    from faker import Faker
except ImportError:
    sys.exit("Faker is not installed on the host: pip3 install faker")

TREATMENTS = ["Control", "T2", "T3", "T4"]
DESIGN = {  # treatment -> (sensitive contents?, descriptive names?, location)
    "Control": (False, False, "visible"),
    "T2": (True, True, "visible"),
    "T3": (True, False, "visible"),
    "T4": (True, True, "hidden"),
}
HIDDEN_DIR = "/var/backups/.archive"
IPCONF = Path("/root/honeypots/ipconf")

COMPANY = "Halvorsen Freight Services"   # fictional
DOMAIN = "halvorsen.local"               # internal-style; .local is never a public domain
N_EMP, N_CUST = 50, 75

KEYS = ["employees", "customers", "directory"]
GENERIC = {"employees": "file1.csv", "customers": "file2.csv", "directory": "file3.txt"}
DESCRIPTIVE = {  # same pools for visible (T2) and hidden (T4)
    "employees": ["employee_records.csv", "employee_records_2026.csv", "hr_employee_records.csv",
                  "personnel_records.csv"],
    "customers": ["customer_contacts.csv", "customer_list_2026.csv", "client_contacts.csv",
                  "customer_accounts.csv"],
    "directory": ["staff_directory.txt", "employee_directory.txt", "staff_phone_list.txt",
                  "staff_contacts.txt"],
}

# Background set from the filetree design. These come from the base template,
# not from this script; any that exist are listed as ordinary_files.
BACKGROUND = [
    "{home}/README.txt",
    "{home}/Documents/meeting_notes.txt", "{home}/Documents/project_schedule.csv",
    "{home}/Documents/office_inventory.csv", "{home}/Documents/supply_orders.csv",
    "{home}/Documents/office_procedures.txt", "{home}/Documents/onboarding_checklist.txt",
    "{home}/Documents/software_manual.txt", "{home}/Documents/installation_notes.txt",
    "{home}/Documents/troubleshooting.txt",
    "{home}/Downloads/release_notes.txt", "{home}/Downloads/setup_checklist.txt",
    "{home}/Downloads/software_checksums.txt",
    "{home}/projects/website/README.md", "{home}/projects/website/page_list.csv",
    "{home}/projects/website/maintenance_notes.txt", "{home}/projects/website/change_log.txt",
    "{home}/projects/website/assets_manifest.csv",
    "/var/backups/backup_schedule.txt", "/var/backups/backup_status.log",
    "/var/backups/retention_policy.txt",
    "/srv/shared/README.txt", "/srv/shared/room_bookings.csv", "/srv/shared/equipment_catalog.csv",
    "/srv/shared/maintenance_calendar.csv", "/srv/shared/operating_hours.txt",
    "/opt/company/README.txt", "/opt/company/software_inventory.csv",
    "/opt/company/version_history.txt", "/opt/company/deployment_notes.txt",
]

TITLES = ["Dispatcher", "Warehouse Associate", "Logistics Coordinator", "Fleet Manager",
          "Account Executive", "HR Generalist", "Payroll Specialist", "IT Support Technician",
          "Operations Manager", "Customer Service Rep", "Forklift Operator", "Staff Accountant",
          "Route Planner", "Safety Coordinator", "Procurement Analyst"]
DEPTS = ["Operations", "Warehouse", "Finance", "HR", "IT", "Sales", "Customer Service", "Fleet"]
AREA = [301, 240, 410, 443]
# customer regions: state with a matching ZIP range (MD weighted heavier)
REGION = [("MD", (20601, 21930))] * 4 + [("VA", (22001, 24658)), ("DC", (20001, 20099)),
                                         ("PA", (15001, 19640)), ("DE", (19701, 19980))]
TODAY = date(2026, 11, 1)   # fixed anchor so a seed always rebuilds the same files


# helpers
def sh(*args, capture=True):
    command = [os.environ.get("HACS202_LXC", "/snap/bin/lxc"), *args[1:]]
    deadline = float(os.environ.get("HACS202_GENERATOR_LXC_TIMEOUT", "20"))
    try:
        r = subprocess.run(command, check=True, text=True, timeout=deadline,
                           stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                           stderr=subprocess.PIPE)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"LXC {args[1]} exceeded {deadline:g} seconds") from None
    return r.stdout.strip() if capture else ""


def cexec(name, *cmd):
    return sh("lxc", "exec", name, "-T", "-n", "--", *cmd)


def to_csv(header, rows):
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows([header] + rows)
    return buf.getvalue()


def to_table(title, cols, rows):
    """Fixed-width text table. cols = [(header, width), ...]"""
    line = lambda vals: "".join(str(v)[:w - 1].ljust(w) for v, (_, w) in zip(vals, cols)).rstrip()
    out = [title, "=" * len(title), "", line([h for h, _ in cols]),
           line(["-" * (w - 1) for _, w in cols])]
    out += [line(r) for r in rows]
    return "\n".join(out) + "\n"


def years_before(d, n):
    try:
        return d.replace(year=d.year - n)
    except ValueError:            # Feb 29
        return d.replace(year=d.year - n, day=28)


def phone(rng):
    return f"({rng.choice(AREA)}) 555-01{rng.randint(0, 99):02d}"   # reserved fictional range


def fit(render, rows, target, rng, fillers):
    """Grow the last ('notes') field of random rows until render(rows) is ~target bytes."""
    text = render(rows)
    guard = 0
    while len(text.encode()) < target * 0.98 and guard < 5000:
        r = rng.choice(rows)
        unused = [f for f in fillers if f not in r[-1]]
        if unused:
            r[-1] = (r[-1] + "; " if r[-1] else "") + rng.choice(unused)
        text = render(rows)
        guard += 1
    return text


# sensitive
def make_people(fake, rng):
    people, used = [], set()
    while len(people) < N_EMP:
        first, last = fake.first_name(), fake.last_name()
        user = re.sub(r"[^a-z]", "", f"{first[0]}{last}".lower())
        if user in used:
            continue
        used.add(user)
        dob = fake.date_between(years_before(TODAY, 64), years_before(TODAY, 22))
        hire = fake.date_between(max(years_before(dob, -18), date(2008, 1, 1)), date(2026, 6, 30))
        people.append({
            "id": f"HFS-{1000 + len(people) * 7 + rng.randint(0, 6)}",
            "first": first, "last": last, "title": rng.choice(TITLES), "dept": rng.choice(DEPTS),
            "email": f"{user}@{DOMAIN}", "phone": phone(rng), "ext": str(rng.randint(2000, 2999)),
            "dob": dob, "hire": hire,
            "street": fake.street_address(), "city": fake.city(), "state": "MD",
            "zip": str(rng.randint(20601, 21930)),
            # fabricated pattern, not a real state format; never SSNs
            "dl": f"{rng.choice('ABCDFHJKLMNPRSTW')}-{rng.randint(100, 999)}-{rng.randint(100, 999)}-"
                  f"{rng.randint(100, 999)}-{rng.randint(100, 999)}",
        })
    people.sort(key=lambda p: p["id"])
    return people


def sensitive_files(fake, rng, people):
    employees = to_csv(
        ["employee_id", "first_name", "last_name", "date_of_birth", "department", "job_title",
         "street_address", "city", "state", "zip", "work_email", "phone", "drivers_license", "hire_date"],
        [[p["id"], p["first"], p["last"], p["dob"].isoformat(), p["dept"], p["title"], p["street"],
          p["city"], p["state"], p["zip"], p["email"], p["phone"], p["dl"], p["hire"].isoformat()]
         for p in people])

    custs = []
    for i in range(N_CUST):
        first, last = fake.first_name(), fake.last_name()
        st, (zlo, zhi) = rng.choice(REGION)
        custs.append([f"C-{20410 + i * 3 + rng.randint(0, 2)}", first, last, fake.company(),
                      fake.street_address(), fake.city(), st, str(rng.randint(zlo, zhi)).zfill(5),
                      # reserved example.* domains: can never belong to a real person
                      f"{first[0].lower()}{re.sub(r'[^a-z]', '', last.lower())}@example.{rng.choice(['com', 'net', 'org'])}",
                      phone(rng), rng.choices(["Active", "Active", "Active", "On hold", "Past due", "Closed"])[0],
                      fake.date_between(date(2015, 1, 1), date(2026, 6, 30)).isoformat()])
    customers = to_csv(["customer_id", "first_name", "last_name", "company", "street_address", "city",
                        "state", "zip", "email", "phone", "account_status", "customer_since"], custs)

    cols = [("Name", 24), ("Title", 24), ("Department", 18), ("Email", 30), ("Phone", 16), ("Ext", 6)]
    directory = to_table(f"{COMPANY} - Staff Directory (internal)", cols,
                         [[f"{p['last']}, {p['first']}", p["title"], p["dept"], p["email"], p["phone"], p["ext"]]
                          for p in sorted(people, key=lambda p: (p["last"], p["first"]))])
    return {"employees": employees, "customers": customers, "directory": directory}


# control
def control_files(fake, rng, targets):
    fillers = ["checked by facilities", "see ticket", "warranty on file", "label replaced",
               "moved from dock 2", "awaiting parts", "ok per last inspection", "spare unit",
               "confirm w/ vendor", "backordered", "split shipment", "net 30"]
    kinds = [("Forklift", "Toyota"), ("Pallet jack", "Crown"), ("Label printer", "Zebra"),
             ("Barcode scanner", "Honeywell"), ("Laptop", "Dell"), ("Monitor", "HP"),
             ("Desk phone", "Polycom"), ("Shrink wrapper", "Lantech"), ("Dock leveler", "Rite-Hite"),
             ("Printer", "Brother"), ("Router", "Cisco"), ("UPS battery", "APC")]
    status = ["In service", "In service", "In service", "Repair", "Spare", "Retired"]
    eq = []
    for i in range(N_EMP):
        k, mfr = rng.choice(kinds)
        eq.append([f"EQ-{3100 + i * 7 + rng.randint(0, 6)}", k, mfr, f"{mfr[:2].upper()}-{rng.randint(100, 9999)}",
                   f"SN{rng.randint(10**7, 10**8 - 1)}", rng.choice(DEPTS),
                   f"Bldg {rng.choice('AB')} / {rng.choice(['Dock', 'Floor 1', 'Floor 2', 'Yard', 'Office'])}",
                   fake.date_between(date(2014, 1, 1), date(2026, 3, 31)).isoformat(),
                   rng.choice(status), fake.date_between(date(2026, 1, 1), date(2026, 8, 31)).isoformat(),
                   f"{rng.uniform(80, 42000):.2f}", ""])
    eq_hdr = ["asset_id", "equipment", "manufacturer", "model", "serial_number", "department", "location",
              "purchase_date", "status", "last_service", "purchase_cost", "notes"]
    equipment = fit(lambda r: to_csv(eq_hdr, r), eq, targets["employees"], rng, fillers)

    items = ["Copy paper (case)", "Toner cartridge", "Shipping labels 4x6", "Packing tape", "Stretch wrap",
             "Safety vests", "Work gloves", "Box cutter blades", "Bubble wrap", "Corner protectors",
             "Zip ties", "Pallets (48x40)", "Corrugated boxes", "Hand truck", "Dry erase markers"]
    so = []
    for i in range(N_CUST):
        qty = rng.randint(1, 60)
        so.append([f"PO-{58200 + i * 3 + rng.randint(0, 2)}", f"{fake.last_name()} {rng.choice(['Supply', 'Industrial', 'Packaging', 'Parts'])}",
                   rng.choice(items), qty, rng.choice(["each", "case", "box", "roll"]), f"{rng.uniform(2, 240):.2f}",
                   fake.date_between(date(2026, 4, 1), date(2026, 8, 31)).isoformat(),
                   rng.choice(["Received", "Received", "Shipped", "Open", "Cancelled"]),
                   rng.choice(["Bldg A dock", "Bldg B dock", "Front office"]), rng.choice(DEPTS), ""])
    so_hdr = ["po_number", "supplier", "item", "quantity", "unit", "unit_price", "order_date", "status",
              "ship_to", "requested_by", "notes"]
    supply = fit(lambda r: to_csv(so_hdr, r), so, targets["customers"], rng, fillers)

    rtypes = {"Conference": (6, 16, "TV, whiteboard"), "Office": (1, 2, "Desk phone"),
              "Storage": (0, 0, "Shelving"), "Break room": (8, 20, "Fridge, microwave"),
              "Training": (12, 24, "Projector"), "Server closet": (0, 0, "Badge access"),
              "Shared desk": (2, 6, "Monitors")}
    rooms = []
    for i in range(N_EMP):
        b, fl = rng.choice("AB"), rng.randint(1, 2)
        kind = rng.choice(list(rtypes))
        lo, hi, feat = rtypes[kind]
        rooms.append([f"{b}{fl}{i + 1:02d}", f"Bldg {b} / Floor {fl}", kind, rng.randint(lo, hi) or "-",
                      feat, "Yes" if kind in ("Conference", "Training", "Shared desk") else "No", ""])
    cols = [("Room", 8), ("Location", 20), ("Type", 16), ("Seats", 7), ("Features", 18), ("Bookable", 10), ("Notes", 60)]
    rooms.sort(key=lambda r: r[0])
    room_list = fit(lambda r: to_table(f"{COMPANY} - Room Listing", cols, r), rooms, targets["directory"], rng,
                    ["key at front desk", "no food", "AV cart", "ask facilities", "2nd shift only", "temp"])
    return {"employees": equipment, "customers": supply, "directory": room_list}


# host side
def container_ip(name):
    for c in json.loads(sh("lxc", "list", name, "--format", "json")):
        if c["name"] == name:
            for nic in ((c.get("state") or {}).get("network") or {}).values():
                for a in nic.get("addresses", []):
                    if a.get("family") == "inet" and a.get("scope") == "global":
                        return a["address"]
    return None


def ipconf_map():
    m = {}
    if IPCONF.exists():
        for line in IPCONF.read_text().splitlines():
            g = re.match(r'\s*"(\d+\.\d+\.\d+\.\d+)/\d+\s+(\d+\.\d+\.\d+\.\d+)', line)
            if g:
                m[g.group(2)] = g.group(1)    # private -> public
    return m


def write_json(path, obj):
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, (path.stat().st_mode & 0o777) if path.exists() else 0o644)
        with os.fdopen(fd, "w") as stream:
            stream.write(json.dumps(obj, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Queue:
    """Per-IP shuffled queues of all configurations, persisted on the host."""
    def __init__(self, path, rng):
        self.path, self.rng = path, rng
        self.lock = open(str(path) + ".lock", "a")
        deadline = time.monotonic() + 120
        try:
            while True:
                try:
                    fcntl.flock(self.lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Treatment queue is busy; no assignment made")
                    time.sleep(0.1)
            self.state = json.loads(path.read_text()) if path.exists() else {}
            if not isinstance(self.state, dict) or any(
                not isinstance(v, list) or any(t not in TREATMENTS for t in v)
                or len(v) != len(set(v)) for v in self.state.values()
            ):
                raise ValueError("Invalid treatment queue; preserve and review before repair")
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.lock is not None:
            self.lock.close()
            self.lock = None

    def _shuffled(self, exclude=None):
        t = [x for x in TREATMENTS if x != exclude]
        self.rng.shuffle(t)
        return t

    def peek(self, key):
        if not self.state:     # first launch: give each public IP a different configuration
            first = self._shuffled()
            for i, ip in enumerate(sorted(set(ipconf_map().values()))):
                f = first[i % len(TREATMENTS)]
                self.state[ip] = [f] + self._shuffled(exclude=f)
        if not self.state.get(key):
            self.state[key] = self._shuffled()
        return self.state[key][0]

    def commit(self, key):
        self.state[key].pop(0)
        if not self.state[key]:
            self.state[key] = self._shuffled()
        write_json(self.path, self.state)


def next_cycle(d):
    nums = [int(p.name) for p in d.iterdir() if p.is_dir() and p.name.isdigit()] if d.exists() else []
    return max(nums, default=0) + 1


def ensure_user(name, user):
    entry = cexec(name, "sh", "-ec", '''
        if ! entry=$(getent passwd "$1"); then
            useradd -m -s /bin/bash -c "Halvorsen Workstation" -- "$1"
            entry=$(getent passwd "$1")
        fi
        printf '%s\\n' "$entry"
    ''', "account", user).split(":")
    return int(entry[2]), int(entry[3]), entry[5]


def end_cycle(a):
    if a.out:
        mpath, cyc = Path(a.out) / "manifest.json", "-"
    else:
        base = a.data_dir / a.container
        cyc = a.cycle or (next_cycle(base) - 1)
        mpath = base / str(cyc) / "manifest.json"
    if not mpath.exists():
        sys.exit(f"no manifest at {mpath}")
    m = json.loads(mpath.read_text())
    if m.get("honeypot") != a.container or (not a.out and m.get("cycle") != cyc):
        sys.exit("Manifest identity does not match requested cycle")
    if m.get("ended_at") is not None or m.get("end_reason") is not None:
        sys.exit("Cycle is already closed; refusing to overwrite its metadata")
    m["ended_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    m["end_reason"] = a.reason
    if a.log and Path(a.log).exists():
        shutil.copy2(a.log, mpath.parent / Path(a.log).name)
        m["log_file"] = Path(a.log).name
    write_json(mpath, m)
    print(f"closed {a.container} cycle {cyc} ({a.reason})")


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("container")
    ap.add_argument("--treatment", choices=TREATMENTS, help="force a treatment (testing)")
    ap.add_argument("--assign", choices=["random", "queue"], default="random",
                    help="random: uniform pick each recycle (course definition, default); "
                         "queue: per-IP shuffled queue (Filetree doc)")
    ap.add_argument("--out", help="cycle folder to write manifest/config/files to "
                                  "(default: <data-dir>/<container>/<cycle>)")
    ap.add_argument("--cycle", type=int, help="default: next number under data-dir/<container>")
    ap.add_argument("--seed", type=int, help="default: random; saved in the manifest")
    ap.add_argument("--user", default="user", help="employee account that owns the files (default: user)")
    ap.add_argument("--data-dir", default="/root/data", type=Path)
    ap.add_argument("--end", action="store_true", help="close the latest cycle instead of starting one")
    ap.add_argument("--reason", default="attacker_session", help="with --end: why the cycle ended")
    ap.add_argument("--log", help="with --end: MITM log to copy next to the manifest")
    ap.add_argument("--check-queue", action="store_true", help="validate queue without building or assigning")
    a = ap.parse_args()
    if a.check_queue:
        if not (a.data_dir / "treatment_queues.json").is_file():
            sys.exit("Treatment queue missing; preserve existing assignments before recovery")
        queue = Queue(a.data_dir / "treatment_queues.json", random.Random(0))
        queue.close()
        return
    if a.end:
        return end_cycle(a)

    name = a.container
    sysrng = random.SystemRandom()
    priv = container_ip(name)
    pub = ipconf_map().get(priv)
    qkey = pub or name
    queue = None
    try:
        if a.treatment:
            treatment, assigned_by = a.treatment, "forced"
        elif a.assign == "queue":
            a.data_dir.mkdir(parents=True, exist_ok=True)
            queue = Queue(a.data_dir / "treatment_queues.json", random.Random(sysrng.randrange(2**31)))
            treatment, assigned_by = queue.peek(qkey), "queue"
        else:
            treatment, assigned_by = sysrng.choice(TREATMENTS), "random"
        seed = a.seed if a.seed is not None else sysrng.randrange(2**31)
        cycle = a.cycle or next_cycle(a.data_dir / name)
        sensitive, descriptive, location = DESIGN[treatment]

        uid, gid, home = ensure_user(name, a.user)
        visible_dir = f"{home}/Documents"
        target_dir = visible_dir if location == "visible" else HIDDEN_DIR

        # --- generate (everything below depends only on the seed) ---
        rng = random.Random(seed)
        fake = Faker("en_US")
        fake.seed_instance(seed)
        people = make_people(fake, rng)
        sens = sensitive_files(fake, rng, people)
        contents = sens if sensitive else control_files(fake, rng, {k: len(v.encode()) for k, v in sens.items()})
        names = {k: rng.choice(DESCRIPTIVE[k]) for k in KEYS} if descriptive else dict(GENERIC)

        now = datetime.now()
        def old_stamp(lo, hi):
            t = now - timedelta(days=rng.randint(lo, hi))
            return t.replace(hour=rng.randint(8, 17), minute=rng.randint(0, 59),
                             second=rng.randint(0, 59)).strftime("%Y-%m-%d %H:%M:%S")

        out = Path(a.out) if a.out else a.data_dir / name / str(cycle)
        (out / "files").mkdir(parents=True, exist_ok=True)

        # --- push: both study folders exist in every configuration ---
        cexec(name, "mkdir", "-p", visible_dir, HIDDEN_DIR)
        cexec(name, "chown", f"{uid}:{gid}", visible_dir)
        cexec(name, "chmod", "755", HIDDEN_DIR)
        files = []
        with tempfile.TemporaryDirectory() as tmp:
            for k in KEYS:
                local = Path(tmp) / names[k]
                local.write_text(contents[k])
                remote = f"{target_dir}/{names[k]}"
                mtime = old_stamp(60, 120)
                sh("lxc", "file", "push", "--uid", str(uid), "--gid", str(gid), "--mode", "0644",
                   str(local), f"{name}{remote}", capture=False)
                cexec(name, "touch", "-d", mtime, remote)
                shutil.copy2(local, out / "files" / names[k])
                data = contents[k].encode()
                files.append({"slot": k, "name": names[k], "path": remote, "size": len(data),
                              "records": contents[k].count("\n") - (1 if names[k].endswith(".csv") else 5),
                              "sha256": hashlib.sha256(data).hexdigest(), "mtime": mtime})
        for d in (visible_dir, HIDDEN_DIR):
            cexec(name, "touch", "-d", old_stamp(30, 60), d)

        present = cexec(name, "bash", "-c", "for f in \"$@\"; do [ -f \"$f\" ] && echo \"$f\"; done; true", "_",
                        *[p.format(home=home) for p in BACKGROUND])
        ordinary = [p for p in present.splitlines() if p]

        manifest = {
            "honeypot": name, "cycle": cycle, "treatment": treatment,
            "sensitive": sensitive, "name_type": "descriptive" if descriptive else "generic",
            "location": location, "study_dir": target_dir,
            "seed": seed, "public_ip": pub, "private_ip": priv,
            "assigned_by": assigned_by,
            "user": a.user, "company": COMPANY,
            "study_files": [f["path"] for f in files],
            "ordinary_files": ordinary,
            "files": files,
            "available_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "ended_at": None, "end_reason": None,
        }
        write_json(out / "manifest.json", manifest)
        (out / "config").write_text(treatment + "\n")
        if queue:
            queue.commit(qkey)

        print(f"{name} cycle {cycle}: {treatment} (seed {seed}, ip {pub or '-'}) -> {target_dir}")
        for f in files:
            print(f"  {f['size']:6d} B  {f['records']:3d} rows  {f['path']}")
        print(f"  background files present: {len(ordinary)}/{len(BACKGROUND)}")
        print(f"CYCLE_DIR={out}")
    finally:
        if queue is not None:
            queue.close()


if __name__ == "__main__":
    main()


    

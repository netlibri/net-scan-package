# SPDX-License-Identifier: GPL-3.0-or-later
"""Find unusual behaviour of the machines on one network. Standard library only, and no traffic leaves the machine.

It reads the sensor's log once, in order, and keeps only counts for the open hours and the current day, so memory does
not grow with the traffic. It learns each machine's first days and stays quiet about them, except for scans. learn.py
keeps what it learned and takes the user's corrections.

The built-in limits were chosen partly by trying them on these recordings. None of them is included:
- Garcia, Sebastian. Malware Capture Facility Project. Retrieved from https://stratosphereips.org
- Stratosphere. (2015). Stratosphere Laboratory Datasets. Retrieved from https://www.stratosphereips.org/datasets-overview
- GeNIS, by GECAD (2025), CC BY 4.0, https://creativecommons.org/licenses/by/4.0/
"""
import ipaddress
from collections import Counter, defaultdict, namedtuple
from statistics import median

Flow = namedtuple("Flow", "start end src dest port proto out back sent received")  # out/back are packets
HOUR = 3600
MOST = 20_000  # Addresses, names or ports kept per machine and hour. A flood or scan is plain long before this.
STARTS = 300   # Calls timed per address and hour.
COMMON = frozenset((53, 67, 68, 80, 123, 137, 138, 443, 853, 1900, 5222, 5223, 5228, 5353, 5355, 8080, 8443))
PUSH = frozenset((853, 5222, 5223, 5228))  # Messaging services keep a call open here, and change address often.
SERVERS = frozenset((53, 123))  # Name and time servers often stay silent, and are called evenly.
HOME = (".local", ".lan", ".home", ".localdomain", ".internal", ".arpa", ".corp", ".workgroup")
EARLY = frozenset(("many_unanswered", "many_ports", "pointed_out", "pattern"))  # Shown from the first hour. The rest waits until the machine is learned.
VERSION = 1    # Raise it when a change makes limits that were tested with the older code unfit.
# Limits, chosen on development data only.
LIMITS = {"learn_days": 7, "fan_out": 20, "ports": 100, "unanswered": 0.5, "beats": 8, "regular": 0.8, "hours": 3, "restless": 3, "restless_hours": 6, "roaming": 10,
          "failed_names": 20, "asked": 60, "silent": 10, "upload": 50_000_000}


def from_eve(row):
    """A finished connection from the sensor's log, or None for anything that is not one."""
    from .eve import instant
    f = row.get("flow")
    if row.get("event_type") != "flow" or not isinstance(f, dict):
        return None
    try:
        start, end = instant(f["start"]).timestamp(), instant(f["end"]).timestamp()
        dest = ipaddress.ip_address(row["dest_ip"])
        if dest.is_multicast or dest.is_unspecified or str(dest).endswith(".255"):
            return None
        return Flow(start, max(start, end), str(ipaddress.ip_address(row["src_ip"])), str(dest), int(row.get("dest_port") or 0), str(row["proto"]).upper(),
                    int(f["pkts_toserver"]), int(f["pkts_toclient"]), int(f["bytes_toserver"]), int(f["bytes_toclient"]))
    except (KeyError, ValueError, TypeError):
        return None


def names(row):
    """[(address, name)] that a DNS answer, a TLS greeting or a web request gives away."""
    kind = row.get("event_type")
    inner = row.get(kind) if isinstance(row.get(kind), dict) else {}
    if kind == "dns" and inner.get("type") == "answer" and isinstance(inner.get("grouped"), dict):
        return [(ip, str(inner.get("rrname", "")).lower()) for t in ("A", "AAAA") for ip in inner["grouped"].get(t) or ()]
    name = inner.get({"tls": "sni", "http": "hostname"}.get(kind, ""))
    if isinstance(name, str) and "." in name and not name.replace(".", "").replace(":", "").isdigit():
        return [(row.get("dest_ip"), name.lower())]
    return []


def lookup(row):
    """(time, machine, name) of a name that does not exist, or None. Names of the home network are left out."""
    from .eve import instant
    inner = row.get("dns")
    if row.get("event_type") != "dns" or not isinstance(inner, dict) or inner.get("type") != "answer" or inner.get("rcode") != "NXDOMAIN":
        return None
    name = str(inner.get("rrname", "")).lower().rstrip(".")
    if "." not in name or name.endswith(HOME) or name.startswith("wpad."):
        return None
    try:  # The machine is the side that does not answer from port 53.
        machine = row["src_ip"] if row.get("dest_port") == 53 else row["dest_ip"]
        return instant(row["timestamp"]).timestamp(), str(ipaddress.ip_address(machine)), name
    except (KeyError, ValueError, TypeError):
        return None


def owner(name):
    """Roughly who runs a name: its last two parts."""
    return ".".join(name.rstrip(".").split(".")[-2:])


def failed(f):
    """No answer, or only the single packet that refuses a connection."""
    return f.back == 0 or (f.proto == "TCP" and f.back == 1)


def rhythm(starts):
    """(typical gap, evenness from 0 to 1, number of calls). Gaps under a second are one burst."""
    beats = []
    for t in sorted(starts):
        if not beats or t - beats[-1] >= 1:
            beats.append(t)
    if len(beats) < 3:
        return 0.0, 0.0, len(beats)
    gaps = [b - a for a, b in zip(beats, beats[1:])]
    mid = median(gaps)
    return mid, max(0.0, 1 - median(abs(g - mid) for g in gaps) / mid), len(beats)


def regularity(starts):
    """(evenness, number of calls). Fewer than five calls say nothing."""
    _, even, beats = rhythm(starts)
    return even if beats >= 5 else 0.0, beats


def follows(starts, rule, regular):
    """Do the calls of the day so far keep the time of a published pattern?"""
    gap, even, beats = rhythm(starts)
    return beats >= 3 and even >= regular and rule["every_from"] <= gap <= rule["every_to"]


def inside(networks):
    nets, seen = [ipaddress.ip_network(n) for n in networks], {}

    def local(ip):
        if ip not in seen:
            seen[ip] = any(ipaddress.ip_address(ip) in n for n in nets)
        return seen[ip]
    return local


def block(port):
    """Neighbouring odd ports, which one program often uses together. The port itself for the common ones."""
    return port if port < 1024 or port in COMMON else -(port // 1000)


class Profile:
    """What is normal on this network, from the days it was shown."""

    def __init__(self):
        self.days = defaultdict(set)    # machine -> days it was seen
        self.known = defaultdict(set)   # machine -> (address, port) it called
        self.owners = set()             # who runs the named services that were called from here
        self.missing = set()            # owners of names that never existed, but were asked for anyway
        self.restless = defaultdict(set)  # machine -> new addresses that had even calls within an hour, as programs that move have
        self.fan = defaultdict(int)     # machine -> most addresses tried on one port in an hour
        self.silent = defaultdict(int)  # machine -> most bare addresses that stayed silent in a day
        self.upload = defaultdict(int)  # machine -> most bytes sent to one address in an hour
        self.ordinary = set()           # (machine, kind, address, owner or "", block of ports or 0) the user called ordinary
        self.watched = set()            # addresses and names the user pointed out

    def is_ordinary(self, machine, kind, place="", port=0):
        return bool(self.ordinary) and ((machine, kind, place, 0) in self.ordinary or (machine, kind, "", block(port)) in self.ordinary)

    def points_at(self, ip, name):
        """Did the user point out this address, its name, or a name above it?"""
        parts = (name or "").rstrip(".").split(".")
        return ip in self.watched or bool(name) and any(".".join(parts[i:]) in self.watched for i in range(len(parts)))

    def learned(self, machine, days):
        return len(self.days.get(machine, ())) >= days


class Open:
    """Counts of one machine in one hour."""

    def __init__(self):
        self.tried = defaultdict(lambda: [set(), 0, 0])  # (port, protocol) -> addresses, calls, failed calls
        self.ports = defaultdict(set)                    # address -> ports that failed
        self.calls = defaultdict(list)                   # (address, port) -> start times
        self.sent = defaultdict(int)                     # address -> bytes
        self.silent = set()                              # outside addresses that did not answer
        self.missing = defaultdict(int)                  # names that do not exist -> times asked

    @staticmethod
    def room(table, key):
        return key in table or len(table) < MOST

    def add(self, f, outside):
        bad = failed(f)
        tried = self.tried[f.port, f.proto]
        if len(tried[0]) < MOST:
            tried[0].add(f.dest)
        tried[1] += 1
        tried[2] += bad
        if bad and f.proto == "TCP" and self.room(self.ports, f.dest) and len(self.ports[f.dest]) < MOST:
            self.ports[f.dest].add(f.port)
        if outside:
            if self.room(self.sent, f.dest):
                self.sent[f.dest] += f.sent
            if f.port not in SERVERS:
                if self.room(self.calls, (f.dest, f.port)) and len(times := self.calls[f.dest, f.port]) < STARTS:
                    times.append(f.start)
                if bad and len(self.silent) < MOST:
                    self.silent.add(f.dest)


class Today:
    """What has to be looked at over a whole day, per machine."""

    def __init__(self):
        self.calls = defaultdict(list)   # (address, port) -> some start times of each hour
        self.even = defaultdict(set)     # (owner or address, port) -> hours with even calls
        self.silent = set()
        self.missing = set()


class Watch:
    """Feed it the log in order. `found` holds one finding per machine, kind, address and day."""

    def __init__(self, local, profile=None, limits=LIMITS, learning=True, patterns=()):
        self.local, self.profile, self.limits, self.learning = local, profile or Profile(), limits, learning
        self.hours, self.today, self.named, self.found, self.clock = {}, {}, {}, {}, 0
        self.patterns = patterns  # Published patterns, see learn.understood.
        self.closed = lambda hour, machine, measured: None  # Told what was measured about each new address, once an hour is over.

    def row(self, row):
        """Take one line of the sensor's log."""
        if f := from_eve(row):
            self.flow(f)
        elif gone := lookup(row):
            self.gone(*gone)
        else:
            for ip, name in names(row):
                if len(self.named) >= 10 * MOST:
                    del self.named[next(iter(self.named))]
                self.named[ip] = name

    def _open(self, machine, at):
        """A connection counts in the hour it ended. Late lines go to the oldest hour still open."""
        hour = int(at // HOUR)
        if hour > self.clock:
            self.clock = hour
            for key in sorted((k for k in self.hours if k[0] < hour - 1)):
                self._close(*key)
        key = max(hour, self.clock - 1), machine
        if key not in self.hours:
            self.hours[key] = Open()
        return self.hours[key]

    def flow(self, f):
        if self.profile.watched and self.local(f.src) != self.local(f.dest):
            machine, other = (f.src, f.dest) if self.local(f.src) else (f.dest, f.src)
            if self.profile.points_at(other, self.named.get(other)) and not self.profile.is_ordinary(machine, "pointed_out", other):
                key = machine, "pointed_out", other, int(f.end // HOUR) // 24
                old = self.found.get(key, {"measured": 0})
                self.found[key] = {"machine": machine, "kind": "pointed_out", "address": other, "port": f.port, "day": key[3],
                                   "measured": old["measured"] + 1, "examples": []}
        if self.local(f.src):
            self._open(f.src, f.end).add(f, not self.local(f.dest))

    def gone(self, at, machine, name):
        if self.local(machine) and Open.room(missing := self._open(machine, at).missing, name):
            missing[name] += 1

    def finish(self):
        """Close what is still open, and return all findings."""
        for key in sorted(self.hours):
            self._close(*key)
        return list(self.found.values())

    def _close(self, hour, machine):
        h, p, day, limits = self.hours.pop((hour, machine)), self.profile, hour // 24, self.limits
        for old in [k for k in self.today if k[1] == machine and k[0] < day]:
            del self.today[old]
        ready = p.learned(machine, limits["learn_days"])
        self.measures = []
        for kind, dest, port, measured, examples in self._unusual(h, self.today.setdefault((day, machine), Today()), machine, hour):
            key = machine, kind, dest, day
            name = self.named.get(dest)
            if p.is_ordinary(machine, kind, owner(name) if name else dest, port):
                continue
            if (ready or kind in EARLY) and (key not in self.found or measured > self.found[key]["measured"]):
                self.found[key] = {"machine": machine, "kind": kind, "address": dest, "port": port, "day": day, "measured": measured,
                                   "examples": sorted(examples)[:20]} | ({"pattern": examples[0]} if kind == "pattern" else {})
        if self.learning and (not ready or day in p.days.get(machine, ())):
            self._learn(h, machine, day)
        self.closed(hour, machine, self.measures)

    def _learn(self, h, machine, day):
        p, today = self.profile, self.today[day, machine]
        p.days[machine].add(day)
        p.known[machine] |= h.calls.keys()
        p.owners |= {owner(self.named[ip]) for ip in h.sent if ip in self.named}
        p.missing |= {owner(n) for n in h.missing}
        p.fan[machine] = max([p.fan[machine]] + [len(t[0]) for t in h.tried.values()])
        p.silent[machine] = max(p.silent[machine], len(today.silent))
        p.upload[machine] = max([p.upload[machine], *h.sent.values()])

    def _unusual(self, h, today, machine, hour):
        """[(kind, address, name or '', port, measured, addresses or names to show)]"""
        limits, p, found = self.limits, self.profile, []
        known = p.known.get(machine, ())
        usual = {port for _, port in known}
        blocks = Counter(port // 1000 for _, port in known if port > 1023 and port not in COMMON)
        roaming = {b for b, n in blocks.items() if n >= limits["roaming"]}  # Many addresses on neighbouring ports, as Skype has.
        for (port, _), (peers, calls, fails) in h.tried.items():
            if port not in SERVERS and len(peers) > max(limits["fan_out"], 3 * p.fan.get(machine, 0)) and fails / calls >= limits["unanswered"]:
                found.append(("many_unanswered", "", port, len(peers), peers))
        found += [("many_ports", dest, 0, len(ports), ()) for dest, ports in h.ports.items() if len(ports) > limits["ports"]]
        for (dest, port), starts in h.calls.items():
            name = self.named.get(dest)
            who = owner(name) if name else ""
            learned = ((dest, port) in known or port in PUSH and port in usual or port // 1000 in roaming and port not in COMMON
                       or who in p.owners)
            rules = [r for r in self.patterns if port == r["port"] and not (name and r["unnamed"])]
            if learned and not rules:
                continue
            if Open.room(today.calls, (dest, port)) and len(today.calls[dest, port]) < STARTS:
                today.calls[dest, port] += sorted(starts)[:limits["beats"]]
            # Published patterns: even calls on one port, with a known time between them. They also count for what was learned as
            # normal, because the harmful program may have been there first.
            for rule in rules:
                if follows(today.calls.get((dest, port), ()), rule, limits["regular"]):
                    hours = today.even[rule["id"], dest, port]
                    hours.add(hour)
                    if len(hours) >= rule["hours"]:
                        found.append(("pattern", dest, port, len(starts), (rule["id"],)))
            if learned:
                continue
            even, beats = regularity(starts)
            slow, slow_beats = regularity(today.calls.get((dest, port), ()))
            gap = rhythm(today.calls.get((dest, port), ()))[0]  # As a published pattern would measure it, see follows().
            self.measures.append((dest, port, name or "", round(even, 3), beats, round(slow, 3), slow_beats, len(starts), round(gap)))
            if beats < limits["beats"] or even < limits["regular"]:
                even, beats = slow, slow_beats
            if beats >= limits["beats"] and even >= limits["regular"]:
                # New addresses are common, so one has to keep calling for hours. Some programs, such as Skype, move all the time.
                odd = port not in COMMON
                if odd and self.learning and len(p.restless[machine]) < MOST:
                    p.restless[machine].add(dest)
                hours = today.even[who if who and port in COMMON else dest, port]
                hours.add(hour)
                if len(hours) < limits["restless_hours" if odd and len(p.restless[machine]) >= limits["restless"] else "hours"]:
                    continue
                found.append(("regular_calls", dest, port, beats, ()))
        familiar = {dest for dest, _ in known} if h.silent else ()
        today.silent |= {d for d in h.silent if d not in self.named and d not in familiar}
        if len(today.silent) > max(limits["silent"], 3 * p.silent.get(machine, 0)):
            found.append(("silent_addresses", "", 0, len(today.silent), today.silent))
        fresh = {n: count for n, count in h.missing.items() if owner(n) not in p.missing}
        today.missing |= fresh.keys()
        if len(today.missing) > limits["failed_names"]:
            found.append(("missing_names", "", 0, len(today.missing), today.missing))
        found += [("missing_name", name, 53, count, ()) for name, count in fresh.items() if count >= limits["asked"]]
        for dest, sent in h.sent.items():
            if sent > max(limits["upload"], 5 * p.upload.get(machine, 0)):
                found.append(("large_upload", dest, 0, sent, ()))
        return found


def lines(found):
    """What people see: one line per machine and day, with the reasons in it. A long infection gives thousands of findings."""
    out = {}
    for f in sorted(found, key=lambda f: -f["measured"]):
        line = out.setdefault((f["machine"], f["day"]), {"machine": f["machine"], "day": f["day"], "findings": 0, "kinds": Counter(), "examples": []})
        line["findings"] += 1
        line["kinds"][f["kind"]] += 1
        if f["address"] and len(line["examples"]) < 5:
            line["examples"].append(f["address"])
    return sorted(out.values(), key=lambda x: (x["day"], x["machine"]))

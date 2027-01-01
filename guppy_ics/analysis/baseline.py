"""Compare observed dependencies, never promote observations to permissions."""
from collections import Counter, defaultdict
from ipaddress import ip_address

from guppy_ics.analysis.exports import csv_text
from guppy_ics.analysis.policy import KEY, exclusion

FIELDS = ["severity", "finding", *KEY, "detail"]
ADMIN = {22, 445, 3389, 5985, 5986}
CONTROL = {102, 502, 2404, 4840, 20000, 44818}


def addresses(state):
    return {value for a in state.assets.values() for kind in ("ip", "ipv6", "mac")
            for value in a["identifiers"].get(kind, ())}


def bindings(state):
    for (iface, vlan, mac, ip, reason) in state.bindings:
        if reason in {"arp_observed", "dhcp_yiaddr", "dhcp_ciaddr"}:
            yield (iface, vlan, ip), mac


def session_rates(state):
    if not state.sessions:
        return {}
    duration = max(s.last_seen for s in state.sessions) - min(s.first_seen for s in state.sessions)
    if duration < 60:
        return {}
    counts = Counter(s.dependency for s in state.sessions if not exclusion(state, s))
    return {key: (count, count * 3600 / duration) for key, count in counts.items()}


def changes(state, baselines):
    findings = []

    def add(level, kind, key=(), detail=""):
        findings.append(dict(zip(KEY, key), severity=level, finding=kind, detail=detail))

    known = defaultdict(set)
    previous = defaultdict(set)
    assets = set()
    rates = defaultdict(float)
    for base in baselines:
        for key, (_, rate) in session_rates(base).items():
            rates[key] = max(rates[key], rate)
        assets.update(addresses(base))
        for key, mac in bindings(base):
            previous[key].add(mac)
        for s in base.sessions:
            if not exclusion(base, s):
                known[s.dependency].update(s.operations)
    if baselines:
        for address in sorted(addresses(state) - assets):
            add("review", "new_identifier", detail=address)
        for key, mac in sorted(bindings(state)):
            if key in previous and mac not in previous[key]:
                add("high", "binding_changed", key, mac)
    for key, (count, rate) in sorted(session_rates(state).items()):
        if count >= 10 and key in rates and rate >= 3 * rates[key]:
            add("review", "session_rate_increase", key, f"{rates[key]:.2f} to {rate:.2f} per hour")
    hops = defaultdict(set)
    for interface, vlan, mac, ip, reason in state.bindings:
        if reason in {"l2_l3_observed", "ipv6_observed"}:
            hops[interface, vlan, mac].add(ip)
    for (interface, vlan, mac), ips in sorted(hops.items()):
        if len(ips) > 1:
            add("info", "shared_next_hop", (interface, vlan), f"{mac} observed with {len(ips)} addresses")
    for ip in sorted(state.conflicts):
        add("high", "identity_conflict", detail=ip)

    current = defaultdict(set)
    refused = Counter()
    for s in state.sessions:
        if s.outcome == "refused":
            refused[s.dependency] += 1
        if not exclusion(state, s):
            current[s.dependency].update(s.operations)
    for key, count in sorted(refused.items()):
        if count >= 3:
            add("high", "repeated_refusals", key, count)
    for key, operations in sorted(current.items()):
        _, _, src, dst, transport, port = key
        if port in CONTROL and (ip_address(src).is_global or ip_address(dst).is_global):
            add("critical", "public_address_control_service", key)
        if baselines and key not in known:
            kind = "new_admin_path" if transport == "tcp" and port in ADMIN else "new_dependency"
            add("high" if port in ADMIN | CONTROL else "review", kind, key)
        for operation in sorted(operations - known.get(key, set())):
            if operation.startswith("modbus_write"):
                add("high", "new_modbus_write" if baselines else "modbus_write", key, operation)
            elif baselines and key in known:
                add("review", "new_operation", key, operation)
    for key in sorted(known.keys() - current.keys()):
        add("info", "not_seen_this_capture", key)
    return findings


def inventory(state):
    for asset in state.assets.values():
        ids = asset["identifiers"]
        yield dict(asset, protocols=" ".join(sorted(asset["protocols"])),
                   **{kind: " ".join(sorted(ids.get(kind, ()))) for kind in ("ip", "ipv6", "mac")})


def inventory_files(state):
    fields = "identifier ip ipv6 mac role vendor protocols visibility".split()
    records = (dict(zip(("interface", "vlan", "mac", "ip", "reason"), key), **value)
               for key, value in state.bindings.items())
    return {
        "assets.csv": csv_text(fields, inventory(state)),
        "bindings.csv": csv_text("interface vlan mac ip reason first last count".split(), records),
    }

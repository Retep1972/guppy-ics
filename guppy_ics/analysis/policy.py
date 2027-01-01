"""Compile explicit operator decisions into exact stateful host policy."""
from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone, date
from io import StringIO
from ipaddress import ip_address

from guppy_ics.core.addressing import classify_ip_address
from guppy_ics.analysis.exports import csv_text

KEY = "interface vlan src_ip dst_ip transport dst_port".split()
REVIEW = ("candidate_id profile " + " ".join(KEY) +
          " sessions first_seen last_seen services operations evidence decision owner ticket expires").split()
RULE = ("candidate_id profile interface vlan host_ip direction peer_ip transport "
        "local_port remote_port action owner ticket expires").split()


def identifier(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()[:24]


def safe_name(value):
    return bool(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.:@-]{0,95}", value or ""))


def exclusion(state, s, *, reviewed_bindings=()):
    if s.transport not in {"tcp", "udp"}:
        return s.outcome
    if s.scope != "unicast":
        return s.scope
    if not (0 < s.src_port <= 65535 and 0 < s.dst_port <= 65535):
        return "invalid_port"
    if s.src_ip == s.dst_ip or not safe_name(s.interface):
        return "ambiguous_context"
    for endpoint in (s.src_ip, s.dst_ip):
        addr = ip_address(endpoint)
        if classify_ip_address(endpoint) or addr.is_loopback or addr.is_link_local:
            return "special_address"
        if endpoint in state.conflicts and endpoint not in reviewed_bindings:
            return "identity_conflict"
    return "" if s.outcome in {"established", "answered"} else s.outcome


def candidates(state, profile):
    if not safe_name(profile):
        raise ValueError("Invalid profile name")
    groups = defaultdict(list)
    for s in state.sessions:
        if not exclusion(state, s):
            groups[s.dependency].append(s)
    rows = {}
    for key, sessions in sorted(groups.items()):
        cid = identifier((profile, key))
        rows[cid] = dict(
            zip(KEY, key), candidate_id=cid, profile=profile, sessions=len(sessions),
            first_seen=min(s.first_seen for s in sessions), last_seen=max(s.last_seen for s in sessions),
            services=" ".join(sorted(set().union(*(s.services for s in sessions)))),
            operations=" ".join(sorted(set().union(*(s.operations for s in sessions)))),
            evidence=" ".join(str(s.id) for s in sessions), decision="REVIEW",
            owner="", ticket="", expires="",
        )
    return rows


def authorize(state, rows, decisions):
    """Treat the file as trusted operator input, and verify against local evidence."""
    if not decisions:
        return {}
    reader = csv.DictReader(StringIO(decisions.lstrip("\ufeff")), strict=True)
    if reader.fieldnames != REVIEW:
        raise ValueError("Expected the original review CSV header")
    approved = {}
    seen = set()
    for item in reader:
        cid = item.get("candidate_id")
        if None in item or None in item.values() or cid in seen:
            raise ValueError("Duplicate or malformed review row")
        seen.add(cid)
        if item["decision"] in {"REVIEW", "REJECT"}:
            continue
        if item["decision"] != "APPROVE" or cid not in rows:
            raise ValueError("Unknown decision or dependency")
        candidate = rows[cid]
        if any(str(candidate[k]) != item[k] for k in REVIEW[:-4]):
            raise ValueError("Review differs from current capture")
        if not all(safe_name(item[k]) for k in ("owner", "ticket")):
            raise ValueError("Each approval requires an owner and ticket")
        if date.fromisoformat(item["expires"]) <= datetime.now(timezone.utc).date():
            raise ValueError("Approval expired")
        if state.coverage - {"evidence_limit", "unsupported_ip_protocol"}:
            raise ValueError("Resolve capture coverage warnings before approval")
        approved[tuple(candidate[k] for k in KEY)] = item
    return approved


def rules(approved, outbound=False):
    for key, item in sorted(approved.items()):
        _, _, src, dst, _, port = key
        yield dict(item, host_ip=dst, peer_ip=src, direction="inbound",
                   local_port=port, remote_port="any", action="allow")
        if outbound:
            yield dict(item, host_ip=src, peer_ip=dst, direction="outbound",
                       local_port="any", remote_port=port, action="allow")


HOST_FIELDS = "host_label host_ip peer_label peer_ip protocol src_port dst_port direction".split()


def _host_label(state, ip):
    asset = state.assets.get(state.asset_index.get(ip), {})
    meta = asset.get("metadata") or {}
    names = asset.get("identifiers", {}).get("hostname", ())
    for name in (meta.get("station_name"), meta.get("hostname"),
                 next(iter(names)) if len(names) == 1 else None):
        if isinstance(name, str) and safe_name(name):
            return name
    return ip


def host_firewall_csv(state, dependencies, outbound=True, *, draft=False, notes=()):
    """Render the eight-column Ansible format from exact, directed dependencies."""
    hosts = defaultdict(set)
    scopes = defaultdict(set)
    for s in state.sessions:
        for ip in (s.src_ip, s.dst_ip):
            scopes[ip].add((s.interface, s.vlan))
    for interface, vlan, src, dst, transport, port in dependencies:
        # The target schema cannot qualify addresses by capture interface or VLAN.
        if len(scopes[src]) > 1 or len(scopes[dst]) > 1:
            raise ValueError("Overlapping addresses cannot be exported. Use one network per capture.")
        hosts[dst].add(("inbound", src, transport, port))
        if outbound:
            hosts[src].add(("outbound", dst, transport, port))

    stream = StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    stream.write("#" + ",".join(HOST_FIELDS) + "\n")
    if draft:
        stream.write("# Draft from observed dependencies. Review before deployment.\n")
        for note in sorted(notes):
            stream.write(f"# {note}\n")
    stream.write("# Inbound: traffic coming to host_ip\n"
                 "# Outbound: traffic leaving host_ip\n"
                 "# dst_port: destination service port in both directions\n"
                 "# src_port: blank for a variable sender port\n\n")
    writer.writerow(HOST_FIELDS)

    def numeric(ip):
        address = ip_address(ip)
        return address.version, int(address)

    for host in sorted(hosts, key=numeric):
        label = _host_label(state, host)
        stream.write(f"\n# {label}\n")
        for direction, peer, protocol, port in sorted(
                hosts[host], key=lambda r: (r[0], numeric(r[1]), r[2], r[3])):
            sender_port = 68 if draft and protocol == "udp" and port == 67 else ""
            writer.writerow([label, host, _host_label(state, peer), peer, protocol, sender_port, port, direction])
    return stream.getvalue()


def _management_only_conflicts(state):
    """Allow a draft annotation only when ARP and wire agree on a single MAC."""
    bindings = defaultdict(lambda: defaultdict(set))
    for iface, vlan, mac, ip, reason in state.bindings:
        if ip in state.conflicts:
            bindings[iface, vlan, ip][reason].add(mac)
    allowed = defaultdict(set)
    for (iface, vlan, ip), facts in bindings.items():
        owner = facts["arp_observed"]
        management = facts["lldp_management_address"]
        if (len(owner) == len(management) == 1 and owner != management
                and facts["l2_l3_observed"] == owner
                and facts["dhcp_yiaddr"] <= owner and facts["dhcp_ciaddr"] <= owner
                and not facts["cdp_management_address"]):
            allowed[iface, vlan].add(ip)
    return allowed


def _application_directions(state):
    """Index decoded messages by exact TCP endpoints, in client-to-server order."""
    directions = set()
    for c in state.communications.values():
        if c["protocol"] not in {"http", "s7comm", "modbus"}:
            continue
        meta = c["metadata"]
        src = (c["src_asset_id"], meta.get("src_port"))
        dst = (c["dst_asset_id"], meta.get("dst_port"))
        if c["function"] == "request":
            directions.add((src, dst))
        elif c["function"] == "response":
            directions.add((dst, src))
    return directions


def draft_firewall_csv(state):
    if state.coverage - {"evidence_limit", "unsupported_ip_protocol"}:
        raise ValueError("Resolve capture coverage warnings before exporting rules.")
    dependencies = set()
    notes = set()
    directions = _application_directions(state)
    management = _management_only_conflicts(state)
    for s in state.sessions:
        if not exclusion(state, s):
            dependencies.add(s.dependency)
            continue
        if not 0 < s.replies < s.packets:
            continue
        context = s.interface, s.vlan
        exceptions = management[context] if s.transport == "tcp" else set()
        if exclusion(state, s, reviewed_bindings=exceptions) != s.outcome:
            continue
        if s.transport == "tcp" and s.outcome == "midstream":
            a = (state.asset_index.get(s.src_ip), s.src_port)
            b = (state.asset_index.get(s.dst_ip), s.dst_port)
            if ((a, b) in directions) == ((b, a) in directions):
                continue  # No application evidence or contradictory directions.
            if (a, b) in directions:
                src, dst, port = s.src_ip, s.dst_ip, s.dst_port
            else:
                src, dst, port = s.dst_ip, s.src_ip, s.src_port
            notes.add(f"Midstream TCP: verify {src} to {dst} port {port} before deployment.")
            for ip in exceptions.intersection((src, dst)):
                notes.add(f"Review {ip}: LLDP management MAC differs from ARP and traffic MAC.")
        elif (s.transport == "udp" and s.outcome == "bidirectional"
              and "header:dhcp" in s.services and {s.src_port, s.dst_port} == {67, 68}):
            src, dst = (s.src_ip, s.dst_ip) if s.src_port == 68 else (s.dst_ip, s.src_ip)
            port = 67
        else:
            continue
        dependencies.add((*context, src, dst, s.transport, port))
    if not dependencies:
        raise ValueError("No eligible dependencies. Review session evidence before creating rules.")
    return host_firewall_csv(state, dependencies, draft=True, notes=notes)


def policy_files(state, profile, decisions="", outbound=False):
    rows = candidates(state, profile)
    approved = authorize(state, rows, decisions)
    files = {
        "firewall_review.csv": csv_text(REVIEW, rows.values()),
        "approved_rules.csv": csv_text(RULE, rules(approved, outbound)),
    }
    if approved:
        files["firewall_rules.csv"] = host_firewall_csv(state, approved, outbound)
    return files, approved

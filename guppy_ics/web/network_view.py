"""Report-only summaries. Keep original communication, session and policy data intact."""
from collections import defaultdict
from ipaddress import ip_address


def summarize_dns(communications, state):
    groups = defaultdict(list)
    for s in state.sessions:
        if (s.transport == "udp" and s.dst_port == 53 and "header:dns" in s.services
                and s.outcome in {"answered", "unanswered"}):
            groups[s.src_ip, s.dst_ip, s.interface, s.vlan].append(s)

    folded = set()
    result = []
    for (client, resolver, interface, vlan), sessions in sorted(groups.items()):
        src, dst = state.asset_index.get(client), state.asset_index.get(resolver)
        if not src or not dst:
            continue
        ports = sorted({s.src_port for s in sessions})
        folded.update((src, dst, p) for p in ports)
        queries = sum(s.packets - s.replies for s in sessions)
        replies = sum(s.replies for s in sessions)
        unanswered = sum(s.outcome == "unanswered" for s in sessions)
        detail = f"Queries {queries} / Replies {replies}"
        if unanswered:
            detail += f" / Unanswered transactions {unanswered}"
        result.append(dict(
            src_asset_id=src, dst_asset_id=dst, src_ip=client, dst_ip=resolver,
            src_label=client, dst_label=resolver, protocol="dns", function=detail,
            metadata=dict(transport="udp", dst_port=53, src_port=f"{len(ports)} distinct",
                          ports=ports, interface=interface, vlan=vlan),
        ))
    for c in communications:
        meta = c.get("metadata") or {}
        if (c["protocol"] == "udp" and meta.get("dst_port") == 53
                and (c["src_asset_id"], c["dst_asset_id"], meta.get("src_port")) in folded):
            continue
        if c["protocol"] == "igmp" and c["src_asset_id"] == c["dst_asset_id"]:
            event, _, group = (c.get("function") or "").partition(" ")
            if event in {"joins_multicast", "leaves_multicast"} and group:
                c = dict(c, dst_label=group, dst_ip=group, function=event.replace("_", " "))
        result.append(c)
    return result


REASONS = {
    "arp_observed": "ARP",
    "lldp_management_address": "LLDP management",
    "cdp_management_address": "CDP management",
    "dhcp_yiaddr": "DHCP ACK",
    "dhcp_ciaddr": "DHCP client",
    "l2_l3_observed": "Ethernet next hop",
    "ipv6_observed": "IPv6 next hop",
}


def address_rows(state):
    evidence = defaultdict(set)
    labels = {}
    for item in state.evidence:
        if item["type"] in {"lldp", "cdp"}:
            a = item["attributes"]
            labels[a.get("src_mac")] = " / ".join(str(v) for v in (
                a.get("system_name") or a.get("chassis_id") or a.get("device_id"),
                a.get("port_id")) if v)
    for interface, vlan, mac, ip, reason in state.bindings:
        if reason in REASONS and not ip_address(ip).is_unspecified:
            evidence[mac, ip, interface, vlan].add(REASONS[reason])
    linked = {k[0] for k in evidence}
    ips = {k[1] for k in evidence}
    for asset in state.assets.values():
        ids = asset["identifiers"]
        for mac in ids.get("mac", ()):
            if mac not in linked:
                evidence[mac, "", "", ""].add("MAC only")
        for ip in (*ids.get("ip", ()), *ids.get("ipv6", ())):
            if ip not in ips:
                evidence["", ip, "", ""].add("IP only")
    for (mac, ip, interface, vlan), reasons in sorted(evidence.items(), key=lambda item: (
            not item[0][1], item[0][1], item[0][0], item[0][2:])):
        yield dict(mac=mac, ip=ip, interface=interface, vlan=vlan, label=labels.get(mac),
                   evidence=", ".join(sorted(reasons)), conflict=ip in state.conflicts)


def layered_topology(communications, state, build):
    ethernet, services = [], []
    for c in communications:
        proto = c["protocol"]
        if proto == "igmp" and c["src_asset_id"] == c["dst_asset_id"]:
            continue  # Render the multicast group from membership evidence.
        if proto in {"profinet", "lldp", "cdp", "arp", "ptp"} and not c["metadata"].get("dst_port"):
            ethernet.append(c)
        else:
            services.append(c)
    network = build([], state, evidence_types={"igmp_membership"})
    paths = defaultdict(int)
    for (interface, vlan, proto, src, _, dst, _), flow in state.flows.items():
        if proto != "ip_2":  # IGMP membership is displayed separately.
            paths[src, dst, interface, vlan] += flow["packet_count"]
    for (src, dst, interface, vlan), packets in sorted(paths.items()):
        network.setdefault(src, []).append(f"{dst} ({packets} packets, {interface} / {vlan})")
    return [
        ("Layer 2 / Ethernet", build(ethernet, state, ethernet=True, include_evidence=False)),
        ("Layer 3 / IP and multicast", network),
        ("Layers 4-7 / Transport and applications", build(services, state, evidence_types={"sdp_media", "rtp_stream"})),
    ]

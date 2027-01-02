"""Build a read-only graph for the live result view and standalone report."""
from collections import defaultdict

from guppy_ics.web.network_view import REASONS, endpoint_caption


def device_groups(state):
    """Propose interface groups within one capture interface and VLAN.

    Never union overlapping hypotheses. An ambiguous join could otherwise
    connect independent devices through a shared address or duplicate name.
    """
    facts = defaultdict(lambda: defaultdict(set))
    chassis = defaultdict(set)
    stations = defaultdict(set)
    names = defaultdict(set)
    for iface, vlan, mac, proto, field, value in state.interface_facts:
        key = (iface, vlan, mac)
        facts[key][field].add(value)
        label = value.strip().casefold()
        if label in {"", "unknown", "none", "default", "localhost"}:
            continue
        scope = (iface, vlan, label)
        if field == "chassis_id":
            chassis[scope].add(key)
        if field == "station_name":
            stations[scope].add(key)
        if field in {"chassis_id", "system_name"}:
            names[scope].add(key)

    owners = defaultdict(set)
    management = defaultdict(set)
    for iface, vlan, mac, ip, reason in state.bindings:
        key = (iface, vlan, mac)
        if reason in {"arp_observed", "dhcp_yiaddr"} and ip not in {"0.0.0.0", "::"}:
            owners[iface, vlan, ip].add(key)
            facts[key]["address"].add(ip)
        elif reason in {"lldp_management_address", "cdp_management_address"}:
            management[iface, vlan, ip].add(key)
            facts[key]["management_address"].add(ip)

    proposals = defaultdict(set)
    for (_, _, label), members in chassis.items():
        ports = [facts[m]["port_id"] for m in members]
        if len(members) > 1 and all(len(p) == 1 for p in ports) and len(set.union(*ports)) == len(ports):
            proposals[frozenset(members)].add(f"LLDP chassis {label} with distinct ports")
    for scope, members in stations.items():
        if len(members) == len(names[scope]) == 1 and members != names[scope]:
            proposals[frozenset(members | names[scope])].add(f"DCP station matches LLDP name {scope[2]}")
    for scope, members in management.items():
        if len(members) == len(owners[scope]) == 1 and members != owners[scope]:
            proposals[frozenset(members | owners[scope])].add(
                f"Management address {scope[2]} also observed through ARP or DHCP on another MAC")

    memberships = defaultdict(int)
    for members in proposals:
        for member in members:
            memberships[member] += 1
    groups = []
    for members, reasons in proposals.items():
        if any(memberships[m] != 1 for m in members):
            continue
        if any(len(set().union(*(facts[m][field] for m in members))) > 1
               for field in ("chassis_id", "station_name", "system_name", "management_address", "address")):
            continue
        addresses = {ip for m in members for field in ("address", "management_address")
                     for ip in facts[m][field]}
        keys = sorted(members)
        iface, vlan, _ = keys[0]
        if len(addresses) > 1 or any(len(owners[iface, vlan, ip]) > 1 for ip in addresses):
            continue
        title = next((v for field in ("station_name", "system_name", "chassis_id", "management_address")
                      for m in keys for v in facts[m][field]), keys[0][2])
        confidence = "Corroborated" if len(reasons) > 1 else "Tentative"
        if addresses & state.conflicts:
            confidence = "Review binding"
        groups.append(dict(name=title, members=keys, reasons=sorted(reasons), confidence=confidence))
    return sorted(groups, key=lambda group: group["members"])


def network_graph(state, communications):
    nodes = {}
    links = []
    ids = {}

    def node(value, scope, kind="address"):
        key = (value, scope, kind)
        if key not in ids:
            uid = str(len(ids))
            ids[key] = uid
            caption = endpoint_caption(state, value) if kind == "address" else ""
            nodes[uid] = dict(label=value, caption=caption, scope=" / ".join(scope), kind=kind, facts=[])
        return ids[key]

    def edge(layer, src, dst, protocol, detail, port=""):
        links.append(dict(layer=layer, src=src, dst=dst, protocol=protocol.upper(),
                          detail=detail, port=str(port or "")))

    for iface, vlan, mac, proto, field, value in sorted(state.interface_facts):
        n = node(mac, (iface, vlan))
        nodes[n]["facts"].append(f"{proto.upper()} · {field.replace('_', ' ')} · {value}")

    for (iface, vlan, mac, ip, reason), record in state.bindings.items():
        if reason not in REASONS or ip in {"0.0.0.0", "::"}:
            continue
        scope = (iface, vlan)
        a, b = node(mac, scope), node(ip, scope)
        label = REASONS[reason]
        warning = " · Review binding" if ip in state.conflicts else ""
        nodes[a]["facts"].append(f"{label} · {ip}{warning}")
        nodes[b]["facts"].append(f"{label} · {mac}{warning}")
        edge("Bindings", a, b, label, f"{record['count']} observations{warning}")

    for number, group in enumerate(device_groups(state), 1):
        scope = tuple(group["members"][0][:2])
        root = node(group["name"], scope, f"device {number}")
        captions = {endpoint_caption(state, mac) for _, _, mac in group["members"]} - {""}
        if len(captions) == 1:
            nodes[root]["caption"] = next(iter(captions)).removesuffix(" / " + group["name"])
        nodes[root]["facts"].extend([group["confidence"], *group["reasons"]])
        for _, _, mac in group["members"]:
            member = node(mac, scope)
            nodes[member]["facts"].extend([group["confidence"], *group["reasons"]])
            edge("Devices", root, member, "Interface", group["confidence"])

    for (iface, vlan, src, dst, proto, activity), count in state.ethernet_paths.items():
        scope = (iface, vlan)
        edge("Ethernet", node(src, scope), node(dst, scope), proto, f"{activity} · {count:,} frames")
    paths = defaultdict(int)
    scopes = defaultdict(set)
    for (iface, vlan, proto, src, sport, dst, dport), flow in state.flows.items():
        scopes[src, dst, sport, dport].add((iface, vlan))
        paths[iface, vlan, proto, src, dst] += flow["packet_count"]
    for (iface, vlan, proto, src, dst), count in sorted(paths.items()):
        scope = (iface, vlan)
        edge("IP", node(src, scope), node(dst, scope), "IGMP" if proto == "ip_2" else proto,
             f"{count:,} packets")

    for c in communications:
        meta, proto = c.get("metadata") or {}, c["protocol"]
        if proto == "profinet" and c.get("function") == "cyclic I/O" and state.ethernet_paths:
            continue
        ethernet = proto in {"lldp", "cdp", "profinet", "arp", "ptp"} and not meta.get("dst_port")
        scope = (meta.get("interface") or "unspecified", meta.get("vlan") or "unspecified")
        # Legacy application plugins omit sensor context. Only restore it from an
        # exact directional tuple observed in a single capture scope.
        if not ethernet and not meta.get("interface") and meta.get("src_port") and meta.get("dst_port"):
            contexts = scopes.get((c.get("src_ip"), c.get("dst_ip"), meta["src_port"], meta["dst_port"]))
            if contexts and len(contexts) == 1:
                scope = next(iter(contexts))
        endpoints = []
        for side in ("src", "dst"):
            label = c.get(side + "_label") if ethernet else c.get(side + "_ip")
            label = label or c.get(side + "_label") or c[side + "_asset_id"]
            endpoints.append(node(label, scope))
        port = meta.get("src_port") if c.get("function") == "server → client" else meta.get("dst_port")
        layer = "Ethernet" if ethernet else "IP" if proto == "igmp" else "Services"
        edge(layer, *endpoints, proto, c.get("function") or meta.get("transport", ""), port)
    return dict(nodes=nodes, links=links)

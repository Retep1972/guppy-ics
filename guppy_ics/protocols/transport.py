from __future__ import annotations

from guppy_ics.core.addressing import classify_ip_address, communication_scope
from guppy_ics.protocols.base import ProtocolPlugin
from guppy_ics.core.sessions import track


class TransportPlugin(ProtocolPlugin):
    """Record outer IP transport flows independently of presentation plugins."""
    name = "Transport (TCP/UDP/ICMP)"
    slug = "transport"
    safe_by_default = True

    def match(self, packet) -> bool:
        return packet.haslayer("IP") or packet.haslayer("IPv6")

    def process(self, packet, state) -> None:
        try:
            ip = packet
            while ip and ip.__class__.__name__ not in {"IP", "IPv6"}:
                ip = ip.payload
            if not ip:
                return
            layer = ip.payload
            if ip.__class__.__name__ == "IP" and (ip.frag or int(ip.flags) & 1):
                state.coverage.add("ip_fragment")
                return
            while layer.__class__.__name__.startswith("IPv6ExtHdr"):
                if layer.__class__.__name__ == "IPv6ExtHdrFragment":
                    state.coverage.add("ip_fragment")
                    return
                layer = layer.payload
            protocol = layer.__class__.__name__.lower()
            if protocol.startswith("icmpv6"):
                protocol = "icmpv6"
            if protocol not in {"tcp", "udp", "icmp", "icmpv6"}:
                number = ip.proto if ip.__class__.__name__ == "IP" else layer.underlayer.nh
                protocol = f"ip_{number}"
                state.coverage.add("unsupported_ip_protocol")
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            src_port = int(getattr(layer, "sport", 0)) if protocol in {"tcp", "udp"} else 0
            dst_port = int(getattr(layer, "dport", 0)) if protocol in {"tcp", "udp"} else 0
            src_mac = str(packet.src) if packet.haslayer("Ether") else ""
            dst_mac = str(packet.dst) if packet.haslayer("Ether") else ""
            pkt_time = _packet_time(packet)

            for endpoint in (src_ip, dst_ip):
                if classify_ip_address(endpoint):
                    state.register_special_address(endpoint)
                else:
                    state.register_asset(endpoint, evidence_layer="l3")

            key = (*state.network_context, protocol, src_ip, src_port, dst_ip, dst_port)
            existing = state.flows.get(key)
            if not existing:
                existing = {
                    "transport_protocol": protocol,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "src_mac": src_mac or None,
                    "dst_mac": dst_mac or None,
                    "packet_count": 1,
                    "byte_count": len(packet),
                    "first_seen": pkt_time,
                    "last_seen": pkt_time,
                    "scope": communication_scope(dst_ip, dst_mac),
                    "direction": "observed",
                }
                state.flows[key] = existing
                evidence = state.register_evidence(
                    evidence_type=f"{protocol}_service_observation",
                    protocol=protocol,
                    source_asset=state.asset_index.get(src_ip),
                    destination_asset=state.asset_index.get(dst_ip),
                    attributes=existing,
                    timestamp=pkt_time,
                )
                if evidence:
                    existing["_evidence_ref"] = evidence["attributes"]
                track(state, packet, layer, existing)
                return

            track(state, packet, layer, existing)
            existing["packet_count"] += 1
            existing["byte_count"] += len(packet)
            existing["last_seen"] = pkt_time
            evidence_ref = existing.get("_evidence_ref")
            if evidence_ref is not None:
                evidence_ref["packet_count"] = existing["packet_count"]
                evidence_ref["byte_count"] = existing["byte_count"]
                evidence_ref["last_seen"] = existing["last_seen"]
        except Exception:
            state.coverage.add("transport_parse_error")
            return


def _packet_time(packet) -> str | None:
    try:
        return str(float(packet.time))
    except Exception:
        return None

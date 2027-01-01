"""Passive transport tracking. Only packet evidence establishes direction."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
from guppy_ics.protocols.services import annotate


@dataclass
class Session:
    id: int
    interface: str
    vlan: str
    transport: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    scope: str
    first_seen: float
    last_seen: float
    first_packet: int
    last_packet: int
    outcome: str
    packets: int = 0
    replies: int = 0
    bytes: int = 0
    closed: bool = False
    client_seq: Optional[int] = None
    server_seq: Optional[int] = None
    services: set = field(default_factory=set)
    operations: set = field(default_factory=set)

    @property
    def dependency(self):
        return (self.interface, self.vlan, self.src_ip, self.dst_ip,
                self.transport, self.dst_port)


def context(packet):
    tags = []
    layer = packet
    while layer and layer.__class__.__name__ not in {"IP", "IPv6"}:
        if layer.__class__.__name__ in {"Dot1Q", "Dot1AD"}:
            tags.append(str(layer.vlan))
        layer = layer.payload
    return str(getattr(packet, "sniffed_on", None) or "unknown"), ".".join(tags) or "untagged"


def udp_transaction(layer):
    """Match DNS IDs or the NTP transmit/originate timestamps."""
    ports = (layer.sport, layer.dport)
    payload = bytes(layer.payload)
    if 53 in ports and len(payload) >= 12 and layer.haslayer("DNS") and layer.haslayer("DNSQR"):
        response = bool(payload[2] & 128)
        if ports[0 if response else 1] == 53:
            question = layer["DNSQR"]
            return ("dns", payload[:2], question.qname.lower(), question.qtype, question.qclass), response
    if 123 in ports and len(payload) >= 48:
        mode = payload[0] & 7
        if mode == 3 and layer.dport == 123 and any(payload[40:48]):
            return ("ntp", payload[40:48]), False
        if mode == 4 and layer.sport == 123 and any(payload[24:32]):
            return ("ntp", payload[24:32]), True
    return None, None


def track(state, packet, layer, flow):
    a = flow["src_ip"], flow["src_port"]
    b = flow["dst_ip"], flow["dst_port"]
    proto = flow["transport_protocol"]
    now = float(packet.time)
    interface, vlan = state.network_context
    tcp = proto == "tcp"
    token, response = udp_transaction(layer) if proto == "udp" else (None, None)
    key = (interface, vlan, proto, *sorted((a, b)), token)
    session = state.active_sessions.get(key)
    flags = int(layer.flags) if tcp else 0
    syn = flags & 0x17 == 2
    if session:
        reverse = a != (session.src_ip, session.src_port)
        if now < session.last_seen:
            state.coverage.add("timestamps_out_of_order")
        if tcp and syn:
            restart = (reverse or session.closed or session.client_seq != layer.seq
                       or session.outcome not in {"unanswered", "syn_ack"})
        elif tcp:
            restart = session.closed and not (flags & 0x15 and not bytes(layer.payload))
        else:
            restart = response is False and (reverse or session.outcome == "answered")
        if restart or now - session.last_seen > (3600 if tcp else 30):
            session = None

    if session is None:
        outcome = "midstream" if tcp else "one_way"
        if syn or response is False:
            outcome = "unanswered"
        number = len(state.sessions) + 1
        session = Session(number, interface, vlan, proto, *a, *b, flow["scope"],
                          now, now, state.packet_number, state.packet_number, outcome)
        if syn:
            session.client_seq = layer.seq
        state.sessions.append(session)
        state.active_sessions[key] = session
        reverse = False

    session.packets += 1
    session.replies += int(reverse)
    session.bytes += len(packet)
    session.last_seen = max(now, session.last_seen)
    session.last_packet = state.packet_number
    if tcp:
        if flags & 4:
            if session.outcome in {"unanswered", "syn_ack"}:
                session.outcome = "refused" if reverse else "aborted"
            session.closed = True
        elif flags & 1:
            session.closed = True
        elif not session.closed and reverse and flags & 0x12 == 0x12:
            if session.outcome == "unanswered" and layer.ack == (session.client_seq + 1) % 2**32:
                session.server_seq = layer.seq
                session.outcome = "syn_ack"
        elif not session.closed and not reverse and flags & 0x12 == 0x10:
            if (session.outcome == "syn_ack" and layer.ack == (session.server_seq + 1) % 2**32
                    and layer.seq == (session.client_seq + 1) % 2**32):
                session.outcome = "established"
    elif reverse:
        if response and session.outcome == "unanswered":
            session.outcome = "answered"
        elif token is None:
            session.outcome = "bidirectional"
    if proto not in {"tcp", "udp", "icmp", "icmpv6"}:
        session.outcome = "unsupported"
    elif proto in {"icmp", "icmpv6"}:
        session.outcome = "control"
        session.operations.add(f"type_{layer.type}_code_{layer.code}")
    else:
        annotate(session, layer)
    return session

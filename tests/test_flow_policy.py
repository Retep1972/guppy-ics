import csv
from io import StringIO

from scapy.all import Ether, IP, TCP, UDP, wrpcap

from guppy_ics.analysis.run import analyze_source
from guppy_ics.analysis.exports import observations
from guppy_ics.cli.guppy import main
from guppy_ics.web.routes import upload


def packet(flags, port=8443, reverse=False, client=50001):
    a, b = (2, 1) if reverse else (1, 2)
    s, d = (port, client) if reverse else (client, port)
    layer = TCP(sport=s, dport=d, flags=flags, seq=int(flags == "A"), ack=int("A" in flags)) if flags else UDP(sport=s, dport=d)
    return (Ether(src=f"02:00:00:00:00:0{a}", dst=f"02:00:00:00:00:0{b}")
            / IP(src=f"10.0.0.{a}", dst=f"10.0.0.{b}") / layer)


def handshake(port=8443):
    return [packet("S", port), packet("SA", port, True), packet("A", port)]


def analyze(packets):
    class Source:
        def packets(self):
            return iter(packets)
    return analyze_source(Source())


def test_observation_export(tmp_path, monkeypatch):
    packets = handshake() + [packet("S", 9999), packet("RA", 9999, True)]
    path = tmp_path / "demo.pcap"
    out = tmp_path / "out.csv"
    wrpcap(str(path), packets)
    assert main(["firewall", "csv", str(path), "--out", str(out)]) == 0
    from guppy_ics.analysis.run import analyze_pcap
    state = analyze_pcap(str(path))
    monkeypatch.setitem(upload._analysis_results, "demo", state)
    assert out.read_bytes() == upload.export_firewall_csv("demo").body
    rows = list(csv.DictReader(StringIO(observations(state))))
    assert {8443, 9999} <= {int(r["dst_port"]) for r in rows}
    assert len(state.communications) == 2


def test_session_outcomes():
    state = analyze([packet("S")] + handshake() + [packet("S", 9999), packet("RA", 9999, True)]
                    + handshake() + [packet("A", 5000)])
    assert [s.outcome for s in state.sessions] == ["established", "refused", "established", "midstream"]
    assert state.sessions[0].packets == 4


def test_udp_ids_and_ambiguous_pairs():
    from scapy.all import DNS, DNSQR
    query = packet(None, 53) / DNS(id=1, qd=DNSQR(qname="a.local"))
    answer = packet(None, 53, True) / DNS(id=1, qr=1, qd=DNSQR(qname="a.local"))
    state = analyze([query, answer, query, packet(None), packet(None, reverse=True)])
    assert [s.outcome for s in state.sessions] == ["answered", "unanswered", "bidirectional"]


def test_gateway_and_conflicting_arp():
    p = packet("S", 502)
    q = p.copy()
    q[IP].dst = "10.0.0.3"
    state = analyze([p, q])
    assert len({state.asset_index[k] for k in (q.dst, q[IP].dst, p[IP].dst)}) == 3
    assert not any(a["role"] for a in state.assets.values())
    state.link_identifiers(q.dst, q[IP].dst, reason="arp_observed")
    state.link_identifiers(q.dst, p[IP].dst, reason="arp_observed")
    assert state.conflicts == {"10.0.0.2", "10.0.0.3"}
    assert state.asset_index[q[IP].dst] != state.asset_index[p[IP].dst]


def test_history(tmp_path):
    import pytest
    from guppy_ics.db.history import load, save
    db = tmp_path / "demo.sqlite3"
    state = analyze(handshake())
    save(db, "cell", "base", state)
    restored = load(db, "cell", "base")
    assert restored.sessions == state.sessions
    assert restored.bindings == state.bindings
    assert observations(restored) == observations(state)
    assert restored.asset_index == state.asset_index
    with pytest.raises(ValueError):
        save(db, "cell", "base", state)
    with pytest.raises(ValueError):
        load(db, "other", "base")


def decision(state, **changes):
    from guppy_ics.analysis.policy import candidates, csv_text, REVIEW
    row = next(iter(candidates(state, "local").values()))
    row.update(decision="APPROVE", owner="ops", ticket="T-1", expires="2099-01-01")
    row.update(changes)
    return csv_text(REVIEW, [row])


def test_approval():
    import pytest
    from guppy_ics.analysis.policy import policy_files
    state = analyze(handshake(502) + [packet("S", 9999), packet("RA", 9999, True)])
    files, approved = policy_files(state, "local")
    assert not approved and "9999" not in files["firewall_review.csv"]
    files, approved = policy_files(state, "local", decision(state), True)
    rows = list(csv.DictReader(StringIO(files["approved_rules.csv"])))
    assert [(r["direction"], r["local_port"], r["remote_port"]) for r in rows] == [
        ("inbound", "502", "any"), ("outbound", "any", "502")]
    for invalid in [dict(expires="2000-01-01"), dict(owner=""), dict(dst_port="any"), dict(ticket="=bad")]:
        with pytest.raises(ValueError):
            policy_files(state, "local", decision(state, **invalid))
    state.coverage.add("cancelled")
    with pytest.raises(ValueError):
        policy_files(state, "local", decision(state))


def test_segmentation_preserves_services():
    from guppy_ics.segmentation import assess_segmentation
    state = analyze(handshake() + handshake(9999))
    intents = assess_segmentation(state).firewall_intent
    assert {i.destination_port for i in intents} >= {8443, 9999}
    assert all(i.action != "ALLOW" for i in intents)


def test_simulation():
    import json
    from guppy_ics.analysis.bundle import bundle
    state = analyze(handshake())
    other = handshake()
    for p in other:
        if p[IP].src == "10.0.0.1":
            p[IP].src = "10.0.0.3"
        else:
            p[IP].dst = "10.0.0.3"
    validation = analyze(handshake() + other + [packet("A", 5000)])
    files = bundle(state, "local", decision(state), validation=validation)
    summary = json.loads(files["summary.json"])["validation"]
    assert summary["would_block"] == summary["would_allow"] == summary["unresolved"] == 1
    assert summary["unused_permits"] == []


def test_modbus_and_cip_headers():
    from scapy.all import Raw
    packets = handshake(502) + [packet("A", 502) / Raw(bytes.fromhex("000100000006010600010002"))]
    body = bytes.fromhex("0000000000000100b20004000e012001")
    header = bytes.fromhex("6f001000") + bytes(20)
    packets += handshake(44818) + [packet("A", 44818) / Raw(header + body)]
    state = analyze(packets)
    assert "modbus_write_6" in state.sessions[0].operations
    assert "cip_service_0x0e" in state.sessions[1].operations


def test_ipv6_control_and_vlan():
    from scapy.all import Dot1Q, ICMP, IPv6, ICMPv6EchoRequest
    a = Ether() / IPv6(src="fd00::1", dst="fd00::2")
    state = analyze([a / ICMPv6EchoRequest(), Ether() / IP(dst="10.0.0.1") / ICMP(),
                     a / TCP(flags="S"), Ether() / Dot1Q(vlan=22) / packet("S")[IP]])
    assert [s.transport for s in state.sessions] == ["icmpv6", "icmp", "tcp", "tcp"]
    assert state.sessions[2].src_ip == "fd00::1"
    assert state.sessions[3].vlan == "22"


def test_history_drift_and_web_bundle(tmp_path, monkeypatch):
    from io import BytesIO
    from zipfile import ZipFile
    from guppy_ics.analysis.baseline import changes
    from guppy_ics.db.history import save, load
    from starlette.datastructures import UploadFile

    old, current = analyze(handshake()), analyze(handshake(3389))
    db = tmp_path / "cell.sqlite3"
    save(db, "local", "old", old)
    findings = changes(current, [load(db, "local", "old")])
    assert {f["finding"] for f in findings} == {"new_admin_path", "not_seen_this_capture"}
    assert [f["finding"] for f in changes(current, [old, current])] == ["not_seen_this_capture"]
    monkeypatch.setitem(upload._analysis_results, "old", old)
    monkeypatch.setitem(upload._analysis_results, "new", current)
    file = UploadFile(BytesIO(decision(current).encode()), filename="decisions.csv")
    response = upload.export_policy_bundle("new", "local", file, False, "old", "old")
    with ZipFile(BytesIO(response.body)) as archive:
        assert b"new_admin_path" in archive.read("changes.csv")
        assert b"3389" in archive.read("approved_rules.csv")
        assert b"would_block" in archive.read("validation.csv")


def test_browser_policy_form(monkeypatch):
    import asyncio
    from guppy_ics.web.app import app

    monkeypatch.setitem(upload._analysis_results, "demo", analyze(handshake()))
    body = (b'--form\r\nContent-Disposition: form-data; name="profile"\r\n\r\nlocal\r\n'
            b'--form\r\nContent-Disposition: form-data; name="approvals"; filename=""\r\n'
            b'Content-Type: application/octet-stream\r\n\r\n\r\n--form--\r\n')

    async def request(method, path):
        messages = []
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        async def send(message):
            messages.append(message)
        scope = {"type": "http", "method": method, "path": path, "scheme": "http",
                 "server": ("test", 80), "query_string": b"bus_id=demo",
                 "headers": [(b"content-type", b"multipart/form-data; boundary=form")]}
        await app(scope, receive, send)
        assert messages[0]["status"] == 200, messages[-1]
        return messages[-1]["body"]

    assert b"Session evidence" in asyncio.run(request("GET", "/upload/result"))
    assert asyncio.run(request("POST", "/upload/policy.zip")).startswith(b"PK")


def test_cli_workflow(tmp_path):
    import json
    from guppy_ics.analysis.run import analyze_pcap
    pcap = tmp_path / "capture.pcap"
    alternate = tmp_path / "other.pcap"
    wrpcap(str(pcap), handshake())
    wrpcap(str(alternate), handshake(3389))
    first, second = tmp_path / "first", tmp_path / "second"
    args = ["firewall", "csv", str(pcap), "--db", str(tmp_path / "history.sqlite3")]
    assert main(args + ["--capture", "day1", "--bundle", str(first)]) == 0
    assert (first / "approved_rules.csv").read_text().count("\n") == 1
    approvals = tmp_path / "reviewed.csv"
    approvals.write_bytes(decision(analyze_pcap(str(pcap))).encode())
    assert main(args + ["--baseline", "day1", "--validate", str(alternate),
                        "--bundle", str(second), "--approvals", str(approvals)]) == 0
    summary = json.loads((second / "summary.json").read_text())
    assert summary["would_allow"] == summary["validation"]["would_block"] == 1
    assert len(summary["validation"]["unused_permits"]) == 1
    assert main(args + ["--bundle", str(second)]) == 2
    assert main(args + ["--out", str(pcap)]) == 2


def test_cap_and_vlan_isolation(monkeypatch):
    from scapy.all import Dot1Q
    from guppy_ics.analysis.policy import candidates
    monkeypatch.setattr("guppy_ics.core.state.MAX_EVIDENCE", 1)
    packets = []
    for vlan in (12, 14):
        for p in handshake():
            packets.append(Ether(src=p.src, dst=p.dst) / Dot1Q(vlan=vlan) / p[IP])
    state = analyze(packets)
    assert len(state.evidence) == 1 and "evidence_limit" in state.coverage
    assert len(state.flows) == 4 and len(candidates(state, "local")) == 2


def test_ntp_timestamp_matching():
    from scapy.all import Raw
    stamp = b"12345678"
    client = packet(None, 123) / Raw(bytes([35]) + bytes(39) + stamp)
    server = packet(None, 123, True) / Raw(bytes([36]) + bytes(23) + stamp + bytes(16))
    assert analyze([client, server]).sessions[0].outcome == "answered"
    server[Raw].load = bytes([36]) + bytes(47)
    assert analyze([client, server]).sessions[0].outcome == "unanswered"


def test_session_rate_and_next_hop():
    from guppy_ics.analysis.baseline import changes
    slow = analyze(handshake())
    fast = analyze([p for _ in range(10) for p in handshake()])
    for state in (slow, fast):
        state.sessions[-1].last_seen = state.sessions[0].first_seen + 600
    assert "session_rate_increase" in {r["finding"] for r in changes(fast, [slow])}
    q = packet("S")
    q[IP].dst = "10.0.0.3"
    state = analyze([packet("S"), q])
    assert "shared_next_hop" in {r["finding"] for r in changes(state, [])}


def test_dhcp_offer_and_ack():
    from scapy.all import BOOTP, DHCP
    mac = "02:00:00:00:00:05"
    addr = "10.0.0.5"
    pkt = (Ether(src="02:00:00:00:00:01", dst="ff:ff:ff:ff:ff:ff")
           / IP(src="10.0.0.1", dst="255.255.255.255") / UDP(sport=67, dport=68)
           / BOOTP(op=2, chaddr=bytes.fromhex(mac.replace(":", "")), yiaddr=addr))
    offer = pkt / DHCP(options=[("message-type", 2), "end"])
    ack = pkt / DHCP(options=[("message-type", 5), "end"])
    assert addr not in analyze([offer]).asset_index
    state = analyze([offer, ack])
    assert state.asset_index[mac] == state.asset_index[addr]


def test_dns_summary_does_not_change_raw_flows():
    from scapy.all import DNS, DNSQR
    packets = []
    for port in (50000, 50001):
        packets.append(packet(None, 53, client=port) / DNS(id=port, qd=DNSQR(qname="example.test")))
    packets.append(packet(None, 53, True, 50001) / DNS(id=50001, qr=1, qd=DNSQR(qname="example.test")))
    state = analyze(packets)
    before = observations(state)
    context = upload._result_template_context(None, state, "demo")
    item, = context["communications"]
    assert item["metadata"]["ports"] == [50000, 50001]
    assert item["function"].startswith("Queries 2 / Replies 1")
    assert len(state.communications) == 2 and observations(state) == before
    html = upload.render_result_report_html(context)
    assert "Layer 2 / Ethernet" in html and "Layer 3 / IP" in html and "Layers 4-7" in html
    assert "50000, 50001" in html and "Ethernet next hop" in html


def test_multicast_records_and_address_evidence():
    from scapy.all import Raw
    p = Ether(src="02:00:00:00:00:01", dst="01:00:5e:00:00:16") / IP(
        src="10.0.0.1", dst="224.0.0.22", proto=2) / Raw(
        bytes.fromhex("2200000000000002 02000001e00000fb 0a000002 02000000effffffa"))
    state = analyze([p])
    state.link_identifiers(p.src, p[IP].src, reason="arp_observed")
    state.link_identifiers("02:00:00:00:00:02", p[IP].src, reason="lldp_management_address")
    context = upload._result_template_context(None, state, "demo")
    assert {c["dst_ip"] for c in context["communications"]} == {"224.0.0.251", "239.255.255.250"}
    html = upload.render_result_report_html(context)
    assert "LLDP management" in html and "ARP" in html and "Review binding" in html
    assert "joins_multicast -> 0.0.0.2" not in html


def test_ansible_firewall_export(monkeypatch):
    from guppy_ics.analysis.policy import policy_files
    state = analyze(handshake(502) + handshake(502) + [packet("S", 9999), packet("RA", 9999, True)])
    state.assets[state.asset_index["10.0.0.1"]]["metadata"]["hostname"] = "hmi01"
    state.assets[state.asset_index["10.0.0.2"]]["metadata"]["station_name"] = "plc01"
    monkeypatch.setitem(upload._analysis_results, "rules", state)
    response = upload.export_host_firewall_rules("rules")
    assert response.headers["content-disposition"] == "attachment; filename=firewall_rules.csv"

    def data(text):
        return list(csv.reader(line for line in text.splitlines() if line and not line.startswith("#")))

    rows = data(response.body.decode())
    assert rows == [
        "host_label host_ip peer_label peer_ip protocol src_port dst_port direction".split(),
        ["hmi01", "10.0.0.1", "plc01", "10.0.0.2", "tcp", "", "502", "outbound"],
        ["plc01", "10.0.0.2", "hmi01", "10.0.0.1", "tcp", "", "502", "inbound"],
    ]
    assert "firewall_rules.csv" not in policy_files(state, "local")[0]
    approved, _ = policy_files(state, "local", decision(state))
    assert data(approved["firewall_rules.csv"]) == [rows[0], rows[2]]
    both, _ = policy_files(state, "local", decision(state), True)
    assert data(both["firewall_rules.csv"]) == rows


def test_ansible_ipv6_and_ambiguous_networks():
    import pytest
    from scapy.all import IPv6
    from guppy_ics.analysis.policy import draft_firewall_csv
    packets = []
    for p in handshake():
        a, b = ("1", "2") if p[IP].src == "10.0.0.1" else ("2", "1")
        packets.append(Ether(src=p.src, dst=p.dst) / IPv6(src="fd00::"+a, dst="fd00::"+b) / p[TCP])
    state = analyze(packets)
    state.assets[state.asset_index["fd00::1"]]["metadata"]["hostname"] = "=unsafe"
    text = draft_firewall_csv(state)
    assert "fd00::1,fd00::1,fd00::2,fd00::2,tcp,,8443,outbound" in text
    assert "=unsafe" not in text
    from dataclasses import replace
    state.sessions.append(replace(state.sessions[0], vlan="12"))
    with pytest.raises(ValueError, match="Overlapping"):
        draft_firewall_csv(state)
    with pytest.raises(ValueError, match="No eligible"):
        draft_firewall_csv(analyze([packet("S")]))


def test_ansible_midstream_response_first_and_http():
    from scapy.all import Raw
    from guppy_ics.analysis.policy import candidates, draft_firewall_csv
    payload = Raw(bytes.fromhex("0300001102f08032010000000100000000"))
    state = analyze([
        packet("PA", 102, True, 49162) / payload,
        packet("PA", 102, False, 49162) / payload,
        packet("PA", 80, False, 54500) / Raw(b"GET / HTTP/1.1\r\nHost: local\r\n\r\n"),
        packet("A", 80, True, 54500),
        packet("A", 9999), packet("A", 9999, True),
    ])
    assert not candidates(state, "local")
    text = draft_firewall_csv(state)
    rows = list(csv.DictReader(line for line in text.splitlines() if line and not line.startswith("#")))
    assert len(rows) == 4
    assert {(r["host_ip"], r["direction"], r["dst_port"]) for r in rows} == {
        (host, direction, port) for port in ("80", "102")
        for host, direction in (("10.0.0.1", "outbound"), ("10.0.0.2", "inbound"))
    }
    assert all(not r["src_port"] for r in rows)
    state.link_identifiers("02:00:00:00:00:12", "10.0.0.2", reason="lldp_management_address")
    state.link_identifiers("02:00:00:00:00:02", "10.0.0.2", reason="arp_observed")
    assert "LLDP management MAC differs" in draft_firewall_csv(state)
    state.link_identifiers("02:00:00:00:00:22", "10.0.0.2", reason="arp_observed")
    import pytest
    with pytest.raises(ValueError, match="No eligible"):
        draft_firewall_csv(state)


def test_ansible_dhcp_fixed_ports_only_for_decoded_exchange():
    from scapy.all import BOOTP, DHCP
    import pytest
    from guppy_ics.analysis.policy import draft_firewall_csv
    request = packet(None, 67, False, 68)
    response = packet(None, 67, True, 68)
    with pytest.raises(ValueError, match="No eligible"):
        draft_firewall_csv(analyze([request, response]))
    text = draft_firewall_csv(analyze([
        request / BOOTP(op=1) / DHCP(options=[("message-type", 3), "end"]),
        response / BOOTP(op=2) / DHCP(options=[("message-type", 5), "end"]),
    ]))
    assert text.count(",udp,68,67,") == 2

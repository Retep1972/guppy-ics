from copy import deepcopy

from guppy_ics.core.state import AnalysisState
from guppy_ics.protocols.neighbor import _parse_lldp
from guppy_ics.web.topology import device_groups, network_graph
from guppy_ics.web.routes.upload import _result_template_context, render_result_report_html


A, B, C = ("02:00:00:00:01:0" + str(i) for i in range(1, 4))
IP = "10.0.0.42"


def fact(state, mac, key, value, vlan="untagged"):
    protocol = "profinet" if key == "station_name" else "lldp"
    state.interface_facts.add(("unknown", vlan, mac, protocol, key, value))


def test_shared_chassis_requires_distinct_ports_in_one_scope():
    s = AnalysisState()
    for mac in (A, B):
        fact(s, mac, "chassis_id", "cabinet-1")
    assert not device_groups(s)
    fact(s, A, "port_id", "X1")
    fact(s, B, "port_id", "X2", "30")
    assert not device_groups(s)
    fact(s, B, "port_id", "X2")
    group, = device_groups(s)
    assert group["confidence"] == "Tentative"
    assert len(group["members"]) == 2
    fact(s, A, "station_name", "cabinet-1")
    fact(s, B, "system_name", "cabinet-1")
    fact(s, B, "chassis_id", "other-device")
    assert not device_groups(s)


def test_dcp_lldp_match_and_conflicting_station():
    s = AnalysisState()
    fact(s, A, "station_name", "Station-1")
    fact(s, B, "chassis_id", "station-1")
    assert len(device_groups(s)) == 1
    fact(s, C, "station_name", "Station-1")
    assert not device_groups(s)


def test_management_ip_requires_binding_and_preserves_state():
    s = AnalysisState()
    s.link_identifiers(A, IP, reason="lldp_management_address")
    s.link_identifiers(B, IP, reason="l2_l3_observed")
    assert not device_groups(s)
    s.link_identifiers(B, IP, reason="arp_observed")
    before = deepcopy(vars(s))
    graph = network_graph(s, [])
    assert vars(s) == before
    links = [e for e in graph["links"] if e["layer"] == "Devices"]
    assert {graph["nodes"][e["dst"]]["label"] for e in links} == {A, B}
    assert all(e["detail"] == "Review binding" for e in links)
    fact(s, A, "station_name", "area1")
    fact(s, B, "chassis_id", "area1")
    assert len(device_groups(s)[0]["reasons"]) == 2
    s.link_identifiers(C, IP, reason="arp_observed")
    assert not device_groups(s)


def test_no_transitive_bridge_and_no_cross_vlan_group():
    s = AnalysisState()
    fact(s, A, "station_name", "unit")
    fact(s, B, "chassis_id", "unit", "20")
    assert not device_groups(s)
    fact(s, B, "chassis_id", "unit")
    s.link_identifiers(B, IP, reason="lldp_management_address")
    s.link_identifiers(C, IP, reason="arp_observed")
    assert not device_groups(s)


def test_binary_lldp_identifiers():
    payload = bytes.fromhex("020704020000000101 040703020000000102 0000")
    assert _parse_lldp(payload) == {"chassis_id": A, "port_id": B}


def test_report_escapes_capture_strings_and_keeps_scope():
    s = AnalysisState()
    fact(s, A, "system_name", "</script><script>alert(1)</script>")
    s.ethernet_paths["eth0", "7", A, B, "profinet", "Cyclic I/O"] = 42
    context = _result_template_context(None, s, "demo")
    result = render_result_report_html(context)
    assert "</script><script>alert" not in result
    assert "g-map-data" in result and "42 frames" in result
    assert "eth0 / 7" in result


def test_device_roles_keep_addresses_and_names_in_graph_and_text():
    state = AnalysisState()
    state.register_asset(IP, role="modbus_server", metadata={"station_name": "pump-01"})
    state.register_asset("10.0.0.1", role="plc")
    state.register_communication(src="10.0.0.1", dst=IP, protocol="modbus",
                                 metadata={"src_port": 50123, "dst_port": 502})
    before = deepcopy(vars(state))
    ctx = _result_template_context(None, state, "demo")
    labels = {n["label"]: n["caption"] for n in ctx["graph"]["nodes"].values()}
    assert labels == {IP: "Modbus Server / pump-01", "10.0.0.1": "PLC"}
    assert "Modbus Server / pump-01 (10.0.0.42)" in ctx["topology"]["PLC (10.0.0.1)"][0]
    assert vars(state) == before


def test_mac_roles_and_lldp_descriptions():
    state = AnalysisState()
    device = state.register_asset(A, role="network_device", metadata={"hostname": "rack-1"})
    state.assets[device]["oads_profile"] = {"device_type": "network_switch"}
    state.register_asset(B, role="network_device", metadata={
        "raw_protocol_identity": {"lldp": {"system_description": "Siemens, SIMATIC S7, CPU-1200"}}
    })
    state.register_communication(src=A, dst=B, protocol="profinet")
    ctx = _result_template_context(None, state, "demo")
    labels = {n["label"]: n["caption"] for n in ctx["graph"]["nodes"].values()}
    assert labels == {A: "Switch / rack-1", B: "PLC"}
    assert f"PLC ({B})" in ctx["topology"][f"Switch / rack-1 ({A})"][0]


def test_communications_summary_is_compact_and_topology_stays_visible():
    state = AnalysisState()
    empty = render_result_report_html(_result_template_context(None, state, "demo"))
    assert "No communications detected." in empty
    assert 'class="comm-details"' not in empty
    for protocol in ("http", "s7comm", "modbus", "snmp", "opcua", "dnp3"):
        state.register_communication(src=A, dst=B, protocol=protocol)
    state.register_communication(src=B, dst=A, protocol="http")
    report = render_result_report_html(_result_template_context(None, state, "demo"))
    overview, details = report.split('<details class="comm-details">')
    assert "7 relationships" in overview and "6 protocols" in overview
    assert "HTTP &middot; 2" in overview and "+1 more" in overview
    table, topology = details.split("</details>", 1)
    assert table.count("<tr>") == 8  # seven relationships plus column headers
    assert "<h2>Topology</h2>" in topology

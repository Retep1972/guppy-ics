"""Passive packet-local service hints and message evidence, without stream reassembly."""
from __future__ import annotations

TCP = {22: "ssh", 53: "dns", 88: "kerberos", 102: "s7", 389: "ldap", 445: "smb",
       502: "modbus", 636: "ldaps", 1883: "mqtt", 2404: "iec104", 3389: "rdp",
       4840: "opcua", 5985: "winrm", 5986: "winrm_tls", 8883: "mqtt_tls",
       20000: "dnp3", 44818: "enip"}
UDP = {53: "dns", 67: "dhcp", 68: "dhcp", 88: "kerberos", 123: "ntp", 161: "snmp",
       2222: "cip_io", 44818: "enip", 47808: "bacnet"}
ENIP = {4: "list_services", 99: "list_identity", 100: "list_interfaces", 101: "register",
        102: "unregister", 111: "send_rr", 112: "send_unit"}


def modbus_function(data):
    if (len(data) < 8 or data[2:4] != bytes(2)
            or not 2 <= int.from_bytes(data[4:6], "big") <= min(254, len(data) - 6)):
        return None
    return data[7] or None


def enip(data):
    command = int.from_bytes(data[:2], "little")
    length = int.from_bytes(data[2:4], "little")
    if len(data) < 24 + length or command not in ENIP or data[20:24] != bytes(4):
        return
    yield "enip_" + ENIP[command]
    if command not in (111, 112) or length < 8:
        return
    # Common Packet Format items following interface handle and timeout.
    pos = 32
    for _ in range(int.from_bytes(data[30:32], "little")):
        if pos + 4 > 24 + length:
            return
        kind = int.from_bytes(data[pos:pos+2], "little")
        size = int.from_bytes(data[pos+2:pos+4], "little")
        pos += 4
        if pos + size > 24 + length:
            return
        offset = 2 if kind == 177 else 0
        if kind in (177, 178) and size > offset:
            yield f"cip_service_0x{data[pos + offset]:02x}"
        pos += size


def annotate(session, layer):
    tcp = session.transport == "tcp"
    ports = (layer.sport, layer.dport)
    hints = TCP if tcp else UDP
    for port in ports:
        if port in hints:
            session.services.add("port:" + hints[port])
    data = bytes(layer.payload)
    if not data:
        return
    if 44818 in ports:
        for operation in enip(data):
            session.services.add("header:enip")
            session.operations.add(operation)
    if tcp and 502 in ports:
        code = modbus_function(data)
        if code:
            session.services.add("header:modbus")
            if layer.dport == 502:
                kind = "write" if code in {5, 6, 15, 16, 21, 22, 23} else (
                    "read" if code in {1, 2, 3, 4, 20} else "other")
                session.operations.add(f"modbus_{kind}_{code}")
    if tcp and data.startswith(b"SSH-"):
        session.services.add("header:ssh")
    if tcp and len(data) >= 8 and data[4:8] in (b"\xfeSMB", b"\xffSMB"):
        session.services.add("header:smb")
    if tcp and data[:1] == b"\x10" and data[2:8] == b"\x00\x04MQTT":
        session.services.add("header:mqtt")
    if not tcp and 47808 in ports and data[0] == 129 and int.from_bytes(data[2:4], "big") == len(data):
        session.services.add("header:bacnet")
    if not tcp and 53 in ports and len(data) >= 12 and layer.haslayer("DNS"):
        session.services.add("header:dns")
    if not tcp and 123 in ports and len(data) >= 48 and data[0] & 7 in (3, 4):
        session.services.add("header:ntp")
    if not tcp and 67 in ports and layer.haslayer("DHCP"):
        session.services.add("header:dhcp")

"""Shared UTF-8 CSV contract. Observations never carry permissions."""
import csv
from io import StringIO

FLOW = "interface vlan transport_protocol src_ip src_port dst_ip dst_port first_seen last_seen packet_count byte_count scope".split()


def safe_cell(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def csv_text(fields, rows):
    stream = StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: safe_cell(row.get(k, "")) for k in fields})
    return stream.getvalue()


def observations(state):
    return csv_text(FLOW, (dict(row, interface=k[0], vlan=k[1]) for k, row in state.flows.items()))

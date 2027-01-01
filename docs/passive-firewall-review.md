# Guppy ICS passive discovery and firewall review

## Deployment decision

Keep the current downloads for investigation only. A packet proves that traffic reached a sensor. It does not establish that the service was available, required, or authorized. An operator must be able to trace every deployment row to a reviewed dependency and a firewall that can enforce it.

## Reproduced behavior

The existing suite passed 73 tests. For two additional checks I used synthetic Scapy Ethernet/IPv4/TCP packets in memory through `analyze_source` with the default plugins and read the response from `export_firewall_csv`. No packets went onto the network. The fixtures model flag sequences without application data.

Use two distinct unicast MACs and hosts A (10.0.0.1) and B (10.0.0.2). Send A:50001 to B:service with SYN, reverse SYN-ACK, forward ACK, then A:50002 to B:9999 with SYN and reverse RST-ACK.

| First service | Observed result | Acceptance test for replacement |
|---|---|---|
| TCP/8443 | Only 9999 survived in generic TCP communication metadata. Both hosts were inferred and the download was empty. | Retain both attempts. Show the handshake separately from the refusal. No approved rules. |
| TCP/502 | B was labeled PLC. The CSV included inbound 9999 on B and inbound 50001 on A. | Report possible Modbus by port only. Refusal and return packets create no independent allow candidates. |

These are synthetic checks. Site coverage, actual controller identity and firewall import behavior remain unverified.

## Implementation order

### 1. Preserve the observed network

- Start with the directional five-tuples, timestamps and counters in `guppy_ics/protocols/transport.py`. Persist them in a dedicated flow store, partitioned by site, sensor, interface, VLAN stack and address family. Include capture and packet references. Track TCP session boundaries on tuple reuse. Keep the two directions linked. Preserve unknown context explicitly.
- Avoid the lossy path through `core/state.py` where communication keys omit ports and subsequent metadata updates overwrite them. Keep that summary for display. The evidence list stops accepting records at 10,000, so it cannot be the sole policy data source. Report drops, parse errors, truncation, cancellation and packet limits. Mark coverage incomplete when applicable.
- In `protocols/l2l3.py`, treat Ethernet addresses as next-hop observations. Require corroboration such as local ARP, DHCP leases or approved inventory before joining identities across addresses. Retain conflicting bindings and validity intervals. Test a routed capture with multiple remote hosts behind a single MAC. Export the IP seen in each flow at the enforcement point, never the first sorted IP of an asset.
- Produce a host dependency view showing who initiated, which service answered, when, how frequently, which operating modes and which evidence supports the role. Distinguish observed, inferred and owner-confirmed data. Show new peers, changed bindings and new services relative to an approved baseline. Highlight external or unexpected controller access for investigation. Confirm exposure with routing, NAT and firewall configuration.
- Track IPv6 transport explicitly. Inventory non-IP dependencies such as PROFINET RT separately. Document multicast groups, senders, receivers and required scope. Include ICMP and ICMPv6 dependencies in the coverage report. An unsupported protocol must remain visible as an unresolved dependency.

### 2. Determine which sessions require review

- For TCP, use initiating SYN, matching SYN-ACK and ACK, resets, application responses and timestamps. Separate refused, unanswered, midstream and established sessions. A missing reply can reflect asymmetric capture. Treat lower-port heuristics as hints only. For UDP, use protocol transactions and configured roles, with explicit handling of one-way telemetry and multicast.
- In `protocols/modbus.py`, distinguish a port match from a valid Modbus transaction and confirmed device role. Show reads, writes and engineering operations separately where decoding supports it. A TCP/502 permit cannot enforce read-only access. Require a capable application control or device authorization for that requirement.
- Keep inferred segments as design suggestions. In `segmentation/rules.py` same-segment traffic becomes EXPECTED and `segmentation/firewall.py` maps EXPECTED to ALLOW. Require approval even within a segment. Preserve each exact service through grouping in `segmentation/assessment.py`. Mixed ports must never become a blank or wildcard permit.

### 3. Use one exporter for web and CLI

Replace the self-invoking subprocess in `cli/guppy.py::cmd_firewall_csv` with a direct analysis and export call. Share it with `web/routes/upload.py::export_firewall_csv`. Test identical results for identical inputs. Use deterministic ordering, stable IDs, one header and one record per line. Keep descriptions and untrusted packet strings out of executable fields.

| Output | Contents |
|---|---|
| observations.csv | All observed sessions, endpoint tuples, outcomes, times, counts and evidence IDs |
| review.csv | Exact dependencies, confidence, exceptions, owner, justification, decision, review date and evidence references |
| approved_rules.csv | Validated, approved, unexpired rules for a specified enforcement profile |

Example of a proposed intermediate **stateful host firewall** format for a hypothetical approved HMI polling dependency. This is illustrative and requires a target-specific adapter.

```csv
rule_id,profile,host_ip,direction,peer_ip,transport,local_port,remote_port,action,approval_id
R001,cell-a,10.0.0.2,inbound,10.0.0.1,tcp,502,any,allow,CHG-001
R002,cell-a,10.0.0.1,outbound,10.0.0.2,tcp,any,502,allow,CHG-001
```

The second row applies if outbound traffic is restricted. Only the ephemeral client port is unconstrained. Established replies rely on state tracking. Reject missing service ports, ambiguous endpoints, expired approvals and unsupported target semantics. A routed firewall needs an initiator-to-responder rule and confirmed zones. Same-subnet traffic may bypass it. A stateless ACL requires separate validation.

### 4. Validate before enforcement

1. Reconcile passive observations against drawings, existing rules and operator knowledge. Cover production, startup, shutdown, backups, maintenance, failover and emergency access. Record unobserved modes and required standby paths.
2. Replay independent captures offline against proposed policy. Report would-block flows, unused permits, broad or shadowed rules and unresolved dependencies. Include tests for reversed initiation, an unauthorized third host, repeated sessions, reused ports, mixed transports, overlapping VLAN addresses and captures exceeding the evidence cap.
3. Validate rendered rules with the target importer in a lab. Check effective policy including existing rules. Require zero unexplained blocks of critical dependencies and zero unauthorized permits in negative tests. Retain an export of the prior configuration and verify rollback.
4. Run in logging mode where available. Pilot one approved cell in a maintenance window with operations present and independent recovery access. Stop and roll back on unexpected loss of control, telemetry or redundancy. Stage default deny for unsolicited inbound traffic and restrict egress as dependencies are verified. Never automatically approve newly observed traffic.

## Relevant guidance and incident

- [Joint OT asset inventory guidance, 2025](https://www.cyber.gov.au/sites/default/files/2025-08/joint-guide-foundations-for-OT-cybersecurity-asset-inventory-guidance.pdf) supports reconciling inventory with physical and documented assets.
- [Secure connectivity principles for OT, 2026](https://www.cyber.gov.au/publication/secure-connectivity-principles-for-operational-technology) supports explicit authorization and filtering at boundaries.
- [Joint advisory, 7 April 2026](https://www.ic3.gov/CSA/2026/260407.pdf) describes disruption involving internet-facing PLCs and manipulated operator displays. Prioritize review of external management and controller access even when repeatedly observed.

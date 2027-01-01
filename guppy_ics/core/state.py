import uuid
import re
from typing import Dict, Any, Optional
from guppy_ics.core.addressing import classify_ip_address
from guppy_ics.protocols.mac_helper import is_valid_mac

INVALID_ASSET = "__invalid_asset__"
MAX_EVIDENCE = 10000

class AnalysisState:
    """
    Central in-memory state for a Guppy ICS analysis run.
    Protocol plugins write here; persistence happens later.
    """
    
    def __init__(self):
        # asset_id -> asset dict
        self.assets: Dict[str, Dict[str, Any]] = {}

        # identifier (IP, MAC, etc.) -> asset_id
        self.asset_index: Dict[str, str] = {}

        self.flows = {}
        self.sessions = []
        self.active_sessions = {}
        self.bindings = {}
        # Separate from asset identity and policy. Keyed by wire address and capture scope.
        self.interface_facts = set()
        self.ethernet_paths = {}
        self.conflicts = set()
        self.network_context = ("unknown", "untagged")
        self.packet_time = None
        self.packet_number = 0
        self.coverage = set()
        self.communications: Dict[tuple, Dict[str, Any]] = {}

        # optional protocol-level events
        self.events = []

        # Bounded passive evidence extracted from packets.
        self.evidence = []

        # Non-asset endpoints such as multicast and broadcast destinations.
        self.special_addresses: Dict[str, Dict[str, Any]] = {}

    # -------------------------
    # Asset handling
    # -------------------------

    def register_asset(
        self,
        identifier: str,
        *,
        role: Optional[str] = None,
        protocol: Optional[str] = None,
        vendor: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        evidence_layer: Optional[str] = None,
    ) -> str:
        if identifier in self.asset_index:
            asset_id = self.asset_index[identifier]
            asset = self.assets[asset_id]
        else:
            asset_id = str(uuid.uuid4())
            id_type = self._infer_identifier_type(identifier)
            # --- HARD REJECTION OF NON-ASSETS ---
            if id_type == "mac" and not is_valid_mac(identifier):
                return INVALID_ASSET

            if id_type == "ip" and identifier == "0.0.0.0":
                self.register_special_address(identifier)
                return INVALID_ASSET

            if id_type in ("ip", "ipv6") and classify_ip_address(identifier):
                self.register_special_address(identifier)
                return INVALID_ASSET

            if id_type == "ipv6" and identifier.lower().startswith("ff"):
                self.register_special_address(identifier)
                return INVALID_ASSET

            asset = {
                "asset_id": asset_id,
                # primary identifier (legacy-compatible)
                "identifier": identifier,
                "identifier_type": id_type,
                # multi-identifier store
                "identifiers": {
                    id_type: {identifier}
                },
                "role": None,
                "vendor": None,
                "protocols": set(),
                "metadata": {},
                "_evidence_layers": set(),   # {"l2"}, {"l3"}
                "visibility": None,
            }
            self.assets[asset_id] = asset
            self.asset_index[identifier] = asset_id

        # Ensure identifiers structure exists (for legacy assets)
        if "identifiers" not in asset:
            asset["identifiers"] = {
                asset.get("identifier_type", "unknown"): {asset.get("identifier")}
            }

        # Normalize identifier
        id_type = self._infer_identifier_type(identifier)
        asset["identifiers"].setdefault(id_type, set()).add(identifier)
        self.asset_index[identifier] = asset_id

        if role:
            asset["role"] = asset["role"] or role

        if vendor:
            asset["vendor"] = asset["vendor"] or vendor

        if protocol:
            asset["protocols"].add(protocol)

        if metadata:
            asset["metadata"].update(metadata)
        
        if evidence_layer in ("l2", "l3"):
            asset.setdefault("_evidence_layers", set()).add(evidence_layer)

        return asset_id

    # -------------------------
    # Communication handling
    # -------------------------

    def register_communication(
        self,
        *,
        src: str,
        dst: str,
        protocol: str,
        function: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        src_id = self.asset_index.get(src) or self.register_asset(src, protocol=protocol)
        dst_id = self.asset_index.get(dst) or self.register_asset(dst, protocol=protocol)

        # Abort if either endpoint is invalid
        if src_id == INVALID_ASSET or dst_id == INVALID_ASSET:
            return

        ports = tuple((metadata or {}).get(k) for k in ("transport", "src_port", "dst_port"))
        key = (src_id, dst_id, protocol, function, *ports)

        if key not in self.communications:
            self.communications[key] = {
                "src_asset_id": src_id,
                "dst_asset_id": dst_id,
                "protocol": protocol,
                "function": function,
                "count": 0,
                "metadata": {},
            }

        comm = self.communications[key]
        comm["count"] += 1

        if metadata:
            comm["metadata"].update(metadata)

    def register_special_address(self, identifier: str) -> None:
        classification = classify_ip_address(identifier)
        if not classification:
            return
        entry = self.special_addresses.setdefault(
            identifier,
            {
                "identifier": identifier,
                "classification": classification,
                "count": 0,
            },
        )
        entry["count"] += 1

    def register_evidence(
        self,
        *,
        evidence_type: str,
        protocol: str,
        attributes: Dict[str, Any],
        source_asset: Optional[str] = None,
        destination_asset: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if len(self.evidence) >= MAX_EVIDENCE:
            self.coverage.add("evidence_limit")
            return None

        entry = {
            "type": evidence_type,
            "protocol": protocol,
            "source_asset": source_asset,
            "destination_asset": destination_asset,
            "timestamp": timestamp,
            "attributes": self._bounded_plain(attributes),
        }
        self.evidence.append(entry)
        return entry

    # Backward compatibility helper
    def register_communication_ip_compat(self, **kwargs):
        return self.register_communication(
            src=kwargs["src_ip"],
            dst=kwargs["dst_ip"],
            protocol=kwargs["protocol"],
            function=kwargs.get("function"),
            metadata=kwargs.get("metadata"),
        )

    # -------------------------
    # Identity linking
    # -------------------------

    def link_identifiers(
        self,
        a: str,
        b: str,
        *,
        protocol: Optional[str] = None,
        reason: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        if reason in {"l2_l3_observed", "ipv6_observed"} and not is_valid_mac(a):
            return self.register_asset(b, protocol=protocol, evidence_layer="l3")
        if self._infer_identifier_type(b) == "mac":
            a, b = b, a
        if is_valid_mac(a) and self._infer_identifier_type(b) in {"ip", "ipv6"}:
            binding = (*self.network_context, a, b, reason)
            record = self.bindings.setdefault(binding, {
                "first": self.packet_time, "last": self.packet_time, "count": 0,
            })
            record["last"] = self.packet_time
            record["count"] += 1
            if reason in {"l2_l3_observed", "ipv6_observed"}:
                self.register_asset(a, evidence_layer="l2")
                return self.register_asset(b, protocol=protocol, evidence_layer="l3")
            if reason in {"dhcp_requested_ip", "dhcp_offer"}:
                return self.register_asset(a, protocol=protocol, evidence_layer="l2")
        a_id = self.asset_index.get(a) or self.register_asset(a, protocol=protocol)
        b_id = self.asset_index.get(b) or self.register_asset(b, protocol=protocol)

        if a_id == INVALID_ASSET or b_id == INVALID_ASSET:
            return a_id if a_id != INVALID_ASSET else b_id

        if a_id == b_id:
            return a_id
        
        a_type = self._infer_identifier_type(a)
        b_type = self._infer_identifier_type(b)

        # -------------------------------------------------
        # SAFETY GUARD: prevent over-merging via MACs
        # -------------------------------------------------

        # Never trust placeholder or broadcast MACs
        if a_type == "mac" and not is_valid_mac(a):
            return a_id
        if b_type == "mac" and not is_valid_mac(b):
            return b_id

        # A conflicting ARP or lease must never join two different hosts.
        if a_type == "mac" and b_type in {"ip", "ipv6"}:
            addresses = self.assets[a_id]["identifiers"].get(b_type, set())
            macs = self.assets[b_id]["identifiers"].get("mac", set())
            if (addresses and b not in addresses) or (macs and a not in macs):
                self.conflicts.update({b, *addresses})
                return b_id

        # Prefer MAC as canonical anchor
        keep_id, drop_id = a_id, b_id
        if b_type == "mac" and a_type != "mac":
            keep_id, drop_id = b_id, a_id

        canonical_id = self._merge_assets(keep_id, drop_id)

        asset = self.assets[canonical_id]

        if reason:
            links = asset["metadata"].setdefault("identity_links", set())
            links.add((a, b, reason))

        if metadata:
            asset["metadata"].update(metadata)

        if protocol:
            asset["protocols"].add(protocol)

        return canonical_id

    def _merge_assets(self, keep_id: str, drop_id: str) -> str:
        if keep_id == drop_id:
            return keep_id

        keep = self.assets[keep_id]
        drop = self.assets[drop_id]

        # Merge identifiers
        for t, vals in drop.get("identifiers", {}).items():
            keep["identifiers"].setdefault(t, set()).update(vals)

        # Merge protocols
        keep["protocols"].update(drop.get("protocols", set()))

        # Merge metadata
        keep["metadata"].update(drop.get("metadata", {}))

        # ✅ Merge evidence layers ONCE (and always)
        keep.setdefault("_evidence_layers", set()).update(
            drop.get("_evidence_layers", set())
        )

        # Preserve role/vendor if already set
        if not keep.get("role") and drop.get("role"):
            keep["role"] = drop["role"]
        if not keep.get("vendor") and drop.get("vendor"):
            keep["vendor"] = drop["vendor"]

        # Rewrite asset_index
        for vals in keep["identifiers"].values():
            for ident in vals:
                self.asset_index[ident] = keep_id

        # Rewrite communications
        new_comms: Dict[tuple, Dict[str, Any]] = {}
        for (src, dst, *service), comm in self.communications.items():
            new_src = keep_id if src == drop_id else src
            new_dst = keep_id if dst == drop_id else dst
            key = (new_src, new_dst, *service)

            if key not in new_comms:
                comm["src_asset_id"] = new_src
                comm["dst_asset_id"] = new_dst
                new_comms[key] = comm
            else:
                new_comms[key]["count"] += comm["count"]
                new_comms[key]["metadata"].update(comm.get("metadata", {}))

        self.communications = new_comms

        for event in self.evidence:
            for field in ("source_asset", "destination_asset"):
                if event[field] == drop_id:
                    event[field] = keep_id
        del self.assets[drop_id]
        return keep_id


    # -------------------------
    # Events (optional)
    # -------------------------

    def register_event(
        self,
        *,
        protocol: str,
        event_type: str,
        src_ip: str,
        dst_ip: str,
        details: Dict[str, Any],
    ) -> None:
        self.events.append({
            "protocol": protocol,
            "event_type": event_type,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "details": details,
        })

    # -------------------------
    # Introspection helpers
    # -------------------------

    def summary(self) -> Dict[str, int]:
        return {
            "assets": len(self.assets),
            "communications": len(self.communications),
            "events": len(self.events),
            "evidence": len(self.evidence),
        }

    def _infer_identifier_type(self, identifier: str) -> str:
        # MAC address
        if re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", identifier):
            return "mac"

        # IPv4
        if "." in identifier:
            return "ip"

        # IPv6 (contains ':' but is not MAC)
        if ":" in identifier:
            return "ipv6"

        return "unknown"

    def _bounded_plain(self, value: Any, *, max_items: int = 50, max_string: int = 300) -> Any:
        if isinstance(value, dict):
            return {
                str(k): self._bounded_plain(v, max_items=max_items, max_string=max_string)
                for k, v in list(value.items())[:max_items]
                if v is not None
            }
        if isinstance(value, (list, tuple, set)):
            return [
                self._bounded_plain(v, max_items=max_items, max_string=max_string)
                for v in list(value)[:max_items]
                if v is not None
            ]
        if isinstance(value, bytes):
            value = value.decode("utf-8", errors="ignore")
        if isinstance(value, str) and len(value) > max_string:
            return value[:max_string]
        return value

    def infer_profinet_roles(self) -> None: # dead code, remove after testing
        """
        Infer PROFINET controller / device roles from RTC1 traffic.
        """

        outgoing = {}
        incoming = {}

        for comm in self.communications.values():
            if comm["protocol"] != "profinet":
                continue
            if comm.get("function") != "rtc1_io":
                continue

            src = comm["src_asset_id"]
            dst = comm["dst_asset_id"]
            count = comm.get("count", 1)

            outgoing[src] = outgoing.get(src, 0) + count
            incoming[dst] = incoming.get(dst, 0) + count

        for asset_id, asset in self.assets.items():
            out_c = outgoing.get(asset_id, 0)
            in_c = incoming.get(asset_id, 0)

            if out_c > in_c:
                asset["role"] = asset.get("role") or "profinet_controller"
            elif in_c > out_c:
                asset["role"] = asset.get("role") or "profinet_device"

    def finalize_asset_visibility(self) -> None:
        for asset in self.assets.values():
            layers = asset.get("_evidence_layers", set())

            if "l3" in layers:
                asset["visibility"] = "observed_l3"
            elif "l2" in layers:
                asset["visibility"] = "observed_l2_only"
            else:
                asset["visibility"] = "inferred"

        # ---- post-processing hints (UX only) ----
        self.add_inference_hints()


    def add_inference_hints(self) -> None:
        """
        Add lightweight, non-authoritative inference hints.
        UX only. Never affects logic.
        """

        for asset in self.assets.values():
            hints = set()

            ids = asset.get("identifiers", {})
            macs = ids.get("mac", set())
            ips = ids.get("ip", set())
            ipv6s = ids.get("ipv6", set())

            # Multiple MACs can be normal for switches, routers, teamed NICs,
            # and virtual hosts. Keep the hint neutral unless stronger evidence exists.
            if len(macs) > 1 and asset.get("role") != "network_device":
                hints.add("multi_mac")

            # Multi-interface / multi-stack
            if len(ips) > 1 or len(ipv6s) > 1:
                hints.add("multi_interface")

            if hints:
                asset.setdefault("metadata", {})["inference_hints"] = sorted(hints)


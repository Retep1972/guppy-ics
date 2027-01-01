from __future__ import annotations
from scapy.all import conf
import argparse, time, os, signal, logging
import urllib.error
import json
from dataclasses import is_dataclass, asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from guppy_ics.analysis.run import analyze_pcap, analyze_source
from guppy_ics.core.communications import filter_communications_for_presentation
from guppy_ics.core.sources.live import LiveInterfaceSource
from guppy_ics.protocols.registry import load_plugins
from guppy_ics.core.dispatcher import ProtocolDispatcher
from guppy_ics.core.state import AnalysisState
from guppy_ics.analysis.run import analyze_live_pcap
from guppy_ics.sources.live_pcap import LivePCAPSource
from guppy_ics.integrations.oads import (
    OADSClient,
    attach_oads_profiles,
    build_observations_payload,
    debug_payload_preview,
    filter_payload_for_unknown_oads_assets,
    guppy_match_key_counts,
    normalize_oads_assets_payload,
    oads_match_key_counts,
    submit_observations_in_batches,
)
from guppy_ics.segmentation import assess_segmentation, write_segmentation_outputs
from guppy_ics.segmentation.report import render_text_summary
from collections import defaultdict

TRANSPORT_PROTOCOLS = {"ip", "ipv4", "ipv6", "tcp", "udp"}
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"

# Silence Scapy warnings
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

# Disable Scapy verbose socket warnings
conf.verb = 0

def is_broadcast_identifier(identifier: str | None) -> bool:
    if not identifier:
        return False
    return identifier.lower() == BROADCAST_MAC

# ----------------------------
# Rendering helpers
# ----------------------------
def _asset_is_relevant(asset: Dict[str, Any]) -> bool:
    """
    Mirror browser asset filtering:
    - hide inferred-only noise
    - hide assets with no protocols
    """
    if not asset:
        return False

    visibility = asset.get("visibility")
    protocols = asset.get("protocols", [])

    if visibility == "inferred" and not protocols:
        return False

    return True

def primary_label(asset: Dict[str, Any]) -> str:
    metadata = asset.get("metadata", {})
    station = metadata.get("station_name")
    if station:
        return station

    ids = asset.get("identifiers", {})
    macs = ids.get("mac")
    if macs:
        return sorted(macs)[0]

    ips = ids.get("ip")
    if ips:
        return sorted(ips)[0]

    return asset.get("identifier", asset.get("asset_id", "-"))

def filter_communications_for_ui(communications: List[dict]) -> List[dict]:
    """
    Collapse protocol stacks for UI presentation.
    Rules:
    - Prefer application protocols over transport (ip/tcp/udp)
    - Fallback to tcp/udp if no application protocol exists
    - Never show pure IP
    """
    return filter_communications_for_presentation(
        communications,
        transport_protocols=TRANSPORT_PROTOCOLS,
    )

    flows = defaultdict(list)

    for c in communications:
        meta = c.get("metadata", {}) or {}
        dst_port = meta.get("dst_port")

        key = (
            c.get("src_asset_id"),
            c.get("dst_asset_id"),
            dst_port,
        )
        flows[key].append(c)

    filtered = []
    for comms in flows.values():
        selected = None

        # 1) Prefer non-transport (application) protocols
        for c in comms:
            if (c.get("protocol") or "").lower() not in TRANSPORT_PROTOCOLS:
                selected = c
                break

        # 2) Fallback to tcp/udp
        if not selected:
            for c in comms:
                if (c.get("protocol") or "").lower() in {"tcp", "udp"}:
                    selected = c
                    break

        # 3) Never show pure IP
        if selected:
            filtered.append(selected)

    return filtered

def build_topology_from_communications(communications: List[dict], state: Any) -> Dict[str, List[str]]:
    """
    Build adjacency lists (topology) from communications already filtered for UI.
    """

    def asset_display(asset: Optional[dict]) -> str:
        if not asset:
            return "unknown"

        label = asset.get("label") or asset.get("identifier") or asset.get("asset_id")

        ids = asset.get("identifiers", {})
        ips = ids.get("ip")
        ipv6s = ids.get("ipv6")
        macs = ids.get("mac")

        if ips:
            return f"{label} (IP: {sorted(ips)[0]})"
        if ipv6s:
            return f"{label} (IPV6: {sorted(ipv6s)[0]})"
        if macs:
            return f"{label} (MAC: {sorted(macs)[0]})"

        return label


    topology: Dict[str, set] = {}

    for c in communications:
        src_asset = state.assets.get(c.get("src_asset_id"))
        dst_asset = state.assets.get(c.get("dst_asset_id"))

        src_disp = asset_display(src_asset)
        dst_disp = asset_display(dst_asset)

        proto = c.get("protocol", "unknown")
        func = c.get("function")
        meta = c.get("metadata", {}) or {}

        label_parts = [proto]
        if func:
            label_parts.append(str(func))
        if "dst_port" in meta:
            label_parts.append(f"port {meta['dst_port']}")

        edge_label = " / ".join(label_parts)

        topology.setdefault(src_disp, set()).add(f"{edge_label} → {dst_disp}")

    # normalize for rendering
    return {k: sorted(v) for k, v in topology.items()}

def _asset_label_by_id(state: Any) -> Dict[str, str]:
    """
    Map asset_id -> nice display string (identifier, role/vendor if you want).
    """
    assets = _extract_assets(state)
    mapping = {}
    for a in assets:
        aid = a.get("asset_id")
        ident = primary_label(a)
        if aid:
            mapping[str(aid)] = str(ident)
    return mapping

def _to_plain(obj: Any) -> Any:
    """Convert dataclasses/sets/etc into JSON-safe python objects."""
    if is_dataclass(obj):
        obj = asdict(obj)
    if isinstance(obj, dict):
        return {k: _to_plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain(v) for v in obj]
    if isinstance(obj, set):
        return sorted([_to_plain(v) for v in obj])
    return obj


def _badge_list(protocols: Iterable[str]) -> str:
    # simple “badges” for terminal
    prots = [p for p in protocols if p]
    return " ".join(f"[{p}]" for p in prots) if prots else "-"


def _table(rows: List[List[str]], headers: List[str]) -> str:
    """Small dependency-free table renderer."""
    cols = len(headers)
    widths = [len(h) for h in headers]
    for r in rows:
        for i in range(cols):
            widths[i] = max(widths[i], len(r[i]) if i < len(r) else 0)

    def fmt_row(r: List[str]) -> str:
        r = (r + [""] * cols)[:cols]
        return " | ".join((r[i] or "").ljust(widths[i]) for i in range(cols))

    sep = "-+-".join("-" * w for w in widths)
    out = [fmt_row(headers), sep]
    out += [fmt_row(r) for r in rows]
    return "\n".join(out)


def _extract_assets(state: Any) -> List[Dict[str, Any]]:
    assets = getattr(state, "assets", {}) or {}
    # state.assets often dict of asset_id->asset or identifier->asset; we handle both.
    vals = list(assets.values()) if isinstance(assets, dict) else list(assets)
    out = []
    for a in vals:
        a = _to_plain(a)
        if isinstance(a, dict) and _asset_is_relevant(a):
            out.append(a)
    # stable sort by identifier if present
    out.sort(key=lambda x: str(x.get("identifier", "")))
    return out


def _extract_comms(state: Any) -> List[Dict[str, Any]]:
    comms = getattr(state, "communications", {}) or {}
    vals = list(comms.values()) if isinstance(comms, dict) else list(comms)
    out = []
    for c in vals:
        c = _to_plain(c)
        if isinstance(c, dict):
            out.append(c)
    # sort: protocol then count desc if present
    out.sort(key=lambda x: (str(x.get("protocol", "")), -int(x.get("count", 0) or 0)))
    return out


def _extract_evidence(state: Any) -> List[Dict[str, Any]]:
    evidence = getattr(state, "evidence", []) or []
    return [_to_plain(e) for e in evidence if isinstance(e, dict)]

def render_report_text(state: Any, only: str = "all") -> str:
    parts: List[str] = []

    parts.append("=== Guppy ICS Summary ===")
    summary = getattr(state, "summary", None)
    if callable(summary):
        summary_val = summary()
    else:
        summary_val = getattr(state, "summary", "n/a")

    # Force summary to text
    if isinstance(summary_val, dict):
        parts.append(json.dumps(summary_val, indent=2))
    else:
        parts.append(str(summary_val))

    if only in ("all", "assets"):
        assets = _extract_assets(state)
        parts.append("=== Assets ===")
        rows = []
        for a in assets:
            ids = a.get("identifiers", {})
            ident = " | ".join(
                f"{k.upper()}: {', '.join(v)}"
                for k, v in ids.items()
            )
            itype = "-"
            if is_broadcast_identifier(ident):
                role = "broadcast"
                vendor = "-"
            else:
                role = str(a.get("role", "-") or "-")
                vendor = str(a.get("vendor", "-") or "-")
            prots = a.get("protocols", []) or []
            hints = a.get("metadata", {}).get("inference_hints", [])
            hint_str = ", ".join(hints) if hints else "-"
            oads_profile = a.get("oads_profile") or {}
            oads_name = (
                oads_profile.get("name")
                or oads_profile.get("hostname")
                or oads_profile.get("device_type")
                or oads_profile.get("asset_id")
                or "-"
            )

            rows.append([
                ident,
                itype,
                role,
                vendor,
                f"{_badge_list(prots)} {f'[{hint_str}]' if hints else ''}".strip(),
                str(oads_name),
            ])

        parts.append(_table(rows, headers=["Identifier", "Type", "Role", "Vendor", "Visibility / Protocols", "OADS"]))
        parts.append("")

    if only in ("all", "comms"):
        comms_raw = _extract_comms(state)

        # Match browser behavior
        comms = filter_communications_for_ui(comms_raw)

        # Resolve asset ids to identifiers for src/dst
        labels = _asset_label_by_id(state)

        parts.append("=== Communications ===")
        rows = []
        if not comms:
            parts.append("(no communications observed)")
        else:
            for c in comms:
                proto = str(c.get("protocol", "-"))

                src_id = c.get("src_asset_id")
                dst_id = c.get("dst_asset_id")

                src = labels.get(str(src_id), str(src_id or "-"))
                dst = labels.get(str(dst_id), str(dst_id or "-"))

                meta = c.get("metadata", {}) or {}
                src_port = meta.get("src_port", "-")
                dst_port = meta.get("dst_port", "-")

                # optional: packet/byte counts if present
                count = c.get("count", c.get("packets", "-"))

                rows.append([proto, src, str(src_port), dst, str(dst_port), str(count)])

            parts.append(_table(rows, headers=["Protocol", "Source", "S.Port", "Destination", "D.Port", "Count"]))
            parts.append("")


    if only in ("all", "topology"):
        comms_raw = _extract_comms(state)
        comms = filter_communications_for_ui(comms_raw)

        topology = build_topology_from_communications(comms, state)

        parts.append("=== Topology ===")

        if not topology:
            parts.append("(no topology could be derived from communications)")
        else:
            for src, edges in topology.items():
                parts.append(f"{src}")
                for e in edges:
                    parts.append(f"  └─ {e}")

        parts.append("")

    if only == "all":
        evidence = _extract_evidence(state)[:25]
        parts.append("=== Evidence ===")
        if not evidence:
            parts.append("(no structured evidence collected)")
        else:
            rows = []
            labels = _asset_label_by_id(state)
            for item in evidence:
                attrs = item.get("attributes", {}) or {}
                source = labels.get(str(item.get("source_asset")), attrs.get("src_ip") or "-")
                summary = []
                for key in ("hostname", "vendor_class", "message_type", "queries", "answers", "types", "st", "dst_port", "scope"):
                    if attrs.get(key) not in (None, "", [], {}):
                        summary.append(f"{key}={attrs.get(key)}")
                rows.append([
                    str(item.get("protocol", "-")),
                    str(item.get("type", "-")),
                    str(source),
                    "; ".join(summary)[:160],
                ])
            parts.append(_table(rows, headers=["Protocol", "Type", "Source", "Observed"]))
        parts.append("")

    return "\n".join(parts).rstrip() + "\n"

def render_report_json(state: Any, only: str = "all") -> str:
    payload: Dict[str, Any] = {}

    summary = getattr(state, "summary", None)
    payload["summary"] = summary() if callable(summary) else _to_plain(summary)

    comms_raw = _extract_comms(state)
    comms = filter_communications_for_ui(comms_raw)

    if only in ("all", "assets"):
        payload["assets"] = _extract_assets(state)

    if only in ("all", "comms"):
        payload["communications"] = comms

    if only in ("all", "topology"):
        payload["topology"] = build_topology_from_communications(comms, state)

    if only == "all":
        payload["evidence"] = _extract_evidence(state)
        payload["special_addresses"] = _to_plain(getattr(state, "special_addresses", {}))

    return json.dumps(payload, indent=2) + "\n"

# ----------------------------
# Commands
# ----------------------------

def cli_progress(count: int):
    print(f"\rProcessed {count} packets...", end="", flush=True)


def cmd_replay(args) -> int:
    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"ERROR: PCAP not found: {pcap_path}")
        return 2

    enabled = args.protocol if args.protocol else None
    state = analyze_pcap(
        str(pcap_path),
        enabled_protocols=enabled,
        limit=args.limit,
        progress_cb=cli_progress,
    )
    print()  # end progress line

    maybe_enhance_with_oads(state, capture_id=pcap_path.stem, args=args)

    if args.format == "json":
        report = render_report_json(state, only=args.only)
    else:
        report = render_report_text(state, only=args.only)

    # terminal output
    print(report, end="")

    # optional file output
    if args.out:
        out_path = Path(args.out)
        out_path.write_text(report, encoding="utf-8")
        print(f"\n[+] Wrote report: {out_path}")

    return 0

def cmd_firewall_csv(args) -> int:
    import csv
    import sqlite3
    from guppy_ics.analysis.bundle import bundle
    from guppy_ics.analysis.exports import observations
    from guppy_ics.analysis.policy import safe_name
    from guppy_ics.db.history import load, save

    try:
        if not safe_name(args.profile):
            raise ValueError("Invalid site and sensor profile")
        if not args.bundle and (args.approvals or args.outbound or args.validate or args.baseline):
            raise ValueError("Use --bundle to export a policy")
        if args.limit is not None and args.limit <= 0:
            raise ValueError("Packet limit must be positive")
        target = Path(args.bundle) if args.bundle else None
        if target and target.exists() and any(target.iterdir()):
            raise ValueError("Use a new or empty bundle directory to preserve previous decisions")
        output = args.out or (None if target else "observations.csv")
        sources = (args.pcap, args.validate, args.approvals, args.db)
        if output and any(Path(output).resolve() == Path(p).resolve() for p in sources if p):
            raise ValueError("Output cannot replace an input or history database")
        state = analyze_pcap(args.pcap, enabled_protocols=args.protocol, limit=args.limit)
        if target:
            decisions = Path(args.approvals).read_text(encoding="utf8") if args.approvals else ""
            validation = analyze_pcap(args.validate) if args.validate else None
            baselines = [load(args.db, args.profile, name) for name in args.baseline]
            files = bundle(state, args.profile, decisions, args.outbound, validation, baselines)
        if args.capture:
            save(args.db, args.profile, args.capture, state)
        if target:
            target.mkdir(parents=True, exist_ok=True)
            for filename, content in files.items():
                with (target / filename).open("xb") as file:
                    file.write(content.encode())
            print(files["summary.json"])
        if output:
            Path(output).write_bytes(observations(state).encode())
        if state.coverage:
            print("Coverage warnings:", ", ".join(sorted(state.coverage)))
        return 0
    except (OSError, ValueError, csv.Error, sqlite3.Error) as exc:
        print(f"Firewall export failed: {exc}")
        return 2


def cmd_segmentation(args) -> int:
    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"ERROR: PCAP not found: {pcap_path}")
        return 2

    enabled = args.protocol if args.protocol else None
    state = analyze_pcap(
        str(pcap_path),
        enabled_protocols=enabled,
        limit=args.limit,
        progress_cb=cli_progress,
    )
    print()

    maybe_enhance_with_oads(state, capture_id=pcap_path.stem, args=args)

    assessment = assess_segmentation(state)
    outputs = write_segmentation_outputs(assessment, args.out_dir)
    print(render_text_summary(assessment), end="")
    print(f"[+] Wrote segmentation outputs: {Path(args.out_dir)}")
    print(f"[+] HTML report: {outputs['segmentation_report']}")
    return 0


def cmd_live_assets(args):
    def render(state):
        return render_report_text(state, only="assets")
    run_live(args, render)

def cmd_live_comms(args):
    def render(state):
        return render_report_text(state, only="comms")
    run_live(args, render)

def cmd_live_topology(args):
    def render(state):
        return render_report_text(state, only="topology")
    run_live(args, render)

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="guppy", description="Guppy ICS (passive ICS visibility)")
    sub = p.add_subparsers(dest="command", required=True)

    replay = sub.add_parser("replay", help="Replay a PCAP and generate a report")
    replay.add_argument("pcap", help="Path to .pcap/.pcapng")
    replay.add_argument("--protocol", action="append", help="Enable only these protocols (repeatable)")
    replay.add_argument("--limit", type=int, default=None, help="Limit number of packets processed")
    replay.add_argument("--only", choices=["all", "assets", "comms", "topology"], default="all",
                        help="Only render a specific section")
    replay.add_argument("--format", choices=["text", "json"], default="text", help="Output format")
    replay.add_argument("--out", default=None, help="Write report to a file (e.g. report.txt)")
    replay.add_argument("--oads-enhance", action="store_true",
                        help="Submit passive observations to OADS and attach matching enriched assets")
    replay.add_argument("--oads-url", default=None,
                        help="OADS base URL (or GUPPY_OADS_URL, default http://localhost:8000)")
    replay.set_defaults(func=cmd_replay)

    segmentation = sub.add_parser("segmentation", help="Assess observed OT network segmentation")
    segmentation.add_argument("pcap", help="Path to .pcap/.pcapng")
    segmentation.add_argument("--protocol", action="append", help="Enable only these protocols (repeatable)")
    segmentation.add_argument("--limit", type=int, default=None, help="Limit number of packets processed")
    segmentation.add_argument("--out-dir", default="segmentation", help="Directory for segmentation outputs")
    segmentation.add_argument("--oads-enhance", action="store_true",
                              help="Submit passive observations to OADS and attach matching enriched assets first")
    segmentation.add_argument("--oads-url", default=None,
                              help="OADS base URL (or GUPPY_OADS_URL, default http://localhost:8000)")
    segmentation.set_defaults(func=cmd_segmentation)

    # Old. check if anything breaks
    #ingest = sub.add_parser("ingest", help="(alias) Replay a PCAP and generate a report")
    #ingest.add_argument("pcap", help="Path to .pcap/.pcapng")
    #ingest.add_argument("--protocol", action="append", help="Enable only these protocols (repeatable)")
    #ingest.add_argument("--limit", type=int, default=None, help="Limit number of packets processed")
    #ingest.add_argument("--only", choices=["all", "assets", "comms", "topology"], default="all")
    #ingest.add_argument("--format", choices=["text", "json"], default="text")
    #ingest.add_argument("--out", default=None)
    #ingest.set_defaults(func=cmd_replay)

    live = sub.add_parser("live", help="Passive live capture from an interface")
    live_sub = live.add_subparsers(
        dest="live_cmd",
        required=True
    )
    def add_live_common(p):
        src = p.add_mutually_exclusive_group(required=True)
        src.add_argument("--iface", help="Network interface to capture from")
        src.add_argument("--pcap", help="Replay PCAP as live traffic")

        p.add_argument("--speed", type=float, default=1.0, help="PCAP replay speed (live-pcap only)")
        p.add_argument("--loop", action="store_true", help="Loop PCAP replay")

        p.add_argument("--protocol", action="append", help="Limit analysis to specific protocols")
        p.add_argument("--bpf", help="Optional BPF capture filter (iface only)")
        p.add_argument("--interval", type=int, default=5, help="Refresh interval in seconds")
        p.add_argument("--once", action="store_true", help="Render a single snapshot and exit")
        p.add_argument("--out", help="Write output to a file")

    assets = live_sub.add_parser("assets", help="Show discovered assets")
    add_live_common(assets)
    assets.set_defaults(func=cmd_live_assets)

    comms = live_sub.add_parser("comms", help="Show communications")
    add_live_common(comms)
    comms.set_defaults(func=cmd_live_comms)

    topo = live_sub.add_parser("topology", help="Show topology")
    add_live_common(topo)
    topo.set_defaults(func=cmd_live_topology)

    #firewall rules
    fw = sub.add_parser("firewall", help="Generate firewall rules")
    fw_sub = fw.add_subparsers(
        dest="firewall_cmd",
        required=True
    )

    csv_cmd = fw_sub.add_parser("csv", help="Export observed flows for review")
    csv_cmd.add_argument("pcap", help="PCAP to analyze")
    csv_cmd.add_argument("--out", help="Observation CSV (default observations.csv without --bundle)")
    csv_cmd.add_argument("--protocol", action="append")
    csv_cmd.add_argument("--limit", type=int)
    csv_cmd.add_argument("--validate", help="Independent PCAP for offline simulation")
    csv_cmd.add_argument("--bundle", help="Directory for review and approved rule CSVs")
    csv_cmd.add_argument("--approvals", help="Trusted, operator-reviewed CSV")
    csv_cmd.add_argument("--outbound", action="store_true", help="Include egress permits")
    csv_cmd.add_argument("--baseline", action="append", default=[], help="Compare a named snapshot (repeatable)")
    csv_cmd.add_argument("--db", default="guppy.sqlite3")
    csv_cmd.add_argument("--profile", default="local")
    csv_cmd.add_argument("--capture", help="Save a named snapshot to local SQLite history")
    csv_cmd.set_defaults(func=cmd_firewall_csv)
    return p

def maybe_enhance_with_oads(state: Any, *, capture_id: str, args: Any) -> None:
    if not _oads_enabled(args):
        return

    base_url = args.oads_url or os.environ.get("GUPPY_OADS_URL") or "http://localhost:8000"

    if not base_url:
        print("WARNING: OADS enhancement requested but GUPPY_OADS_URL/--oads-url is missing")
        return

    client = OADSClient(base_url=base_url, timeout=_oads_timeout())
    payload = build_observations_payload(state, capture_id)
    print(f"[+] OADS: submitting {len(payload.get('observations', []))} passive observation(s) to {base_url}")
    try:
        health_response = client.health()
        print("[+] OADS health OK:")
        print(debug_payload_preview(health_response, max_chars=500))
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        print(f"WARNING: OADS health check failed: {exc}")

    preflight_assets = []
    try:
        preflight_assets = normalize_oads_assets_payload(client.get_assets())
        print(f"[+] OADS assets preflight OK: {len(preflight_assets)} asset(s)")
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        print(f"WARNING: OADS assets preflight failed: {exc}")

    submit_payload = payload
    if preflight_assets and _oads_skip_known_assets():
        submit_payload, skipped = filter_payload_for_unknown_oads_assets(payload, preflight_assets)
        print(
            f"[+] OADS: skipped {skipped} observation(s) for assets already known to OADS; "
            f"{len(submit_payload.get('observations', []))} new observation(s) remain"
        )

    try:
        submit_response = submit_observations_in_batches(
            client,
            submit_payload,
            batch_size=_oads_batch_size(),
        )
        print("[+] OADS submit response preview:")
        print(debug_payload_preview(submit_response, max_chars=1500))
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        print(f"WARNING: OADS observation submit failed: {exc}")
        if preflight_assets:
            matched = attach_oads_profiles(state, preflight_assets)
            print(f"[+] OADS: attached {matched} existing profile(s) from assets preflight")
        return

    try:
        assets_response = client.get_assets()
        print("[+] OADS assets response preview:")
        print(debug_payload_preview(assets_response, max_chars=2500))
        profiles = normalize_oads_assets_payload(assets_response)
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
        print(f"WARNING: OADS asset fetch failed: {exc}")
        return

    matched = attach_oads_profiles(state, profiles)
    guppy_keys = guppy_match_key_counts(state)
    oads_keys = oads_match_key_counts(profiles)
    print(
        "[+] OADS: "
        f"fetched {len(profiles)} asset(s), "
        f"Guppy keys MAC={guppy_keys['mac']} IP={guppy_keys['ip']}, "
        f"OADS keys MAC={oads_keys['mac']} IP={oads_keys['ip']}, "
        f"matched {matched} asset(s)"
    )

def _oads_enabled(args: Any) -> bool:
    if getattr(args, "oads_enhance", False):
        return True
    value = os.environ.get("GUPPY_OADS_ENABLED", "")
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _oads_timeout() -> float:
    try:
        return float(os.environ.get("GUPPY_OADS_TIMEOUT", "5"))
    except ValueError:
        return 5.0


def _oads_batch_size() -> int:
    try:
        return max(1, int(os.environ.get("GUPPY_OADS_BATCH_SIZE", "100")))
    except ValueError:
        return 100


def _oads_skip_known_assets() -> bool:
    return os.environ.get("GUPPY_OADS_SKIP_KNOWN_ASSETS", "true").strip().lower() in {"1", "true", "yes", "on"}

def _clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def run_live(args, render_fn):

    if args.pcap:
        source = LivePCAPSource(
            args.pcap,
            speed=args.speed,
            loop=args.loop,
        )
    else:
        source = LiveInterfaceSource(
            interface=args.iface,
            bpf_filter=args.bpf,
            packet_limit=None,
            timeout=1,
        )

    enabled = args.protocol if args.protocol else None

    plugins = load_plugins(enabled=enabled)
    dispatcher = ProtocolDispatcher(plugins)
    state = AnalysisState()

    last_render = time.time() - float(args.interval)
    total_packets = 0
    packets_since_render = 0
    last_packet_time: Optional[float] = None
    alive_frames = ("|", "/", "-", "\\")
    alive_index = 0

    def render_snapshot(now: float) -> None:
        nonlocal last_render, packets_since_render, alive_index

        state.finalize_asset_visibility()

        _clear_screen()
        output = render_fn(state)
        print(output, end="")

        idle_for = "never"
        if last_packet_time is not None:
            idle_for = f"{int(max(0, now - last_packet_time))}s ago"

        frame = alive_frames[alive_index % len(alive_frames)]
        alive_index += 1
        print(
            f"[alive {frame}] {time.strftime('%H:%M:%S')} | "
            f"packets={total_packets} (+{packets_since_render}) | "
            f"assets={len(state.assets)} comms={len(state.communications)} | "
            f"last packet={idle_for}"
        )

        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(output)

        last_render = now
        packets_since_render = 0

    try:
        while True:
            got_packet = False

            for pkt in source.packets():
                got_packet = True
                total_packets += 1
                packets_since_render += 1
                last_packet_time = time.time()
                dispatcher.dispatch(pkt, state)

                if time.time() - last_render >= args.interval:
                    render_snapshot(time.time())
                    if args.once:
                        return

            # 👇 critical: silence must NOT terminate live mode
            if not got_packet:
                if time.time() - last_render >= args.interval:
                    render_snapshot(time.time())
                    if args.once:
                        return
                time.sleep(0.1)

    except KeyboardInterrupt:
        print("\n[+] Live capture stopped.")

def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)

if __name__ == "__main__":
    raise SystemExit(main())

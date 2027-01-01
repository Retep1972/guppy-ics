"""Offline matching of session initiations against exact stateful permits."""
from collections import Counter

from guppy_ics.analysis.exports import csv_text
from guppy_ics.analysis.policy import exclusion

FIELDS = ("id first_packet last_packet interface vlan transport src_ip src_port dst_ip dst_port "
          "scope outcome packets replies bytes first_seen last_seen services operations "
          "review_exclusion result candidate_id").split()


def simulate(state, approved):
    counts = Counter(would_allow=0, would_block=0, unresolved=0)
    used = set()

    def records():
        for s in state.sessions:
            reason = exclusion(state, s)
            match = approved.get(s.dependency)
            known_attempt = (s.transport == "tcp" and s.client_seq is not None
                             and s.scope == "unicast")
            if reason and not (known_attempt and reason == s.outcome):
                result = "unresolved"
            elif match:
                result = "would_allow"
                used.add(s.dependency)
            else:
                result = "would_block"
            counts[result] += 1
            yield dict(vars(s), services=" ".join(sorted(s.services)),
                       operations=" ".join(sorted(s.operations)), review_exclusion=reason,
                       result=result, candidate_id=match["candidate_id"] if result == "would_allow" else "")

    report = csv_text(FIELDS, records())
    return report, {
        "sessions": len(state.sessions), **counts,
        "unused_permits": sorted(approved[k]["candidate_id"] for k in approved.keys() - used),
        "coverage_warnings": sorted(state.coverage),
        "model": "Exact stateful dependencies with default deny. No device or rule-order emulation.",
    }

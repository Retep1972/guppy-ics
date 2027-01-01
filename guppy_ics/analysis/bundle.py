import json

from guppy_ics.analysis.baseline import changes, inventory_files, FIELDS
from guppy_ics.analysis.exports import csv_text, observations
from guppy_ics.analysis.policy import policy_files
from guppy_ics.analysis.simulation import simulate


def bundle(state, profile, decisions="", outbound=False, validation=None, baselines=()):
    files, approved = policy_files(state, profile, decisions, outbound)
    files["observations.csv"] = observations(state)
    files["sessions.csv"], summary = simulate(state, approved)
    summary["approved_dependencies"] = len(approved)
    summary["packet_count"] = state.packet_number
    if validation is not None:
        files["validation.csv"], summary["validation"] = simulate(validation, approved)
    findings = changes(state, baselines)
    files.update(inventory_files(state))
    files["changes.csv"] = csv_text(FIELDS, findings)
    summary["baseline_count"] = len(baselines)
    summary["baseline_warnings"] = [sorted(base.coverage) for base in baselines]
    summary["findings"] = len(findings)
    files["summary.json"] = json.dumps(summary, indent=2)
    return files

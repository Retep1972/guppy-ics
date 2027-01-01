"""Opt-in local capture history. Each named snapshot is immutable."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict

from guppy_ics.core.sessions import Session
from guppy_ics.core.state import AnalysisState

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
    profile TEXT, name TEXT, saved_utc TEXT DEFAULT CURRENT_TIMESTAMP,
    packet_count INTEGER, coverage TEXT, conflicts TEXT, PRIMARY KEY(profile,name)
);
CREATE TABLE IF NOT EXISTS assets (
    profile TEXT, capture TEXT, asset_id TEXT, details TEXT, PRIMARY KEY(profile,capture,asset_id)
);
CREATE TABLE IF NOT EXISTS flows (
    profile TEXT, capture TEXT, interface TEXT, vlan TEXT, transport TEXT,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    first_seen REAL, last_seen REAL, packets INTEGER, bytes INTEGER, scope TEXT
);
CREATE INDEX IF NOT EXISTS flow_lookup ON flows(profile,capture,src_ip,dst_ip);
CREATE TABLE IF NOT EXISTS sessions (
    profile TEXT, capture TEXT, session_id INTEGER, details TEXT,
    PRIMARY KEY(profile,capture,session_id)
);
CREATE TABLE IF NOT EXISTS bindings (
    profile TEXT, capture TEXT, interface TEXT, vlan TEXT, mac TEXT, ip TEXT,
    evidence TEXT, first_seen REAL, last_seen REAL, observations INTEGER
);
"""


def encode(value):
    return json.dumps(value, default=sorted, sort_keys=True)


def save(path, profile, name, state):
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(SCHEMA)
        try:
            db.execute("INSERT INTO captures(profile,name,packet_count,coverage,conflicts) VALUES(?,?,?,?,?)",
                       (profile, name, state.packet_number, encode(state.coverage), encode(state.conflicts)))
        except sqlite3.IntegrityError as exc:
            raise ValueError("Capture name already exists in this profile") from exc
        db.executemany("INSERT INTO assets VALUES(?,?,?,?)", (
            (profile, name, key, encode(asset)) for key, asset in state.assets.items()
        ))
        db.executemany("INSERT INTO sessions VALUES(?,?,?,?)", (
            (profile, name, s.id, encode(asdict(s))) for s in state.sessions
        ))
        db.executemany("INSERT INTO flows VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
            (profile, name, *key, float(f["first_seen"]), float(f["last_seen"]), f["packet_count"],
             f["byte_count"], f["scope"]) for key, f in state.flows.items()
        ))
        db.executemany("INSERT INTO bindings VALUES(?,?,?,?,?,?,?,?,?,?)", (
            (profile, name, *key, b["first"], b["last"], b["count"])
            for key, b in state.bindings.items()
        ))


def load(path, profile, name):
    """Return a read-only analysis snapshot for comparisons and policy checks."""
    from pathlib import Path
    args = profile, name
    state = AnalysisState()
    with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)) as db:
        capture = db.execute("SELECT packet_count,coverage,conflicts FROM captures WHERE profile=? AND name=?", args).fetchone()
        if capture is None:
            raise ValueError(f"Unknown capture {name} in profile {profile}")
        state.packet_number, warnings, conflicts = capture
        state.coverage = set(json.loads(warnings))
        state.conflicts = set(json.loads(conflicts))
        where = " WHERE profile=? AND capture=?"
        for key, data in db.execute("SELECT asset_id,details FROM assets" + where, args):
            asset = json.loads(data)
            state.assets[key] = asset
            for values in asset["identifiers"].values():
                for identifier in values:
                    state.asset_index[identifier] = key
        for data, in db.execute("SELECT details FROM sessions" + where + " ORDER BY session_id", args):
            s = Session(**json.loads(data))
            s.services, s.operations = set(s.services), set(s.operations)
            state.sessions.append(s)
        for row in db.execute("SELECT * FROM bindings" + where, args):
            state.bindings[row[2:7]] = dict(zip(("first", "last", "count"), row[7:]))
        for row in db.execute("SELECT * FROM flows" + where + " ORDER BY rowid", args):
            fields = ("interface vlan transport_protocol src_ip src_port dst_ip dst_port "
                      "first_seen last_seen packet_count byte_count scope").split()
            state.flows[row[2:9]] = dict(zip(fields, row[2:]))
    return state

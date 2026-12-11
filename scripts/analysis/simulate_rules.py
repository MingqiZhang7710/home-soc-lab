"""Replay the exported events through the custom Wazuh rule logic (same pcre2 patterns) to check
true positives per test and false positives outside the test windows before deploying."""
import collections
import datetime as dt
import gzip
import json
import re
import xml.etree.ElementTree as ET

from per_test import parse, DATA
from tests import TESTS
import os
DATA = os.environ.get("SOCLAB_DATA", "evidence/raw/attack-window.ndjson.gz")

RULES_XML = "configs/wazuh/local_rules.xml"
raw = open(RULES_XML).read().split("-->", 1)[1]
root = ET.fromstring("<r>" + raw + "</r>")
rules = {r.get("id"): r for r in root.iter("rule")}


def fields(rule):
    return [(f.get("name"), re.compile(f.text)) for f in rule.findall("field")]


def get(ev, dotted):
    cur = ev
    for p in dotted.split("."):
        cur = cur.get(p, {}) if isinstance(cur, dict) else {}
    return cur if isinstance(cur, str) else ""


docs = [json.loads(l) for l in gzip.open(DATA, "rt")]
for d in docs:
    d["_t"] = parse(d["timestamp"])
arch = [d for d in docs if d["_kind"] == "archives"]

windows = [(t[0], parse(t[2]) - dt.timedelta(seconds=2), parse(t[3]) + dt.timedelta(seconds=40)) for t in TESTS]


def which_test(t):
    return next((tid for tid, a, b in windows if a <= t <= b), None)


print("=== Detection rules (Sysmon EID 1) ===")
sysmon1 = [d for d in arch if get(d, "data.win.system.eventID") == "1"
           and "Sysmon" in get(d, "data.win.system.channel")]
for rid in ("100100", "100101", "100102", "100103", "100104"):
    fs = fields(rules[rid])
    hits = [d for d in sysmon1 if all(rx.search(get(d["data"], name)) for name, rx in fs)]
    inside = collections.Counter(which_test(d["_t"]) for d in hits)
    print(f"{rid}: {len(hits)} hits -> by test {dict(inside)}")

print("\n=== Zeek port scan (100110/100111) ===")
conn = sorted((d for d in arch if d.get("location") == "/opt/zeek/logs/current/conn.log"
               and d["data"].get("conn_state") in ("REJ", "S0")), key=lambda d: d["_t"])
by_src = collections.defaultdict(list)
for d in conn:
    by_src[d["data"].get("id_orig_h")].append(d["_t"])
for src, ts in by_src.items():
    peak = max(sum(1 for u in ts if t <= u <= t + dt.timedelta(seconds=60)) for t in ts)
    print(f"  {src}: {len(ts)} failed conns, max in 60s = {peak} -> {'ALERT' if peak >= 30 else 'no alert'}")

print("\n=== Tuning rules on existing alerts ===")
alerts = [d for d in docs if d["_kind"] == "alerts"]
for rid, parent in (("100200", "92213"), ("100201", "92154"), ("100202", "92910")):
    fs = fields(rules[rid])
    par = [d for d in alerts if d["rule"]["id"] == parent]
    supp = [d for d in par if all(rx.search(get(d["data"], name)) for name, rx in fs)]
    kept = [get(d["data"], "win.eventdata.image").split("\\")[-1] for d in par if d not in supp]
    print(f"{rid} (on {parent}): {len(par)} alerts -> suppressed {len(supp)}, still alerting {len(kept)} {collections.Counter(kept)}")

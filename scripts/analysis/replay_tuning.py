"""Replay the tuning rules (100200-100205) from local_rules.xml over the alerts in an export:
an alert of a parent rule whose fields match its tuning child would be suppressed (level 0)."""
import collections, gzip, json, re, sys
import xml.etree.ElementTree as ET

DATA = sys.argv[1] if len(sys.argv) > 1 else "evidence/raw/baseline-24h.ndjson.gz"
root = ET.fromstring("<r>" + open("configs/wazuh/local_rules.xml").read().split("-->", 1)[1] + "</r>")
tuning = {}
for r in root.iter("rule"):
    if r.get("level") == "0" and r.find("if_sid") is not None and r.get("id", "").startswith("1002"):
        tuning[r.find("if_sid").text.strip()] = (r.get("id"), [(f.get("name"), re.compile(f.text)) for f in r.findall("field")])

def get(d, dotted):
    cur = d.get("data", {})
    for p in dotted.split("."):
        cur = cur.get(p, {}) if isinstance(cur, dict) else {}
    return cur if isinstance(cur, str) else ""

alerts = [json.loads(l) for l in gzip.open(DATA, "rt")]
alerts = [d for d in alerts if d["_kind"] == "alerts"]
supp = collections.Counter(); kept = collections.Counter()
for d in alerts:
    rid = d["rule"]["id"]
    if rid in tuning:
        tid, fs = tuning[rid]
        (supp if all(rx.search(get(d, n)) for n, rx in fs) else kept)[rid] += 1
print("Suppressed by round-2 replay:", dict(supp), "| still alerting:", dict(kept))
win_hi = [d for d in alerts if d["agent"]["name"] == "win-victim" and d["rule"]["level"] >= 7]
win_hi_after = [d for d in win_hi if not (d["rule"]["id"] in tuning and all(rx.search(get(d, n)) for n, rx in tuning[d["rule"]["id"]][1]))]
print(f"win-victim alerts level>=7 in 24 h: {len(win_hi)} -> {len(win_hi_after)}",
      collections.Counter(d['rule']['id'] for d in win_hi_after))

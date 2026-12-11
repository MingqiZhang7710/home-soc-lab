"""Network telemetry for the Kali tests, and alert volume in the idle (no-test) window."""
import collections
import datetime as dt
import gzip
import json

from per_test import parse, DATA

docs = [json.loads(l) for l in gzip.open(DATA, "rt")]
for d in docs:
    d["_t"] = parse(d["timestamp"])


def between(a, b):
    a, b = parse(a), parse(b)
    return [d for d in docs if a <= d["_t"] <= b]


# --- T1046 scan window (02:26:30 - 02:26:45) on the sensor ---
scan = between("2026-12-10T02:26:30", "2026-12-10T02:26:45")
states, ports, evtypes, sigs = collections.Counter(), set(), collections.Counter(), collections.Counter()
for d in scan:
    loc, data = d.get("location", ""), d.get("data", {})
    if loc.endswith("conn.log") and data.get("id_orig_h") == "10.10.10.66":
        states[data.get("conn_state")] += 1
        ports.add((data.get("id_resp_h"), data.get("id_resp_p")))
    if loc.endswith("eve.json"):
        evtypes[data.get("event_type")] += 1
        if data.get("event_type") == "alert":
            sigs[data.get("alert", {}).get("signature")] += 1
print("T1046 zeek conn states from kali:", dict(states), "distinct host:port", len(ports))
print("T1046 suricata event types:", dict(evtypes))
print("T1046 suricata signatures:", dict(sigs))

# --- all Suricata alert signatures across the export ---
allsigs = collections.Counter(d["data"]["alert"]["signature"] for d in docs
                              if d.get("location", "").endswith("eve.json")
                              and d.get("data", {}).get("event_type") == "alert")
print("\nAll suricata signatures:", allsigs.most_common(15))

# --- idle window: after LSASS test pause, before rundll32 test ---
idle = [d for d in between("2026-12-10T00:29:00", "2026-12-10T02:15:30") if d["_kind"] == "alerts"]
mins = (parse("2026-12-10T02:15:30") - parse("2026-12-10T00:29:00")).total_seconds() / 60
print(f"\nIdle window {mins:.0f} min: {len(idle)} alerts")
c = collections.Counter((d["agent"]["name"], d["rule"]["id"], d["rule"]["level"], d["rule"]["description"][:75])
                        for d in idle)
for k, v in c.most_common(25):
    print(" ", v, k)

# --- what fired rule 92213 (level 15) ? ---
print("\nRule 92213 targets:")
for d in docs:
    if d["_kind"] == "alerts" and d["rule"]["id"] == "92213":
        ev = d["data"]["win"]["eventdata"]
        print("  ", d["timestamp"], ev.get("image", "").split("\\")[-1], "->", ev.get("targetFilename"))

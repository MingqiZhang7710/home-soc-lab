"""24 h benign baseline: alert noise, custom-rule false positives, and what the tuning rules suppressed.
Counterfactual: archive events that match a tuned built-in rule's own condition would have alerted
without the tuning child rule; alerts still present for that rule are what remains after tuning."""
import collections, gzip, json, re, sys

BASE = sys.argv[1] if len(sys.argv) > 1 else "evidence/raw/baseline-24h.ndjson.gz"
RUN1 = "evidence/raw/attack-window.ndjson.gz"

def win(d):
    w = d.get("data", {}).get("win", {})
    return w.get("system", {}), w.get("eventdata", {})

docs = [json.loads(l) for l in gzip.open(BASE, "rt")]
alerts = [d for d in docs if d["_kind"] == "alerts"]
arch = [d for d in docs if d["_kind"] == "archives"]
ts = sorted(d["timestamp"] for d in docs)
print(f"Window {ts[0][:19]} -> {ts[-1][:19]} UTC | archives {len(arch)} | alerts {len(alerts)}")

lv = collections.Counter()
for d in alerts:
    l = d["rule"]["level"]
    lv["lvl 12+" if l >= 12 else "lvl 7-11" if l >= 7 else "lvl 3-6"] += 1
print("Alerts by level:", dict(lv))
print("Alerts by agent:", dict(collections.Counter(d["agent"]["name"] for d in alerts)))

soclab = [d for d in alerts if "soclab" in d["rule"].get("groups", [])]
print(f"\nCustom detection rules (100100-100111) firing in benign 24 h: {len(soclab)}",
      dict(collections.Counter(d['rule']['id'] for d in soclab)))

print("\nTop alerts level >= 5:")
top = collections.Counter((d["rule"]["id"], d["rule"]["level"], d["rule"]["description"][:70], d["agent"]["name"])
                          for d in alerts if d["rule"]["level"] >= 5)
for k, v in top.most_common(15):
    print(f"  {v:5d}  {k}")

# ---- counterfactual for the three tuned rules ----
P92213 = re.compile(r"(?i)[c-z]:\\\\Users\\\\.+\\\\AppData\\\\Local\\\\Temp\\\\.+\.(exe|com|dll|vbs|js|bat|cmd|pif|wsh|ps1|msi|vbe)")
tuned = {"92213": lambda s, e: s.get("eventID") == "11" and P92213.search(e.get("targetFilename", "")),
         "92154": lambda s, e: s.get("eventID") == "7" and re.search(r"(?i)taskschd.dll", e.get("imageLoaded", "")),
         "92910": lambda s, e: s.get("eventID") == "10" and re.search(r"(?i)explorer\.exe", e.get("targetImage", ""))}
print("\nTuned built-in rules (same 24 h):")
tot_would, tot_now = 0, 0
for rid, cond in tuned.items():
    would = sum(1 for d in arch if "Sysmon" in win(d)[0].get("channel", "") and cond(*win(d)))
    now = sum(1 for d in alerts if d["rule"]["id"] == rid)
    tot_would += would; tot_now += now
    print(f"  {rid}: would alert {would:4d} without tuning | alerts now {now:4d} | suppressed {would-now:4d}")
red = (tot_would - tot_now) / tot_would * 100 if tot_would else 0
print(f"  TOTAL: {tot_would} -> {tot_now} ({red:.1f}% fewer false positives from these rules)")
print(f"  Share of all alerts: {tot_would-tot_now} of {len(alerts) + tot_would - tot_now} "
      f"({(tot_would-tot_now)/(len(alerts)+tot_would-tot_now)*100:.1f}%) of the untuned alert volume")

# ---- log volume: idle hour in run 1 (module logging on) vs this baseline (off) ----
r1 = [json.loads(l) for l in gzip.open(RUN1, "rt")]
idle = [d for d in r1 if d["_kind"] == "archives" and "2026-12-10T00:29" <= d["timestamp"][:16] <= "2026-12-10T02:15"]
idle_h = 106 / 60
print(f"\nArchive volume, idle VM: run 1 (module logging ON) {len(idle)/idle_h:,.0f}/h  vs  "
      f"baseline (OFF) {len(arch)/24:,.0f}/h  ->  {100-len(arch)/24/(len(idle)/idle_h)*100:.0f}% less")
print("4103 events in baseline:", sum(1 for d in arch if win(d)[0].get("eventID") == "4103"))

"""Summarise, for each emulation test window, the alerts and key telemetry Wazuh recorded."""
import collections
import datetime as dt
import gzip
import json

from tests import TESTS
import os
DATA = os.environ.get("SOCLAB_DATA", "evidence/raw/attack-window.ndjson.gz")


def parse(ts):
    if "+" in ts:
        return dt.datetime.fromisoformat(ts.replace("+0000", "+00:00"))
    return dt.datetime.fromisoformat(ts).replace(tzinfo=dt.timezone.utc)


SKIP_SEC = {"4688", "4624", "4672", "4634", "5379", "4799", "4798", "5061",
            "5058", "5059", "5382", "4662", "4648"}


def key_for(d):
    w = d.get("data", {}).get("win", {})
    sy, ev = w.get("system", {}), w.get("eventdata", {})
    eid, chn = sy.get("eventID"), sy.get("channel") or ""
    img = lambda f: (ev.get(f) or "").split("\\")[-1]
    if "Sysmon" in chn:
        if eid == "1":
            return ("S1", img("image"), (ev.get("commandLine") or "")[:110])
        if eid == "10":
            return ("S10", img("sourceImage"), img("targetImage"), ev.get("grantedAccess"))
        if eid == "13":
            return ("S13", img("image"), (ev.get("targetObject") or "")[:90])
        if eid == "11":
            return ("S11", img("image"), (ev.get("targetFilename") or "")[-60:])
        if eid == "3":
            return ("S3", img("image"), ev.get("destinationIp"), ev.get("destinationPort"))
        return None
    if chn in ("Security", "System"):
        if eid in SKIP_SEC:
            return None
        return (chn, eid, (sy.get("message") or "")[:80])
    if eid == "4104":
        return ("PS4104", (ev.get("scriptBlockText") or "")[:100].replace("\n", " "))
    return None


def main():
    docs = [json.loads(l) for l in gzip.open(DATA, "rt")]
    for d in docs:
        d["_t"] = parse(d["timestamp"])
    for tid, name, s, e, host in TESTS:
        s = parse(s) - dt.timedelta(seconds=2)
        e = parse(e) + dt.timedelta(seconds=40)
        win = [d for d in docs if s <= d["_t"] <= e]
        print(f"\n######## {tid} {name} ({len(win)} docs)")
        alerts = collections.Counter()
        for d in win:
            if d["_kind"] == "alerts":
                r = d["rule"]
                alerts[(r["id"], r["level"], r["description"][:70],
                        ",".join(r.get("mitre", {}).get("id", [])))] += 1
        for k, v in alerts.most_common(12):
            print("  ALERT", v, k)
        if host != "win-victim":
            continue
        seen = collections.Counter()
        for d in win:
            if d["_kind"] == "archives" and d.get("agent", {}).get("name") == "win-victim":
                k = key_for(d)
                if k:
                    seen[k] += 1
        for k, v in list(seen.items())[:25]:
            print("  EVT", v, k)


if __name__ == "__main__":
    main()

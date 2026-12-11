"""Run 2 scorecard: did each test raise its technique-specific alert?"""
import collections, datetime as dt, gzip, json
from per_test import parse
RUN = [  # technique, start, end (UTC) from run-log.csv run 20261210T030026Z; Kali windows from Zeek/sshd data
 ("T1082","03:00:26","03:00:33",{"100100"}), ("T1087.001","03:01:33","03:01:34",{"92031"}),
 ("T1059.001a","03:02:34","03:02:41",{"92057"}), ("T1059.001b","03:03:41","03:03:46",{"91809","92041"}),
 ("T1053.005","03:04:46","03:04:47",{"60228"}), ("T1547.001","03:05:47","03:05:49",{"92302"}),
 ("T1543.003","03:06:49","03:06:51",{"61138","92307"}), ("T1136.001","03:07:51","03:07:53",{"92040","60109"}),
 ("T1003.001","03:08:53","03:08:57",{"100101"}), ("T1218.011","03:09:57","03:09:59",{"100102"}),
 ("T1218.005","03:10:59","03:11:01",{"100103"}), ("T1105","03:12:01","03:12:06",{"100104"}),
 ("T1070.001","03:13:06","03:13:06",{"63103"}), ("T1046","03:16:00","03:28:45",{"100111"}),
 ("T1110.001","03:17:50","03:29:00",{"5763","5712","5551","40111"}),
]
docs=[json.loads(l) for l in gzip.open(__import__("os").environ.get("SOCLAB_DATA","evidence/raw/run2-window.ndjson.gz"),"rt")]
al=[d for d in docs if d["_kind"]=="alerts"]
for d in al: d["_t"]=parse(d["timestamp"])
day="2026-12-10T"; hit=0
for tid,s,e,want in RUN:
    a=parse(day+s)-dt.timedelta(seconds=2); b=parse(day+e)+dt.timedelta(seconds=45)
    got=sorted({d["rule"]["id"] for d in al if a<=d["_t"]<=b and d["rule"]["id"] in want})
    ok=bool(got); hit+=ok
    print(f"{tid:11s} {'DETECTED' if ok else 'MISSED  '} {','.join(got) or '-'}")
print(f"\nDetected {hit}/{len(RUN)}")
noisy=collections.Counter(d["rule"]["id"] for d in al if d["rule"]["id"] in ("92213","92154","92910"))
print("noisy built-in rules still alerting in run 2:", dict(noisy))
for d in al:
    if d["rule"]["id"] in ("92213","92154","92910"):
        ev=d["data"]["win"]["eventdata"]; print("  ",d["rule"]["id"],(ev.get("image") or ev.get("sourceImage",""))[-60:], ev.get("targetFilename","")[-50:])

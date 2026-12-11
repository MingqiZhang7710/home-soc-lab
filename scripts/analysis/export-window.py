#!/usr/bin/env python3
"""Export every Wazuh archive + alert document in a UTC time window to gzipped NDJSON.
Run on the Wazuh server:
  python3 export-window.py 2026-12-10T00:15:00Z 2026-12-10T02:35:00Z attack-window.ndjson.gz
Asks for the Wazuh admin password (not stored anywhere)."""
import base64, getpass, gzip, json, ssl, sys, urllib.request

start, end, out = sys.argv[1], sys.argv[2], sys.argv[3]
auth = base64.b64encode(("admin:" + getpass.getpass("Wazuh admin password: ")).encode()).decode()
ctx = ssl._create_unverified_context()          # indexer uses a self-signed cert on localhost

def call(path, body):
    r = urllib.request.Request("https://localhost:9200" + path, data=json.dumps(body).encode(),
                               headers={"Content-Type": "application/json", "Authorization": "Basic " + auth})
    return json.load(urllib.request.urlopen(r, context=ctx))

query = {"size": 5000, "sort": ["_doc"], "query": {"range": {"timestamp": {"gte": start, "lte": end}}}}
counts = {}
with gzip.open(out, "wt") as f:
    for kind, pattern in (("archives", "wazuh-archives-4.x-*"), ("alerts", "wazuh-alerts-4.x-*")):
        res = call(f"/{pattern}/_search?scroll=2m", query)
        while res["hits"]["hits"]:
            for h in res["hits"]["hits"]:
                f.write(json.dumps({"_kind": kind, **h["_source"]}) + "\n")
                counts[kind] = counts.get(kind, 0) + 1
            res = call("/_search/scroll", {"scroll": "2m", "scroll_id": res["_scroll_id"]})
print("exported:", counts, "->", out)

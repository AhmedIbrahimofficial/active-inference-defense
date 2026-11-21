"""Quick runtime test — hits Python server directly first."""
import urllib.request
import json
import time

ENG = "http://127.0.0.1:8180"

print("Testing Python engineering server directly...")
print("(First call triggers full scan — may take 30-60s)")
print()

t0 = time.time()
try:
    r = urllib.request.urlopen(f"{ENG}/api/engineering/digital-twin/hierarchy", timeout=120)
    data = json.loads(r.read())
    elapsed = time.time() - t0
    print(f"PASS  hierarchy  status={r.status}  elapsed={elapsed:.1f}s")
    print(f"  total_nodes={data.get('total_nodes','?')}")
    print(f"  total_edges={data.get('total_edges','?')}")
    print(f"  total_routes={data.get('total_routes','MISSING')}")

    nodes = data.get("nodes", [])
    if nodes:
        types = {}
        for n in nodes:
            t = n.get("node_type", "?")
            types[t] = types.get(t, 0) + 1
        print(f"  node_type_counts: {types}")

        # Check edge validity
        node_ids = {n["node_id"] for n in nodes}
        edges = data.get("edges", [])
        orphans = [e for e in edges if e["source_id"] not in node_ids or e["target_id"] not in node_ids]
        print(f"  orphan_edges: {len(orphans)}")

        # Check edge types
        edge_types = {}
        for e in edges:
            et = e.get("edge_type", "?")
            edge_types[et] = edge_types.get(et, 0) + 1
        print(f"  edge_type_counts: {edge_types}")
    else:
        print("  WARNING: No nodes returned")
except Exception as e:
    elapsed = time.time() - t0
    print(f"FAIL  hierarchy  error={e}  elapsed={elapsed:.1f}s")

print()

# Module health
try:
    r = urllib.request.urlopen(f"{ENG}/api/engineering/digital-twin/module-health", timeout=30)
    data = json.loads(r.read())
    print(f"PASS  module-health  status={r.status}  modules={len(data)}")
    for m in data:
        print(f"  {m['module_id']:>10}: {m['module_name']:<30} status={m['status']:<12} freshness={m.get('freshness','?')}")
except Exception as e:
    print(f"FAIL  module-health  error={e}")

print()

# Timeline
try:
    r = urllib.request.urlopen(f"{ENG}/api/engineering/digital-twin/timeline?limit=20", timeout=30)
    data = json.loads(r.read())
    print(f"PASS  timeline  status={r.status}  events={len(data)}")
    for t in data[:5]:
        msg = t.get("file_path", t.get("message", ""))
        print(f"  {t.get('type','?'):>15}  {t.get('timestamp','?')[:19]}  {str(msg)[:50]}")
except Exception as e:
    print(f"FAIL  timeline  error={e}")

print()

# Monitor events (SSE data source)
try:
    r = urllib.request.urlopen(f"{ENG}/api/engineering/monitor/events?limit=5", timeout=10)
    data = json.loads(r.read())
    print(f"PASS  monitor-events  status={r.status}  count={len(data)}")
    for ev in data[:3]:
        cf = ev.get("changed_files", [])
        cf_count = len(cf) if isinstance(cf, list) else "N/A"
        print(f"  id={ev.get('id')} type={ev.get('event_type')} changed_files={cf_count} details_keys={list(ev.get('details',{}).keys()) if isinstance(ev.get('details'),dict) else 'N/A'}")
except Exception as e:
    print(f"FAIL  monitor-events  error={e}")

print()
print("Done.")

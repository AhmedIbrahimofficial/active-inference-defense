"""Runtime smoke test for Module 10 — SIC APIs."""
import urllib.request
import json
import sys
import time

TOKEN = open(r"C:\Users\user\.aiss\token").read().strip()
DASH = "http://127.0.0.1:8179"
ENG = "http://127.0.0.1:8180"

results = []

def test(name, url, timeout=10):
    try:
        r = urllib.request.urlopen(url, timeout=timeout)
        status = r.status
        body = r.read()
        try:
            data = json.loads(body)
        except Exception:
            data = body[:200].decode("utf-8", errors="replace")
        results.append((name, status, data))
        print(f"PASS  {name}  status={status}")
        return data
    except Exception as e:
        results.append((name, -1, str(e)))
        print(f"FAIL  {name}  error={e}")
        return None

print("=" * 60)
print("MODULE 10 RUNTIME SMOKE TEST")
print("=" * 60)

# 1. Dashboard page loads
print("\n--- TASK 1: Dashboard + API Tests ---")
test("Dashboard HTML", f"{DASH}/")

# 2. Auth state API
test("Auth /api/state", f"{DASH}/api/state?t={TOKEN}")

# 3. SIC Hierarchy (via dashboard proxy → engineering)
hier = test("SIC /digital-twin/hierarchy",
            f"{DASH}/api/engineering/digital-twin/hierarchy?t={TOKEN}&_cb={int(time.time())}",
            timeout=30)

if hier and isinstance(hier, dict):
    print(f"  nodes={hier.get('total_nodes','?')} edges={hier.get('total_edges','?')} routes={hier.get('total_routes','?')}")
    nodes = hier.get("nodes", [])
    if nodes:
        types = {}
        for n in nodes:
            t = n.get("node_type", "?")
            types[t] = types.get(t, 0) + 1
        print(f"  node types: {types}")
        # Check for orphan edges
        node_ids = {n["node_id"] for n in nodes}
        edges = hier.get("edges", [])
        orphans = [e for e in edges if e["source_id"] not in node_ids or e["target_id"] not in node_ids]
        print(f"  orphan edges: {len(orphans)}")
        # Check total_routes field (GAP-004 fix)
        print(f"  total_routes present: {'total_routes' in hier}")

# 4. Module health
mh = test("SIC /digital-twin/module-health",
          f"{DASH}/api/engineering/digital-twin/module-health?t={TOKEN}",
          timeout=15)
if mh and isinstance(mh, list):
    print(f"  modules: {len(mh)}")
    for m in mh[:3]:
        print(f"  {m.get('module_id')}: {m.get('module_name')} → {m.get('status')} (freshness={m.get('freshness')})")

# 5. Timeline
tl = test("SIC /digital-twin/timeline",
          f"{DASH}/api/engineering/digital-twin/timeline?t={TOKEN}&limit=20",
          timeout=15)
if tl and isinstance(tl, list):
    print(f"  timeline events: {len(tl)}")
    for t in tl[:3]:
        print(f"  {t.get('type')} {t.get('timestamp','?')[:19]} {t.get('file_path', t.get('message',''))[:50]}")

# 6. SSE endpoint (quick check - just see if it connects)
print("\n--- TASK 2: SSE Connection Check ---")
try:
    req = urllib.request.Request(f"{DASH}/api/intelligence/stream?t={TOKEN}")
    r = urllib.request.urlopen(req, timeout=5)
    first_bytes = r.read(100)
    print(f"PASS  SSE connection opened, first bytes: {first_bytes[:50]}")
    r.close()
except Exception as e:
    print(f"FAIL  SSE connection: {e}")

# 7. Monitor events (for SSE data source)
me = test("Monitor events",
          f"{DASH}/api/engineering/monitor/events?limit=5&t={TOKEN}",
          timeout=10)
if me and isinstance(me, list):
    print(f"  monitor events: {len(me)}")
    for ev in me[:2]:
        cf = ev.get("changed_files", [])
        print(f"  id={ev.get('id')} type={ev.get('event_type')} changed_files={len(cf) if isinstance(cf, list) else 'N/A'}")
        if isinstance(cf, list) and cf:
            print(f"    first file: {cf[0]}")

print("\n" + "=" * 60)
passed = sum(1 for _, s, _ in results if s > 0)
failed = sum(1 for _, s, _ in results if s < 0)
print(f"RESULTS: {passed} passed, {failed} failed out of {len(results)}")
print("=" * 60)

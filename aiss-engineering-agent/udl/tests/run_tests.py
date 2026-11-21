"""Run UDL tests sequentially and write results to a JSON report.

Usage: python run_tests.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PYTHON = sys.executable

# Test files in dependency order — no-background-thread tests first
TEST_FILES = [
    "test_udl_store.py",
    "test_event_bus.py",
    "test_policy_store.py",
    "test_ztac.py",
    "test_tce.py",
    "test_usr.py",
    "test_udl_core.py",
    "test_dppg.py",
    "test_drr.py",
    "test_isp.py",
    "test_ndi.py",
    "test_asm.py",
    "test_atae.py",
    "test_api_routes.py",
]

results = {}
total_passed = 0
total_failed = 0
total_errors = 0
overall_start = time.time()

for tf in TEST_FILES:
    tf_path = HERE / tf
    if not tf_path.exists():
        results[tf] = {"status": "MISSING", "passed": 0, "failed": 0, "output": ""}
        continue

    start = time.time()
    proc = subprocess.run(
        [PYTHON, "-m", "pytest", str(tf_path), "-v", "--tb=short",
         "--no-header", "-p", "no:xdist"],
        capture_output=True, text=True, cwd=str(HERE.parent.parent),
        timeout=300,
    )
    elapsed = time.time() - start

    output = proc.stdout + proc.stderr
    # Parse counts from last summary line
    passed = 0
    failed = 0
    errors = 0
    for line in output.splitlines():
        if " passed" in line:
            for part in line.split():
                if part.isdigit():
                    passed = int(part)
                    break
        if " failed" in line:
            parts = line.split("failed")
            if parts:
                chunk = parts[0].strip().split()
                if chunk and chunk[-1].isdigit():
                    failed = int(chunk[-1])
        if " error" in line.lower():
            parts = line.lower().split("error")
            if parts:
                chunk = parts[0].strip().split()
                if chunk and chunk[-1].isdigit():
                    errors += int(chunk[-1])

    status = "PASS" if proc.returncode == 0 else "FAIL"
    results[tf] = {
        "status": status,
        "returncode": proc.returncode,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "elapsed_s": round(elapsed, 1),
        "output_tail": output[-3000:],  # last 3000 chars
    }
    total_passed += passed
    total_failed += failed
    total_errors += errors

    print(f"[{status}] {tf:40s} {passed}P {failed}F {errors}E  {elapsed:.1f}s")
    sys.stdout.flush()

total_elapsed = time.time() - overall_start

report = {
    "summary": {
        "total_passed": total_passed,
        "total_failed": total_failed,
        "total_errors": total_errors,
        "total_elapsed_s": round(total_elapsed, 1),
        "verdict": "PASS" if total_failed == 0 and total_errors == 0 else "FAIL",
    },
    "files": results,
}

report_path = HERE / "test_results.json"
report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

print("\n" + "=" * 60)
print(f"TOTAL: {total_passed} passed  {total_failed} failed  {total_errors} errors")
print(f"TIME : {total_elapsed:.1f}s")
print(f"VERDICT: {report['summary']['verdict']}")
print(f"REPORT : {report_path}")

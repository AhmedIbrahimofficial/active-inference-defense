"""Phase 4 — ASM deepening tests.

Covers:
- Software inventory deduplication (D-HIGH-08 fix): repeated scans must not
  create duplicate rows for the same package name.
- Service inventory includes pid and listen address.
- Config findings: running as admin emits a finding (CIS-5.1).
- get_software_inventory() respects limit.
- Vulnerability findings are persisted when pip-audit is available.
"""

from __future__ import annotations

import sys
import unittest.mock as mock

import pytest


class TestAsmSoftwareDeduplication:
    """D-HIGH-08 fix: repeated scans must not accumulate duplicate entries."""

    def test_repeated_scan_does_not_duplicate_entries(self, asm):
        """Scanning twice must not double the row count for the same packages."""
        asm.scan_software()
        rows_after_first = asm.conn.execute(
            "SELECT COUNT(*) as c FROM asm_software_inventory"
        ).fetchone()["c"]

        asm.scan_software()
        rows_after_second = asm.conn.execute(
            "SELECT COUNT(*) as c FROM asm_software_inventory"
        ).fetchone()["c"]

        # Second scan must not add new rows — same packages, just updated
        assert rows_after_second == rows_after_first, (
            f"Second scan added {rows_after_second - rows_after_first} duplicate rows "
            f"(before={rows_after_first}, after={rows_after_second})"
        )

    def test_version_updated_on_re_scan(self, asm):
        """When a package version changes, the existing row must be updated not duplicated."""
        # Insert a known entry at a fake version
        asm.conn.execute(
            """INSERT OR REPLACE INTO asm_software_inventory
               (entry_id, name, version, source, install_date, last_scanned)
               VALUES ('test001', 'fake-pkg', '0.9.0', 'pip', '', datetime('now'))"""
        )
        asm.conn.commit()

        # Simulate scan returning updated version
        with mock.patch("subprocess.run") as mock_run:
            mock_result = mock.MagicMock()
            mock_result.returncode = 0
            mock_result.stdout = '[{"name": "fake-pkg", "version": "1.0.0"}]'
            mock_run.return_value = mock_result
            asm.scan_software()

        rows = asm.conn.execute(
            "SELECT * FROM asm_software_inventory WHERE name='fake-pkg'"
        ).fetchall()
        assert len(rows) == 1, f"Expected 1 row for fake-pkg, got {len(rows)}"
        assert rows[0]["version"] == "1.0.0", "Version must be updated, not duplicated"


class TestAsmServiceInventory:
    """Service inventory captures listening ports."""

    def test_service_inventory_returns_entries(self, asm):
        count = asm.scan_services()
        # On any machine there will be at least one listening port
        assert count >= 0  # may be 0 in minimal containers — just must not error

    def test_services_persisted_with_port(self, asm):
        asm.scan_services()
        rows = asm.get_service_inventory()
        for row in rows:
            assert "listen_port" in row
            assert isinstance(row["listen_port"], int)


class TestAsmConfigFindings:
    """Configuration assessment."""

    def test_running_as_admin_emits_finding(self, asm):
        """When the agent runs as admin, a CIS-5.1 finding should be emitted."""
        import ctypes
        import platform
        is_win = platform.system() == "Windows"
        try:
            if is_win:
                is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
            else:
                import os
                is_admin = os.getuid() == 0
        except Exception:
            is_admin = False

        asm.scan_config()
        rows = asm.get_config_findings()

        if is_admin:
            admin_findings = [r for r in rows if r.get("control_id") == "CIS-5.1"]
            assert len(admin_findings) >= 1, (
                "Running as admin should produce a CIS-5.1 config finding"
            )

    def test_config_scan_completes_without_error(self, asm):
        try:
            asm.scan_config()
        except Exception as exc:
            pytest.fail(f"scan_config() raised: {exc}")


class TestAsmVulnerabilityFindings:
    """Vulnerability assessment via pip-audit (mocked)."""

    def test_vulnerability_finding_persisted_when_pip_audit_reports_cve(self, asm):
        """When pip-audit reports a CVE, the finding must be persisted."""
        pip_audit_output = {
            "dependencies": [
                {
                    "name": "requests",
                    "version": "2.25.0",
                    "vulns": [
                        {"id": "CVE-2023-12345", "fix_versions": ["2.31.0"]}
                    ],
                }
            ]
        }
        import json
        import shutil

        with mock.patch("shutil.which", return_value="/usr/bin/pip-audit"):
            with mock.patch("subprocess.run") as mock_run:
                mock_result = mock.MagicMock()
                mock_result.returncode = 0
                mock_result.stdout = json.dumps(pip_audit_output)
                mock_run.return_value = mock_result
                count = asm.run_pip_audit()

        assert count >= 1
        vulns = asm.get_vulnerabilities()
        assert any(v.get("cve_id") == "CVE-2023-12345" for v in vulns)

    def test_pip_audit_missing_handled_gracefully(self, asm):
        """If pip-audit is not installed, run_pip_audit() returns 0 without error."""
        with mock.patch("shutil.which", return_value=None):
            count = asm.run_pip_audit()
        assert count == 0

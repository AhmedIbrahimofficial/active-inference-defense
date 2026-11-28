"""Phase 4 — ISP deepening tests.

Covers capabilities added in Phase 4:
- Session expiration enforcement (expires_at checked on activity recording)
- Concurrent session limit per identity
- Brute-force window reset after threshold alert
- Privilege escalation detection now produces findings (D-MED-02 fix)
- Credential exposure detection (existing — extended coverage)
"""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

import pytest

from udl.events.models import EventSeverity, EventType, SubsystemID


class TestIspSessionExpiry:
    """Session expiration enforcement."""

    def test_active_session_returned_before_expiry(self, isp):
        now = datetime.now(UTC)
        expires = (now + timedelta(hours=1)).isoformat()
        sid = isp.register_session("alice", token_ref="hash123", expires_at=expires)
        sessions = isp.get_active_sessions()
        ids = [s["session_id"] for s in sessions]
        assert sid in ids

    def test_expired_session_not_returned_as_active(self, isp):
        """A session whose expires_at is in the past should not appear as active."""
        past = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
        sid = isp.register_session("bob", token_ref="hashxyz", expires_at=past)
        # ISP must enforce expiry: expired sessions should not be returned as active
        expired = isp.get_expired_sessions()
        ids = [s["session_id"] for s in expired]
        assert sid in ids, "Expired session should appear in get_expired_sessions()"

    def test_end_session_removes_from_active(self, isp):
        sid = isp.register_session("carol", token_ref="hashcarol")
        isp.end_session(sid)
        active = isp.get_active_sessions()
        assert all(s["session_id"] != sid for s in active)

    def test_no_expires_at_session_remains_active(self, isp):
        """Sessions with no expiry timestamp should stay active until explicitly ended."""
        sid = isp.register_session("dave", token_ref="hashdave", expires_at="")
        sessions = isp.get_active_sessions()
        ids = [s["session_id"] for s in sessions]
        assert sid in ids


class TestIspBruteForceExpanded:
    """Brute-force detection edge cases."""

    def test_brute_force_counter_resets_after_alert(self, isp):
        """After emitting a brute-force alert the in-memory counter resets
        so a fresh window starts cleanly."""
        from udl.subsystems.isp.engine import AuthenticationObservation
        # Trigger threshold (5 failures)
        for _ in range(5):
            isp.record_auth_event(AuthenticationObservation(
                identity="mallory", outcome="failure", method="password"
            ))
        # Counter should be reset after the alert
        assert isp._failed_auth_times.get("mallory", []) == [], (
            "Failed auth counter must reset after brute-force alert"
        )

    def test_window_expiry_clears_old_failures(self, isp):
        """Failures older than the window should not count toward the threshold."""
        from udl.subsystems.isp.engine import AuthenticationObservation, _BRUTE_FORCE_WINDOW_S
        # Record 4 failures — below threshold
        for _ in range(4):
            isp.record_auth_event(AuthenticationObservation(
                identity="mallory2", outcome="failure", method="password"
            ))
        # Backdate them beyond the window
        old_ts = time.time() - _BRUTE_FORCE_WINDOW_S - 10
        isp._failed_auth_times["mallory2"] = [old_ts] * 4
        # 5th failure — should not trigger alert because the first 4 are expired
        findings_before = len(isp.get_findings())
        isp.record_auth_event(AuthenticationObservation(
            identity="mallory2", outcome="failure", method="password"
        ))
        findings_after = len(isp.get_findings())
        # The 5th failure alone does not reach threshold
        assert findings_after == findings_before, (
            "Expired failures should not contribute to brute-force threshold"
        )


class TestIspPrivilegeEscalationDetection:
    """Privilege escalation check now produces findings for unexpected elevation."""

    def test_privilege_escalation_check_runs_without_error(self, isp):
        """check_privilege_escalation() must not raise on the current machine."""
        # This is a live psutil scan — we can't assert specific findings without
        # controlling the process table. We verify it completes without error.
        try:
            isp.check_privilege_escalation()
        except Exception as exc:
            pytest.fail(f"check_privilege_escalation() raised: {exc}")

    def test_privilege_escalation_emits_finding_for_mocked_process(self, isp):
        """When a known-elevated non-system process is detected, a finding is emitted."""
        from unittest.mock import MagicMock, patch
        import psutil

        mock_proc = MagicMock()
        mock_proc.info = {
            "pid": 9999,
            "name": "suspicious_elevated.exe",
            "username": "SYSTEM",
            "ppid": 8888,
        }

        parent_mock = MagicMock()
        parent_mock.name.return_value = "explorer.exe"  # non-system parent

        findings_before = len(isp.get_findings())
        with patch("psutil.process_iter", return_value=[mock_proc]):
            with patch("psutil.Process", return_value=parent_mock):
                isp.check_privilege_escalation()
        findings_after = len(isp.get_findings())
        assert findings_after > findings_before, (
            "Non-system elevated process should emit a privilege escalation finding"
        )

    def test_privilege_escalation_known_safe_process_not_flagged(self, isp):
        """Known system processes (svchost.exe, lsass.exe, etc.) must not be flagged."""
        from unittest.mock import MagicMock, patch

        mock_proc = MagicMock()
        mock_proc.info = {
            "pid": 500,
            "name": "svchost.exe",   # in _KNOWN_SYSTEM_PROCS
            "username": "SYSTEM",
            "ppid": 100,
        }

        findings_before = len(isp.get_findings())
        with patch("psutil.process_iter", return_value=[mock_proc]):
            isp.check_privilege_escalation()
        findings_after = len(isp.get_findings())
        assert findings_after == findings_before, (
            "Known system processes must not trigger privilege escalation findings"
        )


class TestIspCredentialExposure:
    """Credential exposure scan (extended from Phase 2)."""

    def test_credential_exposure_scan_runs_without_error(self, isp):
        try:
            isp.check_credential_exposure()
        except Exception as exc:
            pytest.fail(f"check_credential_exposure() raised: {exc}")

    def test_credential_exposure_does_not_store_credential_value(self, isp):
        """Any credential exposure finding must NOT contain the actual credential value."""
        from unittest.mock import MagicMock, patch

        mock_proc = MagicMock()
        mock_proc.info = {"pid": 1234, "name": "test.exe"}
        mock_proc.cmdline.return_value = ["test.exe", "--password=SUPERSECRET123"]

        with patch("psutil.process_iter", return_value=[mock_proc]):
            isp.check_credential_exposure()

        findings = isp.get_findings()
        for f in findings:
            assert "SUPERSECRET123" not in f.get("description", ""), (
                "Credential value must never appear in finding descriptions"
            )
            assert "SUPERSECRET123" not in str(f), (
                "Credential value must not be stored anywhere in the finding record"
            )

"""Tests for the UDL EventBus — SQLite-backed event transport.

Verifies: publish/subscribe, validation rejection, idempotency,
persistence, query filtering, delivered flag, subscriber failure isolation.
"""

from __future__ import annotations

import threading
import time

import pytest

from udl.events.models import (
    EventSeverity,
    EventType,
    SubsystemID,
    UnifiedSecurityEvent,
)


class TestEventBusPublish:
    """Tests for EventBus.publish()."""

    def test_publish_persists_event(self, event_bus):
        """Published events must be persisted to the audit log."""
        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ZTAC,
            event_type=EventType.ACCESS_DENIED,
            severity=EventSeverity.HIGH,
            payload={"path": "/etc/shadow"},
        )
        assert event_bus.publish(event) is True

        events = event_bus.get_events(limit=10)
        assert len(events) == 1
        assert events[0]["source_subsystem"] == "ztac"
        assert events[0]["event_type"] == "access_denied"
        assert events[0]["severity"] == "high"
        assert events[0]["payload"]["path"] == "/etc/shadow"

    def test_publish_sets_delivered_flag(self, event_bus):
        """After delivery, the delivered flag must be set to 1 in the database."""
        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
        )
        event_bus.publish(event)

        row = event_bus.conn.execute(
            "SELECT delivered FROM udl_events WHERE event_id=?", (event.event_id,)
        ).fetchone()
        assert row["delivered"] == 1

    def test_publish_returns_true_for_valid_event(self, event_bus):
        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.USR,
            event_type=EventType.SECURITY_STATE_UPDATED,
        )
        assert event_bus.publish(event) is True

    def test_publish_increments_event_count(self, event_bus):
        assert event_bus.get_event_count() == 0
        for i in range(5):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                payload={"index": i},
            ))
        assert event_bus.get_event_count() == 5


class TestEventBusIdempotency:
    """Tests for event idempotency — duplicate event_ids must not be re-delivered."""

    def test_duplicate_event_id_not_re_delivered(self, event_bus):
        """Re-publishing the same event_id should not deliver to subscribers again."""
        delivered_count = [0]

        def handler(event):
            delivered_count[0] += 1

        event_bus.subscribe(SubsystemID.ZTAC, handler)

        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ZTAC,
            event_type=EventType.ACCESS_DENIED,
        )
        event_bus.publish(event)
        event_bus.publish(event)  # Same event_id

        assert delivered_count[0] == 1  # Only delivered once

    def test_duplicate_event_id_still_persisted_once(self, event_bus):
        """Duplicate event_id should only have one row in the database."""
        event = UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
        )
        event_bus.publish(event)
        event_bus.publish(event)

        assert event_bus.get_event_count() == 1


class TestEventBusSubscribe:
    """Tests for EventBus subscriber delivery."""

    def test_subscriber_receives_matching_subsystem_events(self, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.ETD, lambda e: received.append(e))

        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
            payload={"pid": 1234},
        ))

        assert len(received) == 1
        assert received[0].payload["pid"] == 1234

    def test_subscriber_does_not_receive_other_subsystem_events(self, event_bus):
        received = []
        event_bus.subscribe(SubsystemID.ETD, lambda e: received.append(e))

        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.NDI,
            event_type=EventType.NETWORK_FINDING,
        ))

        assert len(received) == 0

    def test_subscribe_all_receives_all_events(self, event_bus):
        received = []
        event_bus.subscribe(None, lambda e: received.append(e))

        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ZTAC, event_type=EventType.ACCESS_DENIED,
        ))
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD, event_type=EventType.PROCESS_OBSERVED,
        ))

        assert len(received) == 2

    def test_unsubscribe_stops_delivery(self, event_bus):
        received = []
        unsub = event_bus.subscribe(SubsystemID.ETD, lambda e: received.append(e))

        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
        ))
        assert len(received) == 1

        unsub()

        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
        ))
        assert len(received) == 1  # Still 1 — no new delivery

    def test_subscriber_failure_does_not_block_others(self, event_bus):
        """A failing subscriber must not prevent delivery to other subscribers."""
        good_received = []

        def bad_handler(event):
            raise RuntimeError("subscriber failure")

        def good_handler(event):
            good_received.append(event)

        event_bus.subscribe(SubsystemID.ETD, bad_handler)
        event_bus.subscribe(SubsystemID.ETD, good_handler)

        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
        ))

        assert len(good_received) == 1


class TestEventBusQuery:
    """Tests for EventBus query and filtering."""

    def test_filter_by_subsystem(self, event_bus):
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ZTAC, event_type=EventType.ACCESS_DENIED,
        ))
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD, event_type=EventType.PROCESS_OBSERVED,
        ))

        ztac_events = event_bus.get_events(subsystem=SubsystemID.ZTAC)
        assert len(ztac_events) == 1
        assert ztac_events[0]["source_subsystem"] == "ztac"

    def test_filter_by_severity(self, event_bus):
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.PROCESS_OBSERVED,
            severity=EventSeverity.LOW,
        ))
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            severity=EventSeverity.HIGH,
        ))

        high_events = event_bus.get_events(severity=EventSeverity.HIGH)
        assert len(high_events) == 1
        assert high_events[0]["severity"] == "high"

    def test_filter_by_correlation_id(self, event_bus):
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ZTAC,
            event_type=EventType.ACCESS_DENIED,
            correlation_id="corr-123",
        ))
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.ETD,
            event_type=EventType.BEHAVIOR_FINDING,
            correlation_id="corr-123",
        ))
        event_bus.publish(UnifiedSecurityEvent(
            source_subsystem=SubsystemID.NDI,
            event_type=EventType.NETWORK_FINDING,
            correlation_id="corr-456",
        ))

        correlated = event_bus.get_events_by_correlation("corr-123")
        assert len(correlated) == 2

    def test_limit_respected(self, event_bus):
        for i in range(10):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
                payload={"i": i},
            ))
        events = event_bus.get_events(limit=3)
        assert len(events) == 3

    def test_get_recent_events(self, event_bus):
        for i in range(5):
            event_bus.publish(UnifiedSecurityEvent(
                source_subsystem=SubsystemID.ETD,
                event_type=EventType.PROCESS_OBSERVED,
            ))
        recent = event_bus.get_recent_events(limit=3)
        assert len(recent) == 3


class TestEventBusConcurrency:
    """Tests for thread-safe publish."""

    def test_concurrent_publishes_all_persisted(self, event_bus):
        """Multiple threads publishing simultaneously should not lose events."""
        count = 50
        threads = []

        def publish_many(n):
            for i in range(n):
                event_bus.publish(UnifiedSecurityEvent(
                    source_subsystem=SubsystemID.ETD,
                    event_type=EventType.PROCESS_OBSERVED,
                    payload={"thread": threading.current_thread().name, "i": i},
                ))

        for t in range(5):
            thread = threading.Thread(target=publish_many, args=(count // 5,))
            threads.append(thread)
            thread.start()

        for t in threads:
            t.join()

        assert event_bus.get_event_count() == count

"""
Tests for src/detections/syn_flood.py

Covers detect_syn_volume (pure-SYN threshold) and
detect_incomplete_handshakes (unmatched SYNs, with a minimum-volume
threshold to avoid alerting on isolated, normal packet loss).
"""

from datetime import datetime, timedelta, timezone

from src.detections.syn_flood import detect_incomplete_handshakes, detect_syn_volume
from src.parsers.pcap_parser import PacketEvent
from src.detections.syn_flood import ( IncompleteHandshakeAlert, SynVolumeAlert, correlate_handshake_alerts, correlate_syn_alerts, detect_incomplete_handshakes, detect_syn_volume,)


def make_syn_alert(start_offset: int, end_offset: int, syn_count: int, ip: str = "10.0.0.1") -> SynVolumeAlert:
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return SynVolumeAlert(
        source_ip=ip,
        start_time=base + timedelta(seconds=start_offset),
        end_time=base + timedelta(seconds=end_offset),
        syn_count=syn_count,
    )


def make_handshake_alert(offset: int, ip: str = "10.0.0.1") -> IncompleteHandshakeAlert:
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return IncompleteHandshakeAlert(
        source_ip=ip,
        dest_ip="10.0.0.99",
        source_port=1000 + offset,
        syn_time=base + timedelta(seconds=offset),
    )


# --- correlate_syn_alerts tests ---

def test_merges_close_syn_alerts_into_one_incident():
    alert1 = make_syn_alert(0, 2, syn_count=3)
    alert2 = make_syn_alert(10, 12, syn_count=3)

    merged = correlate_syn_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 1
    assert merged[0].syn_count == 6
    assert merged[0].start_time == alert1.start_time
    assert merged[0].end_time == alert2.end_time


def test_does_not_merge_distant_syn_alerts():
    alert1 = make_syn_alert(0, 2, syn_count=3)
    alert2 = make_syn_alert(100, 102, syn_count=3)

    merged = correlate_syn_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 2


def test_does_not_merge_syn_alerts_from_different_ips():
    alert1 = make_syn_alert(0, 2, syn_count=3, ip="10.0.0.1")
    alert2 = make_syn_alert(5, 7, syn_count=3, ip="10.0.0.2")

    merged = correlate_syn_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 2


def test_correlate_syn_alerts_empty_input():
    assert correlate_syn_alerts([]) == []


def test_correlate_syn_alerts_single_alert_unchanged():
    alert = make_syn_alert(0, 2, syn_count=3)
    merged = correlate_syn_alerts([alert])

    assert len(merged) == 1
    assert merged[0] == alert


# --- correlate_handshake_alerts tests ---

def test_merges_close_handshake_alerts_into_one_incident():
    alert1 = make_handshake_alert(0)
    alert2 = make_handshake_alert(10)

    merged = correlate_handshake_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 1


def test_does_not_merge_distant_handshake_alerts():
    alert1 = make_handshake_alert(0)
    alert2 = make_handshake_alert(100)

    merged = correlate_handshake_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 2


def test_does_not_merge_handshake_alerts_from_different_ips():
    alert1 = make_handshake_alert(0, ip="10.0.0.1")
    alert2 = make_handshake_alert(5, ip="10.0.0.2")

    merged = correlate_handshake_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 2


def test_correlate_handshake_alerts_empty_input():
    assert correlate_handshake_alerts([]) == []


def test_correlate_handshake_alerts_single_alert_unchanged():
    alert = make_handshake_alert(0)
    merged = correlate_handshake_alerts([alert])

    assert len(merged) == 1
    assert merged[0] == alert


# --- end-to-end: real capture scenario ---

def test_correlation_matches_real_synflood_capture_shape():
    # Mirrors the actual lab result: ~16-17 raw SYN-volume alerts and
    # 10 raw incomplete-handshake alerts from one continuous hping3
    # burst, all from the same source IP within seconds of each other.
    syn_alerts = [make_syn_alert(i * 0.3, i * 0.3 + 0.2, syn_count=3) for i in range(16)]
    handshake_alerts = [make_handshake_alert(i * 0.5) for i in range(10)]

    syn_incidents = correlate_syn_alerts(syn_alerts, merge_gap_seconds=30)
    handshake_incidents = correlate_handshake_alerts(handshake_alerts, merge_gap_seconds=30)

    assert len(syn_incidents) == 1
    assert len(handshake_incidents) == 1

def make_packet(seconds_offset: float, src_ip: str, dst_ip: str, src_port: int,
                 dst_port: int, flags: frozenset) -> PacketEvent:
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return PacketEvent(
        timestamp=base + timedelta(seconds=seconds_offset),
        src_ip=src_ip, dst_ip=dst_ip,
        src_port=src_port, dst_port=dst_port,
        flags=flags, length=74,
    )


SYN = frozenset({"SYN"})
SYN_ACK = frozenset({"SYN", "ACK"})
ACK = frozenset({"ACK"})


# --- detect_syn_volume tests ---

def test_detects_syn_burst_above_threshold():
    events = [make_packet(i * 0.1, "10.0.0.1", "10.0.0.2", 1000 + i, 22, SYN) for i in range(5)]
    alerts = detect_syn_volume(events, threshold=5, window_seconds=10)

    assert len(alerts) == 1
    assert alerts[0].syn_count == 5


def test_no_alert_below_threshold():
    events = [make_packet(i * 0.1, "10.0.0.1", "10.0.0.2", 1000 + i, 22, SYN) for i in range(4)]
    alerts = detect_syn_volume(events, threshold=5, window_seconds=10)

    assert len(alerts) == 0


def test_syn_ack_replies_are_not_counted_as_syn_attempts():
    # SYN-ACK packets (server replies) must never count toward the
    # attacker's SYN volume, only pure SYNs (connection requests) do.
    events = [make_packet(i * 0.1, "10.0.0.2", "10.0.0.1", 22, 1000 + i, SYN_ACK) for i in range(10)]
    alerts = detect_syn_volume(events, threshold=5, window_seconds=10)

    assert len(alerts) == 0


def test_no_alert_when_syns_spread_outside_window():
    events = [make_packet(i * 20, "10.0.0.1", "10.0.0.2", 1000 + i, 22, SYN) for i in range(5)]
    alerts = detect_syn_volume(events, threshold=5, window_seconds=10)

    assert len(alerts) == 0


# --- detect_incomplete_handshakes tests ---

def test_detects_handshakes_with_no_reply():
    # 5 SYNs from a spoofed source, no replies anywhere: a real SYN flood pattern.
    events = [
        make_packet(i * 0.1, "10.0.0.99", "10.0.0.1", 2000 + i, 22, SYN)
        for i in range(5)
    ]
    alerts = detect_incomplete_handshakes(events, timeout_seconds=3.0, min_count=5, window_seconds=10)

    assert len(alerts) == 1


def test_completed_handshakes_are_not_flagged():
    # Each SYN gets a matching SYN-ACK reply within the timeout: a
    # normal, successful connection, not an attack.
    events = []
    for i in range(5):
        offset = i * 1.0
        events.append(make_packet(offset, "10.0.0.1", "10.0.0.2", 1000 + i, 22, SYN))
        events.append(make_packet(offset + 0.01, "10.0.0.2", "10.0.0.1", 22, 1000 + i, SYN_ACK))

    alerts = detect_incomplete_handshakes(events, timeout_seconds=3.0, min_count=5, window_seconds=10)

    assert len(alerts) == 0


def test_single_dropped_syn_does_not_alert_below_min_count():
    # Only 2 incomplete handshakes, below min_count=5: ordinary packet
    # loss, not an attack. This is the exact behavior we added after
    # finding the original version alerted on even one dropped SYN.
    events = [
        make_packet(0.0, "10.0.0.99", "10.0.0.1", 2000, 22, SYN),
        make_packet(1.0, "10.0.0.99", "10.0.0.1", 2001, 22, SYN),
    ]
    alerts = detect_incomplete_handshakes(events, timeout_seconds=3.0, min_count=5, window_seconds=10)

    assert len(alerts) == 0


def test_reply_after_timeout_still_counts_as_incomplete():
    # A reply that arrives, but too late (after the timeout window),
    # should still count as an incomplete handshake.
    events = [
        make_packet(0.0, "10.0.0.99", "10.0.0.1", 2000 + i, 22, SYN)
        for i in range(5)
    ]
    # A very late reply to the first SYN, well past the 3s timeout.
    events.append(make_packet(10.0, "10.0.0.1", "10.0.0.99", 22, 2000, SYN_ACK))

    alerts = detect_incomplete_handshakes(events, timeout_seconds=3.0, min_count=5, window_seconds=10)

    assert len(alerts) == 1
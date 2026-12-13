"""
Tests for src/detections/dir_bruteforce.py

Covers detect_dir_bruteforce (unique-path threshold detection) and
correlate_dir_alerts (merging raw alerts into incidents). Unlike
ssh_bruteforce.py and port_scan.py, this detector has no source IP to
group by (a real limitation of Juice Shop's log format), so these
tests operate on the whole probe stream directly.
"""

from datetime import datetime, timedelta, timezone

from src.detections.dir_bruteforce import (
    DirBruteforceAlert,
    correlate_dir_alerts,
    detect_dir_bruteforce,
)
from src.parsers.juiceshop_parser import PathProbe


def make_probe(seconds_offset: float, path: str) -> PathProbe:
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return PathProbe(timestamp=base + timedelta(seconds=seconds_offset), path=path)


def make_dir_alert(start_offset: int, end_offset: int, paths: set[str]) -> DirBruteforceAlert:
    base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    return DirBruteforceAlert(
        start_time=base + timedelta(seconds=start_offset),
        end_time=base + timedelta(seconds=end_offset),
        probe_count=len(paths),
        unique_paths=paths,
    )


# --- detect_dir_bruteforce tests ---

def test_detects_burst_above_threshold():
    # 4 different paths within 1 second: a clear brute-force burst
    probes = [make_probe(i * 0.1, path=f"/path{i}") for i in range(4)]
    alerts = detect_dir_bruteforce(probes, threshold=4, window_seconds=10)

    assert len(alerts) == 1
    assert len(alerts[0].unique_paths) == 4


def test_no_alert_below_threshold():
    probes = [make_probe(i * 0.1, path=f"/path{i}") for i in range(3)]
    alerts = detect_dir_bruteforce(probes, threshold=4, window_seconds=10)

    assert len(alerts) == 0


def test_no_alert_when_probes_spread_outside_window():
    # 4 different paths, but 20 seconds apart each, never 4 within any 10s window
    probes = [make_probe(i * 20, path=f"/path{i}") for i in range(4)]
    alerts = detect_dir_bruteforce(probes, threshold=4, window_seconds=10)

    assert len(alerts) == 0


def test_repeated_hits_on_same_path_do_not_count_as_bruteforce():
    # Same path requested 10 times isn't brute-forcing, it's repetition
    # of one request, same distinction as port_scan.py's equivalent test.
    probes = [make_probe(i * 0.1, path="/login") for i in range(10)]
    alerts = detect_dir_bruteforce(probes, threshold=4, window_seconds=10)

    assert len(alerts) == 0


def test_matches_real_juiceshop_scan_burst():
    # Mirrors the real data: 5 paths within ~0.2s from the actual lab scan.
    probes = [
        make_probe(0.0, "/rest"),
        make_probe(0.03, "/restaurants"),
        make_probe(0.03, "/restore"),
        make_probe(0.21, "/restored"),
        make_probe(0.24, "/restricted"),
    ]
    alerts = detect_dir_bruteforce(probes, threshold=4, window_seconds=10)

    assert len(alerts) == 1
    assert alerts[0].probe_count >= 4


# --- correlate_dir_alerts tests ---

def test_merges_close_alerts_into_one_incident():
    alert1 = make_dir_alert(0, 2, {"/a", "/b", "/c", "/d"})
    alert2 = make_dir_alert(10, 12, {"/e", "/f", "/g", "/h"})

    merged = correlate_dir_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 1
    assert len(merged[0].unique_paths) == 8


def test_does_not_merge_distant_alerts():
    alert1 = make_dir_alert(0, 2, {"/a", "/b", "/c", "/d"})
    alert2 = make_dir_alert(100, 102, {"/e", "/f", "/g", "/h"})

    merged = correlate_dir_alerts([alert1, alert2], merge_gap_seconds=30)

    assert len(merged) == 2


def test_empty_input_returns_empty_list():
    assert correlate_dir_alerts([]) == []


def test_single_alert_passes_through_unchanged():
    alert = make_dir_alert(0, 2, {"/a", "/b", "/c"})
    merged = correlate_dir_alerts([alert])

    assert len(merged) == 1
    assert merged[0] == alert
"""
Rule-based directory/endpoint brute-force detector.

Takes parsed PathProbe objects (from juiceshop_parser.py) and flags
source behavior that probes many *different* paths in a short time
window, the web-application equivalent of port scanning: breadth of
targets hit, not repetition against one target.

Note: Juice Shop's logs don't include source IP (the app logs only
the attempted path, not the requester), so unlike ssh_bruteforce.py
and port_scan.py, this detector operates on the whole log stream
rather than grouping by source IP. This is a real limitation of the
log source, not the detection logic, documented in the README.
"""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from src.parsers.juiceshop_parser import PathProbe


@dataclass
class DirBruteforceAlert:
    start_time: datetime
    end_time: datetime
    probe_count: int
    unique_paths: set[str] = field(default_factory=set)

    def __str__(self) -> str:
        duration = (self.end_time - self.start_time).total_seconds()
        return (
            f"[ALERT] Directory brute-force: "
            f"{len(self.unique_paths)} unique paths probed "
            f"({self.probe_count} total probes) in {duration:.1f}s "
            f"[{self.start_time} -> {self.end_time}]"
        )


def detect_dir_bruteforce(
    probes: list[PathProbe],
    threshold: int = 4,
    window_seconds: int = 10,
) -> list[DirBruteforceAlert]:
    """
    Flag bursts of >= `threshold` unique paths probed within any
    `window_seconds` sliding window. Threshold is lower than
    port_scan.py's (8) because our real Juice Shop sample is small
    (11 events, 7 unique paths total); this value should be re-tuned
    once a larger, uninterrupted scan session is available.
    """
    probes_sorted = sorted(probes, key=lambda p: p.timestamp)
    window: deque[PathProbe] = deque()
    alerts = []

    for probe in probes_sorted:
        window.append(probe)

        while (probe.timestamp - window[0].timestamp).total_seconds() > window_seconds:
            window.popleft()

        unique_paths_in_window = {p.path for p in window}

        if len(unique_paths_in_window) >= threshold:
            alerts.append(
                DirBruteforceAlert(
                    start_time=window[0].timestamp,
                    end_time=window[-1].timestamp,
                    probe_count=len(window),
                    unique_paths=unique_paths_in_window,
                )
            )
            window.clear()

    return alerts


def correlate_dir_alerts(
    alerts: list[DirBruteforceAlert],
    merge_gap_seconds: int = 30,
) -> list[DirBruteforceAlert]:
    """Merge nearby raw alerts into fewer incidents, same pattern as the other two detectors."""
    if not alerts:
        return []

    alerts_sorted = sorted(alerts, key=lambda a: a.start_time)
    merged = [alerts_sorted[0]]

    for next_alert in alerts_sorted[1:]:
        current = merged[-1]
        gap = (next_alert.start_time - current.end_time).total_seconds()

        if gap <= merge_gap_seconds:
            merged[-1] = DirBruteforceAlert(
                start_time=current.start_time,
                end_time=next_alert.end_time,
                probe_count=current.probe_count + next_alert.probe_count,
                unique_paths=current.unique_paths | next_alert.unique_paths,
            )
        else:
            merged.append(next_alert)

    return merged


if __name__ == "__main__":
    import sys

    from src.parsers.juiceshop_parser import parse_log_file

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/juiceshop.log"
    probes = parse_log_file(log_path)
    raw_alerts = detect_dir_bruteforce(probes)
    incidents = correlate_dir_alerts(raw_alerts)

    print(f"Parsed {len(probes)} probes")
    print(f"Raw threshold alerts: {len(raw_alerts)}")
    print(f"Correlated incidents: {len(incidents)}\n")

    for incident in incidents:
        print(incident)
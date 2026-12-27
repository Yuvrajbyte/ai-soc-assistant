"""
Packet-level detection: SYN flood / connection-attempt volume, and
incomplete TCP handshakes.

Two distinct signals, detected separately since they catch different
attack patterns:

1. SYN volume: many SYN packets from one source IP in a short window,
   regardless of whether the handshake completes. Catches rapid
   reconnection behavior (like Hydra's repeated SSH attempts) even
   when each individual connection succeeds at the TCP level.

2. Incomplete handshakes: a SYN sent with no matching SYN-ACK or ACK
   ever following from that same IP pair within a timeout window.
   This is the textbook definition of a SYN flood, an attacker sending
   SYNs and never completing the handshake, intentionally or because
   spoofed/unreachable source addresses are used.

Our real lab capture shows completed handshakes every time (Hydra did
connect successfully at the TCP level before SSH itself rejected the
login), so we expect the SYN-volume detector to fire and the
incomplete-handshake detector to find nothing, an honest negative
result worth documenting rather than a failure.
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from src.parsers.pcap_parser import PacketEvent


@dataclass
class SynVolumeAlert:
    source_ip: str
    start_time: datetime
    end_time: datetime
    syn_count: int

    def __str__(self) -> str:
        duration = (self.end_time - self.start_time).total_seconds()
        return (
            f"[ALERT] SYN volume from {self.source_ip}: "
            f"{self.syn_count} SYN packets in {duration:.1f}s "
            f"[{self.start_time} -> {self.end_time}]"
        )


@dataclass
class IncompleteHandshakeAlert:
    source_ip: str
    dest_ip: str
    source_port: int
    syn_time: datetime

    def __str__(self) -> str:
        return (
            f"[ALERT] Incomplete handshake: {self.source_ip}:{self.source_port} "
            f"-> {self.dest_ip} (SYN at {self.syn_time}, no reply within timeout)"
        )


def detect_syn_volume(
    events: list[PacketEvent],
    threshold: int = 3,
    window_seconds: int = 10,
) -> list[SynVolumeAlert]:
    """
    Flag source IPs sending >= `threshold` pure SYN packets (connection
    attempts, not SYN-ACK replies) within any `window_seconds` window.
    """
    syn_only = [
        e for e in events
        if e.has_flag("SYN") and not e.has_flag("ACK")
    ]

    by_ip: dict[str, list[PacketEvent]] = defaultdict(list)
    for event in syn_only:
        by_ip[event.src_ip].append(event)

    alerts = []
    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        window: deque[PacketEvent] = deque()

        for event in ip_events:
            window.append(event)
            while (event.timestamp - window[0].timestamp).total_seconds() > window_seconds:
                window.popleft()

            if len(window) >= threshold:
                alerts.append(
                    SynVolumeAlert(
                        source_ip=ip,
                        start_time=window[0].timestamp,
                        end_time=window[-1].timestamp,
                        syn_count=len(window),
                    )
                )
                window.clear()

    return alerts

def correlate_syn_alerts(
    alerts: list[SynVolumeAlert],
    merge_gap_seconds: int = 30,
) -> list[SynVolumeAlert]:
    """Merge nearby raw SYN-volume alerts from the same IP into fewer incidents."""
    if not alerts:
        return []

    by_ip: dict[str, list[SynVolumeAlert]] = defaultdict(list)
    for alert in alerts:
        by_ip[alert.source_ip].append(alert)

    merged_alerts = []
    for ip, ip_alerts in by_ip.items():
        ip_alerts.sort(key=lambda a: a.start_time)
        current = ip_alerts[0]

        for next_alert in ip_alerts[1:]:
            gap = (next_alert.start_time - current.end_time).total_seconds()
            if gap <= merge_gap_seconds:
                current = SynVolumeAlert(
                    source_ip=ip,
                    start_time=current.start_time,
                    end_time=next_alert.end_time,
                    syn_count=current.syn_count + next_alert.syn_count,
                )
            else:
                merged_alerts.append(current)
                current = next_alert

        merged_alerts.append(current)

    return merged_alerts


def detect_incomplete_handshakes(
    events: list[PacketEvent],
    timeout_seconds: float = 3.0,
    min_count: int = 5,
    window_seconds: int = 10,
) -> list[IncompleteHandshakeAlert]:
    """
    Flag source IPs responsible for >= `min_count` incomplete
    handshakes (SYNs with no matching reply within `timeout_seconds`)
    within any `window_seconds` sliding window.

    A single unanswered SYN can happen on legitimate networks from
    ordinary packet loss or a client giving up early, so we require a
    minimum volume before alerting, the same principle every other
    detector in this project uses, rather than treating any one
    incomplete handshake as inherently suspicious.
    """
    events_sorted = sorted(events, key=lambda e: e.timestamp)

    syn_packets = [
        e for e in events_sorted
        if e.has_flag("SYN") and not e.has_flag("ACK")
    ]

    # First, find every individual incomplete handshake (same logic as before).
    incomplete: list[PacketEvent] = []
    for syn in syn_packets:
        replied = any(
            e.src_ip == syn.dst_ip
            and e.dst_ip == syn.src_ip
            and e.dst_port == syn.src_port
            and syn.timestamp < e.timestamp <= syn.timestamp + timedelta(seconds=timeout_seconds)
            for e in events_sorted
        )
        if not replied:
            incomplete.append(syn)

    # Then apply the same sliding-window threshold pattern used by the
    # other detectors: only alert once a source IP crosses min_count
    # incomplete handshakes within window_seconds.
    by_ip: dict[str, list[PacketEvent]] = defaultdict(list)
    for syn in incomplete:
        by_ip[syn.src_ip].append(syn)

    alerts = []
    for ip, ip_syns in by_ip.items():
        ip_syns.sort(key=lambda e: e.timestamp)
        window: deque[PacketEvent] = deque()

        for syn in ip_syns:
            window.append(syn)
            while (syn.timestamp - window[0].timestamp).total_seconds() > window_seconds:
                window.popleft()

            if len(window) >= min_count:
                alerts.append(
                    IncompleteHandshakeAlert(
                        source_ip=ip,
                        dest_ip=syn.dst_ip,
                        source_port=syn.src_port,
                        syn_time=syn.timestamp,
                    )
                )
                window.clear()

    return alerts

def correlate_handshake_alerts(
    alerts: list[IncompleteHandshakeAlert],
    merge_gap_seconds: int = 30,
) -> list[IncompleteHandshakeAlert]:
    """Merge nearby raw incomplete-handshake alerts from the same IP into fewer incidents."""
    if not alerts:
        return []

    by_ip: dict[str, list[IncompleteHandshakeAlert]] = defaultdict(list)
    for alert in alerts:
        by_ip[alert.source_ip].append(alert)

    merged_alerts = []
    for ip, ip_alerts in by_ip.items():
        ip_alerts.sort(key=lambda a: a.syn_time)
        current = ip_alerts[0]
        count = 1

        for next_alert in ip_alerts[1:]:
            gap = (next_alert.syn_time - current.syn_time).total_seconds()
            if gap <= merge_gap_seconds:
                count += 1
                current = next_alert  # keep latest syn_time as the incident's "most recent" marker
            else:
                merged_alerts.append(current)
                current = next_alert
                count = 1

        merged_alerts.append(current)

    return merged_alerts

if __name__ == "__main__":
    import sys

    from src.parsers.pcap_parser import parse_log_file

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/capture.csv"
    events = parse_log_file(log_path)

    raw_syn_alerts = detect_syn_volume(events)
    syn_incidents = correlate_syn_alerts(raw_syn_alerts)

    raw_handshake_alerts = detect_incomplete_handshakes(events)
    handshake_incidents = correlate_handshake_alerts(raw_handshake_alerts)

    print(f"Parsed {len(events)} TCP events\n")

    print(f"Raw SYN volume alerts: {len(raw_syn_alerts)}")
    print(f"Correlated SYN volume incidents: {len(syn_incidents)}")
    for incident in syn_incidents:
        print(incident)

    print(f"\nRaw incomplete handshake alerts: {len(raw_handshake_alerts)}")
    print(f"Correlated incomplete handshake incidents: {len(handshake_incidents)}")
    for incident in handshake_incidents:
        print(incident)
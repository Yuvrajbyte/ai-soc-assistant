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


def detect_incomplete_handshakes(
    events: list[PacketEvent],
    timeout_seconds: float = 3.0,
) -> list[IncompleteHandshakeAlert]:
    """
    Flag SYN packets that never receive a matching SYN-ACK (or any
    reply at all) from the destination within `timeout_seconds`.

    We match a SYN to its reply by (src_ip, dst_ip, src_port) acting as
    the connection's identity, since the reply swaps src/dst but keeps
    the same port pairing.
    """
    events_sorted = sorted(events, key=lambda e: e.timestamp)

    syn_packets = [
        e for e in events_sorted
        if e.has_flag("SYN") and not e.has_flag("ACK")
    ]

    alerts = []
    for syn in syn_packets:
        # Look for any reply from dst_ip back to src_ip on this port,
        # arriving after the SYN and within the timeout window.
        replied = any(
            e.src_ip == syn.dst_ip
            and e.dst_ip == syn.src_ip
            and e.dst_port == syn.src_port
            and syn.timestamp < e.timestamp <= syn.timestamp + timedelta(seconds=timeout_seconds)
            for e in events_sorted
        )

        if not replied:
            alerts.append(
                IncompleteHandshakeAlert(
                    source_ip=syn.src_ip,
                    dest_ip=syn.dst_ip,
                    source_port=syn.src_port,
                    syn_time=syn.timestamp,
                )
            )

    return alerts


if __name__ == "__main__":
    import sys

    from src.parsers.pcap_parser import parse_log_file

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/capture.csv"
    events = parse_log_file(log_path)

    syn_alerts = detect_syn_volume(events)
    handshake_alerts = detect_incomplete_handshakes(events)

    print(f"Parsed {len(events)} TCP events\n")

    print(f"SYN volume alerts: {len(syn_alerts)}")
    for alert in syn_alerts:
        print(alert)

    print(f"\nIncomplete handshake alerts: {len(handshake_alerts)}")
    for alert in handshake_alerts:
        print(alert)
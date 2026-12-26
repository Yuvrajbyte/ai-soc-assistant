"""
Parser for tshark packet captures (CSV output).

Extracts structured PacketEvent records from raw TCP/IP packet
fields. Non-TCP packets (UDP broadcast/multicast noise, e.g. SSDP)
are skipped: their tcp.* fields are blank in tshark's CSV output,
which is the correct, expected signal to filter on, not a parsing
failure.
"""

import csv
from dataclasses import dataclass
from datetime import datetime, timezone


# TCP flag bits, decoded from the hex value in tcp.flags.
# e.g. 0x0002 = SYN, 0x0012 = SYN+ACK, 0x0018 = PSH+ACK
TCP_FLAG_BITS = {
    0x01: "FIN",
    0x02: "SYN",
    0x04: "RST",
    0x08: "PSH",
    0x10: "ACK",
    0x20: "URG",
}


@dataclass
class PacketEvent:
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    flags: frozenset[str]
    length: int

    def has_flag(self, flag: str) -> bool:
        return flag in self.flags


def _decode_flags(hex_flags: str) -> frozenset[str]:
    """Convert a hex TCP flags string (e.g. '0x0018') into a set of flag names."""
    value = int(hex_flags, 16)
    return frozenset(name for bit, name in TCP_FLAG_BITS.items() if value & bit)


def parse_row(row: dict) -> PacketEvent | None:
    """
    Parse a single CSV row. Returns None for non-TCP packets (no
    source port present), which is the expected, common case for
    UDP broadcast/multicast traffic mixed into any real capture.
    """
    if not row.get("tcp.srcport"):
        return None

    return PacketEvent(
        timestamp=datetime.fromtimestamp(float(row["frame.time_epoch"]), tz=timezone.utc),
        src_ip=row["ip.src"],
        dst_ip=row["ip.dst"],
        src_port=int(row["tcp.srcport"]),
        dst_port=int(row["tcp.dstport"]),
        flags=_decode_flags(row["tcp.flags"]),
        length=int(row["frame.len"]),
    )


def parse_log_file(path: str) -> list[PacketEvent]:
    """Parse an entire tshark CSV capture and return all TCP packet events found."""
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            event = parse_row(row)
            if event is not None:
                events.append(event)
    return events


if __name__ == "__main__":
    import sys

    log_path = sys.argv[1] if len(sys.argv) > 1 else "data/raw/capture.csv"
    results = parse_log_file(log_path)

    print(f"Parsed {len(results)} TCP packet events from {log_path}\n")
    for event in results[:10]:
        print(event)

    syn_count = sum(1 for e in results if e.has_flag("SYN") and not e.has_flag("ACK"))
    unique_ips = {e.src_ip for e in results}
    print(f"\nSYN packets (connection attempts): {syn_count}")
    print(f"Unique source IPs: {unique_ips}")
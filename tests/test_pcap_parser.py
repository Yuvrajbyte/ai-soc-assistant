"""
Tests for src/parsers/pcap_parser.py

Covers TCP flag decoding (the trickiest part, since it's bitmask
arithmetic, not string matching) and the TCP/non-TCP row filtering.
"""

from datetime import datetime, timezone

from src.parsers.pcap_parser import PacketEvent, _decode_flags, parse_row


def make_row(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port="12345", dst_port="22",
             flags="0x0002", length="74", epoch="1700000000.123456"):
    return {
        "frame.time_epoch": epoch,
        "ip.src": src_ip,
        "ip.dst": dst_ip,
        "tcp.srcport": src_port,
        "tcp.dstport": dst_port,
        "tcp.flags": flags,
        "frame.len": length,
    }


# --- _decode_flags tests ---

def test_decodes_pure_syn():
    flags = _decode_flags("0x0002")
    assert flags == frozenset({"SYN"})


def test_decodes_syn_ack():
    flags = _decode_flags("0x0012")
    assert flags == frozenset({"SYN", "ACK"})


def test_decodes_psh_ack():
    flags = _decode_flags("0x0018")
    assert flags == frozenset({"PSH", "ACK"})


def test_decodes_pure_ack():
    flags = _decode_flags("0x0010")
    assert flags == frozenset({"ACK"})


def test_decodes_rst_ack():
    flags = _decode_flags("0x0014")
    assert flags == frozenset({"RST", "ACK"})


# --- parse_row tests ---

def test_parses_valid_tcp_row():
    row = make_row()
    event = parse_row(row)

    assert isinstance(event, PacketEvent)
    assert event.src_ip == "10.0.0.1"
    assert event.dst_ip == "10.0.0.2"
    assert event.src_port == 12345
    assert event.dst_port == 22
    assert event.flags == frozenset({"SYN"})
    assert event.length == 74
    assert event.timestamp.tzinfo == timezone.utc


def test_ignores_non_tcp_row():
    # UDP/non-TCP rows have blank tcp.* fields in tshark's CSV output,
    # exactly like real SSDP/multicast noise in any genuine capture.
    row = make_row(src_port="", dst_port="", flags="")
    event = parse_row(row)

    assert event is None


def test_has_flag_helper():
    event = parse_row(make_row(flags="0x0018"))

    assert event.has_flag("PSH") is True
    assert event.has_flag("ACK") is True
    assert event.has_flag("SYN") is False
"""
End-to-end: parse real logs, detect real incidents, triage each one
with the LLM. Ties together the parser, detector, and triage layers.
"""

from src.parsers.auth_parser import parse_log_file as parse_auth_log
from src.detections.ssh_bruteforce import detect_bruteforce, correlate_alerts
from src.llm.triage import triage_alert
from src.parsers.ufw_parser import parse_log_file as parse_ufw_log
from src.detections.port_scan import detect_port_scan, correlate_scan_alerts
from src.parsers.juiceshop_parser import parse_log_file as parse_juiceshop_log
from src.detections.dir_bruteforce import detect_dir_bruteforce, correlate_dir_alerts
from src.parsers.pcap_parser import parse_log_file as parse_pcap_log
from src.detections.syn_flood import (
    detect_syn_volume, correlate_syn_alerts,
    detect_incomplete_handshakes, correlate_handshake_alerts,
)


if __name__ == "__main__":
    attempts = parse_auth_log("data/raw/auth.log")
    raw_alerts = detect_bruteforce(attempts)
    incidents = correlate_alerts(raw_alerts)

    print(f"Found {len(incidents)} SSH brute-force incident(s)\n")

    for i, incident in enumerate(incidents, 1):
        print(f"--- Incident {i} ---")
        print(str(incident))
        print()

        result = triage_alert("ssh_bruteforce", str(incident))
        print(f"MITRE ATT&CK: {result.technique_id} - {result.technique_name}")
        print(f"Summary: {result.summary}")
        print("Next steps:")
        for step in result.recommended_response:
            print(f"  - {step}")
        print()

    probes = parse_ufw_log("data/raw/ufw.log")
    raw_scan_alerts = detect_port_scan(probes)
    scan_incidents = correlate_scan_alerts(raw_scan_alerts)

    print(f"\nFound {len(scan_incidents)} port scan incident(s)\n")

    for i, incident in enumerate(scan_incidents, 1):
        print(f"--- Port Scan Incident {i} ---")
        print(str(incident))
        print()

        result = triage_alert("port_scan", str(incident))
        print(f"MITRE ATT&CK: {result.technique_id} - {result.technique_name}")
        print(f"Summary: {result.summary}")
        print("Next steps:")
        for step in result.recommended_response:
            print(f"  - {step}")
        print()

    path_probes = parse_juiceshop_log("data/raw/juiceshop.log")
    raw_dir_alerts = detect_dir_bruteforce(path_probes)
    dir_incidents = correlate_dir_alerts(raw_dir_alerts)

    print(f"\nFound {len(dir_incidents)} directory brute-force incident(s)\n")

    for i, incident in enumerate(dir_incidents, 1):
        print(f"--- Directory Brute-force Incident {i} ---")
        print(str(incident))
        print()

        result = triage_alert("dir_bruteforce", str(incident))
        print(f"MITRE ATT&CK: {result.technique_id} - {result.technique_name}")
        print(f"Summary: {result.summary}")
        print("Next steps:")
        for step in result.recommended_response:
            print(f"  - {step}")
        print()

    events = parse_pcap_log("data/raw/capture_synflood.csv")
    raw_syn_alerts = detect_syn_volume(events)
    syn_incidents = correlate_syn_alerts(raw_syn_alerts)
    raw_handshake_alerts = detect_incomplete_handshakes(events)
    handshake_incidents = correlate_handshake_alerts(raw_handshake_alerts)

    print(f"\nFound {len(syn_incidents)} SYN volume incident(s) (from {len(raw_syn_alerts)} raw alerts)\n")
    for i, incident in enumerate(syn_incidents, 1):
        print(f"--- SYN Volume Incident {i} ---")
        print(str(incident))
        result = triage_alert("syn_volume", str(incident))
        print(f"MITRE ATT&CK: {result.technique_id} - {result.technique_name}")
        print(f"Summary: {result.summary}")
        print("Next steps:")
        for step in result.recommended_response:
            print(f"  - {step}")
        print()

    print(f"Found {len(handshake_incidents)} incomplete handshake incident(s) (from {len(raw_handshake_alerts)} raw alerts)\n")
    for i, incident in enumerate(handshake_incidents, 1):
        print(f"--- Incomplete Handshake Incident {i} ---")
        print(str(incident))
        result = triage_alert("incomplete_handshake", str(incident))
        print(f"MITRE ATT&CK: {result.technique_id} - {result.technique_name}")
        print(f"Summary: {result.summary}")
        print("Next steps:")
        for step in result.recommended_response:
            print(f"  - {step}")
        print()
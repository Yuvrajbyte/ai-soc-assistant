"""
AI SOC Assistant dashboard.

Reads real detection data from all four pipelines (SSH, port scan,
directory brute-force, packet-level) and displays incidents in one
place. LLM triage is run on-demand per incident (via a button), not
automatically for every incident on page load, since LLM calls are
slow and we don't want to block the whole dashboard on Ollama.
"""
import sys
from pathlib import Path

# streamlit run always executes this file directly, so Python doesn't
# automatically add the project root to sys.path the way `python -m`
# does. We add it explicitly here so `from src...` imports resolve.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import pandas as pd

from src.parsers.auth_parser import parse_log_file as parse_auth_log
from src.detections.ssh_bruteforce import detect_bruteforce, correlate_alerts

from src.parsers.ufw_parser import parse_log_file as parse_ufw_log
from src.detections.port_scan import detect_port_scan, correlate_scan_alerts

from src.parsers.juiceshop_parser import parse_log_file as parse_juiceshop_log
from src.detections.dir_bruteforce import detect_dir_bruteforce, correlate_dir_alerts

from src.parsers.pcap_parser import parse_log_file as parse_pcap_log
from src.detections.syn_flood import (
    detect_syn_volume, correlate_syn_alerts,
    detect_incomplete_handshakes, correlate_handshake_alerts,
)

from src.llm.triage import triage_alert


st.set_page_config(page_title="AI SOC Assistant", layout="wide")


@st.cache_data
def load_all_incidents():
    """
    Load and detect incidents across all four pipelines. Cached so
    re-running the dashboard doesn't re-parse logs on every interaction,
    only when the underlying files actually change (Streamlit's cache
    is keyed on the function, so we clear it manually if data updates).
    """
    rows = []

    # SSH brute force
    attempts = parse_auth_log("data/raw/auth.log")
    for incident in correlate_alerts(detect_bruteforce(attempts)):
        rows.append({
            "pipeline": "SSH Brute Force",
            "alert_type": "ssh_bruteforce",
            "source": incident.source_ip,
            "start_time": incident.start_time,
            "end_time": incident.end_time,
            "summary": str(incident),
        })

    # Port scan
    probes = parse_ufw_log("data/raw/ufw.log")
    for incident in correlate_scan_alerts(detect_port_scan(probes)):
        rows.append({
            "pipeline": "Port Scan",
            "alert_type": "port_scan",
            "source": incident.source_ip,
            "start_time": incident.start_time,
            "end_time": incident.end_time,
            "summary": str(incident),
        })

    # Directory brute force
    path_probes = parse_juiceshop_log("data/raw/juiceshop.log")
    for incident in correlate_dir_alerts(detect_dir_bruteforce(path_probes)):
        rows.append({
            "pipeline": "Directory Brute Force",
            "alert_type": "dir_bruteforce",
            "source": "(no source IP in this log format)",
            "start_time": incident.start_time,
            "end_time": incident.end_time,
            "summary": str(incident),
        })

    # Packet-level: SYN volume + incomplete handshakes
    events = parse_pcap_log("data/raw/capture_synflood.csv")
    for incident in correlate_syn_alerts(detect_syn_volume(events)):
        rows.append({
            "pipeline": "Packet-Level (SYN Volume)",
            "alert_type": "syn_volume",
            "source": incident.source_ip,
            "start_time": incident.start_time,
            "end_time": incident.end_time,
            "summary": str(incident),
        })
    for incident in correlate_handshake_alerts(detect_incomplete_handshakes(events)):
        rows.append({
            "pipeline": "Packet-Level (Incomplete Handshake)",
            "alert_type": "incomplete_handshake",
            "source": incident.source_ip,
            "start_time": incident.syn_time,
            "end_time": incident.syn_time,
            "summary": str(incident),
        })

    return pd.DataFrame(rows)


st.title("AI SOC Assistant")
st.caption("Real attack data from a self-hosted, isolated VM lab. Four detection pipelines, correlated incidents, on-demand LLM triage.")

ATTACK_TYPE_MAP = {
    "SSH Brute Force": "SSH Brute Force",
    "Port Scan": "Port Scan",
    "Directory Brute Force": "Directory Brute Force",
    "Packet-Level (SYN Volume)": "Packet-Level",
    "Packet-Level (Incomplete Handshake)": "Packet-Level",
}

df = load_all_incidents()

# --- Summary metrics ---
df["attack_type"] = df["pipeline"].map(ATTACK_TYPE_MAP)

col1, col2, col3 = st.columns(3)
col1.metric("Total incidents", len(df))
col2.metric("Attack types detected", df["attack_type"].nunique())
col3.metric("Unique sources", df[df["source"] != "(no source IP in this log format)"]["source"].nunique())

# --- Chart: incidents per pipeline ---
st.subheader("Incidents by pipeline")
chart_data = df["pipeline"].value_counts().reset_index()
chart_data.columns = ["pipeline", "count"]
st.bar_chart(chart_data.set_index("pipeline"))

st.divider()

# --- Filter ---
pipeline_filter = st.multiselect(
    "Filter by pipeline",
    options=sorted(df["pipeline"].unique()),
    default=sorted(df["pipeline"].unique()),
)
sort_option = st.radio(
    "Sort incidents by",
    options=["Most recent first", "Oldest first"],
    horizontal=True,
)

filtered_df = df[df["pipeline"].isin(pipeline_filter)]
filtered_df = filtered_df.sort_values(
    "start_time",
    ascending=(sort_option == "Oldest first"),
)

# --- Incident table ---
st.subheader(f"Incidents ({len(filtered_df)})")

for idx, row in filtered_df.iterrows():
    with st.expander(f"[{row['pipeline']}] {row['start_time']} — {row['source']}"):
        st.text(row["summary"])

        if st.button("Triage with LLM", key=f"triage_{idx}"):
            with st.spinner("Running local LLM triage (Ollama)..."):
                result = triage_alert(row["alert_type"], row["summary"])
            st.markdown(f"**MITRE ATT&CK:** {result.technique_id} — {result.technique_name}")
            st.write(result.summary)
            st.markdown("**Recommended next steps:**")
            for step in result.recommended_response:
                st.markdown(f"- {step}")
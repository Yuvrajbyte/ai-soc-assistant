# AI SOC Assistant

**Status: prototype.** A self-contained security detection pipeline built entirely against real attack data generated in a self-hosted, isolated VM lab (Kali Linux attacking an Ubuntu Server victim and a Juice Shop container), not a downloaded dataset like NSL-KDD. Every number in this README comes from logs the attacks in this repo actually produced.

It combines rule-based detection across four independent signal layers, a rules-vs-ML comparison, and local LLM-based alert triage with MITRE ATT&CK mapping.

**All attacks in this project were performed against infrastructure I personally own and control, on a network fully isolated from the internet and any other device.**

## Why this project

Most "AI + cybersecurity" student projects train a classifier on an outdated public dataset and call it done. This project instead:

- Generates its own labeled attack data from a real, isolated VM lab
- Builds detection the way security teams actually do: rules first, then ML as a comparison layer, not a replacement
- Validates parsers and detectors against external, independently-authored sample data, not just its own lab, to test for genuine generalization
- Documents what didn't work as carefully as what did (see "What I learned" below)
- Is designed to keep growing: a dashboard and prompt-injection testing are planned next

## Architecture

![Architecture diagram](docs/images/architecture.png)
*Auto-generated from the repo structure. The Dashboard component shown is planned, not yet implemented — see Roadmap.*

```
Kali (attacker)
  |
  |--SSH brute force (Hydra)--------> Ubuntu Server --> /var/log/auth.log
  |                                                            |
  |                                              src/parsers/auth_parser.py
  |                                            (regex -> structured LoginAttempt)
  |                                                            |
  |                                           src/detections/ssh_bruteforce.py
  |                                       (sliding-window threshold -> correlated incidents)
  |
  |--port scan (nmap)---------------> Ubuntu Server --> /var/log/ufw.log
  |                                                            |
  |                                              src/parsers/ufw_parser.py
  |                                           (regex -> structured PortProbe)
  |                                                            |
  |                                         src/detections/port_scan.py
  |                                 (unique-port threshold -> correlated incidents)
  |
  |--directory brute-force (gobuster)--> Juice Shop (Docker) --> container logs
  |                                                       |
  |                                         src/parsers/juiceshop_parser.py
  |                                    (regex -> structured PathProbe)
  |                                                       |
  |                                      src/detections/dir_bruteforce.py
  |                              (unique-path threshold -> correlated incidents)
  |
  |--SSH brute force & SYN flood (Hydra / hping3)--> raw network traffic (tshark)
                                                              |
                                                src/parsers/pcap_parser.py
                                          (CSV -> structured PacketEvent)
                                                              |
                                           src/detections/syn_flood.py
                                 (SYN volume + incomplete-handshake detectors)

                    [ all four pipelines feed into: ]
                    src/llm/triage.py (local LLM summary + deterministic ATT&CK mapping)
                    src/ml/ (Isolation Forest + Random Forest, compared against rules)

                    [ next: Streamlit dashboard, prompt-injection testing ]
```

## Lab setup

- **Attacker:** Kali Linux (VirtualBox)
- **Victims:** Ubuntu Server 24.04 LTS (OpenSSH + UFW), OWASP Juice Shop (Docker container on the same VM)
- **Network:** VirtualBox host-only adapter, fully isolated from the internet and home network; a second NAT adapter is enabled only temporarily for package installs, then disabled
- **Attack tools:** Hydra (SSH brute force), nmap (port scanning), gobuster (directory brute-force), tshark (packet capture), hping3 (spoofed-source SYN flood)

Full setup steps are in `lab/setup.md`. Attack timestamps and outcomes are logged in `lab/attack_log.csv` (all UTC) as ground truth for validating detection accuracy.

## What's built so far

### 1. SSH brute-force detection
- **Parser** (`src/parsers/auth_parser.py`): regex with named capture groups, extracting `LoginAttempt` (timestamp, username, source IP, port, outcome) from `auth.log`. Supports two real-world log formats (see "Validating against external sample logs" below). Verified against an independent line count (`grep`/`Select-String`): 204 failed, 6 accepted, exact match on our own lab data.
- **Detector** (`src/detections/ssh_bruteforce.py`): sliding-window threshold, flags 5+ failed logins from one IP within any 60-second window, then correlates repeated threshold hits from one sustained attack into a single incident.
- **Result:** two real Hydra attack sessions produced 40 raw threshold alerts, correctly correlated down to 2 incidents, matching ground truth exactly.

### 2. Port scan detection
- **Parser** (`src/parsers/ufw_parser.py`): extracts `PortProbe` (timestamp, source/dest IP, protocol, ports) from UFW firewall logs, a completely different log source and format from `auth.log` (auth.log has no visibility into non-authentication TCP connection attempts).
- **Detector** (`src/detections/port_scan.py`): counts **unique destination ports** (not total attempts) per IP within a 10-second window, a deliberately different signal from the SSH detector, since scanning is about breadth, not repetition. A test (`test_repeated_hits_on_same_port_do_not_count_as_scan`) locks in this distinction.
- **Result:** two nmap sessions (`-sS`, `-p-`, `-sV`) produced 37 logged probes, correctly correlated into 2 incidents, matching ground truth.
- **Two findings worth noting:**
  - **Log volume doesn't scale with attack scope.** A `-p-` scan probes all 65,535 ports, yet each session only generated 18–19 log lines. UFW's logging behavior and nmap's own optimizations mean most filtered ports never generate an individually logged packet. A threshold assuming "more ports scanned = more log lines" would be miscalibrated.
  - **The two attack types have very different time signatures.** SSH incidents spanned tens of seconds to minutes; port scans were detected with an effective duration of 0.0 seconds (all probes landed within the same sub-second burst). This contrast became a useful ML feature later.

### 3. Directory brute-force detection (Juice Shop)
- **Target:** OWASP Juice Shop, run in Docker on the Ubuntu VM, attacked via `gobuster` from Kali.
- **Parser** (`src/parsers/juiceshop_parser.py`): Juice Shop doesn't log structured HTTP access logs by default. Unmatched routes instead throw an `Error: Unexpected path: X` exception with a full stack trace; the parser extracts just that one line per probe and ignores the surrounding stack trace noise, the same noisy-log pattern as `auth.log`'s PAM lines.
- **Detector** (`src/detections/dir_bruteforce.py`): counts unique paths probed within a 10-second window (`threshold=4`, lower than the port-scan detector's 8, re-tuned for this pipeline's much smaller real sample). Correctly detected 1 incident (4 unique paths in 0.2s) matching the real scan burst.
- **No source IP in this log format.** Unlike the SSH and port-scan detectors, this detector cannot group probes by attacker IP, since Juice Shop's default logging only records the attempted path, not the requester, a real limitation inherited from the log source itself, not the detection design.
- **Known limitations, worth documenting honestly:**
  - **Small sample size.** The Juice Shop container couldn't sustain a full gobuster run; it began refusing connections and timing out under load partway through (around word 1,863 of 4,613), likely due to the VM's modest resource allocation (2GB RAM / 1–2 CPUs) versus a full Node.js app. This left only 11 usable log events, far thinner ground truth than the SSH (210 events) or port-scan (37 events) pipelines.
  - **Juice Shop's SPA routing breaks naive brute-forcing.** As an Angular single-page app, Juice Shop returns HTTP 200 (not 404) for any unmatched route, since the client-side router handles "not found" pages. `gobuster`'s default 404-based filtering treats every path as "found." Fixed by filtering on response length (`--exclude-length 9984`) instead of status code, a real lesson about brute-forcing modern JS-framework apps.
  - **Docker stdout/stderr redirection ordering bug.** `sudo docker logs juiceshop --timestamps 2>&1 > file` silently dropped all error-level log lines (where the "Unexpected path" events live), because shell redirections apply left to right: `2>&1` bound stderr to the terminal *before* stdout was redirected to the file. The fix was reordering to `> file 2>&1`, redirecting stdout first, then merging stderr into the file. This cost two full failed data-pull attempts before being caught.

### 4. Packet-level detection (tshark)

All three detectors above read application or OS logs, records written *after* something happened. This fourth layer captures raw network traffic directly, giving visibility into connection attempts even before any application decides to log anything about them.

- **Parser** (`src/parsers/pcap_parser.py`): reads tshark's CSV field export (timestamp, IPs, ports, TCP flags, frame length), decoding hex TCP flags into a proper bitmask-based set (SYN, ACK, PSH, etc.) rather than string-matching flag combinations. Non-TCP packets (UDP broadcast/multicast noise like SSDP device discovery, present in any real capture) are correctly skipped as the expected background noise they are.
- **Two distinct detectors** (`src/detections/syn_flood.py`), each tuned to a genuinely different attack signature:
  - **`detect_syn_volume`**: flags source IPs sending 5+ pure SYN packets (connection attempts, excluding SYN-ACK replies) within a 10-second window. Validated on a real Hydra run: correctly identified 3 bursts from the attacking IP, each corresponding to a reconnection after SSH's own rate-limiting kicked in.
  - **`detect_incomplete_handshakes`**: flags source IPs responsible for 5+ SYNs that never receive a reply within a timeout, the textbook definition of a SYN flood. Requires a minimum volume (not just one unmatched SYN) since isolated packet loss is normal on real networks and would otherwise cause noisy false positives.
- **Both a real positive and a real negative case, validated on actual traffic:**
  - **Negative case (legitimate Hydra traffic):** every SSH connection attempt completed its TCP handshake successfully (Hydra was rejected at the authentication layer, not the network layer), so `detect_incomplete_handshakes` correctly produced **zero** alerts.
  - **Positive case (simulated SYN flood):** using `hping3` with a spoofed source IP (`192.168.56.199`, an address with no real host on our network), we sent 50 SYN packets to the victim's SSH port. Since no real machine existed to receive the SYN-ACK reply, every handshake genuinely failed to complete. The detector correctly flagged this as **10 threshold alerts** (collapsing the 50 raw incomplete handshakes via the minimum-volume window, the same pattern every other detector in this project uses) and separately flagged **16 SYN-volume bursts** from the same source.
- This gives genuine positive and negative validation for the same detector on two real, distinctly different attack sessions, rather than relying on synthetic unit-test data alone, and demonstrates a meaningful distinction many people conflate: "many connections" (volume) and "many abandoned connection attempts" (incomplete handshakes) are different attack signatures and need different detection logic.
- **Known limitation:** `detect_incomplete_handshakes` currently checks every SYN against every later event to find its reply, fine at hundreds of packets but would not scale to a high-volume real capture without first indexing connections by (IP, port) tuple.

### 5. ML vs. rule-based detection: an honest comparison

Built from a 97-sample labeled feature table (59 normal / 38 attack windows, 10-second buckets) combining the SSH and port-scan pipelines. Source IP is deliberately excluded from the feature set, the goal is generalizing from behavior (failure rates, port diversity, timing), not memorizing which IP was bad in this lab.

| Detector | Precision | Recall | Notes |
|---|---|---|---|
| Rule-based (SSH + port scan) | 100% | 100% | Hand-tuned thresholds, validated against all known attacks |
| Isolation Forest (unsupervised) | 83% | 83% | No labels used during training; improved from 55%/55% after adding more normal-traffic data |
| Random Forest (supervised) | 86% | 100% | Same dataset, trained with access to ground-truth labels |

**Takeaways:**
- **Rule-based detection remains the strongest performer** for these two well-understood attack types. The rules encode exact domain knowledge (failure thresholds, port diversity) tuned directly to the signatures generated here. ML's value isn't beating a good rule on a known pattern, it's generalizing to patterns nobody wrote a rule for yet.
- **More training data measurably improved the unsupervised model.** Isolation Forest's recall rose from 55% to 83% simply by growing the normal-traffic baseline from 38 to 59 samples, a data-hungriness that matters even on this simple a task.
- **Giving the model labels closed most of the remaining gap.** Random Forest's feature importances rank `accepted_ssh_attempts` above `failed_ssh_attempts`, counterintuitive at first, but sensible: attack windows are characterized by an *absence* of successful logins as much as a presence of failures, so the model learned both directions of the signal.
- **Caveat:** with only 12 attack samples in the test set, the 100% recall figure is promising, not conclusive. A larger, more varied dataset would be needed before trusting this in anything resembling production.

### 6. LLM-based alert triage

Takes a correlated incident and produces a plain-English summary, a MITRE ATT&CK mapping, and recommended next steps, the kind of write-up a junior analyst would hand to a senior reviewer.

- **Local LLM, not a cloud API.** Uses Llama 3.2 (3B parameters) via Ollama, running entirely on-device. This is a deliberate choice, not just cost-saving: a real SOC often cannot send security logs to a third-party API due to confidentiality and compliance constraints, so local inference is closer to how this would need to work in practice, and it costs nothing beyond the one-time model download.
- **The LLM only writes the summary.** The MITRE ATT&CK technique ID, tactic, and recommended response steps come from a small curated local knowledge base (`src/llm/attack_kb/techniques.json`), looked up deterministically by alert type, never generated by the LLM. This is deliberate: an LLM asked to recall a technique ID from memory can hallucinate a plausible-looking but wrong one, a serious failure mode in a real triage tool. The LLM is used only for the one task it's actually reliable at.
- **Known limitation:** even with an explicit instruction not to invent details, the model still added small unrequested embellishments, for example, describing a normal account as one that "doesn't belong to a regular user," or prefixing a response with an unrequested "Here is a summary..." despite being told to output only the summary, a pattern that showed up consistently across multiple runs, not a one-off fluke. These aren't serious errors, but they demonstrate that LLM output, even when grounded in real data, still needs human review before being trusted in a security context.

**Example output:**
```
[ALERT] SSH brute force from 192.168.56.101: 45 failed attempts in 40.5s (targeting: labuser)

MITRE ATT&CK: T1110.001 - Brute Force: Password Guessing
Summary: An unauthorized person is trying to guess the password of a
labuser account using automated tools. They made 45 failed attempts
in 40.5 seconds from a specific IP address, 192.168.56.101.

Next steps:
  - Verify whether the target account's password was eventually compromised
  - Block or rate-limit the source IP at the firewall
  - Consider enforcing key-based SSH authentication instead of passwords
  - Review whether fail2ban or similar intrusion-prevention tooling is active
```

### Model comparison: Llama 3.2 vs Qwen2.5

After observing Llama 3.2 (3B) consistently ignoring formatting
instructions (adding unrequested preambles like "Here is a summary...",
or small unrequested embellishments), we tested Qwen2.5 (3B) as a
same-size alternative served through the same local Ollama setup.

Across the same set of real incidents, Qwen2.5 produced zero
meta-preambles and no observed fabricated details, a clear
improvement in instruction-following at the same parameter count and
cost. This is now the default model
(`src/llm/triage.py: MODEL_NAME = "qwen2.5:3b"`), with Llama 3.2
findings retained above as a documented comparison rather than
deleted, since the instruction-following gap is itself a useful,
general finding about small local models.

### 7. Streamlit dashboard

A browsable interface (`dashboard/app.py`) over all four pipelines' correlated incidents: summary metrics, a bar chart of incident volume per pipeline, filtering and sorting, and on-demand LLM triage per incident (deliberately not run automatically for every incident on page load, since real Ollama calls are slow enough that triaging all incidents eagerly would make the dashboard noticeably sluggish to even open).

Data loading is cached (`@st.cache_data`) so filtering and sorting don't re-parse the underlying log files on every interaction, only triage calls hit the LLM, and only when explicitly requested.

## Validating against external, independently-authored sample logs

To test whether the parser and detector generalize beyond our own lab's exact log format, we ran them unmodified against SSH sample logs from two unrelated public GitHub projects (not written by us, not tuned to our detector in any way):

- `darkstar-defense/bruteforce-detector`
- `0xsamra/ssh-bruteforce-detector`

**Initial result: 0 events parsed from either file.** Both samples used the classic syslog SSH log format (`Nov  5 09:14:02 host sshd[PID]: ...`, no year, space-padded day), different from the `sshd-session[PID]` + ISO-timestamp format Ubuntu 24.04 uses, which is what our parser was originally built against. Neither file included the `invalid user X` username variant either, which our original regex didn't account for.

**Fix:** extended `auth_parser.py` to try two patterns in sequence (modern ISO-timestamp/`sshd-session` format, then legacy syslog-timestamp/`sshd` format), with an explicit `assumed_year` parameter for legacy logs, since classic syslog carries no year and guessing it silently would be worse than requiring it explicitly.

**After the fix, both files parsed and detected correctly:**

- **Sample 1** (`darkstar-defense`): detector flagged `203.0.113.55` (5 failed attempts in 26.0s against `admin`, `root`, `test`) and correctly stayed silent on `198.51.100.23` (only 3 failures spread across two days), matching the repo's own documented expectation.
- **Sample 2** (`0xsamra`), which included two deliberate non-attack cases: detector correctly flagged both documented attackers, `203.0.113.5` (10 failed attempts in 72.0s) and `198.51.100.23` (10 failed attempts in 36.0s), **and** correctly produced zero alerts for the two cases that shouldn't trigger: `192.0.2.77` (4 failures spread over ~11 hours) and `192.168.1.10` (a single mistyped password followed by success). Catching both negatives correctly is arguably the more meaningful result, since it demonstrates the detector isn't just sensitive, it's also appropriately specific.
- **One minor discrepancy worth noting honestly:** the original repo describes `203.0.113.5`'s burst as "12 failures in about 90 seconds"; our detector measured "10 failed attempts in 72.0s" for the same IP. The difference likely comes from exactly where our 60-second sliding window and correlation logic slice a longer, continuous burst, not a parsing error (the detected IP, behavior, and overall conclusion all matched). Worth revisiting if this detector is ever used somewhere the precise count matters.

This is a genuinely useful exercise: our parser and detector, built entirely from our own lab's reasoning and never exposed to these files during development, correctly reproduced two other engineers' independently-documented ground truth, including two cases designed specifically to test for false positives. It also surfaced a real, previously-unknown limitation (no support for legacy syslog timestamp formats), exactly the kind of gap that stays invisible until you test against data you didn't generate yourself.

## Testing

**58+ automated tests** across eight files (`pytest`), several of which directly encode real bugs hit and fixed during development rather than hypothetical edge cases:

| File | Tests | Covers |
|---|---|---|
| `test_auth_parser.py` | 8 | SSH log parsing (modern + legacy formats), noise-line rejection |
| `test_ssh_bruteforce.py` | 9 | Threshold detection + correlation, including time-boundary and cross-IP edge cases |
| `test_port_scan.py` | 9 | Unique-port threshold detection; explicitly tests that repeated hits on one port are *not* flagged as a scan |
| `test_dir_bruteforce.py` | 9 | Unique-path threshold detection, including a test built from real Juice Shop scan timestamps |
| `test_features.py` | 9 | Feature bucketing and labeling, including a test that specifically guards against the UTC/IST timezone bug described below |
| `test_train.py` | 5 | ML pipeline sanity (valid prediction labels, performance on trivially-separable synthetic data) |
| `test_triage.py` | 11 | LLM triage logic with the actual LLM call mocked, so tests run in well under a second and don't require Ollama installed |

Run with:
```
pytest -v
```

## What I learned (and got wrong first)

- **Clock/timezone confusion, twice.** Kali and Ubuntu initially displayed different timezones, making it look like a third SSH attack had happened when it hadn't. Later, a second instance of the same bug class: `lab/attack_log.csv` mixed UTC (SSH rows) and IST (nmap rows) timestamps without stating which was which, silently mislabeling every real port-scan event as "normal" in the ML feature table. Caught both times by validating against the raw log's own timestamps rather than trusting a tool's printed output or a hand-typed CSV. Fixed by standardizing all ground-truth timestamps to UTC and documenting the convention.
- **Raw threshold alerts don't equal real incidents.** A sustained attack repeatedly crosses a detection threshold as it continues, producing far more raw alerts (40) than real incidents (2). This is exactly why correlation layers exist in real SIEM tools, and why "alert fatigue" is a known problem in security operations.
- **venv paths break on folder moves.** Moving the project directory after creating a virtual environment broke `pip`, since venvs hardcode absolute paths. Fixed by recreating the venv after moving the project to its permanent location.
- **Ground-truth timestamps are accurate to the second, not the millisecond.** `lab/attack_log.csv` records times rounded to the nearest second, but real log events have sub-second precision. This mislabeled 2 of 56 windows in an early feature extraction (the very last probe of two scan sessions, landing milliseconds after the recorded end time). Left as a documented limitation rather than padding the window artificially.
- **Almost lost labeled attack data to an overwrite.** Re-pulling "fresh" logs for normal-traffic baselining nearly overwrote the original attack data with unrelated content from a VM reboot. Recovered via git history. This reinforced that in this project, log files are irreplaceable experimental results (exact attack timing can't be perfectly reproduced), so version control matters for data as much as for code.
- **Docker stdout/stderr redirection order matters.** `2>&1 > file` and `> file 2>&1` look similar but behave completely differently, shell redirections apply left to right as a sequence of instructions, not as a final declared state. Cost two failed attempts at capturing Juice Shop's error-level logs before being caught.
- **Modern single-page web apps break naive brute-force tooling.** Juice Shop's Angular router returns HTTP 200 for any unmatched path, so `gobuster`'s default 404-based filtering treated every path as "found." Filtering by response length instead was the fix, a genuinely useful, general lesson about scanning JS-framework apps.
- **A parser built for one log format silently sees nothing on another.** Testing against external sample logs revealed our SSH parser didn't generalize beyond Ubuntu 24.04's specific format, no error was raised, it just silently returned zero events. This is a dangerous failure mode for a security tool to have undetected, and it only surfaced because we deliberately tested against data we didn't generate ourselves.
- **Alerting on every single occurrence of a rare event is noisy, not more secure.** Our first version of the incomplete-handshake detector fired on any single unanswered SYN, which would false-positive constantly on real networks (ordinary packet loss happens). Adding a minimum-volume threshold, the same principle already used by every other detector in this project, fixed it, and we validated the fix against both a real synthetic SYN flood (positive case) and real legitimate traffic (negative case).

## Roadmap

- [x] Rule-based SSH brute-force detection, with correlation
- [x] Rule-based port scan detection, with correlation
- [x] Rule-based directory brute-force detection (Juice Shop), with correlation
- [x] Packet-level detection (tshark): SYN volume and incomplete-handshake detectors, validated on real positive and negative cases
- [x] ML anomaly detection (Isolation Forest), compared honestly against rule-based precision/recall
- [x] Supervised ML baseline (Random Forest), three-way comparison
- [x] LLM-based alert triage: plain-English summaries + deterministic MITRE ATT&CK mapping, across all three log-based pipelines
- [x] Validated against external, independently-authored sample logs
- [x] Streamlit dashboard for browsing incidents across all four pipelines
- [x] LLM triage integration for the packet-level (tshark) pipeline
- [ ] Prompt-injection testing against the LLM triage layer (can a malicious log line hijack the summarizer?)
- [ ] GitHub Actions CI to run the test suite automatically on every push
- [ ] Index connections by (IP, port) in `detect_incomplete_handshakes` to scale beyond small captures

## Tech stack

Python, pandas, scikit-learn, pytest, Ollama (Llama 3.2), Streamlit (planned), VirtualBox, Kali Linux, Ubuntu Server 24.04, Docker, Hydra, nmap, gobuster, tshark, hping3, OWASP Juice Shop

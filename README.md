<div align="center">

<pre>
███╗   ██╗███████╗████████╗██████╗  ██████╗ ███╗   ██╗
████╗  ██║██╔════╝╚══██╔══╝██╔══██╗██╔═══██╗████╗  ██║
██╔██╗ ██║█████╗     ██║   ██████╔╝██║   ██║██╔██╗ ██║
██║╚██╗██║██╔════╝   ██║   ██╔══██╗██║   ██║██║╚██╗██║
██║ ╚████║███████╗   ██║   ██║  ██║╚██████╔╝██║ ╚████║
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝
<img src="assets/netron.png" alt="Netron" width="120">

</pre>

**Real-time network monitoring, vulnerability detection & traffic analysis dashboard**

</div>

---

## 📸 Dashboard

![Netron Dashboard](dashboard.png)

---

## ✨ Features

- 🌐 **Live Network Map** — Interactive node graph with TCP/UDP/ICMP/ICMPv6/ARP traffic visualization
- 📡 **Device Discovery** — Auto-detects all devices on the local subnet with OS
  and vendor fingerprinting. Names come from reverse DNS first, then the host's
  own mDNS and NetBIOS answers, so devices without PTR records still get a real
  name. Vendors come from the built-in OUI table plus the vendor APIs; a banner
  string like `lighttpd` is never reported as a manufacturer, and a vendor that
  sells several product lines (Apple, Samsung, HP) does not get a guessed
  device type — type comes from OUI product line, hostname, open ports and OS
- ⚡ **Internet Speed & Latency** — Real download/upload/ping/jitter measurement. The
  test runs in a background thread and streams its phase, progress and live numbers to
  the panel, so it finishes in 15–30 s with visible progress instead of blocking on one
  request. Download uses four parallel TLS streams (a single stream is bounded by the
  TCP receive window and under-reports: measured 3.2 vs 9.8 Mbps on the same link);
  ping is the median TCP handshake RTT with DNS resolved outside the timed section;
  jitter is the mean difference between consecutive samples. `speedtest-cli` is used
  when installed. If nothing can be reached the panel says so rather than showing a
  made-up number
- 🚨 **Alert Engine** — 54 detection rules over live traffic, host auth logs and
  scan results (42 packet-capture, 4 auth-log, 5 Domain-Controller audit, and 3
  across the DNS-feed, inventory and scan rules). Every alert carries an ATT&CK technique id and
  a suggested response action; repeats are deduplicated, rate-limited and
  correlated into incidents. Rules whose telemetry is unavailable are listed as
  *inactive with the reason* instead of firing blind — the five account-level
  identity rules (Kerberoasting, AS-REP roasting, LDAP/SMB signing policy, NTLM
  relay) need Domain Controller audit logs this host cannot read, so they say so
- 🎯 **ATT&CK Coverage** — The technique table is derived from the rule catalog
  that actually runs: per technique it shows how many rules are active, how many
  fired, and the reason for each inactive one. Nothing is marked covered because
  a technique sounds supported
- 🔐 **Kerberos & LDAP inspection** — The ticketing and directory parsers read the
  real wire fields: a TGS-REQ for a service SPN requesting RC4 (etype 23) raises
  Kerberoasting, machine accounts (`NAME$`) are excluded because their keys rotate,
  and a simple (cleartext) LDAP bind is flagged while SASL binds are not
- 📡 **Live Traffic** — Wireshark-style table of every observed packet/flow
  (protocol, source, destination, port, flags, size, TLS SNI, DNS question) with
  protocol filters and pause/live toggle
- 🛡️ **Vulnerabilities** — Network-wide exposure list built from the open ports
  Netron actually saw, with per-port risk notes and severity counts. Every online
  device is swept in parallel on a fixed cadence, and the panel states how many
  devices were assessed out of how many are known
- 🧮 **CVSS v3.1 scoring** — Each finding carries a real CVSS v3.1 base score
  computed with the specification formula from an exposure vector for that
  service (e.g. internet-facing RDP vs. a local-only print daemon), shown with its
  vector string and the rationale for every metric. This is an **exposure
  assessment, not a CVE score**: no CVE id is attached and nothing is claimed to
  be exploitable
- 📄 **Pentest reports** — Each scan session produces a printable HTML report and a
  PDF (written directly, no extra dependency) with the engagement name, scope,
  every finding, its CVSS vector, remediation state and owner
- 🔁 **Remediation tracker** — Findings are keyed by `host|port|service`, so the
  state (`open`, `acknowledged`, `in_progress`, `fixed`, `risk_accepted`), the
  owner and the note survive re-scans; every change is kept in a history
- 🧷 **Scope allowlisting** — Scans only ever touch authorized subnets. The scope
  comes from `NETRON_SCOPE` (comma-separated CIDRs), else the saved scope file,
  else the detected local subnet; sweeps and manual rescans outside it are refused
  and every refusal is recorded with target, reason and timestamp so the operator
  can prove nothing left the approved range
- 🧭 **Open Ports** — Every host/port pair discovered on the subnet, filterable by
  port or service, flagged when the service is risky
- 📊 **Bandwidth Monitor** — Per-device byte totals, 60-second windows and learned
  host baselines from captured packets (root + Scapy), plus top flows. In psutil
  mode there are no packet bytes to count, so the panel shows zero rather than an
  estimate
- 🧬 **Passive fingerprinting with confidence** — The OS verdict is scored from
  independent evidence (TTL, banner, DHCP fingerprint, service set) and reports
  the percentage of weighted signals that agree plus what contradicts it, instead
  of a bare guess. The DHCP library classifies clients from option 60 (the verbatim
  vendor-class string) and the option-55 parameter request list, keeps unrecognised
  signatures counted for an operator to label, and never invents a label
- 🏷️ **Asset criticality tagging** — Blue teams can set criticality, owner, tags and
  a required justification per asset; the change history (who, when, before/after)
  is stored with the inventory
- 📈 **Per-host trends** — A ring buffer samples each host once a minute (bytes in/
  out, open ports, finding count) and persists across restarts, so the device modal
  can chart history rather than only the last 60 seconds
- 🧩 **Incident timeline** — Correlated alerts open as a chronological timeline with
  the technique, rule and host that produced each one
- 🌓 **Dark / light theme** — One variable set, two palettes, remembered per browser;
  charts and canvases are re-themed with the page
- 🖥️ **Multi-view Sidebar** — Overview, Devices, Live Traffic, Alerts,
  Vulnerabilities, Open Ports, Bandwidth, Activities, Reports, Incidents, ATT&CK

---

## 🚀 Installation

### 1. Clone the Repository

```bash
git clone https://github.com/zeromalops/netron.git
```

### 2. Navigate into the Project

```bash
cd netron
```

### 3. Create and Activate a Virtual Environment

No virtual environment is included in the repo — create one first.

```bash
python3 -m venv venv
source venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## ▶️ Usage

Run the server with `sudo` — that is the full-feature mode: live packet capture
via Scapy (all 42 capture rules, per-device bandwidth from real packet bytes,
RTP/RTCP media labelling), plus OS detection and ARP-based device discovery.

```bash
sudo python3 netron.py
```

Without `sudo` Netron still starts and detects devices, but capture falls back to
psutil flow polling: no packet payloads, so bandwidth and the capture-based rules
show as unavailable instead of estimated.

Then open your browser and navigate to:

```
http://localhost:5000
```

State lives in `.cache/` next to the script (inventory, sessions and their
findings, trend samples, the DHCP library, the scope file). Useful environment
variables: `NETRON_PORT`, `NETRON_HOST`, `NETRON_SCOPE` (authorized CIDRs),
`NETRON_SESSIONS`, `NETRON_TRENDS`, `NETRON_DHCP_LIBRARY`, `NETRON_AUTH_LOG`.

---

## ⚙️ Requirements

- Python 3.8 or higher (a C compiler may be needed if no `netifaces` wheel
  exists for your interpreter)
- A virtual environment (`venv`) — create one as shown above
- Network interface with access to the local subnet
- Root / Administrator privileges recommended for full packet capture and the
  network-wide detection rules (root + Scapy: IPv4/IPv6/ARP with TCP, UDP, ICMP,
  ICMPv6 and other Internet protocols; without root, psutil mode reports TCP/UDP
  flows only and the capture-based rules show as inactive)

### ⚠️ Security Note

Netron is a **local network tool**. The dashboard has no login — anyone
who can reach the host on the configured port can view everything. Actions that
change state (rescan, block/unblock, speedtest) require a per-run token that the
dashboard injects into the page, which stops plain cross-site requests but is
**not** authentication: the token ships with the page. Keep it on a trusted
network, and prefer binding via `NETRON_HOST=127.0.0.1` when you don't need
remote access (the startup banner prints the address actually bound).

---

## 🤝 Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you'd like to change.

---

## 📄 License

MIT © [github.com/zeromalops](https://github.com/zeromalops) — see [LICENSE](LICENSE).

---

<div align="center">
<sub>Built with 🖤 for network defenders and red teamers</sub>
</div>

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

- 🌐 **Live Network Map** — Interactive node graph of TCP/UDP/ICMP/ICMPv6/ARP traffic
- 📡 **Device Discovery** — Subnet sweep with OS, vendor and name fingerprinting
- ⚡ **Internet Speed & Latency** — Real download/upload/ping/jitter, streamed live
- 🚨 **Alert Engine** — 54 rules (42 capture, 4 auth-log, 5 DC audit, 3 feed/inventory/scan)
  with ATT&CK ids; unavailable rules are listed inactive with the reason
- 🎯 **ATT&CK Coverage** — Per-technique active rule and hit counts, from the rules that run
- 🔐 **Kerberos & LDAP inspection** — Real TGS-REQ/SPN and bind parsing; flags Kerberoasting
  for RC4 service tickets (never `NAME$` machine accounts) and cleartext LDAP binds,
  while SASL binds are not flagged
- 📡 **Live Traffic** — Wireshark-style packet table with protocol filters, TLS SNI, DNS
  questions and RTP/RTCP labels (TCP/UDP flows only without root)
- 🛡️ **Vulnerabilities** — Exposure list from the open ports actually seen, with risk notes
- 🧮 **CVSS v3.1 scoring** — Spec base score per finding with vector and rationale; an exposure
  assessment, not a CVE score
- 📄 **Pentest reports** — HTML and PDF per scan session: scope, findings, CVSS, remediation
- 🔁 **Remediation tracker** — State, owner and notes that survive re-scans, with change history
- 🧷 **Scope allowlisting** — Sweeps and rescans outside authorized subnets are refused and logged
- 🛑 **Device blocking** — iptables/ebtables/arptables block per host; refused with 403 when not
  root instead of showing a block that was never applied
- 🧭 **Open Ports** — Every host/port pair, filterable and flagged when risky
- 📊 **Bandwidth Monitor** — Per-device totals and top flows from captured packets (zero,
  not estimated, without packet capture)
- 🧬 **Passive fingerprinting** — OS confidence from weighted evidence, plus a DHCP signature
  view where unrecognised clients can be named from the UI
- 🏷️ **Asset criticality tagging** — Criticality, owner, tags and justification, with audit history
- 📈 **Per-host trends** — One sample per host per minute, persisted across restarts
- 🧩 **Incident timeline** — Correlated alerts shown chronologically
- 🌓 **Dark / light theme** — Toggle, remembered per browser
- 🖥️ **Multi-view Sidebar** — Overview, Devices, Live Traffic, Alerts, Vulnerabilities, Open Ports,
  Bandwidth, Activities, Reports, Incidents, ATT&CK
- 🚀 **Large networks** — A bounded deep-scan queue, a re-identification window that widens with
  fleet size, and a device table that lists the first 400 hosts and says how many it left out

---

## 🚀 Installation

### 1. Clone the Repository

```bash
git clone https://github.com/maulezero/netron.git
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
sudo venv/bin/python netron.py
```

Use the venv's interpreter with `sudo` (`sudo python3` would drop the virtual
environment and miss the installed packages).

Without `sudo` Netron still starts and detects devices, but capture falls back to
psutil flow polling: no packet payloads, so bandwidth and the capture-based rules
show as unavailable instead of estimated.

Then open your browser and navigate to:

```
http://localhost:5000
```

The server binds `0.0.0.0` (all interfaces) by default; set `NETRON_HOST=127.0.0.1`
to keep it local.

State lives in `.cache/` next to the script (inventory, sessions and their
findings, trend samples, DHCP library, scope file). Useful environment variables:
`NETRON_PORT`, `NETRON_HOST`, `NETRON_SCOPE` (authorized CIDRs),
`NETRON_SCOPE_FILE`, `NETRON_SESSIONS`, `NETRON_TRENDS`, `NETRON_DHCP_LIBRARY`,
`NETRON_AUTH_LOG`.

Deep identification runs through a bounded queue, and the re-identification
window (`NETRON_ID_INTERVAL`, default 300 s) is stretched on big networks so one
pass can finish: the window is the larger of the floor and 1.25× the measured
pass time (`hosts × per-host cost ÷ scan workers`, `NETRON_SCAN_WORKERS`,
default 24). The Devices table renders the first 400 hosts and prints the total it is not showing, so a fleet of thousands
stays responsive rather than painting every row on every update.

---

## ⚙️ Requirements

- Python 3.9 or higher (Flask 3.1 requires it; a C compiler may be needed if no
  `netifaces` wheel exists for your interpreter)
- A virtual environment (`venv`) — create one as shown above
- Network interface with access to the local subnet
- Root privileges (Linux) recommended for full packet capture and the
  network-wide detection rules (root + Scapy: IPv4/IPv6/ARP with TCP, UDP, ICMP,
  ICMPv6 and other Internet protocols; without root, psutil mode reports TCP/UDP
  flows only and the capture-based rules show as inactive). Device blocking also
  needs the `iptables`/`ebtables`/`arptables` binaries and root: without root it
  returns 403 instead of showing a block that was never applied

### ⚠️ Security Note

Netron is a **local network tool**. The dashboard has no login — anyone
who can reach the host on the configured port can view everything. Actions that
change state (rescan, block/unblock, speedtest, alert acknowledgement, scan
sessions, remediation updates, asset tagging and DHCP labels) require a per-run
token that the dashboard injects into the page and are rejected with **403**
without it; that stops plain cross-site requests but is **not** authentication:
the token ships with the page. Keep it on a trusted
network, and prefer binding via `NETRON_HOST=127.0.0.1` when you don't need
remote access (the startup banner prints the address actually bound).

---

## 🤝 Contributing

Pull requests are welcome. For major changes, please open an issue first to discuss what you'd like to change.

---

## 📄 License

MIT © [github.com/maulezero](https://github.com/maulezero) — see [LICENSE](LICENSE).

---

<div align="center">
<sub>Built with 🖤 for network defenders and red teamers</sub>
</div>

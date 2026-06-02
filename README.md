# 🔴 Lynx Ransomware — Full CTI Investigation Package
> **TLP:CLEAR | June 2, 2026 | ICD-203 Calibrated**

Full-chain CTI investigation of a real in-the-wild Lynx ransomware sample, conducted through binary reverse engineering, sandbox detonation, PCAP analysis, and multi-platform OSINT infrastructure pivoting. This package is built for SOC analysts, detection engineers, and threat hunters.

---

## ⚡ TL;DR for SOC Analysts

| What | Value |
|---|---|
| **Family** | Lynx Ransomware (INC lineage → Lynx → Sinobi) |
| **Sample SHA256** | `571f5de9dd0d509ed7e5242b9b7473c2b2cbb36ba64d38b32122a0a337d6cf8b` |
| **Live operator server** | `79.143.185.122` (Contabo Frankfurt, **active today**) |
| **Victim portal** | `ransom.it-dep[.]com` |
| **Leak site** | `lynxblog[.]net` (fast-flux, 90+ IPs) |
| **File extension** | `.LYNX` |
| **Crypto** | Curve25519 ECDH + AES-128-CTR, intermittent 1/6 encryption |
| **C2 in PCAP?** | ❌ No — offline encryptor, zero network C2 |
| **VSS evasion** | ✅ Kills shadow copies via `DeviceIoControl` IOCTL — **no vssadmin/wmic** |
| **Attribution** | Likely Russian-speaking RaaS operation (ICD-203) |
| **Blocked?** | Use IOC files in `/iocs/` for immediate firewall/EDR block |

---

## 📁 Repository Structure

```
lynx-ransomware-cti/
│
├── README.md                          ← You are here
│
├── docs/
│   ├── THREAT_PROFILE.md              ← Full threat actor & malware profile
│   ├── BINARY_ANALYSIS.md             ← Deep RE findings (crypto, IOCTL, engine)
│   ├── INFRASTRUCTURE.md              ← Full infra map with pivot methodology
│   ├── ATTRIBUTION.md                 ← Attribution assessment (ICD-203)
│   └── ANALYST_NOTES.md               ← Traps, false positives, caveats
│
├── playbooks/
│   ├── SOC_TRIAGE_PLAYBOOK.md         ← First-responder 30-minute checklist
│   ├── INCIDENT_RESPONSE.md           ← IR steps if Lynx is detected
│   └── HUNTING_GUIDE.md               ← Proactive threat hunt procedures
│
├── yara/
│   ├── lynx_build_campaign.yar        ← Campaign-specific (pubkey + PDB)
│   ├── lynx_family.yar                ← Family-level (CLI flags + strings)
│   ├── lynx_antirecovery.yar          ← IOCTL VSS destruction
│   └── lynx_all.yar                   ← Combined ruleset
│
├── sigma/
│   ├── lynx_cli_execution.yml         ← EDR command-line detection
│   ├── lynx_vss_ioctl.yml             ← VSS destruction via DeviceIoControl
│   ├── lynx_file_extension.yml        ← .LYNX extension creation
│   ├── lynx_service_killer.yml        ← Service termination pattern
│   ├── lynx_safemode_reboot.yml       ← Safe-mode reboot pre-encryption
│   └── lynx_printer_spray.yml         ← Ransom note printer broadcast
│
├── suricata/
│   ├── lynx_panel_etag.rules          ← HTTP ETag fingerprint (live server)
│   ├── lynx_domain_dns.rules          ← DNS-based domain detection
│   └── lynx_all.rules                 ← Combined ruleset
│
├── iocs/
│   ├── hashes.txt                     ← SHA256/MD5 hashes (plain text)
│   ├── ips.txt                        ← IP addresses
│   ├── domains.txt                    ← Domains (defanged)
│   ├── onions.txt                     ← .onion addresses (defanged)
│   ├── fingerprints.txt               ← SSH/TLS/HTTP fingerprints
│   ├── crypto_artifacts.txt           ← Pubkey, PDB, binary strings
│   └── iocs_master.csv                ← All IOCs in CSV format
│
├── hunting/
│   ├── censys_queries.md              ← CenQL hunting queries
│   ├── huntio_queries.md              ← HuntSQL queries
│   ├── virustotal_queries.md          ← VT Intelligence queries
│   ├── anyrun_queries.md              ← ANY.RUN TI Lookup queries
│   └── splunk_kql_queries.md          ← SIEM hunting queries
│
└── stix/
    └── lynx_bundle.json               ← STIX 2.1 IOC bundle
```

---

## 🚨 Immediate Defensive Actions

### Block these IPs NOW
```
79.143.185.122      # Operator VPS — victim portal + panel (LIVE Jun 2026)
```

### Block these domains NOW
```
ransom.it-dep.com
cve.it-dep.com
m.it-dep.com
it-dep.com
lynxblog.net
meradmin.lynxblog.net
```

### Hunt for these in your environment
```
File extension:     .LYNX
Process strings:    --encrypt-network  --load-drives  --safe-mode
Registry note:      Control Panel\Desktop\Wallpaper → background-image.jpg
File:               README.txt (dropped in every encrypted directory)
```

---

## 🔬 Investigation Methodology

This investigation follows the **10-phase From URL to Operator** framework:

| Phase | Status | Output |
|---|---|---|
| 1 — Sandbox detonation + PCAP | ✅ Complete | Zero C2 confirmed, offline encryptor |
| 2 — Sandbox corpus pivoting | ✅ Complete | Family confirmed, INC lineage |
| 3 — Infrastructure pivoting | ✅ Complete | Live server + full infra map |
| 4 — Malware corpus | ✅ Complete | imphash cluster, lineage hashes |
| 5 — Domain + certificate intel | ✅ Complete | CT history, whois, passive DNS |
| 6 — Threat actor correlation | ✅ Complete | Lynx RaaS, INC successor |
| 7 — Operator-level attribution | 🔶 Partial | Personal domains found, identity not resolved |
| 8 — Nationality attribution | 🔶 Partial | Likely Russian-speaking, 2/3 axes |
| 9 — Reporting + calibration | ✅ Complete | This package |
| 10 — Analyst OPSEC | ✅ Applied | Air-gapped RE, passive OSINT only |

**Tools used:** Ghidra, FLOSS, CAPA, Triage, tshark, Censys, Hunt.io, Validin, Silent Push, crt.sh, Validin, YARAify, MalwareBazaar, ThreatFox

---

## 📊 Key Statistics

| Metric | Value |
|---|---|
| Binary functions analyzed | 703 total, 311 library (filtered) |
| Strings extracted (FLOSS) | 701 static + 1 stack + 6 decoded |
| PCAP packets analyzed (detonation 1) | 702 packets |
| PCAP packets analyzed (detonation 2) | 4,195 packets |
| Unique IPs in lynxblog.net fast-flux | 90+ |
| Passive DNS records analyzed | 200+ |
| Certificates analyzed (crt.sh) | 36 (across it-dep.com + anacondasweden.com) |
| Censys services on operator VPS | 14 |
| Onion addresses extracted | 16 (8 chat + 8 blog) |
| YARA rules produced | 4 |
| Sigma rules produced | 6 |
| Suricata rules produced | 4 |

---

## ⚖️ License & Attribution

- **TLP:CLEAR** — redistribute freely with attribution
- All IOCs verified through multiple independent sources
- Corroborated by: Maltrail, usom.gov.tr, @AlvieriD, TheRavenFile
- Sample available on MalwareBazaar: `571f5de9...`

---

*If this helped your team, please contribute back — submit new IOCs to ThreatFox, push YARA improvements to YARAhub.*

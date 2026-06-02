# Lynx Ransomware — Incident Response Playbook
**For use when Lynx is confirmed active in your environment**
**TLP:CLEAR | June 2, 2026**

---

## Phase 1: CONTAIN (0–15 minutes)

### Immediate actions
```
□ Network isolate ALL affected hosts (physical unplug or VLAN isolation)
□ DO NOT reboot — you may be able to dump encryption keys from memory
□ Pause all cloud sync (OneDrive, Dropbox, SharePoint) to prevent cloud encryption
□ Disable VPN split-tunneling if encryption may have reached cloud storage
□ Alert CISO / IR lead / legal immediately
□ Initiate call bridge for incident team
```

### Scope the blast radius
```
□ Query EDR for hosts that have created .LYNX files (last 24 hours)
□ Query EDR for hosts that ran processes with Lynx CLI flags
□ Check network shares for .LYNX extension files
□ Check backup systems — are they online and accessible?
□ Check domain controllers for lateral movement indicators (Event ID 4648, 4624 Type 3)
```

---

## Phase 2: INVESTIGATE (15 minutes – 4 hours)

### Patient zero identification

```powershell
# On affected host — find earliest .LYNX file
Get-ChildItem -Path C:\ -Recurse -Filter "*.LYNX" -ErrorAction SilentlyContinue |
  Sort-Object CreationTime | Select-Object -First 1

# Find process that created .LYNX files
# (EDR query — MDE example)
DeviceFileEvents
| where FileExtension == "LYNX"
| summarize first_creation=min(Timestamp) by DeviceName, InitiatingProcessFileName, InitiatingProcessParentFileName
| order by first_creation asc
| take 10
```

### Initial access vector analysis

Common Lynx initial access vectors (check in order):
```
□ Phishing email with malicious attachment/link
□ RDP brute force / credential stuffing (check :3389 logs)
□ VPN credential compromise (check VPN logs for unusual source IPs)
□ Exploited public-facing application (check web server logs)
□ Supply chain compromise (check recent software installs)
□ Purchased access from IAB (Initial Access Broker)
```

### Pre-encryption activity (Lynx affiliates typically do this)
```
□ Check for Rclone installation/execution (data exfiltration tool)
□ Check for WinSCP / FileZilla / FTP client use
□ Check for unusual outbound data volume (24–72 hours before encryption)
□ Check for new user account creation
□ Check for BloodHound / SharpHound execution
□ Check for Cobalt Strike / Brute Ratel / Sliver beacons
□ Check for Mimikatz / credential harvesting tools
□ Check for privilege escalation events (Event ID 4672)
```

### Exfiltration assessment
```
□ Identify what data was accessed before encryption
□ Pull file server access logs for the 72 hours preceding encryption
□ Check DLP logs if available
□ Assume all data on encrypted systems is in threat actor's hands
□ Check if your data appears on lynxblog.net or onion equivalents
   (Monitor: lynxblog.net and lynxblogxstgzsarfyk2pvhdv45igghb4zmthnzmsipzeoduruz3xwqd.onion)
```

---

## Phase 3: ERADICATE (4 hours – 48 hours)

### Recovery options assessment

| Recovery Path | Viable? | Notes |
|---|---|---|
| Clean backups | Best option | Verify integrity before restoring |
| VSS shadow copies | ❌ Unlikely | Lynx destroys VSS on execution |
| File carving (partial) | ✅ For large files | ~5/6 of large files remains plaintext |
| Decryptor (paid) | Legal/ethical decision | No guarantee operator provides working tool |
| Decryptor (free) | ❌ Not available | No known flaw in Lynx crypto |

### Backup validation
```
□ Test restore of backup to isolated environment BEFORE touching production
□ Verify backup predates patient zero's earliest .LYNX file timestamp
□ Scan restored data with multiple AV engines before returning to production
□ Verify backup systems were not themselves encrypted
```

### Partial recovery procedure (large files)
```
Files encrypted by Lynx follow the pattern: 1 MB encrypted, 5 MB plaintext, repeat.

1. Identify large files worth carving (>6 MB benefit most)
2. Run PhotoRec against .LYNX files in read-only mode
3. Use file signatures to identify recoverable regions
4. For databases specifically: SQL Server .mdf files often recover
   with SQL Server repair tools even partially encrypted
```

### Environment rebuild checklist
```
□ Rebuild from known-good images, not in-place remediation
□ Rotate ALL credentials (AD, service accounts, VPN, cloud, email)
□ Rotate API keys and certificates
□ Reset Kerberos KRBTGT (twice, with replication delay between)
□ Audit and remove unauthorized admin accounts
□ Patch the initial access vector before reconnecting
□ Implement network segmentation improvements
□ Deploy EDR on all endpoints before reconnection
```

---

## Phase 4: RECOVER (48 hours onward)

### Notification obligations
```
□ Legal: determine breach notification requirements for your jurisdiction
□ GDPR: 72-hour notification window if EU data involved
□ HIPAA: 60-day notification if US health data involved
□ SEC: 4-day Form 8-K if material cybersecurity incident (US public companies)
□ Cyber insurance: notify insurer as required by policy
□ Regulators: sector-specific requirements (banking, healthcare, etc.)
```

### Law enforcement referral
```
□ FBI IC3 (US): https://ic3.gov
□ CISA (US): report@cisa.gov
□ Action Fraud (UK): https://actionfraud.police.uk
□ National CERT: contact your country's CERT
```

### Post-incident IOC sharing
```
□ ThreatFox: submit any new Lynx IOCs discovered
□ ISAC: share sanitized IOCs with your sector ISAC
□ MISP: if your org runs MISP, add confirmed IOCs
□ Internal: update firewall/EDR rules with any new infrastructure found
```

---

## Phase 5: POST-INCIDENT IMPROVEMENTS

### Detection gaps to address
```
□ Deploy kernel-level VSS/DeviceIoControl monitoring
   (Lynx bypasses vssadmin-based rules entirely)
□ Alert on mass .LYNX extension creation (threshold: >10 files in 60s)
□ Alert on mass README.txt creation (threshold: >5 files in 60s)
□ Alert on wallpaper registry key modification from non-UI process
□ Alert on bulk service stop events (>3 services in 30s)
□ Alert on MoveFileExW calls with extension addition pattern
□ Block known Lynx CLI flags in application control policy
```

### Architecture improvements
```
□ Immutable backup storage (WORM / air-gapped)
□ Network segmentation to limit ransomware spread to shares
□ Privileged Access Workstations for admin tasks
□ MFA on VPN, RDP, and admin portals
□ Application whitelisting on servers
□ EDR with behavioral analysis on all endpoints
□ DNS filtering to block known malicious domains
```

---

## Key Contacts & Resources

| Resource | URL/Contact |
|---|---|
| CISA Ransomware Guide | https://www.cisa.gov/stopransomware |
| No More Ransom | https://nomoreransom.org |
| FBI Ransomware Resources | https://fbi.gov/investigate/cyber |
| MalwareBazaar (submit sample) | https://bazaar.abuse.ch |
| ThreatFox (submit IOCs) | https://threatfox.abuse.ch |
| Lynx IOCs (this repo) | https://github.com/[your-repo]/lynx-ransomware-cti |

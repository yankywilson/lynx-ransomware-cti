# SOC Triage Playbook — Lynx Ransomware
**Use this if you suspect Lynx is active in your environment.**

---

## ⏱️ First 30 Minutes

### Minute 0–5: Confirm Family

Check for these indicators on the suspected host:

```powershell
# Check for .LYNX files
Get-ChildItem -Path C:\ -Recurse -Filter "*.LYNX" -ErrorAction SilentlyContinue | Select-Object -First 20

# Check for README.txt drop pattern
Get-ChildItem -Path C:\ -Recurse -Filter "README.txt" -ErrorAction SilentlyContinue | Select-Object -First 20

# Check wallpaper change
Get-ItemProperty "HKCU:\Control Panel\Desktop" -Name Wallpaper | Select-Object Wallpaper

# Check for background-image.jpg
Get-ChildItem -Path C:\ -Recurse -Filter "background-image.jpg" -ErrorAction SilentlyContinue
```

If you see `.LYNX` files AND `README.txt` drop AND wallpaper change → **confirmed Lynx**.

---

### Minute 5–10: Isolate

```
1. Network isolate the host IMMEDIATELY — unplug or firewall at switch level
2. DO NOT reboot — memory forensics may recover encryption keys (ephemeral per-file)
3. DO NOT run antivirus scan yet — preserve volatile state
4. Take a memory dump: winpmem.exe -o memory.dmp
5. Preserve VSS if any remain: vssadmin list shadows
```

> ⚠️ **Lynx kills VSS via kernel IOCTL, not vssadmin.** Standard VSS backup recovery likely already destroyed.

---

### Minute 10–15: Scope

```powershell
# How many files encrypted?
Get-ChildItem -Path C:\ -Recurse -Filter "*.LYNX" -ErrorAction SilentlyContinue | Measure-Object

# When did encryption start? (earliest .LYNX file)
Get-ChildItem -Path C:\ -Recurse -Filter "*.LYNX" -ErrorAction SilentlyContinue |
  Sort-Object CreationTime | Select-Object -First 1 FullName, CreationTime

# Network shares at risk
net share

# Check for lateral movement indicators
Get-EventLog -LogName Security -InstanceId 4624 -Newest 100 |
  Where-Object {$_.ReplacementStrings[8] -eq "3"} | # Type 3 = network logon
  Select-Object TimeGenerated, @{N="User";E={$_.ReplacementStrings[5]}},
                @{N="Source";E={$_.ReplacementStrings[18]}}
```

---

### Minute 15–20: Hunt Sibling Hosts

```powershell
# Check for lateral movement from this host
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4648} -MaxEvents 100 |
  Select-Object TimeCreated, Message

# Check for PsExec / WMI remote execution
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 50 |
  Where-Object {$_.Message -match "psexec|wmi|svc"}
```

Check your EDR for the process that dropped `.LYNX` files — trace it back to the initial access vector.

---

### Minute 20–25: Evidence Collection

```
Collect (in order of volatility):
1. Memory dump (winpmem)
2. Running processes snapshot: tasklist /v > processes.txt
3. Network connections: netstat -anob > netstat.txt
4. Prefetch: copy C:\Windows\Prefetch\* to evidence drive
5. Event logs: wevtutil epl Security security.evtx
6. Ransom note: copy README.txt to evidence
7. Sample: copy one .LYNX file + original (if recoverable)
```

---

### Minute 25–30: Containment Decisions

| Question | Action |
|---|---|
| Is encryption still running? | Kill the process, isolate immediately |
| Are network shares encrypted? | Check all mapped drives |
| Is this a domain-joined host? | Check DC for lateral movement |
| Do you have clean backups? | Verify backup integrity BEFORE assuming clean |
| Any cloud sync (OneDrive/Dropbox)? | Pause sync immediately to prevent propagation |

---

## 🔍 EDR Hunt Queries

### Microsoft Defender for Endpoint (KQL)

```kql
// Detect Lynx CLI execution
DeviceProcessEvents
| where ProcessCommandLine has_any (
    "--encrypt-network", "--load-drives", "--safe-mode",
    "--hide-cmd", "--stop-processes", "--kill"
)
| project Timestamp, DeviceName, AccountName, FileName,
          ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc

// Detect .LYNX file creation
DeviceFileEvents
| where FileExtension == "LYNX"
| project Timestamp, DeviceName, FileName, FolderPath,
          InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc

// Detect README.txt mass drop (ransomware note pattern)
DeviceFileEvents
| where FileName == "README.txt"
| summarize count() by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1m)
| where count_ > 5
| order by count_ desc

// Detect DeviceIoControl on volume (VSS IOCTL)
DeviceEvents
| where ActionType == "DeviceIoControlRequested"
| where AdditionalFields contains "VolSnap" or AdditionalFields contains "53C028"
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, AdditionalFields

// Detect wallpaper modification
DeviceRegistryEvents
| where RegistryKey has "Control Panel\\Desktop"
| where RegistryValueName == "Wallpaper"
| project Timestamp, DeviceName, RegistryValueData, InitiatingProcessFileName

// Detect printer spooling of ransom note
DeviceEvents
| where ActionType == "PrintJobCreated"
| where InitiatingProcessFileName !in ("WINWORD.EXE", "EXCEL.EXE", "chrome.exe", "firefox.exe", "OUTLOOK.EXE")
| project Timestamp, DeviceName, InitiatingProcessFileName, AdditionalFields
```

### Splunk

```spl
// Lynx CLI execution
index=endpoint sourcetype=sysmon EventCode=1
| where like(CommandLine, "%-encrypt-network%")
   OR like(CommandLine, "%-load-drives%")
   OR like(CommandLine, "%-safe-mode%")
   OR like(CommandLine, "%-hide-cmd%")
| table _time, host, user, Image, CommandLine, ParentImage

// LYNX file extension
index=endpoint sourcetype=sysmon EventCode=11
TargetFilename="*.LYNX"
| stats count by host, TargetFilename, Image
| sort -count

// Mass README.txt creation
index=endpoint sourcetype=sysmon EventCode=11
TargetFilename="*\\README.txt"
| bucket _time span=1m
| stats count by _time, host, Image
| where count > 10
| sort -count

// Network connections to Lynx infrastructure
index=network
| where dest_ip="79.143.185.122"
   OR dest_host IN ("ransom.it-dep.com", "cve.it-dep.com", "m.it-dep.com", "lynxblog.net")
| table _time, src_ip, src_host, dest_ip, dest_host, dest_port
```

### Elastic/EQL

```eql
// Lynx execution pattern
sequence by host.name [
  process where process.args : (
    "--encrypt-network", "--load-drives", "--safe-mode",
    "--kill", "--stop-processes"
  )
] [
  file where file.extension : "LYNX"
] [
  file where file.name : "README.txt"
]

// VSS destruction
process where process.name == "svchost.exe"
  and process.parent.name != "services.exe"
  and process.args contains "VolSnap"
```

---

## 📋 Victim ID Extraction

Each Lynx infection generates a unique victim ID. Extract it from the ransom note:

```powershell
# Find and display victim ID from README.txt
Get-ChildItem -Path C:\ -Recurse -Filter "README.txt" -ErrorAction SilentlyContinue |
  Select-Object -First 1 |
  Get-Content |
  Select-String "ID|~"
```

The victim ID format is a 24-character hex string (e.g., `66b33295a3128b53533bd263`). Record this for the incident report — it's what the operator uses to identify you on their portal.

---

## 🔑 Partial Recovery Options

Lynx uses **intermittent encryption** — it encrypts approximately **1/6 of each file's body**.

- Small files (< 6x one encryption unit): likely fully encrypted → not recoverable
- Large files (databases, VMs, archives): up to **5/6 of content remains plaintext** in the file
- File carving tools (PhotoRec, Foremost, TestDisk) may recover significant data from large files
- The file **footer** (last 116 bytes) contains encrypted key material — do not truncate files before analysis

> ❌ Private key recovery through reverse engineering: **not possible**. The operator's private key is never in the binary.

---

## 📞 Escalation Contacts

| Situation | Contact |
|---|---|
| Active encryption in progress | IR team + isolate NOW |
| Data on Lynx leak site | Legal + PR team immediately |
| Law enforcement referral | FBI IC3 (US), Action Fraud (UK), national CERT |
| Sample submission | MalwareBazaar, ThreatFox |
| IOC sharing | ThreatFox, MISP instance |

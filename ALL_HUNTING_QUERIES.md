# Lynx Ransomware — Threat Hunting Query Reference
# TLP:CLEAR | June 2, 2026
# Reference: https://github.com/[your-repo]/lynx-ransomware-cti

---

## Censys (CenQL — Platform)

### Find operator VPS by self-signed cert (high confidence)
```
host.services.tls.certificates.leaf_data.fingerprint_sha256: "c1dd377b16be897636a006c32924e4ccd2396a1c592d48ac5dfcb250f09931f5"
```

### Find sibling servers by panel ETag
```
web.endpoints.http.headers: (key: "ETag" and value: "4be-6252baa087061")
```

### Find by SSH host key (operator-unique)
```
host.services.ssh.server_host_key.fingerprint_sha256: "1a0719f5a605ad10aaf7fd5cf88486eb9dd387845e3c9830e175e310c1cc6fe2"
```

### Find myVesta panel servers (broader hunt)
```
host.services.http.response.favicons.md5_hash: "68b329da9893e34099c7d8ad5cb9c940"
and host.services.port: 8083
```

### Find by domain resolution
```
host.dns.names: "ransom.it-dep.com"
host.dns.names: "cve.it-dep.com"
```

### Pivot /24 around operator VPS
```
host.ip: 79.143.184.0/23
```

---

## Hunt.io (HuntSQL)

### HTTP observations on operator VPS
```sql
SELECT ip, port, timestamp, header.raw FROM http
WHERE ip == '79.143.185.122' AND timestamp > NOW - 6 MONTH
LIMIT 200;
```

### ETag sweep — find sibling servers serving same panel
```sql
SELECT ip, port, timestamp FROM http
WHERE etag_header == 'W/"4be-6252baa087061"'
AND timestamp > NOW - 6 MONTH
LIMIT 100;
```

```sql
SELECT ip, port, timestamp FROM http
WHERE etag_header == '"43e-6249adf3a1b20-gzip"'
AND timestamp > NOW - 6 MONTH
LIMIT 100;
```

### Whois on operator domains (one at a time)
```sql
SELECT * FROM whois WHERE domain == 'examexcel.com' LIMIT 5;
SELECT * FROM whois WHERE domain == 'it-dep.com' LIMIT 5;
```

### Open directory hunt (check for exfil staging)
```sql
SELECT host, path, filename FROM open_directories
WHERE host == '79.143.185.122'
LIMIT 100;
```

### Protocol banner pivot
```sql
SELECT ip, port, timestamp, banner FROM protocol
WHERE ip == '79.143.185.122'
AND timestamp > NOW - 6 MONTH
LIMIT 100;
```

---

## VirusTotal Intelligence

### Campaign pubkey content search (finds sibling samples)
```
content:"8SPEMzUSI5vf/cJjobbBepBaX7XT6QT1J8MnZ+IEG3g="
```

### PDB path search
```
content:"E:\\Lynx\\Release\\Lynx.pdb"
```

### imphash cluster
```
imphash:b236e3a7e5fec7df716fb0039d0fca72
```

### Domain/IP infrastructure
```
entity:domain domain:lynxblog.net
entity:ip ip:79.143.185.122
entity:domain domain:it-dep.com
```

### File extension hunt
```
name:.LYNX type:file
```

---

## ANY.RUN TI Lookup

### Samples contacting operator VPS
```
destinationIP:"79.143.185.122"
```

### Samples with Lynx family tag
```
threatName:"lynx"
```

### Combined: Lynx + network share encryption
```
threatName:"lynx" AND mitreId:"T1135"
```

### Samples dropping .LYNX files
```
fileExtension:"LYNX"
```

### Ransom note pattern
```
filePath:"*\\README.txt" AND threatName:"lynx"
```

---

## Triage (tria.ge)

### All Lynx-tagged samples
```
family:lynx
```

### Samples contacting operator VPS
```
ip:79.143.185.122
```

### Samples with .LYNX extension created
```
signature:ransomware family:lynx
```

---

## MalwareBazaar / ThreatFox (abuse.ch)

### Search sample
```
hash:571f5de9dd0d509ed7e5242b9b7473c2b2cbb36ba64d38b32122a0a337d6cf8b
```

### Search by tag
```
tag:lynx
tag:INC
```

### ThreatFox IOC search
```
ioc:79.143.185.122
ioc:lynxblog.net
ioc:ransom.it-dep.com
```

---

## Validin Passive DNS

### Current resolution of operator domains
```
https://app.validin.com/detail?find=ransom.it-dep.com&type=dom
https://app.validin.com/detail?find=lynxblog.net&type=dom
https://app.validin.com/detail?find=79.143.185.122&type=ip4
```

### Historical pivot on older IPs
```
https://app.validin.com/detail?find=79.143.180.217&type=ip4
```

---

## Microsoft Defender for Endpoint (KQL)

### Hunt for Lynx execution across fleet
```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where ProcessCommandLine has_any (
    "--encrypt-network", "--load-drives", "--safe-mode",
    "--hide-cmd", "--stop-processes", "--kill", "--no-print"
)
| project Timestamp, DeviceName, AccountName,
          FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

### Hunt for .LYNX files created
```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where FileExtension == "LYNX"
| summarize count() by DeviceName, InitiatingProcessFileName, bin(Timestamp, 1h)
| order by count_ desc
```

### Hunt for connections to Lynx infrastructure
```kql
DeviceNetworkEvents
| where Timestamp > ago(30d)
| where RemoteIP == "79.143.185.122"
    or RemoteUrl has_any ("lynxblog.net", "ransom.it-dep.com", "cve.it-dep.com", "m.it-dep.com")
| project Timestamp, DeviceName, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName
```

### Hunt for VSS-targeted DeviceIoControl
```kql
DeviceEvents
| where Timestamp > ago(30d)
| where ActionType == "DeviceIoControlRequested"
| where AdditionalFields has "VolSnap"
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, AdditionalFields
```

---

## Splunk SPL

### Lynx execution
```spl
index=endpoint sourcetype=sysmon EventCode=1 earliest=-30d
| where match(CommandLine, "--encrypt-network|--load-drives|--safe-mode|--kill|--hide-cmd")
| table _time, host, user, Image, CommandLine, ParentImage
| sort -_time
```

### .LYNX file creation rate
```spl
index=endpoint sourcetype=sysmon EventCode=11 earliest=-24h
TargetFilename="*.LYNX"
| bucket _time span=5m
| stats count by _time, host, Image
| where count > 0
| sort -_time
```

### README.txt mass drop
```spl
index=endpoint sourcetype=sysmon EventCode=11 earliest=-24h
TargetFilename="*\\README.txt"
| bucket _time span=1m
| stats count by _time, host, Image
| where count > 5
| sort -_time
```

### Network connections to Lynx infrastructure
```spl
index=network earliest=-30d
(dest_ip="79.143.185.122"
 OR dest_host IN ("lynxblog.net", "ransom.it-dep.com", "cve.it-dep.com", "m.it-dep.com", "it-dep.com"))
| table _time, src_ip, src_host, dest_ip, dest_host, dest_port, bytes_out
| sort -_time
```

---

## crt.sh — Certificate Transparency

### All subdomains of operator domain
```
https://crt.sh/?q=%25.it-dep.com&output=json
https://crt.sh/?q=%25.lynxblog.net&output=json
```

### Historical cert timeline
```
https://crt.sh/?q=it-dep.com&output=json
```

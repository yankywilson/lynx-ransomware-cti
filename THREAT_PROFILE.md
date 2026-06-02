# Lynx Ransomware — Threat Profile
**Last updated: June 2, 2026 | TLP:CLEAR**

---

## Overview

Lynx is a ransomware-as-a-service (RaaS) operation that emerged in mid-2024 as a direct successor to **INC ransomware**. The codebase was sold by the actor "salfetka" for $300,000 USD to three buyers. Lynx subsequently evolved into **Sinobi**, maintaining approximately 63% function similarity with Lynx and 70% with INC.

---

## Lineage

```
INC Ransomware (original)
    │
    │  Code sold by "salfetka" for $300K to 3 buyers
    │  ~70% function similarity conserved
    ▼
Lynx Ransomware (mid-2024)
    │
    │  ~63% function similarity conserved
    ▼
Sinobi Ransomware (successor)
```

**Key conserved component:** AES-128-CTR + Curve25519 Donna cryptographic core. This is unchanged across all three generations — it is the family fingerprint.

---

## Targeting Profile

- **Sector:** No sector restriction. Targets enterprises across all verticals.
- **Geography:** No explicit CIS exclusion identified in this sample's configuration.
- **Size:** Mid-market to enterprise (based on observed victims on leak site).
- **Initial access vector:** Not determined from this sample (offline encryptor — attacker pre-positions manually).
- **Pre-encryption activity:** Manual data exfiltration using tools such as Rclone before deploying encryptor.

---

## Malware Capabilities Matrix

| Capability | Implemented | Method |
|---|---|---|
| File encryption | ✅ | AES-128-CTR, Curve25519 key exchange |
| Intermittent encryption | ✅ | 1/6 coverage — speed optimization |
| Network share encryption | ✅ | `--encrypt-network` flag, WNetOpenEnumW |
| Hidden drive mounting | ✅ | `--load-drives`, SetVolumeMountPointW |
| VSS shadow copy destruction | ✅ | DeviceIoControl IOCTL (no vssadmin) |
| Safe-mode reboot | ✅ | `--safe-mode` flag |
| Service/process termination | ✅ | RestartManager + EnumDependentServicesW |
| Wallpaper replacement | ✅ | SystemParametersInfoW |
| Printer broadcast (note) | ✅ | EnumPrintersW + WritePrinter |
| Console hiding | ✅ | `--hide-cmd` flag |
| Recycle bin clearing | ✅ | SHEmptyRecycleBinA |
| Privilege escalation | ⚠️ | SeTakeOwnershipPrivilege (SetNamedSecurityInfoW) |
| C2 communication | ❌ | Offline encryptor — no network C2 |
| Self-propagation | ❌ | Manual deployment by affiliate |
| Persistence | ❌ | Single-execution encryptor |
| Anti-debug | ⚠️ | IsDebuggerPresent check |
| Anti-VM | ❌ | Not observed |

---

## MITRE ATT&CK Mapping

| Technique | ID | Implementation |
|---|---|---|
| Data Encrypted for Impact | T1486 | AES-128-CTR + Curve25519, .LYNX extension |
| Inhibit System Recovery | T1490 | IOCTL_VOLSNAP_SET_MAX_DIFF_AREA_SIZE, DeviceIoControl |
| Service Stop | T1489 | EnumServicesStatusExW, ControlService(STOP) |
| File and Directory Discovery | T1083 | FindFirstFileW/FindNextFileW recursive |
| Network Share Discovery | T1135 | WNetOpenEnumW, WNetEnumResourceW |
| System Information Discovery | T1082 | GetSystemInfo, GetDriveTypeW |
| Modify Registry | T1112 | Control Panel\Desktop\Wallpaper |
| Impair Defenses | T1562 | VSS destruction via IOCTL |
| Exfiltration (pre-encryption) | T1041 | Likely Rclone (not in this binary) |
| Print Processors | T1547.012 | EnumPrintersW ransom note broadcast |

---

## Cryptographic Implementation Detail

### Key Exchange
- **Algorithm:** Curve25519 ECDH (X25519)
- **Per-file ephemeral key:** Yes — new 32-byte random key per file via CryptGenRandom
- **Clamping:** Standard (`&= 0xF8`, `&= 0x7F | 0x40`)
- **Hardcoded attacker public key:** `8SPEMzUSI5vf/cJjobbBepBaX7XT6QT1J8MnZ+IEG3g=`

### Encryption
- **Algorithm:** AES-128-CTR
- **Key:** Derived from ECDH shared secret
- **Counter:** 16-byte, big-endian increment with carry
- **Mode:** Intermittent — 1 block encrypted, 5 blocks skipped (≈17% coverage)

### File Footer (116 bytes, appended to each encrypted file)
```
Offset  Len  Field
0x00    4    Magic: "LYNX"
0x04    32   Victim ephemeral Curve25519 public key
0x24    32   Encrypted file key / key blob
0x44    32   Additional key material
0x64    16   AES counter / nonce seed
```

### Decryption feasibility
- **Without operator private key:** ❌ Impossible
- **Partial recovery (file carving):** ✅ Feasible for large files (5/6 plaintext)
- **Crypto vulnerability:** None identified. Implementation is sound.

---

## Behavioral Indicators

### Process Activity
```
Parent spawns child with args containing:
  --encrypt-network | --load-drives | --kill | --safe-mode

Child process activity:
  DeviceIoControl to VolSnap device
  EnumServicesStatusExW
  ControlService (SERVICE_CONTROL_STOP)
  MoveFileExW (renames files to .LYNX)
  CreateIoCompletionPort (IOCP for async encryption)
  SetVolumeMountPointW (hidden drive mounting)
  EnumPrintersW + WritePrinter (note to printers)
  SHEmptyRecycleBinA (clears recycle bin)
  SystemParametersInfoW (wallpaper change)
```

### File System Activity
```
Creates:    README.txt in every encrypted directory
Creates:    background-image.jpg (ransom wallpaper)
Renames:    *.* → *.LYNX (via MoveFileExW)
Skips:      windows\, program files\, $RECYCLE.BIN\, appdata\
```

### Registry Activity
```
Sets: HKCU\Control Panel\Desktop\Wallpaper → background-image.jpg
```

### Excluded file targets
```
Services killed before encryption:
  backup, exchange, notepad, microsoft sql server

Directories skipped:
  windows, program files, program files (x86), $RECYCLE.BIN, appdata
```

---

## Operator Infrastructure Summary

### Architecture
```
Victim machine
    │
    │ (no C2 — offline encryption)
    │
    ▼
Victim visits ransom note URL
    │
    ├─► Negotiation: lynxchat*.onion / ransom.it-dep.com
    │
    └─► Public shaming: lynxblog.net / lynxblog*.onion
              │
              └─► Fast-flux: 90+ bulletproof IPs, rotates every 1-7 days
                  Primarily: AS49505 Selectel (RU), AS26383, AS207713 (EE)

Operator manages everything from:
    79.143.185.122 (Contabo vmi464972, stable since Dec 2020)
    └─► myVesta panel :8083
    └─► ransom.it-dep.com → this IP
    └─► cve.it-dep.com   → this IP
```

---

## Published Attribution (Third-Party)

| Source | Attribution Statement |
|---|---|
| Halcyon TRIP | Lynx = INC successor, Russian-speaking RaaS |
| ProvenData | INC/Lynx crypto confirmed, AES-CTR + Curve25519 |
| @AlvieriD | lynxblog.net tagged as INC/Lynx infrastructure |
| TheRavenFile | IOC repository — Lynx domains confirmed |
| Maltrail | inc_ransomware.txt includes lynxblog.net |
| usom.gov.tr | Turkish national CERT — lynxblog.net malicious |

---

## References

- MalwareBazaar: `571f5de9dd0d509ed7e5242b9b7473c2b2cbb36ba64d38b32122a0a337d6cf8b`
- Malpedia: [Lynx](https://malpedia.caad.fkie.fraunhofer.de/details/win.lynx)
- MITRE ATT&CK: [T1486](https://attack.mitre.org/techniques/T1486/), [T1490](https://attack.mitre.org/techniques/T1490/)

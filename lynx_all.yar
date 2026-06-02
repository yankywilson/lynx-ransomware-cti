/*
 * Lynx Ransomware — YARA Rules
 * TLP:CLEAR | June 2, 2026
 * Author: Independent CTI researcher
 * Sample: 571f5de9dd0d509ed7e5242b9b7473c2b2cbb36ba64d38b32122a0a337d6cf8b
 *
 * Rules:
 *   1. Lynx_Build_Campaign      - Campaign-specific (pubkey + PDB) — HIGH PRECISION
 *   2. Lynx_Family_Strings      - Family-level (CLI flags + operator strings)
 *   3. Lynx_AntiRecovery_IOCTL  - VSS destruction via DeviceIoControl
 *   4. Lynx_Footer_Magic        - Encrypted file identification
 *   5. Lynx_INC_Lineage         - Shared imphash with INC variants
 *
 * Usage:
 *   yara -r lynx_all.yar /path/to/scan
 *   yara lynx_all.yar sample.exe
 */

import "pe"
import "hash"

/* ============================================================
 * RULE 1 — Campaign-specific
 * Identifies the exact build investigated.
 * The Curve25519 public key is unique to this campaign/build.
 * Finding this key in another sample = same victim cluster.
 * ============================================================ */
rule Lynx_Build_8SPEMz_Campaign {
    meta:
        description     = "Lynx ransomware — campaign-specific build (pubkey + PDB path)"
        author          = "Independent CTI researcher"
        date            = "2026-06-02"
        tlp             = "TLP:CLEAR"
        hash_sha256     = "571f5de9dd0d509ed7e5242b9b7473c2b2cbb36ba64d38b32122a0a337d6cf8b"
        hash_md5        = "d972bbbb3edb0e5ab5751b911f3dda17"
        mitre_attack    = "T1486, T1490"
        confidence      = "HIGH"
        note            = "Campaign pubkey defines victim cluster — all matching samples share decryption dependency"
        reference       = "https://github.com/[your-repo]/lynx-ransomware-cti"

    strings:
        // Hardcoded Curve25519 attacker public key (base64)
        $pubkey_b64 = "8SPEMzUSI5vf/cJjobbBepBaX7XT6QT1J8MnZ+IEG3g=" ascii
        // Hex representation of same key
        $pubkey_hex = { f1 23 c4 33 35 12 23 9b df fd c2 63 a1 b6 c1 7a
                        90 5a 5f b5 d3 e9 04 f5 27 c3 27 67 e2 04 1b 78 }
        // PDB path — Release build, E: drive
        $pdb = "E:\\Lynx\\Release\\Lynx.pdb" ascii
        // Encrypted file extension
        $ext = ".LYNX" wide ascii
        // Footer magic
        $magic = "LYNX" ascii

    condition:
        uint16(0) == 0x5A4D                          // MZ header
        and filesize < 500KB
        and (
            ($pubkey_b64 and $pdb)
            or ($pubkey_hex and ($ext or $magic))
            or ($pubkey_b64 and ($ext or $magic))
        )
}


/* ============================================================
 * RULE 2 — Family-level detection
 * Catches Lynx variants beyond this specific build.
 * Based on operator-written CLI flags and debug strings
 * that are consistent across the Lynx family.
 * ============================================================ */
rule Lynx_Family_Strings {
    meta:
        description     = "Lynx ransomware family — CLI flags and operator debug strings"
        author          = "Independent CTI researcher"
        date            = "2026-06-02"
        tlp             = "TLP:CLEAR"
        mitre_attack    = "T1486, T1490, T1489"
        confidence      = "MEDIUM-HIGH"
        note            = "Typos 'succesffully' and 'Proccess' are operator-authored — strong signal"
        reference       = "https://github.com/[your-repo]/lynx-ransomware-cti"

    strings:
        // CLI flags (wide + ascii for both Unicode and ASCII builds)
        $flag_network   = "--encrypt-network" wide ascii
        $flag_drives    = "--load-drives" wide ascii
        $flag_safe      = "--safe-mode" wide ascii
        $flag_hide      = "--hide-cmd" wide ascii
        $flag_kill      = "--stop-processes" wide ascii
        $flag_noprint   = "--no-print" wide ascii
        $flag_nobg      = "--no-background" wide ascii

        // Operator debug strings — typos are intentional fingerprints
        $typo1          = "succesffully" wide ascii     // "successfully" misspelled
        $typo2          = "Proccess" wide ascii          // "Process" misspelled

        // Operational strings
        $vss1           = "Couldn't delete shadow copies" wide ascii
        $vss2           = "Successfully delete shadow copies" wide ascii
        $encrypt_start  = "Starting full encryption in 5s" wide ascii
        $note_fail      = "Failed to decode readme" wide ascii
        $note_ok        = "Successfully decoded readme" wide ascii
        $kill_proc      = "Killing processes" wide ascii
        $kill_svc       = "Killing services" wide ascii
        $printers       = "Sending note to printers" wide ascii
        $recyclebin     = "Recycling bin" wide ascii

        // File artifacts
        $ext            = ".LYNX" wide ascii
        $readme         = "README.txt" wide ascii
        $wallpaper      = "background-image.jpg" wide ascii
        $wallpaper_reg  = "Control Panel\\Desktop" wide ascii

    condition:
        uint16(0) == 0x5A4D
        and filesize < 1MB
        and (
            // High confidence: typos + any flag
            (($typo1 or $typo2) and 2 of ($flag_network, $flag_drives, $flag_safe, $flag_kill))
            or
            // Medium confidence: 5+ family strings
            (4 of ($flag_network, $flag_drives, $flag_safe, $flag_hide, $flag_kill,
                   $flag_noprint, $vss1, $vss2, $encrypt_start, $note_fail,
                   $kill_proc, $kill_svc, $ext, $readme))
        )
}


/* ============================================================
 * RULE 3 — Anti-recovery IOCTL
 * Detects the VSS shadow copy destruction technique.
 * Lynx uses DeviceIoControl with IOCTL_VOLSNAP_SET_MAX_DIFF_AREA_SIZE
 * (0x53C028) to destroy VSS without calling vssadmin.exe or wmic.
 * This bypasses most common EDR rules.
 * ============================================================ */
rule Lynx_AntiRecovery_IOCTL_VSS {
    meta:
        description     = "Lynx ransomware — VSS shadow copy destruction via DeviceIoControl IOCTL (no vssadmin/wmic)"
        author          = "Independent CTI researcher"
        date            = "2026-06-02"
        tlp             = "TLP:CLEAR"
        mitre_attack    = "T1490, T1562"
        confidence      = "MEDIUM"
        note            = "IOCTL 0x53C028 = IOCTL_VOLSNAP_SET_MAX_DIFF_AREA_SIZE. Legitimate use rare."
        false_positives = "Backup software legitimately adjusting VSS diff area size"
        reference       = "https://github.com/[your-repo]/lynx-ransomware-cti"

    strings:
        // IOCTL_VOLSNAP_SET_MAX_DIFF_AREA_SIZE = 0x53C028 (little-endian DWORD)
        $ioctl      = { 28 C0 53 00 }
        // Volume Shadow Copy device path
        $volsnap1   = "\\\\.\\GLOBALROOT\\Device\\HarddiskVolumeShadow" wide ascii
        $volsnap2   = "VolSnap" wide ascii
        // DeviceIoControl import (confirms API use)
        $api        = "DeviceIoControl" ascii
        // Lynx-specific context
        $ext        = ".LYNX" wide ascii
        $pdb        = "Lynx" nocase ascii
        $magic      = { 4C 59 4E 58 }   // "LYNX"

    condition:
        uint16(0) == 0x5A4D
        and $ioctl
        and $api
        and (
            1 of ($volsnap1, $volsnap2)
            or 1 of ($ext, $pdb, $magic)
        )
}


/* ============================================================
 * RULE 4 — Encrypted file identification
 * Identifies files encrypted by Lynx.
 * Matches the 116-byte footer appended to every encrypted file.
 * Use for post-incident file triage and scope assessment.
 * ============================================================ */
rule Lynx_Encrypted_File {
    meta:
        description     = "File encrypted by Lynx ransomware — identifies footer magic and structure"
        author          = "Independent CTI researcher"
        date            = "2026-06-02"
        tlp             = "TLP:CLEAR"
        confidence      = "HIGH"
        note            = "Footer is 116 bytes. LYNX magic at footer start. Original file renamed to .LYNX"
        usage           = "Run on encrypted files for scope assessment, not on executables"
        reference       = "https://github.com/[your-repo]/lynx-ransomware-cti"

    strings:
        // LYNX footer magic (appears 116 bytes from end of file)
        $footer_magic = "LYNX" ascii
        // File extension in filename (not in content — use filename filter)
        $ext = ".LYNX" ascii

    condition:
        // Footer magic at expected position (filesize - 116)
        $footer_magic at (filesize - 116)
        and filesize > 116
}


/* ============================================================
 * RULE 5 — INC/Lynx lineage (imphash cluster)
 * The imphash b236e3a7e5fec7df716fb0039d0fca72 is shared
 * across 2 Lynx and 2 INC samples — code lineage marker.
 * Broadest rule — catches the full INC→Lynx cluster.
 * ============================================================ */
rule INC_Lynx_Lineage_Imphash {
    meta:
        description     = "INC/Lynx ransomware lineage — shared imphash across INC and Lynx variants"
        author          = "Independent CTI researcher"
        date            = "2026-06-02"
        tlp             = "TLP:CLEAR"
        confidence      = "MEDIUM"
        note            = "imphash shared: 2 Lynx samples + 2 INC samples. Broad — use as hunting pivot only."
        false_positives = "Low — imphash is import-table specific"
        reference       = "https://github.com/[your-repo]/lynx-ransomware-cti"

    strings:
        $ext    = ".LYNX" wide ascii
        $magic  = "LYNX" ascii
        $pdb    = "Lynx" nocase ascii

    condition:
        uint16(0) == 0x5A4D
        and filesize < 1MB
        and pe.imphash() == "b236e3a7e5fec7df716fb0039d0fca72"
        and 1 of ($ext, $magic, $pdb)
}

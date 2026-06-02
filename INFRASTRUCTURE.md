# Lynx Ransomware — Infrastructure Map
**TLP:CLEAR | June 2, 2026**

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────┐
│                    VICTIM PERSPECTIVE                        │
│                                                             │
│  1. Files encrypted offline (no network required)           │
│  2. Victim reads README.txt → visits negotiation portal     │
│  3. Leak site used for public pressure                      │
└─────────────────────┬───────────────────────────────────────┘
                      │
         ┌────────────┴────────────┐
         │                         │
         ▼                         ▼
  NEGOTIATION PORTALS          LEAK SITE
  ransom.it-dep.com            lynxblog.net
  (8 onion mirrors)            (8 onion mirrors)
         │                         │
         └────────┬────────────────┘
                  │
                  ▼
     ┌────────────────────────┐
     │   79.143.185.122       │
     │   Contabo vmi464972    │
     │   Frankfurt, DE        │
     │   AS51167              │
     │                        │
     │   Active since Dec'20  │
     │   LIVE Jun 2026        │
     │                        │
     │   Ports:               │
     │   :21  FTP             │
     │   :22  SSH             │
     │   :25  SMTP (Exim)     │
     │   :80  HTTP (myVesta)  │
     │   :443 Panel (nginx)   │
     │   :8083 Admin panel    │
     └────────────────────────┘
```

---

## Component 1: Operator VPS (Stable)

**IP:** `79.143.185.122`
**Host:** `vmi464972.contaboserver.net`
**Provider:** Contabo GmbH (AS51167), Frankfurt DE
**OS:** Debian Linux 12 (Bookworm)
**Control Panel:** myVesta (open-source VestaCP fork)
**Active:** December 28, 2020 → June 2, 2026 (today)

### All domains resolved to this IP

| Domain | Since | Until | Type |
|---|---|---|---|
| `examexcel.com` | 2020-12-28 | 2026-06-02 | Personal (15yr old domain) |
| `vmi464972.contaboserver.net` | 2020-12-28 | 2026-06-02 | Contabo hostname |
| `anacondasweden.com` | 2020-12-28 | 2026-04-15 | Personal (moved to AWS) |
| `vmi98404.contabo.host` | 2021-01-16 | 2026-05-23 | Earlier Contabo alias |
| `companiesservices.ddevops.com` | 2021-01-16 | 2026-01-04 | Unknown |
| `ascoolsida.johlidtest.jonkoping.nordlo.cloud` | 2023-10-20 | 2026-05-31 | Swedish IT test domain |
| `ransom.it-dep.com` | 2024-10-16 | 2026-06-01 | **Lynx victim portal** |
| `cve.it-dep.com` | 2024-10-23 | 2026-06-02 | **Lynx panel** |
| `m.it-dep.com` | 2025-01-20 | 2026-06-02 | **Lynx management** |

### Server fingerprints

| Fingerprint Type | Value |
|---|---|
| SSH host key SHA256 | `1a0719f5a605ad10aaf7fd5cf88486eb9dd387845e3c9830e175e310c1cc6fe2` |
| SSH HASSH | `425d29fe50d8e4f5e37efb6e24bcf660` |
| TLS cert SHA256 (`:443`) | `c1dd377b16be897636a006c32924e4ccd2396a1c592d48ac5dfcb250f09931f5` |
| ETag (`:443`) | `W/"4be-6252baa087061"` |
| ETag (`:80`) | `"43e-6249adf3a1b20-gzip"` |
| Favicon MD5 (`:8083`) | `68b329da9893e34099c7d8ad5cb9c940` |

### Self-signed certificate detail
```
Subject:  C=US, ST=California, L=San Francisco
          O=myVesta Control Panel, OU=IT
          CN=cve, emailAddress=info@cve
Issuer:   Self-signed
Created:  2024-10-23 21:35:31 UTC
Expires:  2025-10-23 21:35:31 UTC
Algorithm: SHA256-RSA, 4096-bit
```

---

## Component 2: Leak Site (Fast-Flux)

**Domain:** `lynxblog.net`
**NS:** `a.dnspod.com`, `b.dnspod.com`, `c.dnspod.com`
**Clearnet live:** July 21, 2024 – May 15, 2025 (Validin last observation)

**Rotation pattern:** IP changes every 1–7 days
**IP count:** 90+ unique IPs identified
**Dominant ASN:** AS49505 (Selectel, Russia)

### ASN breakdown

| ASN | Provider | Country | Approximate % |
|---|---|---|---|
| AS49505 | Selectel | Russia | ~25% |
| AS26383 | Multiple | Russia | ~15% |
| AS35278 | Multiple | Russia | ~10% |
| AS214822 | Multiple | Russia/EE | ~8% |
| AS207713 | Multiple | Estonia | ~8% |
| AS212701 | Multiple | Russia | ~7% |
| AS50053 | Multiple | Russia | ~6% |
| AS396982 | Google Cloud | USA | ~5% (fronting) |
| Other | Various | Mixed | ~16% |

### Fast-flux IP list (selected, see iocs/ips.txt for full list)

| IP | ASN | Period |
|---|---|---|
| `147.45.198.222` | AS212701 | 2025-05-13 → 2025-05-15 |
| `185.72.144.221` | AS35278 | 2025-05-04 → 2025-05-10 |
| `45.135.233.154` | AS214822 | 2024-10-18 → 2024-11-04 |
| `45.131.40.164` | AS49505 | 2024-10-10 → 2024-10-14 |
| `5.101.51.195` | AS49505 | 2024-08-30 → 2024-08-31 |
| `87.228.17.130` | AS49505 | 2024-07-29 → 2024-07-30 |
| `185.68.93.233` | AS56577 | 2024-07-21 → 2024-07-22 (first) |

---

## Component 3: Negotiation Portal

**Clearnet:** `ransom.it-dep.com` → `79.143.185.122`
**Primary onion:** `lynxchatly4zludmhmi75jrwhycnoqvkxb4prohxmyzf4euf5gjxroad.onion`

### All onion chat addresses
```
lynxchatly4zludmhmi75jrwhycnoqvkxb4prohxmyzf4euf5gjxroad.onion/login  (primary)
lynxchatfw4rgsclp4567i4llkqjr2kltaumwwobxdik3qa2oorrknad.onion/login   (mirror 1)
lynxchatohmppv6au67lloc2vs6chy7nya7dsu2hhs55mcjxp2joglad.onion/login    (mirror 2)
lynxchatbykq2vycvyrtjqb3yuj4ze2wvdubzr2u6b632trwvdbsgmyd.onion/login   (mirror 3)
lynxchatde4spv5x6xlwxf47jdo7wtwwgikdoeroxamphu3e7xx5doqd.onion/login   (mirror 4)
lynxchatdy3tgcuijsqofhssopcepirjfq2f4pvb5qd4un4dhqyxswqd.onion/login   (mirror 5)
lynxchatdykpoelffqlvcbtry6o7gxk3rs2aiagh7ddz5yfttd6quxqd.onion/login   (mirror 6)
lynxch2k5xi35j7hlbmwl7d6u2oz4vp2wqp6qkwol624cod3d6iqiyqd.onion/login  (mirror 7)
```

### All onion blog addresses
```
lynxblogxstgzsarfyk2pvhdv45igghb4zmthnzmsipzeoduruz3xwqd.onion/  (primary)
lynxblogco7r37jt7p5wrmfxzqze7ghxw6rihzkqc455qluacwotciyd.onion/  (mirror 1)
lynxblogijy4jfoblgix2klxmkbgee4leoeuge7qt4fpfkj4zbi2sjyd.onion/  (mirror 2)
lynxblogmx3rbiwg3rpj4nds25hjsnrwkpxt5gaznetfikz4gz2csyad.onion/  (mirror 3)
lynxblogoxllth4b46cfwlop5pfj4s7dyv37yuy7qn2ftan6gd72hsad.onion/  (mirror 4)
lynxblogtwatfsrwj3oatpejwxk5bngqcd5f7s26iskagfu7ouaomjad.onion/  (mirror 5)
lynxblogxutufossaeawlij3j3uikaloll5ko6grzhkwdclrjngrfoid.onion/  (mirror 6)
lynxblog.net/                                                       (clearnet mirror 7)
```

---

## Component 4: Operator Domain (it-dep.com)

**Registered:** October 2024
**Cloudflare-fronted:** Yes (wildcard cert via Cloudflare TLS)
**Subdomains on same VPS:**

| Subdomain | Purpose | Active |
|---|---|---|
| `ransom.it-dep.com` | Victim portal | ✅ |
| `cve.it-dep.com` | Panel (internal name "cve") | ✅ |
| `m.it-dep.com` | Management/mobile | ✅ |

**Certificate history:** 18 certs from Nov 2024 → May 2026
**Issuers:** Google Trust Services (WE1), Let's Encrypt (E7/E8)
**All wildcard `*.it-dep.com`** — no specific subdomain certs logged

---

## Component 5: Admin Panel

**Subdomain:** `meradmin.lynxblog.net`
**Linked IP:** `46.173.214.156` (AS47196)
**Panel type:** Custom Lynx RaaS admin panel (operator-facing)
**Evidence source:** Maltrail, @RakeshKrish12, TheRavenFile IOC repo

---

## Operator Personal Infrastructure

### examexcel.com
- Created: 2010 (15+ years old)
- Registrar: REGISTER S.P.A. (Italian)
- Registrant: Privacy-protected; state=**St Helier (Jersey)**, country=**GB**
- Tech: Namesco Limited (UK hosting)
- Nameservers: Phase8.net (UK)
- MX: Namesco email forwarding (`fwd0/1/2.hosts.co.uk`)
- Current IP: `79.143.185.122` (since Dec 2020)
- Previous: `79.143.180.217` (Contabo, pre-2013), `85.233.160.22` (Namesco UK, ~2011)

### anacondasweden.com
- Created: April 10, 2020
- Registrar: GoDaddy (moved from Phase8/Namesco in April 2026)
- Status: **NXDOMAIN** (clientRenewProhibited — GoDaddy hold active)
- Moved from Contabo VPS → AWS Global Accelerator (April 16, 2026)
- AWS IPs: `13.248.213.45`, `76.223.67.189`
- First CT cert: April 10, 2020 (predates Lynx by 4+ years)

---

## Pivot Methodology Applied

```
Binary artifacts
    │
    ├── Curve25519 pubkey → VT content search → sibling sample cluster
    ├── PDB path → code lineage confirmation
    └── Ransom note (base64 decoded) → onions + lynxblog.net
                                              │
                                              ▼
                               Validin passive DNS → 90+ fast-flux IPs
                               Validin link graph → ransom.it-dep.com
                                                     79.143.185.122
                                                              │
                                                              ▼
                                               Censys full host profile
                                               → 14 services mapped
                                               → TLS cert (CN=cve)
                                               → ETag fingerprints
                                               → Personal domains leaked
                                                              │
                                                              ▼
                                          Passive DNS (Validin) → examexcel.com
                                          crt.sh → it-dep.com cert timeline
                                          Whois → Jersey GB registrant
                                          IP history → UK hosting 2010-2013
```

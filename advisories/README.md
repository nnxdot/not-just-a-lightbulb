# Findings index

The complete findings set from the audit, in descending order of practical impact.
Every item includes evidence and remediation; the full campaign ledger (including all
negative results) is in [`docs/rootfs-analysis.md`](../docs/rootfs-analysis.md).

| # | Report | Surface | Impact |
|---|--------|---------|--------|
| 1 | **CVE-2026-43499 (GhostLock)** — rtmutex PI futex dangling `pi_blocked_on` → UAF | Kernel 6.1.70, source-verified in Amazon's GPL tree | Local privilege escalation |
| 2 | **CVE-2026-139281** — IPv6 fragment nexthdr-offset `u8` truncation | Kernel conntrack reassembly, remote feed | Remote firewall bypass (CVSS 9.1) |
| 3 | **CVE-2025-39889** — L2CAP connections accepted with undersized encryption keys | Kernel Bluetooth | Local/adjacent policy bypass |
| 4 | **CVE-2024-26889** — unbounded `strcpy` on HCIGETDEVINFO | Kernel Bluetooth, local | Kernel stack overflow |
| 5 | **Spotify Zeroconf `addUser` CWE-457** — the crypto gate trusts uninitialized stack memory; header-layout grooming reaches the post-decryption credential parser | TCP 4070, unauthenticated, live-verified | Credentials injection into the embedded SDK login path |
| 6 | **Unauthenticated DIAL app launch** — the origin check applies only when the `Origin` header is present | TCP 8009/60000, live-verified | Content disruption from any LAN peer |
| 7 | **AVRCP uninitialized-heap disclosure** — the vendored Fluoride carries the pre-fix `osi_malloc` (CVE-2021-0431 class) | Bluetooth, paired peers only | Heap/ASLR disclosure; no write primitive found on this build (documented negative) |
| 8 | **ZBOSS Green Power MIC under-read** — pre-auth 4-byte under-read in `zb_dgp_data_ind` | 802.15.4 radio range, commissioning windows | Remote Zigbee-stack DoS + 4-byte metadata leak ([advisory](zgp-underread.md)) |
| 9 | **Architecture observations** — dual boot chains in production OTAs, the development Smack-isolation script, the privileged update daemon, the absent Developer Options | Platform | Design-level questions with evidence |

## File map

- [`amazon-vrp-architecture-report.md`](amazon-vrp-architecture-report.md) — the consolidated findings document (architecture + kernel + services)
- [`zgp-underread.md`](zgp-underread.md) — the Green Power under-read advisory
- [`evidence-manifest.sha256`](evidence-manifest.sha256) — sha256 of every analyzed artifact
- [`../docs/rootfs-analysis.md`](../docs/rootfs-analysis.md) — the full campaign ledger

## Provenance

Analysis performed on the official OTA `amzn-image-swupdate-electra.swu` rootfs +
`Echo_Show_11_Source_Release_1571.tar.gz` GPL sources; the `electra-hf254.swu` update
also inspected. Device under test: Echo Show 11 (electra, azma15, Vega OS 6.1.70),
factory state, no device modification. Decompiled source dumps are NOT redistributed
(vendor copyright); the analysis, patterns, and evidence snippets are.

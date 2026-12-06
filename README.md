# not-just-a-lightbulb

**First public security analysis of Amazon's Vega OS** — a full attack-surface audit of the
Echo Show 11 (`electra`, azma15 SoC), covering 9 network services, the Bluetooth and Zigbee
host stacks, the local-discovery ingestion, the OTA trust chain, and the kernel.

> *"Don't be silly — it's only a lightbulb."* — Check Point Research, 2020
> *(It wasn't just a lightbulb then, and it isn't just a speaker now.)*

## Disclosure status

**Full disclosure, 2026-12 (Dec).** The research was performed on the author's own
device on a private LAN. Everything is published as found — findings, evidence, and the
complete negative-result ledger — with remediation notes for each item. If you represent
Amazon or DSR Corporation and wish to discuss any item, open an issue on this repository.

## What's here

| Path | Contents |
|---|---|
| [`advisories/amazon-vrp-architecture-report.md`](advisories/amazon-vrp-architecture-report.md) | **The consolidated findings document** — architecture + kernel + services, with evidence and remediation |
| [`advisories/README.md`](advisories/README.md) | The findings index (9 items, ranked by impact) |
| [`advisories/zgp-underread.md`](advisories/zgp-underread.md) | The Green Power under-read advisory (pre-auth 802.15.4 DoS) |
| [`docs/rootfs-analysis.md`](docs/rootfs-analysis.md) | **The full campaign log** — every surface audited, every layer read, ~250 live probes, all negatives |
| [`docs/ota-state-machine.md`](docs/ota-state-machine.md) | The OTA trust-chain reconstruction (boot0/boot1, dm-verity, A/B slots) |
| [`docs/smack-policy-analysis.md`](docs/smack-policy-analysis.md) | The Smack LSM rule-format decode and the privilege atlas |
| [`docs/matrix.md`](docs/matrix.md) | The exposure matrix v4.1 — kernel CVE dispositions with config evidence |
| [`docs/wha-binary-analysis.md`](docs/wha-binary-analysis.md) | The WHA multi-room audio stack analysis |
| [`docs/-*.md`](docs/) | The research-tracking advisories (the hunt plans, the CVE diffs) |
| [`tools/stage1_zeroconf.py`](tools/stage1_zeroconf.py) | The Spotify Zeroconf DH/HMAC/AES crafting primitive (the working crypto layer) |
| [`tools/stage1_fuzz2.py`](tools/stage1_fuzz2.py) | The fuzzing harness with the liveness oracle |
| [`advisories/evidence-manifest.sha256`](advisories/evidence-manifest.sha256) | The sha256 of every analyzed artifact |

## The findings

| # | Finding | Surface | Severity |
|---|---|---|---|
| 1 | **CWE-457** — the `addUser` crypto gate accepts keys from uninitialized stack memory (a stack-residue shaping primitive demonstrated) | Spotify Zeroconf, TCP 4070, unauthenticated | High |
| 2 | **Unauthenticated DIAL app launch** — the origin check applies only when the `Origin` header is present; omission launches installed apps | DIAL, TCP 8009/60000 | Medium |
| 3 | **Uninitialized heap disclosure in AVRCP responses** — the vendor build carries the pre-2021-fix `malloc` (CVE-2021-0431 class); a paired peer receives uninitialized heap bytes incl. ASLR material | Bluetooth Fluoride stack, paired | Medium |
| 4–7 | **Four kernel CVEs** — GhostLock (unprivileged privesc), conntrack reassembly (remote), L2CAP weak-key, HCI overflow — source-verified in Amazon's GPL tree | Kernel | High–Critical |
| 8 | **ZBOSS Green Power MIC under-read** — a pre-auth 4-byte under-read in `zb_dgp_data_ind`; remote Zigbee-stack DoS from radio range during commissioning windows | Zigbee radio | Medium |
| 9 | **Blind SSRF via SSDP `LOCATION` (CWE-918)** — during any discovery scan the device fetches an attacker-chosen `host:port` (live-verified), with no same-origin validation of the responder and no scheme restriction; the TLS identify step dials the attacker's `:443` hardcoded, ignoring `URLBase` | Local discovery, scan-gated, unauthenticated | Low–Medium (LAN pivot potential) |

## The local-discovery attack surface (new in this update)

The Echo's local smart-home discovery ingestion was fully decompiled and live-tested
against the real device:

- **The phantom-device chain (verified live).** During any Alexa discovery scan, the
  device multicasts SSDP M-SEARCH (`ssdp:all` + `upnp:rootdevice`) and *accepts
  responses containing a `LOCATION` header* — then fetches the attacker-controlled URL
  and opens a TLS session to the attacker's IP:443 (hardcoded, ignoring the URLBase).
  The chain is scan-gated (the idle device ingests nothing) and registration is
  certificate-gated (the identify handshake rejects self-signed certs), but the
  pre-auth URL fetch + attacker-directed TLS connect are real.
- **The UDP broadcast path has no content filter** — any datagram to the whitelisted
  Tuya/LIFX-class ports becomes a device candidate carrying the raw payload bytes.
- **The identify chain is content-invariant** — even malformed XML advances to the TLS
  gate; the description parser is only reachable post-certificate-validation.

The parser verdicts are documented with the same rigor as the positives: the L2CAP FCR
reassembly, the SDP discovery parser, the GATT server request builders, the AVDT/AVCT
reassembly, the vendor OBEX packet layer, the RFCOMM delivery, and the vendor
SMP-over-BR security-request handler are all **bounded** in this build (full evidence
in the campaign log). No wire-reachable write primitive exists — the 0431-class leak
(above) stands alone.

## The audit

~25,000 decompiled functions across 9 binaries (the Fluoride Bluetooth stack incl. the
vendor Ethermind layers, ZBOSS Zigbee, CHIP/Matter, the WHA audio stack, DIAL, APMF,
LCM, the MAP/BMessage parser, the local-discovery protocols). Every known-CVE path
diffed against public patches — bulletin-complete for the 2022–2024 AOSP write-risk
CVEs. Every reachable parse layer read. ~250 live probes with a liveness oracle. The
negative results are as rigorous as the positive ones — the full ledger is in
`docs/rootfs-analysis.md`.

The decompiled source dumps are **not** redistributed (vendor copyright); the analysis,
patterns, and evidence snippets are.

## License

MIT for the code; the documentation under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Scope and terms

All research was performed on a device owned by the author, on a private LAN, using only
network-level access. Nothing here constitutes guidance for attacking devices owned by
others; the findings are published so that Amazon, DSR Corporation, and the community
can verify and remediate.

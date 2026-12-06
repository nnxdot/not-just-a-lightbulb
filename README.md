# not-just-a-lightbulb

**First public security analysis of Amazon's Vega OS** — a full attack-surface audit of the
Echo Show 11 (`electra`, azma15 SoC), covering 9 network services, the Bluetooth and Zigbee
host stacks, the OTA trust chain, and the kernel.

> *"Don't be silly — it's only a lightbulb."* — Check Point Research, 2020
> *(It wasn't just a lightbulb then, and it isn't just a speaker now.)*

## Disclosure status

**Direct full disclosure, 2026-12 (Dec).** The research was performed on the author's own
device on a private LAN. The vendor (Amazon) has not been notified through an official
program; this publication serves as the public notification. All findings include
remediation recommendations (`advisories/`).

## What's here

| Path | Contents |
|---|---|
| [`advisories/amazon-vrp-architecture-report.md`](advisories/amazon-vrp-architecture-report.md) | **The 8-report advisory package** — all findings with impact, evidence, and remediation |
| [`advisories/README.md`](advisories/README.md) | The report set overview and severity context |
| [`docs/rootfs-analysis.md`](docs/rootfs-analysis.md) | **The full campaign log** — every surface audited, every layer read, ~200 live probes |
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

## The audit

~25,000 decompiled functions across 8 binaries (the Fluoride Bluetooth stack, ZBOSS Zigbee,
CHIP/Matter, the WHA audio stack, DIAL, APMF, LCM, the MAP/BMessage parser). Every known-CVE
path diffed against public patches. Every reachable parse layer read. ~200 live probes with
a liveness oracle. The negative results are as rigorous as the positive ones — the full
ledger is in `docs/rootfs-analysis.md`.

The decompiled source dumps are **not** redistributed (vendor copyright); the analysis,
patterns, and evidence snippets are.

## License

MIT for the code; the documentation under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

## Scope and terms

All research was performed on a device owned by the author, on a private LAN, using only
network-level access. Nothing here constitutes guidance for attacking devices owned by
others; the findings are published so that Amazon and the community can verify and
remediate. If you represent Amazon and wish to discuss any item, open an issue on this
repository.

## Update: the Green Power finding

A fourth device vulnerability was identified post-publication: a pre-authenticated
4-byte buffer under-read in the ZBOSS Green Power commissioning path
(`zb_dgp_data_ind`, reachable from radio range during commissioning windows) enabling
a repeatable remote DoS of the Zigbee stack. Full advisory:
[`advisories/zgp-underread.md`](advisories/zgp-underread.md). Coordinated disclosure
to DSR Corporation (the ZBOSS vendor) and Amazon is in progress; the publication of
the technical details will follow their response window.

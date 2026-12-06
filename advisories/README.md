# Disclosure package — submission plan (FINAL, 2026-12 (early Dec))

Target program: **Amazon VRP** (HackerOne, program `amazonvrp`). In-scope per program policy:
secure-boot and device-failure findings; compensating controls (Smack, seccomp, dm-verity)
affect severity, not reportability.

## What is in the package

| # | Report | Type | Strength |
|---|--------|------|----------|
| 1 | Architecture/design clarification | Design questions (boot-chain dual provisioning, dev tooling in production, Smack posture) | Solid, source+image verified |
| 2a | CVE-2026-43499 GhostLock (rtmutex PI futex) | Kernel, source-verified in Amazon's GPL tree | Strong |
| 2b | CVE-2026-139281 (nf_conntrack reassembly `u8` truncation) | Kernel, source-verified, remotely reachable (firewall bypass) | Strong |
| 2c | CVE-2025-39889 (L2CAP weak-key) | Kernel, source-verified | Solid |
| 2d | CVE-2024-26889 (HCI HCIGETDEVINFO strcpy) | Kernel, source-verified, local | Solid |
| 6 | **Spotify Zeroconf `addUser` CWE-457** — uninitialized clientKey as the crypto-acceptance gate, with live-demonstrated stack-residue grooming (header layout → deterministic 8↔15 differential) → transport decrypt under attacker-chosen DH/MAC/AES parameters; second-layer decrypt silently skipped when decoded length %16 ≠ 0 | Unauthenticated LAN service, **live-verified on the device** | **Strongest — submit first or alongside 1** |

## Submission order

1. **Report 6 (Spotify Zeroconf CWE-457)** as its own HackerOne report. Highest signal-to-size,
   live-verified, unauthenticated, with remediation steps. Title suggestion:
   "Echo Show 11 (Vega OS): Zeroconf addUser crypto gate trusts uninitialized stack memory
   (CWE-457); header-layout grooming reaches post-decryption credential parser".
2. **Report 1** (architecture clarification) as its own report, framed as design questions
   (intended retail behavior of the dual boot chains; selection-state controls).
3. **Reports 2a–2d** as one report per kernel root cause (program prefers one root cause per
   report), each citing the GPL-tree source evidence + upstream fix.
4. Evidence bundle attached per report (see below).

## Per-report attachments

- Report 6: `disclosure/amazon-vrp-architecture-report.md` §Report 6; `notes/rootfs-analysis.md`
  (the 2026-12 (early Dec) sections); `notes/sdk-decompile.txt` and `notes/adapter-decompile-full.txt`
  (decompiled C — private submission only, not for publication); the probe methodology
  description (header-layout sweep; no exploit code needed to reproduce the differential);
  `disclosure/evidence-manifest.sha256`.
- Kernel reports: the specific source file excerpts + upstream patch refs + the matrix row
  (`matrix/matrix.md`, current v4.1) + config evidence (hardened config = compensating controls).
- Report 1: `notes/ota-state-machine.md`, `notes/smack-policy-analysis.md`, boot-chain evidence
  (`extracted/boot.img`, `prod_fip.bin`/`dev_fip.bin` hashes in the manifest).

## Integrity / provenance

- `disclosure/evidence-manifest.sha256` — sha256 of every analyzed artifact (OTAs, rootfs
  partition, FIPs, the five service binaries, all notes, decompilations, scripts, matrix,
  the GPL source tarball, GhostLock fix refs).
- Provenance to state in each report: analysis performed on `amzn-image-swupdate-electra.swu`
  rootfs + `Echo_Show_11_Source_Release_1571.tar.gz` GPL sources; the `electra-hf254.swu`
  update's vendor image (GStreamer/TEE overlay, no SDK delta) also inspected. Device under
  test: Echo Show 11 (electra, azma15, Vega OS 6.1.70), factory state, no device modification.

## Publication policy (after coordination)

Publishable after remediation/coordination: platform/OTA architecture, verity methodology,
config-based CVE applicability, the Zeroconf architecture findings (vestigial path, FIRS
provisioning, num_threads=1, extraction bounds behavior) WITHOUT the grooming recipe.
Hold until remediation: the stack-grooming technique and filler-sweep parameters, the
%16-skip bypass details, weaponized chains, brick procedures, secrets, and the decompiled
sources. The report text's labelling (observed/derived/inferred) carries over to any
publication.

## Remaining (non-blocking) gaps

- seccomp/Smack feasibility note for GhostLock from an unprivileged context (config evidence
  already included; a runtime check was not possible without a device shell — state as caveat).
- EXT_CSD selector state and runtime os-release populator provenance (need live-device
  cooperation; not required for Reports 1/2/6).
- The AP-protocol-layer RE beyond the credential parser (stage-1 follow-up; explicitly NOT
  required for the disclosure — Report 6 stands on its own).

## How to submit (concrete steps)

1. Log in to HackerOne → program `amazonvrp` → Submit Report.
2. Report 1 of 5: paste Report 6 section (title above), add the remediation paragraph,
   attach the listed files. Asset: Echo Show 11 / Vega OS. Severity: self-assess High
   (unauthenticated, LAN, crypto-gate bypass) with the vestigial-path note for context.
3. Report 2 of 5: architecture clarification (Report 1 text verbatim; questions framing).
4. Reports 3–5: one kernel CVE each (2a, 2b, 2c+2d may combine if the program prefers
   fewer reports — check their "one root cause per report" guidance).
5. In each report: state no exploit code will be published pre-coordination; request
   acknowledgment + fix targets + embargo terms.

## UPDATE (final, 2026-12 (Dec)): the package = 8 reports

The free-tier audit campaign completed. The final report set:
- Report 1: the architecture clarification
- Reports 2a-2d: the 4 kernel CVEs (the source-verified)
- Report 6: the Spotify zeroconf CWE-457 (live-characterized)
- Report 7: the Fluoride AVRCP uninitialized-heap leak (CVE-2021-0431 present, paired-only)
- Report 8: the DIAL unauthenticated app launch (live-verified)

The submission order recommendation: Report 6 first (the strongest), then 8, then 7, then
the architecture clarification, then the kernel CVEs (one per root cause). All the evidence
manifests, the provenance statements, and the per-report attachments are in place. The
closed-out negative results (the WHA/BT/ZBOSS/Matter audits) are documented in the notes
and strengthen the credibility of the positive findings.

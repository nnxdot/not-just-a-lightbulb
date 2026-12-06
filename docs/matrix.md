# Electra kernel exposure matrix — v3 (2026-12 (early Dec), SOURCE-VERIFIED)

Baseline: Linux **6.1.70-yocto-standard** (OTA shipped 2026-11-27; stable head 6.1.193).
v2 incorporates daybreak's confirmation pass + decisive config greps. v1's headline claims
(Copy Fail, skb-net-core remote) were **retracted on config evidence** — this is the
corrected matrix. Every PRESUMED still awaits the vendor-source patch-ID diff (v3).

## Corrected verdicts (config-verified)

| CVE | v1 said | v2 verdict | Decisive evidence |
|---|---|---|---|
| CVE-2026-43499 "GhostLock" | TOP local | **TOP LOCAL — PRESUMED PRESENT** | Core rtmutex/futex requeue-PI code (`remove_waiter()` uses `waiter->task`), no config gate, introduced 2.6.39; fix `d8cce4773c2b` first in **6.1.175** — kernel at 6.1.70. Check `kernel/locking/rtmutex.c` in vendor tree. Needs only a non-root foothold + futex syscalls. |
| CVE-2026-139281 | MED | **TOP REMOTE — PRESUMED PRESENT** | `NF_CONNTRACK=y`; IPv6 fragment/extension integer truncation → conntrack misclassification/firewall bypass; remotely fed by crafted IPv6 fragments; fixed only in **6.1.193**. |
| CVE-2026-31431 "Copy Fail" | ~~TOP local~~ | **N/A** | **`CONFIG_CRYPTO_USER_API_AEAD` NOT SET** — algif_aead absent; SKCIPHER/HASH/OBSOLETE do not matter. (AEAD is the required frontend; `AUTHENC=y` is the in-kernel template, not AF_ALG.) |
| CVE-2025-37756 | ~~TOP remote~~ | **N/A** | **`CONFIG_TLS` NOT SET** — kTLS required; the bug is a local kTLS socket-state issue anyway. |
| CVE-2025-39946 | ~~TOP remote~~ | **N/A (conditional)** | Requires `CONFIG_TLS` + a service using kTLS RX. `TLS` not set → dead unless vendor adds it. |
| CVE-2026-23246 (MLO OOB, CVSS 8.8) | ~~candidate~~ | **N/A** | Vulnerable code introduced in **6.5** (`8eb8dd2ffbbb`); genuine 6.1 mac80211 lacks it. |
| CVE-2024-1086 (nf_tables) | ~~headline~~ | **N/A / very unlikely** | `NF_TABLES=y` core-only; **no family backends** (INET/IPV4/ARP "not set", zero `NFT_*`); table creation fails at family lookup. Verify: no out-of-tree family module in rootfs; netlink `NFT_MSG_NEWTABLE` test per NFPROTO_*. |
| CVE-2026-23279 (mesh NULL deref) | MED | **Conditional / doubtful** | Code present (`MAC80211_MESH=y`) but requires an established 802.11s mesh peer (`PLINK_ESTAB`) + matching CSA frame; impact = DoS. Check if a mesh interface is ever created on this device. |
| CVE-2025-39889 / CVE-2026-99793 / CVE-2026-99794 (BT) | MED | **Live code, state-conditional** | Full BT stack compiled (`BT=m`, BREDR/LE/RFCOMM/BNEP/HIDP). Reachability depends on discoverable/pairing/reconnection states — test during onboarding/pairing windows, not steady state. |
| CVE-2024-26889 (BT HCI strcpy) | LOW-MED | LOW-MED | Same conditions. |
| CVE-2024-50038 (xtables NFPROTO_UNSPEC) | LOW-MED | LOW-MED | `XTABLES=y` + `COMPAT=y`. |
| CVE-2024-45006 / CVE-2025-22022 (xHCI) | LOW | LOW — PHYS | `XHCI_HCD=y`; requires host role + malicious device; **also inspect internal USB devices** (compromised peripheral attacks host without external access). |
| mt76 CVE-2024-26892 | N/A | **N/A in-tree; VENDOR MODULE IS THE FOLLOW-UP** | MT76 "not set"; MediaTek WiFi = out-of-tree vendor module in rootfs. Audit that module for copied/backported mt76-class code. |
| io_uring / userfaultfd / vsock / QFQ / HTB / ar5523 classes | — | **N/A** | All "not set"/absent. Amazon deliberately stripped the biggest LPE families. |

## What remains standing (the honest shortlist)

1. **GhostLock (local, presumed present)** — the primary LPE; everything hinges on gaining a
   non-root foothold first (Chromium WebView / agentic stack / media parsers).
2. **CVE-2026-139281 (remote, presumed present)** — conntrack IPv6 bypass; remotely-fed, no
   foothold needed. Highest-value first contact from the network side.
3. **State-conditional radio bugs** — BT pairing/setup windows; possible setup/recovery modes
   with weaker authentication.
4. **Vendor WiFi module audit** — out-of-tree MediaTek driver; separate attack surface the
   in-kernel CVE list doesn't cover.
5. **OTA trust/state machine + Goldfinch/FIP selection** — structural targets above the kernel
   (daybreak's #1 and #5): prod+dev FIPs in one OTA, secboot state in /chosen, verify.sh block
   offsets, version gating vs /etc/os-release.

## Adopted roadmap (daybreak's C.1–C.5)

1. **OTA trust/state machine reconstruction** — decompile every Lua hook/verify.sh; build the
   slot/state table; fuzz parser edge cases (version comparison, malformed /etc/os-release,
   interrupted updates); determine whether dev_fip can ever be selected on production hardware.
2. **Kernel/vendor-module applicability diff** — extract vmlinux + modules; enumerate vermagic/
   symbols; Ghidra-diff `remove_waiter`, L2CAP handlers, family registrations; resolve every
   "PRESUMED" into CONFIRMED/ABSENT via patch-ID comparison.
3. **Vega privilege-boundary map** — ELF/service inventory, capabilities, seccomp, IPC; Chromium
   patch level; confirm futex PI syscalls reachable (GhostLock prerequisite).
4. **Radio state-transition exercise** — capture BT/WiFi/Thread across factory-reset → onboarding
   → pairing → reconnect; record L2CAP PSMs, GATT services, mesh-interface existence, Matter
   commissioning windows per state.
5. **Goldfinch/FIP selection + secboot_enabled provenance audit** — diff prod/dev FIP TOCs,
   certs, keys, rollback counters; trace where /chosen/secboot_enabled comes from; identify
   fail-open paths. (Do NOT flash dev_fip to the sole unit before static analysis.)

## Hardening notes (unchanged)

KASLR, SLAB_FREELIST_HARDENED+RANDOM, INIT_ON_ALLOC_DEFAULT_ON, HARDENED_USERCOPY,
STACKPROTECTOR_STRONG, FORTIFY_SOURCE, lockdown LSM, BPF_UNPRIV_DEFAULT_OFF.
Weakness: MODULE_SIG_SHA1. Vendor practice: frozen 6.1.70 base + selective backports
(academic evidence of lower patch-pick rates for Amazon kernels).

## v3 — SOURCE-VERIFIED verdicts (GPL kernel tree Echo_Show_11_Source_Release_1571.tar.gz)

Vendor tree: Echo_Show_11/linux-azma-6.1-r0/linux-azma-6.1-r0-Azma-linux/git/
(base 6.1.70 per IKCONFIG; source file mtimes Oct 2025; no .git history in the drop.)

| CVE | v2 | **v3 verdict (source-verified)** |
|---|---|---|
| CVE-2026-43499 GhostLock (top local) | PRESUMED PRESENT | **CONFIRMED PRESENT** — vendor kernel/locking/rtmutex.c::remove_waiter() contains `current->pi_blocked_on = NULL;` (line 1526) and `rt_mutex_adjust_prio_chain(..., next_lock, NULL, current);` (line 1563); **zero occurrences of the fixed `waiter_task` pattern**. Trigger path (futex_requeue -> proxy-lock rollback) requires CONFIG_COMPAT=y + CONFIG_FUTEX_PI=y (both =y in extracted config). Upstream fix 3bfdc63936dd (2026-04-08); 6.1 backport d8cce4773c2b first in 6.1.175. |
| CVE-2026-139281 (top remote, CVSS 9.1) | PRESUMED PRESENT | **CONFIRMED PRESENT** — vendor net/ipv6/netfilter/nf_conntrack_reasm.c line 392: `u8 prev_nhoff = netoff + offsetof(struct ipv6hdr, nexthdr);` (pre-fix). Fixed to `int prev_nhoff` in 6.1.193 (backport 6448b59ff3c8). Impact per kernel CNA: two-fragment IPv6 packet recorded as UDP/53 while payload delivers to UDP/9999 — stateful firewall bypass. Introduced in 2.6.15 (9fb9cbb1082d). |
| all other PRESUMED entries | unchanged | remain pending the same grep methodology per CVE (signatures available via kernel.org vulns.git dyads) |

Extraction provenance: tar -xzf Echo_Show_11_Source_Release_1571.tar.gz (13,850,930,839 B,
Amazon official GPL release, 2026-09-26). securitymgrd NOT present in the drop (proprietary).
smack-1.3.1-r0 userspace source IS present (with a patch series) — follow-up for the
rule-loader semantics.

## v4.1 — LATEST-BUILD (HF-254) ANALYSIS (2026-12 (early Dec))

The newest production OTA (HF-254, build 7202000025420, 2026-12 (early Dec)) was downloaded and its
kernel extracted and compared against HF-236's:

- UTS_RELEASE/localversion IDENTICAL: `6.1.70-yocto-standard-none-f9f424b8` (same source
  lineage, same spoofed 2018 build timestamp)
- Binary differs: **809,146 bytes across 277 regions** (~3% of the 26.97 MB Image) — a real
  rebuild with unidentified changes
- **CONFIG_KALLSYMS is not set** — the kernel ships no symbol table, so binary-level
  verification of the GhostLock/conntrack fix state in HF-254 is not possible from the
  published artifacts (also a hardening datum: no /proc/kallsyms symbol leakage)
- The most recent source publication (release 1571, 2026-09-26) still contains both
  vulnerable patterns (verified above)

**Disclosure framing adjustment:** affectedness is source-verified in the latest published
GPL source tree, and the source lineage is unchanged in both analyzed production builds.
The backport state of CVE-2026-43499 and CVE-2026-139281 in the current (HF-254+) kernel
build cannot be verified externally (no kallsyms, no newer source drop) — **the VRP reports
ask Amazon to confirm the backport state for current production builds**, which is a normal
triage interaction for patch-gap reports.

Hardening note added: kallsyms disabled (no symbol disclosure), consistent with the
otherwise serious configuration hygiene.


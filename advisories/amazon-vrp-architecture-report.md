# Draft — Architecture/Design Clarification Report to Amazon VRP

**Status: DRAFT for review — not yet submitted.**

Per our disclosure advisor: the dual-chain and Smack observations go in first as **design
clarifications** (precise questions backed by evidence, no bypass claims); the four
source-confirmed kernel CVEs go as **separate defect reports** (one per root cause).

---

## Report 1 — Design clarification (architecture)

**Title:** Echo Show 11 (electra/Vega OS): dual boot chains shipped in production OTAs and
Smack policy/dev-tooling observations

**Device identity (verified from public artifacts):**
- Amazon Echo Show 11, model E78T24, FCC 2A4DH-7824, codename `electra`
- Platform `amazon,azma15` (AZ3 Pro, Lab126 in-house SoC), Vega OS 2.0 build 7202000023620
  (2026-11-27), kernel `6.1.70-yocto-standard-none-f9f424b8`
- Analysis source: official OTA `amzn-image-swupdate-electra.swu` (sha256 etag
  `378568a29b9029a574eabb0067f6fe73`) + official GPL release
  `Echo_Show_11_Source_Release_1571.tar.gz` (13,850,930,839 B, 2026-09-26)

**Observations (all reproducible from public artifacts; no device was opened or modified):**

1. **Dual boot chains in every production OTA.** The SWUpdate manifest writes
   `prod_fip_bl2_sentinel_fw.bin` to `mmcblk0boot0` and `dev_fip_bl2_sentinel_fw.bin` to
   `mmcblk0boot1` (eMMC hardware boot partitions), plus prod/dev `fip.bin` pairs to
   `bootloader_a/b`. The dev chain has its own certificate hierarchy (different cert sizes
   and payloads). Installation of dev components is gated by SWUpdate Lua hooks reading
   `/sys/firmware/devicetree/base/chosen/secboot_enabled`.
   **Questions:** Is retail-fused hardware intended to permanently reject the dev chain?
   Which immutable component controls EXT_CSD PARTITION_CONFIG after provisioning, and is
   it locked? Is the `secboot_enabled` property fuse-derived or mutable boot state?

2. **A development Smack-isolation script ships in the production rootfs.**
   `/usr/bin/add_smack_exception_for_development.sh` rewrites
   `/etc/securitymgrd/platform-config.conf` rules from `~PROCESS~ System -w-----` /
   `~PROCESS~ System::Privileged -w-----` to `rwx----` and restarts security-manager.
   The target rule strings are present in the shipped retail config. If executed with
   sufficient privilege, cross-domain Smack isolation (apps ↔ System / System::Privileged)
   collapses to rwx, including against the 4 SMACK64EXEC=System::Privileged transition
   binaries we identified (smartboxctl, smartbox_cli, vsh, acr_core_dump_native).
   **Questions:** Is this script intended for retail images? What authorizes execution?
   Should dev tooling be excluded from production builds?

3. **Privilieged update daemon.** SWUpdate runs as user `ota` with
   `CAP_SYS_ADMIN, CAP_SYS_RESOURCE, CAP_MAC_OVERRIDE`, group `disk`,
   `SmackProcessLabel=System::Privileged`, and writes all boot-critical partitions.
   (Context for the above; no defect asserted.)

4. **Developer Mode asymmetry (verified on-device).** Fire TV Vega devices document and
   ship a Developer Options → Developer Mode flow (6-character pairing code, Vega CLI,
   sanctioned sideloading of .vpkg packages). The Echo Show 11's Vega build ships **no**
   Developer Options: the 7-tap unlock strings are absent from the shipped native image,
   and on-device taps on both the Serial Number and device-name rows produce no unlock.
   The rootfs nevertheless contains `android-tools-adbd.service` (an ADB daemon unit),
   `/usr/bin/vsh` (the developer shell binary, SMACK64EXEC=System::Privileged), and the
   full vpm/package-management toolchain. **Questions:** What is the sanctioned
   development path for Echo Vega devices? Under what conditions is `adbd` invoked?
   Is the developer flow intentionally excluded from Echo hardware, and if so, does
   Amazon consider the shipped `adbd` unit + developer shell binary acceptable in that
   posture?

**We are NOT asserting** a secure-boot bypass, a bootloader unlock, or an exploitable
transition — we are asking for confirmation of intended retail behavior and the controls
on the selection state.

---

## Reports 2–5 — Separate kernel defects (source-verified in Amazon's GPL tree)

Each would be its own VRP submission, root cause separated, evidence = the vendor source
file + line numbers + the upstream fix commit + the shipped OTA provenance chain.

| # | Defect | Source evidence | Fix status |
|---|---|---|---|
| 2a | **CVE-2026-43499 (GhostLock)** — rtmutex requeue-PI dangling `pi_blocked_on` → UAF/arbitrary write; local LPE | `kernel/locking/rtmutex.c` lines 1526/1563 use `current` where upstream fix `3bfdc63936dd` uses `waiter->task`; zero fixed-pattern occurrences | upstream fixed 2026-04-08; 6.1 stable backport in 6.1.175; device ships 6.1.70. **Note:** the newest production OTA (HF-254, 2026-12 (early Dec)) rebuilds the kernel with an unidentified delta and ships no kallsyms — we request Amazon confirm the backport state of this CVE in current production builds. |
| 2b | **CVE-2026-139281** — IPv6 fragment nexthdr-offset truncation → conntrack/firewall bypass (CVSS 9.1) | `net/ipv6/netfilter/nf_conntrack_reasm.c:392` uses `u8 prev_nhoff` | upstream 48d522b65fb0; 6.1 stable backport in 6.1.193; device ships 6.1.70 |
| 2c | **CVE-2025-39889** — L2CAP incoming connections accepted with undersized encryption key | `net/bluetooth/l2cap_core.c` `l2cap_connect()` lacks the `l2cap_check_enc_key_size()` guard added by upstream `522e9ed157e3` (present at 6.1.135) | device ships 6.1.70 |
| 2d | **CVE-2024-26889** — unbounded `strcpy(di.name, hdev->name)` into 8-byte field on HCIGETDEVINFO | `net/bluetooth/hci_core.c:911` | 6.1-era stable fix |

**Impact framing:** 2a requires a non-root foothold (feasibility under Vega seccomp/Smack
pending our analysis); 2b is remotely fed (requires the device to process crafted IPv6
fragments and the affected conntrack path); 2c/2d are adjacent/local policy-bypass or
overflow classes. Compensating controls we observed: hardened kernel config (no
io_uring/userfaultfd/vsock/kTLS/nf_tables-families), Smack + seccomp confinement,
dm-verity + trusted boot.

---

## Report 6 — Echo Show 11 (Vega OS) Spotify Zeroconf `addUser`: use of uninitialized memory as the key-acceptance gate (CWE-457), with a demonstrated stack-residue grooming primitive

Status: **observed (live device) + derived (decompilation)**. Reachable unauthenticated from the LAN
(POST `/spotifyConnect` on TCP 4070; the endpoint accepts and decrypts attacker-controlled blobs —
the transport DH/HMAC/AES-CTR layer was executed end-to-end with attacker-chosen key material during
testing, observed as a stable response-code differential).

Finding. `SpotifyConnectHandler::handlePost` (libSpotifyAdapterInternal.so) extracts `action`,
`userName`, `blob`, `loginId` and `tokenType` from the POST body via `mg_get_var`, but never extracts
the `clientKey` parameter: the buffer passed downstream as the Diffie-Hellman client key
(512 bytes in the handler frame) is **never written by any code path in the function**. The value
the embedded SDK's blob-decryption gate ultimately uses as DH key material is therefore the
residual content of that stack region — determined by whatever previously ran at those addresses
on the single-worker HTTP thread (`num_threads=1`), not by the client's request.

Demonstrated control. Because the region is writable by sibling-depth frames (including CivetWeb's
request-header processing for the *same* request), an unauthenticated client can place chosen bytes
there by varying request-header layout. We demonstrated a stable, repeatable differential: with a
header-layout sweep, the service's response changes deterministically between two states exactly at
layout positions where the residue decodes to a valid 96-byte public key — i.e., the point where the
DH shared-secret computation, HMAC verification and AES-CTR decryption proceed on attacker-chosen
parameters instead of failing. Post-decryption, the plaintext is written to a fixed field of the
persistent session object (length ≤ 1023 + NUL) and the credential-framing parser runs on it.

Why it matters (impact). The cryptographic acceptance gate for a credentials-injection path on an
unauthenticated LAN service depends on uninitialized memory rather than request validation. An
attacker who can shape stack residue (ordinary HTTP headers suffice, no memory-corruption primitive
required) turns the gate from "verified device-side DH" into "attacker-chosen DH parameters",
reaching the post-decryption credential parser with fully controlled plaintext. The same handler
family also accepts a `tokenType` variant that routes the blob to an oauth-token path and a
length-%16 condition under which the second-layer decrypt is silently skipped (void no-op) and the
framing parser runs on raw undecrypted bytes. We did not identify a memory-safety defect downstream
(framing-parser length checks, output-buffer copies and session-field copies are bounds-checked in
our review), so we assess the practical ceiling as credentials-injection into the embedded SDK's
login path, not code execution. Amazon may additionally wish to note that this zeroconf login path
appears vestigial on Echo hardware (Spotify credentials provision via the cloud FIRS flow), which
reduces severity but does not remove the unauthenticated attack surface.

Suggested remediation: extract and validate `clientKey` (fixed-length, canonical base64) in
`handlePost`; reject requests with missing/oversized key material; initialize or zero the handler's
scratch buffers; fail closed when the second-layer decrypt is skipped rather than parsing
undecrypted data; and consider disabling the zeroconf `addUser` path on first-party hardware where
the cloud-provisioned flow is used.

---

## Evidence bundle (structure)

- OTA + GPL-tarball sha256s; extraction provenance (unsquashfs/dtc/IKCONFIG toolchain)
- `extracted/ghostlock-fix/` — upstream patch + vendor `rtmutex.c` + `nf_conntrack_reasm.c`
- `matrix/matrix.md` v4 — full disposition table with config evidence
- `notes/` — state-machine reconstruction, Smack analysis, unit privilege map
- Labels: `observed` / `derived` / `inferred` / `hypothesis` per assertion

## Not included / not performed

- No exploit code developed or tested; no device modification (flashing explicitly excluded)
- No bypass claims for the dev chain without demonstrated retail acceptance
- Proprietary binaries are not redistributed (hashes + excerpts only, per GPL note)

---

## Report 7 — Echo Show 11 (Vega OS) Bluetooth Fluoride stack: uninitialized heap disclosure in AVRCP responses (CVE-2021-0431 regressed/unfixed in vendor build)

Status: **derived (decompilation of the shipped binary)**. Reachable from a *paired*
Bluetooth peer only.

Finding. The vendor Bluetooth host stack (`libbluetooth-stack-fos8.so.1`, an AOSP Fluoride
2.1 derivative built from the Yocto recipe `bluetooth-stack/2.1-r0`) contains the AVRCP
response-packet copy routine with the original `osi_malloc` allocation. The upstream fix
(commit 20305ba, April 2021 Android Security Bulletin, CVE-2021-0431) replaced this with
`osi_calloc` precisely because the bytes between the copied BT_HDR header and the copied
payload were uninitialized; the response's length field covers that region, so a paired
peer reading the response receives uninitialized heap bytes. The decompiled function shows
the malloc-variant allocation and the same response layout, meaning the disclosure is
present. Impact: heap-content and ASLR-material disclosure to a paired device. We note
that the corresponding *write* bug from the same era (CVE-2023-40129, GATT
build_read_multi_rsp) is **fixed** in this build — the copy carries the post-fix bound
check — so the disclosure alone does not chain to code execution on this firmware.

Suggested remediation: apply the upstream `osi_calloc` change; audit the vendored
Fluoride for the other pre-2022 patches absent from the recipe.

---

## Report 8 — Echo Show 11 (Vega OS): DIAL launch endpoint accepts unauthenticated app launches (origin check bypassed by omission)

Status: **observed (live device)**.

Finding. The DIAL service (`dial-service`, TCP 8009/60000) implements a CORS-origin check
for app-launch requests, but applies it only when an `Origin` header is present. A request
with **no** `Origin` header is processed without authentication: `POST /apps/<installed
app>` returned HTTP 201 Created and launched the registered app on the device (verified
live with the Netflix registration; the device state changed to `running`). Any device on
the LAN can therefore start/stop(?) the registered DIAL apps at will. The per-service
gating strings ("Caller package not allowlisted for DIAL UUID") apply to the DIAL UUID IPC
path, not the HTTP launch path. Impact: unwanted app launches / content disruption from
any LAN peer; the launch chain flows into the LCM/Puffin component launcher.

Suggested remediation: require the origin check (or equivalent pairing/token) for the
launch path, not only when the header is present; rate-limit and log launches from
non-companion peers.

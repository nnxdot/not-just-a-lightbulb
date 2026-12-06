# Electra roadmap v2 — atlas-first plan (adopted from daybreak advisory, 2026-12 (early Dec))

Center of gravity: **the trust-boundary atlas** — a machine-readable evidence dataset with
generated views, not a flat CVE list. Bottom line from daybreak: three facts now govern the
project — (1) all macOS-extraction security conclusions are provisional until `security.*`
xattrs are recovered; (2) `os-release` may sit in the rollback-control plane (a writable
reference is exploitable only absent independent monotonic rollback authority); (3) armhf
userland changes exploit engineering but does NOT isolate 32-bit processes from the 64-bit
kernel — **the compat syscall layer is an explicit trust boundary**.

## Top-5 actions (this week, in order)

### 1. Recover the real xattr + file-capability policy (Linux VM, ext4)
- Copy `extracted/rootfs.sfs` into a Linux VM (Ubuntu/Debian), hash first.
- `unsquashfs -xattrs -d /srv/electra/rootfs` (as root, on ext4 — never a macOS shared
  folder; Docker bind mounts backed by APFS are untrustworthy for `security.*`).
- `getfattr -R -d -m '.*' --encoding=hex` full dump + focused dumps:
  `security.SMACK64|SMACK64EXEC|SMACK64MMAP|SMACK64TRANSMUTE` and `security.capability`;
  `getcap -r -v`. Also `security.ima`/`security.evm`.
- Cross-check with `sqfs2tar --root-becomes .` (copies xattrs by default) — fallback
  transport; final extraction inside Linux.
- Record chain of custody: image hash, unsquashfs -version, distro/kernel, mount opts, stderr.
- SMACK64EXEC (process-domain transitions), SMACK64MMAP (library mapping),
  SMACK64TRANSMUTE (label inheritance under writable dirs) are the key namespaces.
- Collect Smack rule inputs: `securitymgrd/platform-config.conf` (+ the dev-script
  OLD/NEW rule strings we found), smack-rule-loader, libsmack conventions.

### 2. os-release provenance + rollback-state resolution
- rg sweeps for `/usr/lib/os-release|VERSION_NUMBER|BUILD_TIMESTAMP|rollback|downgrade`
  across rootfs, initramfs (`/linuxrc`), boot scripts, Lua handlers, the early TA.
- Read `timestamp.service`, `boot-counter.service`, `aceotad.service`, update-verifier
  units end-to-end (`systemd-analyze --root=... cat`).
- Build the offline **version-gate truth table** (current-metadata × candidate-manifest:
  genuine/empty/attacker-lowered/malformed/future-timestamp/same-version) — extract the Lua
  function, stub FS reads, feed synthetic inputs, record return values.
- **Do not claim downgrade** until the independent rollback-store question is answered
  (OP-TEE/RPMB/eFuse/bootloader metadata/update-server policy). Search:
  `rollback|anti.rollback|RPMB|secure.storage|monotonic|version.check`.

### 3. First atlas from systemd + xattrs
- Start with: OTA path (ota user has `disk`, CAP_SYS_ADMIN, CAP_MAC_OVERRIDE, privileged
  Smack label — the first diagram), WebView, messaging, Zigbee/OpenThread (otbr-agent),
  AlexaHybrid, device-config-manager, recovery.
- First command: rg the capability/Smack/security-relevant directives across
  `etc/systemd` + `lib/systemd` (User/Group/ExecStart/AmbientCapabilities/
  CapabilityBoundingSet/SmackProcessLabel/SystemCallFilter/RestrictAddressFamilies/
  DeviceAllow/ReadWritePaths/OnFailure/PartOf).
- Format: canonical JSON with evidence objects — every assertion carries
  `value/source{artifact,sha256,line,method}/confidence/status(first_seen)/notes`;
  statuses: `observed | derived | inferred | hypothesis | unknown`.
- Views to generate: Level-0 system DFD; Level-1 OTA path; Level-1 media/WebView path;
  Level-1 radio path; privilege-transition matrix; attack-path table with prerequisites;
  open-questions register. STRIDE per element (OWASP/W3C threat-model vocabulary).

### 4. GhostLock applicability at source/config level
- rg `CONFIG_(COMPAT|FUTEX|PREEMPT_RT|RANDOMIZE_BASE|CFI|ARM64_PTR_AUTH|SLAB_FREELIST|
  SECCOMP)` in the extracted config; check CONFIG_COMPAT=y (AArch32 compat futex path)
  and CONFIG_FUTEX_PI.
- Diff the vendor `kernel/locking/rtmutex.c::remove_waiter()` against upstream fix
  `3bfdc63936dd` (6.1.y: `d8cce4773c2b`, first in 6.1.175) — patch-ID comparison.
- Deliverable: a statement like "vulnerable code confirmed and reachable from AArch32
  compat futex" or "not established" — not "kernel version appears affected".
- Feasibility checks before any exploitation work: seccomp allowlists per service (futex
  ops), RLIMITs, namespaces, Smack post-escalation implications (CAP_MAC_OVERRIDE bypasses
  Smack denials; CAP_MAC_ADMIN changes labels/rules).

### 5. WebView lineage + browser-to-privileged bridge enumeration
- `readelf -nW` + section/comment strings on `com.amazon.kepler.webview.so`;
  fingerprint sweep across the whole rootfs: `Chrome/[0-9]|V8 version|LASTCHANGE|DevTools|
  AIPC|Mojo|com.amazon.`.
- Evidence ladder: Tier 1 (Yocto recipe/SRCREV, chrome/VERSION, LASTCHANGE) → Tier 2
  (build IDs, V8/Skia/ANGLE/ICU revision combos) → Tier 3 (feature strings, Mojo names).
  Compare against `webview_oss_08092025.tar` (12.9 GB; extract chrome/VERSION + DEPS first).
- Report as e.g. "Chromium M138 lineage, likely branch X, medium confidence" — never
  over-claim patch level.
- Enumerate: custom URL schemes, JS↔native bridges, WebView command-line flags, remote
  debugging, sandbox/site-isolation config, privileged browser-process IPC, RN navigation.
- Record the **compat syscall boundary** explicitly in the atlas: 32-bit renderer →
  arm64 compat syscalls → 64-bit kernel (GhostLock relevance); AIPC between 32-bit
  processes is a different boundary.

## Standing queue (below top-5)

- `add_smack_exception_for_development.sh` full semantics + platform-config rule semantics
  (securitymgrd/smack-rule-loader format: subject-object order, `~PROCESS~` wildcard).
- Early TA binary analysis (single `a6f722d3-...stripped.elf`).
- Goldfinch/FIP audit (roadmap #5): secboot_enabled provenance, prod/dev root acceptance.
- OTA state machine completion: boot-success marking, retry/fallback, interrupted-write
  behavior, boot-control metadata authentication (daybreak: A/B metadata "often more
  fruitful than the signed image parser").
- Vendor WiFi module provenance (wlan_mt7902_sdio.ko): version, ioctls, netlink families.
- FIT configuration-selection authentication review (signed images paired with
  insufficiently authenticated configs).
- eMMC EXT_CSD read-only decode (PARTITION_CONFIG, BOOT_CONFIG_PROT, write-protect states)
  — needs live device or a cooperative dump; defer.
- Secrets scan across both slots/recovery/factory scripts (report privately, never in notes).
- Disclosure: architecture clarification report to Amazon VRP first (dual-chain observation),
  separate actionable defects after demonstrated impact; evidence bundle with hashes;
  explicit coordinated-publication request.

## Standing limitations

- macOS extraction lost/preserved-no Linux xattrs → all Smack/capability conclusions pending
  action #1.
- All "PRESUMED" kernel-CVE dispositions await the vendor-source patch-ID diff (v3).
- verify.sh preinstall-vs-postwrite ordering open (SWUpdate-2022.12 source check).

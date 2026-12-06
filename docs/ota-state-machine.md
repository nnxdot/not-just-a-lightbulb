# Electra OTA trust/state machine — reconstruction (roadmap #1, 2026-12 (early Dec))

Source: `amzn-image-swupdate-electra.swu` (HF-236, 7202000023620, 2026-11-27) + HF-254
cross-build comparison + daybreak/deepseek recon. SWUpdate 2022.12 (from Vega GPL tarball).

## 1. Container

Plain SVR4-with-CRC cpio (`070702`), 14 entries, all CRC-validated by deepseek's walk.
No wrapper formats. `sw-description` (libconfig) + detached **PKCS#7 CMS, digest sha384**,
525-byte cert (RSA) — the userland trust anchor lives in the running rootfs.

## 2. Component → partition map (per slot)

| Partition (A/B) | Image | Hook |
|---|---|---|
| `mcu_a/b` | prod_aonlpi_fw.fit / dev_aonlpi_fw.fit | do_secure / do_non_secure_soc_check |
| `bootloader_a/b` | prod_fip.bin / dev_fip.bin | do_secure / do_non_secure_soc_check |
| `boot_a/b` | **boot.img** (FIT: kernel+ramdisk+6 board FDTs) | **none — installed unconditionally** |
| `system_a/b` | rootfs-electra.squashfs-lz4.verity.gz (zlib, decompress-on-write) | — |
| `vendor_a/b` | amzn-vendor-image-electra.squashfs-lz4.verity.gz | — |
| **`mmcblk0boot0`** (both copies) | **prod_fip_bl2_sentinel_fw.bin** | do_secure_soc_check |
| **`mmcblk0boot1`** (both copies) | **dev_fip_bl2_sentinel_fw.bin** | do_non_secure_soc_check |

**Key discovery — the eMMC boot partitions encode prod/dev, not A/B:** `boot0` always
receives the *production* (signed-boot) BL2+sentinel, `boot1` always the *development*
(secure-boot-disabled) variant. The eMMC EXT_CSD boot-partition select is a physical
prod/dev toggle. **The unsigned-boot chain is shipped inside every production OTA**,
gated at two levels: the SWUpdate Lua hook (secboot state) and the hardware boot
partition select.

**prod/dev FIPs differ in binaries AND key hierarchies:** different certs (sizes differ by
1–2 bytes), different BL2/BL31/BL33-class payloads (254 KB, 90 KB, 589 KB, 848 KB blobs all
re-hashed), same Goldfinch DTB (306 KB, same size — hash differs? it differs).

## 3. Update policy hooks (Lua, embedded in signed sw-description)

- `do_version_check(image)` (preinstall, `version_check.sh` dummy): reads **`/etc/os-release`**
  of the *running* rootfs → `VERSION_NUMBER`, `BUILD_TIMESTAMP`; requires
  `image_version > device_version AND image_timestamp >= device_timestamp` (strict `>` —
  **no downgrades, no same-version replay**). Both compared as integers (fits double).
- `do_secure_soc_check` / `do_non_secure_soc_check` (image hooks): read
  **`/sys/firmware/devicetree/base/chosen/secboot_enabled`**; comment semantics: `nil` → skip
  that image, `false` → abort entire update. Missing file → **abort whole update**.

### Edge cases found

1. `io.open('/etc/os-release', r)` — `r` is an *undefined variable* (nil) → defaults to "r";
   but if the file is missing, `f:read` indexes nil → **Lua error → update aborts**
   (un-updatable device until OS restored — DoS class, not exploitable).
2. **Substring matching on the security gate:** `string.find(secboot_value, '1')` — a value
   of `"01"` or `"10"` satisfies *both* hooks → both prod and dev chains would install.
   Equality would be correct; matching is hygiene-grade weakness (practical impact low:
   the value comes from the signed boot DTB).
3. `verify.sh` runs `veritysetup --debug` (debug flag in production).
4. `verify.sh` receives ROOT_HASH **hardcoded in the signed manifest** and verifies the
   *target* partition with `--hash-offset` before/around writes.

## 4. verify.sh / dm-verity semantics — RESOLVED EMPIRICALLY

- Decompressed rootfs gz = the full partition image (1,642,692,608 B).
- **dm-verity superblock found at exactly 1,617,059,840** (the manifest `--hash-offset`);
  `data_blocks = 394,790` (×4096 = 1,617,047,040 B data), alg = **sha256**, salt =
  `2631d717e23c315082d4ba5cd9d9dd4b3bfe261b0ece64da614bff2701251197` (32 B).
- Computed L1 (hashes of all 394,790 data blocks) matches the stored tree (L1 found at
  tree-region block 27); tree stores **top-down after the superblock**:
  `H(salt ‖ root_block) == a087a61908e7393de565a1f8d860bdcab5a754ca83f4c7014d52348c2ed439c2`
  = **exactly the sw-description root hash**. Chain proven:
  **PKCS#7 manifest → root hash → written partition bytes → runtime dm-verity.**
- Cross-build (HF-236 vs HF-254): rootfs/vendor roots **change per build** (a087a619→7f1f5c4d,
  b794f2e8→30563ac9; hash-offset shifts 12,800 B), boot.img sha changes, but **prod/dev FIPs
  and aonlpi firmware are identical** → bootloader untouched across hotfix builds.
- OPEN ITEM: preinstall-before-write vs post-write semantics of `verify.sh` (a pre-install
  check against the new root hash would fail on old slot content; most likely the Amazon
  fork executes it post-write, or the `verify.sh` per-slot args are stale-by-design).
  Deepseek's SWUpdate-2022.12 source recon can settle the hook execution order.

## 5. Vega OS context (deepseek recon)

- **OpenVega (Nov 2026)**: first public Vega root (callie/Fire TV) — developer mode +
  Panthor GPU UAF + SystemGlass chain; **not** a bootloader unlock; patched in build 534N.
  Electra has Mali *Midgard* (not Panthor/CSF) — different driver, same "audit GPU driver"
  theme.
- Vega internals: Yocto + **systemd 250.4 + opkg**, squashfs-lz4 + dm-verity, **Smack +
  seccomp** confinement, Weston/Wayland, apps = **React Native 0.83** (.vpkg), WebView =
  Chromium (GPL snapshot 2025-08-09).
- **NVD: zero CVEs for Vega OS / electra / azma15** — confirmed gap; no public forensic
  analysis of any Vega device.
- **Community open question ANSWERED by our config work:** the XDA thread "does Copy Fail
  (CVE-2026-31431) work on Vega?" → No on electra: `CRYPTO_USER_API_AEAD` not set.
- callie (Fire TV 4K Select) = same framework: Linux 6.1.25, U-Boot 2020.10, eFuse
  anti-rollback, identical sw-description schema/hooks; electra differences = AZ3 Pro FIP +
  aonlpi MCU firmware. Kernel 6.1.70 on electra vs 6.1.25 on callie (both stale vs 6.1.193).

## 6. Next actions (this workstream)

1. Unpack rootfs squashfs (lz4) → Chromium/WebView version, daemon inventory, the MediaTek
   vendor WiFi .ko (mt76-code-similarity check), seccomp/Smack policy extraction.
2. Verify.sh execution-order semantics from SWUpdate-2022.12 source (deepseek can confirm).
3. Goldfinch/FIP audit (roadmap #5): provenance of `/chosen/secboot_enabled`; which stage
   authenticates the DTB vs FIP payloads; fail-open paths.
4. GhostLock (CVE-2026-43499) applicability: `kernel/locking/rtmutex.c` `remove_waiter()`
   in the vendor tree; futex-PI syscall availability under Vega seccomp policy.

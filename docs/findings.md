# Electra Phase 0 findings — 2026-12 (early Dec)

Source: stock OTA `amzn-image-swupdate-electra.swu` (Vega OS 2.0, build 7202000023620,
2026-11-27, 1,479,440,384 bytes, sha256 etag 378568a29b9029a574eabb0067f6fe73).
No device was opened; everything below is from the downloadable package.

## Platform identity

- Marketing: AZ3 Pro (Echo Show 11, codename **electra**, Amazon model E78T24, FCC 2A4DH-7824)
- Device-tree platform: **`amazon,azma15`** (compatibles `amzn,electra-pvt`, `amazon,azma15`)
- OS: **Vega OS** (Amazon's Linux-based, non-Android platform), Yocto-built
- Bootloader: **"Amazon Lab126, Azma15 Goldfinch Bootloader"** (found in prod_fip.bin)

## Silicon (from fdt-electra-pvt)

- CPU: **DynamIQ big.LITTLE — Cortex-A78 + Cortex-A55** (DSU present)
- GPU: **ARM Mali (Midgard-class)** — `arm,mali-midgard`, `arm,mali_c10_gdc`
- USB: **Synopsys DWC3** (`snps,dwc3`) — *not* DWC2 → usbliter8-class DMA bug architecturally N/A for primary USB
- WiFi: **MediaTek** (`mediatek,mediatek_wifi_ctrl`) — mt76-family driver relevance TBD
- Platform: GIC-v3, ARM SMMU-v3, SCMI clocks/power, Coresight debug stack
- Coprocessors: **SCP** (separate firmware + cert chain), **HiFi DSP** (`azma-rproc-hifi`),
  **OP-TEE via remoteproc** (`azma-rproc-optee`), AON/LPI always-on power island (`aonlpi`)
- Audio: 7-mic array (MicArray), Amazon ADF DSP

## Boot chain (from prod_fip.bin, TF-A FIP magic 0xAA640001)

- ARM Trusted Firmware FIP with full trusted-boot cert chain:
  Trusted/SCP/SoC/TrustedOS/NonTrusted **Key Certificates** + **Content Certificates**
  (not-before 2026-10-08)
- Signature algorithm: **ECDSA P-521 / secp521r1** (`sha512,ecdsa521` in FIT, key hint "production")
- FIT boot image: mkimage 2025.01-rc2, **6 board configurations** — azma15-gf, azma15-gf-mini,
  electra-evt/dvt/hvt/pvt — each signing kernel+fdt+ramdisk
- **prod_fip.bin and dev_fip.bin ship in the same OTA** — dev/unsigned-boot device variants exist
  (matches sw-description Lua hooks `do_secure_soc_check` / `do_non_secure_soc_check`)
- Secure-boot state is read from **`/sys/firmware/devicetree/base/chosen/secboot_enabled`**

## Kernel exposure (headline)

- **Linux 6.1.70-yocto-standard-none-f9f424b8** (Yocto, aarch64 GCC 11.2) — built ~Jan 2024,
  shipped Nov 2026 → **~120 6.1.y stable releases behind** (current: 6.1.193)
- Config extracted (1,995 options): `CONFIG_NF_TABLES=y`, `CONFIG_USER_NS=y`,
  `CONFIG_IO_URING` TBD-check, `CONFIG_BPF_SYSCALL=y`, `CONFIG_CHECKPOINT_RESTORE=y`
- **CVE-2024-1086** (nf_tables verdict double-free → unprivileged LPE): upstream fix landed in
  6.1.76; kernel is 6.1.70 with user namespaces + nf_tables enabled → **architecturally present**
  (pending vendor-backport verification via source diff)
- Hardening present: KASLR, SLAB_FREELIST_HARDENED, INIT_ON_ALLOC_DEFAULT_ON,
  HARDENED_USERCOPY, STACKPROTECTOR_STRONG, lockdown LSM
- Weakness noted: **CONFIG_MODULE_SIG_SHA1=y** (SHA-1 module signatures)
- Rootfs: squashfs-lz4 + **dm-verity** + gz; vendor image separate; both verity-protected

## Open questions / next steps

1. Get Amazon's published Electra kernel source (GPL) → confirm the 6.1.70 baseline and diff
   against 6.1.y for missing backports (daybreak's inventory is the input list)
2. Full sw-description policy audit (verify.sh block-offset verification, A/B policy)
3. FIP entry identification: map the four high-entropy blobs (BL2/sentinel_fw etc.) to stages;
   the "sentinel" firmware deserves its own analysis
4. Rootfs/userspace analysis: Chromium WebView version (n-day lane), Vega runtime, network daemons
5. Live-device probing: USB enumeration, dev-mode/ADB check, browser version, Matter foothold

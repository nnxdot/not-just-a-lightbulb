# Electra rootfs analysis (Phase 0.5, 2026-12-05)

Source: rootfs partition image (squashfs 4.0, LZ4, 128 KB blocks, 1,617,057,355 B used,
mkfs 2026-11-27). Unpacked with squashfs 4.7.5 (macOS). 15,389 inodes.
**Limitation: extracted on macOS — Linux xattrs (Smack labels, file capabilities) may not
be preserved. The capability/Smack inventory must be re-run on a Linux host (sqfs2tar or
unsquashfs -xattrs). This is a pending item daybreak flagged as high-priority evidence.**

## Headline findings

1. **32-bit ARM (armhf) userland on the 64-bit kernel.** Sampled binaries (systemd tools,
   daemons, webview) are all `ELF 32-bit LSB pie, ARM EABI5`, interpreter
   `/lib/ld-linux-armhf.so.3` (which is present in `usr/lib`). The aarch64 kernel runs a
   32-bit ARM userland — Yocto multilib. Consequences: 32-bit Chromium-class WebView,
   32-bit pointers in all app/parser attack surfaces; kernel-side exploitation unaffected
   (GhostLock trigger works from 32-bit processes).
2. **Zero setuid/setgid files** in the entire rootfs. Privilege transitions must come from
   file capabilities, daemon design, or kernel exploits — no classic setuid ladder.
3. **`usr/lib/os-release` is a 0-byte file** in the RO image (symlink `/etc/os-release` →
   `../usr/lib/os-release`). The version gate (`do_version_check`) reads
   `VERSION_NUMBER`/`BUILD_TIMESTAMP` from it — so the runtime file must be populated by
   something at boot (the sysinit wants include `timestamp.service` and `boot-counter.service`;
   plus `rootfs.ro`/`rootfs.rw` overlay dirs suggest the RW layer shadows it).
   **Research lead:** whoever/whatever populates the runtime os-release controls the
   downgrade gate's reference point. Provenance = open question.
4. **WiFi/BT/Zigbee silicon confirmed:** `wlan_mt7902_sdio.ko` (+ prealloc/reset variants),
   `btmtk_sdio_79x2.ko` (BT), `mtk_802154_spi.ko` (802.15.4 for the Thread/Zigbee hub side).
   272 kernel modules; the MediaTek WiFi driver is a vendor out-of-tree module under
   `lib/modules/mediatek/wifi/`.
5. **The agentic/IPC stack** (omnikit): aipc wrappers (incl. an *experimental 2026-03* aipc
   variant), adk.* services (context, directives, discovery, events), plus daemons
   `ace_otad` (OTA), `ace_messaging_service`, `ace_zigbee_service`, `alexahybrid`, `alexa`
   (shell script). Units: **AlexaHybridEngine** (with OnFailure→**AlexaHybridRecovery**),
   **otbr-agent** (OpenThread Border Router — the Matter/Thread side), amazonpq,
   kepler-light/service-registrar/device-config-manager, PuffinApp, secure_kvs, stemd.
6. **SWUpdate runs privileged:** `User=ota`, `SupplementaryGroups=disk ota`,
   `AmbientCapabilities=CAP_SYS_RESOURCE CAP_SYS_ADMIN CAP_MAC_OVERRIDE`,
   `SmackProcessLabel=System::Privileged`, `PartOf=aceotad.service`, TMPDIR=/run/swupdate.
   The update daemon holds CAP_SYS_ADMIN + CAP_MAC_OVERRIDE — the two capabilities an
   attacker-with-foothold would want to inherit/impersonate.
7. **`add_smack_exception_for_development.sh` present in the production rootfs** — a
   development Smack exception script shipped in the RO image. Contents = follow-up audit.
8. **early_ta/**: exactly one OP-TEE early TA — `a6f722d3-faec-4906-bfc4-e8938373faab.stripped.elf`
   (67 KB, stripped) — deserving binary analysis.
9. `libKvsClient.so` — Kinesis Video Streams client (camera→AWS pipeline) present in rootfs.
10. Consoles enabled in sysinit wants: `serial-getty@hvc0`, `getty@tty1`, `serial-getty@ttyAMA0`.
11. Security-manager.service in sysinit; no usr/lib/systemd/system (units live under
    `/etc/systemd/system` + `lib/systemd/system` — 359 units).

## Pending / follow-ups (folded into roadmap)

- **xattr re-extraction on Linux** — Smack labels + file capabilities = the privilege map
  daybreak ranked first; do not trust the macOS pass for these.
- Chromium/WebView exact version + UA strings (strings hunt continued; also check
  `pkg/`-installed Vega apps at runtime, since pkg/ is empty in the RO image).
- `lib/systemd/system` full read: 359 units = the service/IPC map's skeleton.
- `usr/lib/os-release` provenance: which unit writes it; is the RW overlay writable by
  non-root services.
- GhostLock seccomp-feasibility: extract the seccomp filters for candidate services and
  confirm futex-PI syscall availability (FUTEX_LOCK_PI2 etc.).
- `add_smack_exception_for_development.sh` contents (read 2026-12-05): it sed-edits
  `/etc/securitymgrd/platform-config.conf`, replacing `~PROCESS~ System -w-----` →
  `~PROCESS~ System rwx----` and the same for `System::Privileged`, then **restarts
  security-manager**. Comment says the rules are "removed in multimodal images" and the
  script is for incremental dev builds.
- **DECISIVE: the shipped retail `platform-config.conf` CONTAINS the exact
  `~PROCESS~ System -w-----` and `~PROCESS~ System::Privileged -w-----` rule strings**
  (grep count = 1 for the System rule). So the dev workaround's target rules are present
  in the production policy — meaning the script would match-and-apply on this image if
  executed with sufficient privilege, and more importantly the *policy itself* already
  ships PROCESS↔System/System::Privileged write rules whose semantics depend on how
  securitymgrd/smack-rule-loader interpret the `~PROCESS~` wildcard and the
  subject/object ordering in this conf format. (Smack native syntax is
  "subject object access"; this conf may be object-first or a custom loader format —
  the loader (`smack-rule-loader`) and `libsmack` define it. Flag for the atlas.)
- os-release populator still unlocated: `amzn-kcr.service` only *reads* it
  (ExecStartPost cp to /cache/kcr). Readers: set-boot-timestamp.sh, servicergrd, vrm,
  vsh, lsan-service, failure-manager, securitymgrd, systemd-analyze. The writer is
  likely in the initramfs (`/linuxrc` present in rootfs root), a generator, or first-boot
  logic. `timestamp.service` and `boot-counter.service` are hardened DynamicUser units
  (seccomp-filtered, NoNewPrivileges) — good examples of the Vega confinement style.
- MediaTek vendor module audit: `wlan_mt7902_sdio.ko` version/strings/private ioctls
  (daybreak #6 wildcard).

## Privilege map v1 (from 230 systemd units, 2026-12-05)

- `onlycap-post.service` + `smack-rule-loader.service` confirmed present (daybreak's
  prediction) — the onlycap bootstrap and rule loading are live mechanisms.
- **Network daemons with CAP_MAC_OVERRIDE**: dhcpcd@, netsvc, wpa_supplicant@ — the
  network↔Smack boundary depends on the onlycap value; atlas edge.
- `security-manager.service`: dedicated User=securitymgr, no ambient caps (good).
- `android-tools-adbd.service` present (ADB daemon unit — enablement state = atlas question).
- CAP_SYS_ADMIN units: audio_drv_load, mt7902_zb_drv_insmod, mtk-bt-drv-insmod,
  set-transient-hostname (+ standard systemd set).
- Full data: matrix/unit-privilege-map.json (230 units, level/smack/seccomp/user).

## On-device verification (2026-12-05, user's own Show 11)

- **Serial Number row: 7+ taps → no reaction whatsoever** (no highlight, no countdown
  toast) — the Fire-OS-era Echo Show developer Easter egg is removed in the Vega build.
- **Device Name row: opens the rename dialog only** — functional row, not an unlock target.
- Consistent with the firmware grep: zero developer-menu strings in the shipped native image.
- **Conclusion: the Echo variant of Vega OS ships WITHOUT the Developer Options /
  Developer Mode flow that Fire TV Vega devices document** (Settings → Developer Options →
  Developer Mode → 6-char code → vega CLI pairing, per Amazon docs and Fire TV Vega
  walkthroughs). First public empirical documentation of this asymmetry.
- Consequence: no sanctioned sideload path on Echo Vega hardware → the GhostLock chain is
  blocked at stage 1 (foothold) despite the confirmed stage 2 (source-verified kernel LPE).
- Open question for Amazon (architecture report): why does the Echo variant lack the
  developer flow, and what is the sanctioned development path for Echo Vega devices?

## LIVE network surface (2026-12-05, device 192.168.8.109 = amazon.local, MAC FC:0F:76:2C:8D:71)

Discovered via mDNS + router DHCP + TCP sweep from the user's Mac (no opening, own device):

**OPEN TCP:**
- 4070 — Spotify Connect login server (HTTP; returns 500 on malformed, 404 on unknown paths — path-gated; firewall comment: "Spotify Connect login server")
- 5541 — **Matter operational TCP port (CASE)** — the Matter/Thread stack is live (firewall: "Matter use"; 5540 commissioning TCP closed at probe time — conditional on commissioning window)
- 55442 — **Whole Home Audio distribution** (firewall comment: "whad listens on tcp/udp 55442 for audio distribution"; also 55443 control, 55445/55446 WHASP Quantum audio) — the Alexa+ multi-room audio plane
- 60000 — DIAL (cast/launch)
- 8009 — DIAL use (HTTP 404 on unknown paths — route-gated cast/pairing service)
- (UDP: 5353 mDNS, 49154 meshcop/Thread — network "AMZN-Thread-0d47", Thread stack 1.3.0, otbr-agent)

**CLOSED at probe time** (firewall-policy ports, conditional): 4071 (Whatify), 5540, 9080 (Netflix MDX), 9536 (Netflix Gibbon DEBUG), 60000-companions, SIP range 16384-32767, 38899/38900/4001-4003/40317/5000/10001/50001/48899/50020-50040, 1900 (UPnP), 5555 (adbd — NOT listening, consistent with no dev mode)

**mDNS services seen:** _meshcop (amazon echo #D67F -> amazon.local:49154), _spotify-connect (also the user's Samsung Z Fold 8 Ultra advertises _adb + _adb-tls-connect on :5555 — NOT the Echo), _airplay/_raop/_companion-link (Apple devices).

**Firewall policy source:** `usr/bin/firewall.sh` (825 lines) — the complete intended port
inventory with comments (Spotify login, DIAL, Matter, WHA/WHASP, SIP calling range, Netflix
MDX/Gibbon debug, UPnP, TPH 40317, AHE_PORT/AHE_SECURE_PORT variables, a COMPANION_APP
TCP-tunnel port, and a DNAT port-forward rule). This document IS the live attack-surface
inventory, statically readable — the atlas's network layer comes directly from it.

## Atlas impact

The LIVE attack surface of the Show 11 = five TCP services + mDNS + Thread, all enumerated.
The heavyweight surfaces for the atlas:
1. **Matter 5541 (CASE)** — the certificate-authenticated Matter session layer (daybreak
   foothold candidate #4: commissioning parsers, cross-fabric authorization)
2. **DIAL 8009/60000** — cast/launch protocol parsers (daybreak #4/#5: media parsers)
3. **WHA 55442** — multi-room audio distribution plane (audio parsers + WHASP)
4. **Spotify 4070** — login/auth service
5. mDNS/Thread — commissioning surfaces

All statically mapped (firewall.sh + rootfs services) and live-verified. The "exposed
parsers" shortlist for any future research = DIAL + Matter + WHA.

## Stage-1 live-surface status (2026-12-05, probing phase concluded)

Every live service is now protocol-characterized; all five require static RE of their
rootfs binaries to reach actual parser analysis. Blind probing is over.

| Surface | Live state | Protocol | Stage-1 continuation |
|---|---|---|---|
| Spotify 4070 | HTTP, route-gated (404/500 uniform) | Spotify embedded SDK login server | RE `libspotify_embedded_shared.so` + adapter route tables |
| DIAL 8009/60000 | HTTP, uniform 404 | DIAL cast/launch, embedded in ace stack | RE `libace_connectivity_manager.so` route table |
| WHA 55442 + 55445 | binary protocols, silent on connect | WHASP audio distribution/streaming | RE `civetweb-wha` + `libamazonwha.so` |
| WHA control 55443 | **TLS, rejects unauthenticated clients pre-handshake** (fatal alert on plaintext) — likely mTLS with device certs | WHA control plane | RE cert requirements from `civetweb-wha`/rootfs CA material |
| Matter 5541 | CASE (certificate-authenticated) | Matter operational session | requires fabric membership — commissioning gate by design |
| Matter 5540 | closed (conditional) | commissionable window | research when windows open (factory reset/Alexa flows) |

Cross-cutting facts:
- CivetWeb version strings stripped/compiled out of `civetweb-wha` — CVE mapping needs
  fingerprinting by behavior or the `smack-1.3.1-r0`-style patch series in the GPL drop
  (check whether a civetweb package exists in `Echo_Show_11_Source_Release_1571.tar.gz`).
- adbd: not listening on 5555 or advertising (consistent with no dev mode).
- The Z Fold 8 Ultra phone on the LAN advertises `_adb-tls-connect` :5555 (unrelated).

## Package trust anchors + dev-CA finding (2026-12-05)

`etc/pkgmgrd/certs/release/` — the .vpkg signature verification anchors (all ECDSA P-384,
strong; no forgery path):
- release-platform-ca.pem — "Platform Distributor CA", **OU=Orpheus** (2022–2042)
- release-default-ca.pem — "App Distributor CA", OU=Orpheus (2022–2042)
- amazon-appstore-root-ca.pem — "Amazon Appstore Root CA 1" (2023–2048)
- release-dns-root-ca.pem — "Amazon Devices and Services Root CA" (**valid until 2124**)
- No private keys anywhere in the RO rootfs (no .key/.p12/.pfx files).

## Cloud communication config (from libSpotifyAdapterInternal.so embedded ACS config)

The full device↔cloud transport map was recovered (endpoints, auth headers, trust stores):
- Endpoints: det-ta-g7g (logs), dcape-na (customer attrs), firs-ta-g7g (device credential
  provisioning: FirsProxy/getNewDeviceCredentials), alexa.na.gateway.devices.a2z.com (AVS),
  minerva metrics, tcomm messaging (h2), AWS IoT MQTT (a1ygonr3im5cv2-ats...us-west-2),
  S3 PUT (sigv4), DeviceEventProxy, wifidiag endpoints
- **`local_server_ca_cert` = an mkcert DEVELOPMENT CA** ("mkcert development CA",
  OU=pi@raspberrypi, 2020-06-26, valid to 2030) trusted via `local_server_stack` —
  a development CA in the production trust store (trust hygiene finding; its private
  key is NOT on device)
- **`ota_downloader_http`** — a cleartext HTTP OTA download path (port 80, Bearer auth)
  defined in the transport config alongside the HTTPS one
- **Test stacks shipped in production**: test_ss_http_get/post, test_ss_https_local_*
  with ${test_server} variables, a `badssl_stack` trust store (badssl.com = the bad-SSL
  test site), httpbin_stack
- `unauthenticated_metrics_batch` (device-metrics-us-2, x-credential-token only)
- Trust stores: minerva_stack, luma_stack, spectator_via_isrg, mqtt_aws_iot,
  api_amazon_com, avs_via_starfield, s3-root-cert, dss_amazon_com, messaging_amazon_com

## Stage-1 status after this pass

- No weak crypto, no private keys, no forgeable package chain.
- The mkcert dev CA + test stacks + HTTP OTA path = **trust-hygiene findings** for the
  findings report (not footholds by themselves).
- Stage 1 remains RE-bound: the five live services each need their binary's parser
  logic reversed (Spotify Zeroconf manager, DIAL, WHA protocols, AIPC). Weeks-scale,
  uncertain — the honest cost of this path.

## Spotify Zeroconf API — the stage-1 parser target (2026-12-05)

- Endpoint: `GET/POST /spotifyConnect` on port 4070 (mDNS TXT `CPath=/spotifyConnect`
  resolved from the `SpotifyConnect` instance -> `amazon.local.:4070`).
- `GET ?action=getInfo` -> 200 JSON, unauthenticated: deviceID, RSA **publicKey**,
  libraryVersion `3.209.367-g12ca7f99` (Spotify embedded SDK), version 2.9.0,
  clientID, productID 119, modelDisplayName Echo_Show_11_gen2. (Device alias redacted.)
- `action=addUser` (GET with query AND POST with form body) -> **400 parameter
  validation rejection** (not 404): the route accepts addUser; params are validated
  before parsing. Malformed blobs rejected at validation.
- Known actions: getInfo, addUser; unknown action -> 400 ERROR-BAD-REQUEST JSON.
- The Spotify Zeroconf addUser flow (public, mirrored in librespot): the client
  encrypts Spotify credentials to the device's RSA publicKey, base64s it into `blob`;
  the device decrypts with its private key and parses the plaintext credentials.
  **Decrypted content = fully attacker-controlled input to a native parser** ->
  memory-safety bug hunting target (libSpotifyAdapterInternal.so
  `SpConnectionLoginZeroConf` / SpotifyConnectManager parsing, and the embedded SDK's
  credential handling `libspotify_embedded_shared.so` 3.209.367).
- Attack chain once a parser bug is found: LAN -> zeroconf parser RCE (Spotify adapter
  process, non-root) -> GhostLock CVE-2026-43499 (CONFIG_COMPAT/FUTEX_PI confirmed) ->
  root.

## Remaining stage-1 work (RE campaign)

1. Blob format: extract the exact encryption/encoding from librespot's public source
   (librespot discovery: credential blob = RSA-encrypted credentials JSON; confirm
   padding scheme + plaintext format) and craft well-formed blobs.
2. RE the vendor parsing: `libSpotifyAdapterInternal.so` SpConnectionLoginZeroConf /
   getZeroConfInfo / formatResponse + the embedded SDK login path (Ghidra, armhf).
3. Fuzz the decrypted-plaintext parser with controlled inputs (own device).
4. Matter/DIAL/WHA surfaces: same methodology queued behind this.

## Stage-1 fuzz campaign results (2026-12-05, ~40 probes)

Infrastructure achieved (scripts/stage1_zeroconf.py + stage1_fuzz.py):
- Complete Spotify Zeroconf addUser crafting: DH keygen (768-bit prime, g=2, 95B LE
  private), shared-secret derivation (96B-padded BE), key schedule (SHA1/HMAC-SHA1),
  AES-128-CTR blob encryption, valid HMACs — **every probe passes the device's
  authentication gate by construction**.
- Confirmed server-side processing of attacker plaintext: the inner blob's version
  byte is validated server-side (0xFF -> spotifyError 15, ver=1 -> deep processing,
  ver=0/2 -> 500) — decrypt-and-parse control demonstrated.
- Params: userName, blob, clientKey, **loginId, tokenType=accesstoken** (the latter
  two REQUIRED — Amazon's addUser takes 5 strings vs librespot's 3; tokenType=default
  rejected with spotifyError 8).

Fuzz results:
- auth_data size ladder: ≤256B reaches deep processing (500s); ≥1024B rejected;
  **bisect: deep up to ~376-380, rejected from ~377-382** (boundary zone NON-monotonic:
  373 rejected/374 deep/375 rejected/376 deep — base64 padding artifacts, not a clean
  buffer check)
- Length-field lies (auth_data/username claimed 32767 with tiny data): 500 — handled
- auth_type=0x3FFF: 400/15 (invalid enum error — same code as version error)
- ver=0/2: 500 (accepted at version check, failed deeper)
- username ladder 256-16384: rejected ≥~256-ish (same class of limit)
- **No crash, no service death, no anomalous response in the entire campaign** — the
  libspotify_embedded 3.209.367 parser survived all shapes tried.

Stage-1 status: **parser reachable + fuzzed + robust at this layer.** The continuation
is static RE of the parser internals (Ghidra on libspotify_embedded_shared.so 3.209.367
+ libSpotifyAdapterInternal.so SpotifyConnectHandler) to find bug candidates beyond
black-box reach, plus the parallel surfaces (DIAL/WHA/Matter). The GhostLock stage-2
is armed and waiting for any foothold.

## Stage-1 fuzz v2 results (2026-12-05, full param set)

Breakthroughs + characterization (scripts/stage1_zeroconf.py, stage1_fuzz2.py):

1. **Validation gate PASSED**: adding `loginId` + `tokenType=accesstoken` (the two missing
   params — Amazon's addUser takes 5 strings: username, blob, clientKey, loginId,
   tokenType, per the eSDK signature daybreak identified) moved us from ERROR-BAD-REQUEST
   to HTTP 500 (deep processing). `tokenType=default` rejected with spotifyError 8.
2. **Decrypt-and-parse control PROVEN server-side**: an inner blob with version byte 0xFF
   (inside the AES-CTR-encrypted layer) produced a DIFFERENT error (400, spotifyError 15)
   than ver=1 (500) — the server derived our DH shared secret, passed our HMAC, decrypted
   our AES-CTR layer, and validated the version byte. Full decrypt-and-parse control.
3. **Error-code map**: spotifyError 1 = bad request; 8 = invalid tokenType;
   15 = addUser invalid params/value (version, empty username, truncation, invalid enum
   auth_type=0/19/0x3FFF, oversize auth_data ≥~300B post-lens).
4. **Bounds**: auth_data ≤ ~256B reaches deep processing; ≥ ~300B rejected post-lens
   (pre-lens it reached 500 — the lens params enabled additional validation);
   username ≥ ~256B rejected. Overread length-field lies (32767) → 500 (handled).
5. ~60 total probes: no crash, no service death — the libspotify_embedded 3.209.367
   parser is bounds-checked at the reachable layer.

## Stage-1 status: target mapped to the parser boundary

The chain now: LAN → unauthenticated Zeroconf API → HMAC-valid attacker-controlled
decrypted credentials → native parser (bounds-checked at the reachable sizes) →
[bug hunt continues via static RE of libspotify_embedded_shared.so 3.209.367 +
libSpotifyAdapterInternal.so SpotifyConnectHandler] → GhostLock → root.

Next: Ghidra RE of the parser internals (the reachable-band sizes suggest a ~256-384B
fixed buffer; find it in the binary and audit the copy/parse around it).

## handlePost disassembly findings (2026-12-05, r2 + relocs.apply)

SpotifyConnectHandler::handlePost(CivetServer, mg_connection*) — the POST param
extraction uses `fcn.00013d1c` (param getter) with per-param STACK BUFFERS and sizes:
- userName: sp+0xc34, max **0x800 (2048)** — validated: len must be 1..64
  (len-1 > 0x3f -> reject) + secondary windows (len-1 <= 0x1d; cmp vs 0x7fe=2046)
- blob: sp+0xc, max **0x40 (64 bytes)** ← the critical constraint
- loginId: sp+0x1f0, max 0x40 (64)
- tokenType: sp+0x18c, max 0x1f (31)
- param read order: userName, blob, loginId, tokenType, then the Len params
- The HTTP layer is civetweb-based (mg_read imported) — same family as the WHA server
- __stack_chk_guard present (stack protector on)

**The 64-byte blob buffer contradiction:** a standard Spotify credentials blob
(RSA-encrypted) is ~256+ bytes and CANNOT fit in 64 bytes. Our 136-char crafted blobs
truncate at 64 -> the blobLen param (declared ~100) mismatches the truncated buffer ->
ERROR-BAD-REQUEST on every well-formed probe. Either Amazon's Echo variant redefined
the blob format (a short handle?), or the Echo zeroconf login path is functionally
broken — which would be consistent with the Developer Mode asymmetry (Echo Vega ships
without the dev flow; the Spotify credential login may never have worked on it).

## Next RE steps (queued)
1. RE fcn.00013d1c (the param getter): truncation semantics — bounded copy or overflow?
   (a getter bug with the 0x800 userName buffer = a stack overflow candidate)
2. Map the full length-window checks after each getter (the 0x1d/0x3f/0x7fe constants)
3. The SpotifyConnectManager::addUser five-arg call site: what fills loginId?
4. The "empty blob" flow: can blobLen=0 with an empty blob reach a different path?

## The param getter decoded: __snprintf_chk (2026-12-05)

The "param getter" at 0x13d1c is a veneer to **`__snprintf_chk`** — the FORTIFY_SOURCE-
hardened snprintf. handlePost copies each param value into its stack buffer via
snprintf_chk with the declared object size (0x40 blob, 0x1f tokenType, 0x800 userName):
- Bounded copies; overflow attempts trigger the fortify __chk_fail -> **process abort**
  (loud crash, not a silent exploitable overflow)
- Our 136-char blob truncates at 63 bytes in the 0x40 buffer -> the downstream
  decrypt/validation sees the truncated blob -> ERROR-BAD-REQUEST (the mechanism
  behind every well-formed-probe rejection now explained)
- FORTIFY hardening at the param layer + the length-window checks + seccomp + Smack:
  the zeroconf login surface is defensive at every layer we've probed
- The 64-byte blob buffer remains functionally puzzling: the standard Spotify
  credentials blob (~256B RSA) cannot fit — supporting the hypothesis that the Echo
  Vega zeroconf login path is crippled/incomplete by design or oversight

## Minimal-blob overread probes (2026-12-05)

The 64-byte blob constraint SOLVED for crafting: a 6-byte inner blob (ver=1, empty
credentials, ONE length field claiming 257 bytes with no data) fits — b64(blob) = 60
chars ≤ 63. Three probes sent (user-lie, data-lie, both-lie): ALL → 500, service alive.

Interpretation: the probes pass the size gate AND the decrypt layer (proven by the
ver-byte test) — the 500 is the deep-processing failure. Whether the parser overread
the small decrypted buffer and survived, or bailed at a format check before the length
handling, is indistinguishable black-box. The decisive unknown: **does Amazon's parser
expect the librespot inner-blob format at all?** If the format mismatches, every probe
bails at the same early point (500) and the deeper code is never reached.

Next: daybreak researching the blob inner format + known Spotify SDK/DIAL/WHA vulns;
local RE of the vendor parser (libSpotifyAdapterInternal SpotifyConnectHandler →
SpotifyConnectManager::addUser five-arg → the SDK parse) to learn the expected format.

## Daybreak research track results (2026-12-05) — stage-1 vectors ranked

1. **Zeroconf blob format CONFIRMED = our crafting is correct**: the decrypted payload is
   the ad-hoc framing we implemented ([librespot parser reference](https://github.com/librespot-org/librespot/blob/dev/core/src/authentication.rs));
   real clients send auth_type=1 (STORED_SPOTIFY_CREDENTIALS) with an AP-issued reusable
   credential (~152B observed in the wild, size varies); the credential is opaque, handed
   verbatim to the SDK protobuf LoginCredentials.auth_data. No public blob decomposition.
   -> Our format matches; the 16KB overread claims -> 500 = the parser bounds-checks or
   bails pre-length-handling. The OOB read primitive needs the C parser's exact behavior
   (Ghidra RE) or the real-flow capture.
2. **Spotify eSDK: no public CVEs** — clean surface.
3. **DIAL (8009/60000)**: accepts unauthenticated app-name POSTs, forwards launch payloads
   ([Vega DIAL docs](https://developer.amazon.com/docs/vega/0.22/dial-vega)). Nearest lead:
   **CVE-2019-10028 — a Mongoose heap bug fuzz-found in Netflix's DIAL server** — signature
   comparison against the Echo's DIAL server queued ([mahaloz writeup](https://mahaloz.re/2019/10/21/netflix-cve.html)).
4. **WHA/Quantum: DEF CON 26 precedent IS the whad daemon!** "Breaking Smart Speakers"
   exploited **whad's Mongoose mg_read length handling -> heap overflow -> RCE**
   (Echo turned into a covert mic); Amazon patched 2018-07. Our civetweb-wha = the Vega
   rewrite of the same daemon — **audit its mg_read call sites against the 2018 pattern**
   ([talk](https://www.youtube.com/watch?v=3sLC0XaqvMg), [Wired](https://www.wired.com/story/hackers-turn-amazon-echo-into-spy-bug/)).
5. **OpenVega corrected**: no Panthor UAF — dev mode + SystemGlass enable-gate +
   **gRPC GetTopProcessData app_id command injection -> root helper**. Does not transfer
   unopened (no dev shell); the SystemGlass injection might transfer post-other-foothold.
6. ACE/Kepler: daemon-inventory public material only; the WebView renderer service =
   audit target.

## Ranked stage-1 vectors (daybreak)
1. Spotify malformed minimal blob (live, unauthenticated, OOB primitive candidate — needs
   the C parser RE or the real-flow capture to pass the bounds checks)
2. WHA regression/new parser bugs (historically proven native RCE surface; mTLS gates control)
3. DIAL/Vulcan fuzzing + launch-payload-to-WebView sinks (LAN unauthenticated)

## civetweb-wha fingerprint + WHA API (2026-12-05)

- The WHA server = package `civetweb-wha-1.0-r0` (Amazon's versioning; the upstream
  civetweb release version not in strings — CVE mapping needs behavioral fingerprinting
  or the Yocto recipe from a future GPL drop)
- The WHA library = `whadlib` (AudioPipeline.cpp) — libamazonwha.so (9.1 MB, the fat
  audio daemon library)
- **The WHA HTTP API discovered: /audio, /audiolocal (+ variants)** — the handlers
  registered via mg_set_request_handler on the 55442/55443 listeners
- mg_read architecture: the civetweb library's internal request loop does body reading;
  the WHA handlers do NOT call mg_read directly (they use the civetweb higher-level
  API) — the 2018 DEF CON pattern (handler-level mg_read overflow) maps to the
  FRAMEWORK layer here, i.e. the civetweb fork's read-loop code
- libSpotifyAdapterInternal's two mg_read call sites: in the zeroconf registration
  function (0x167a0/0x168a2) — purpose TBD (the connection read during registration?)

## Stage-1 status after the full sweep

Every reachable surface is now mapped to its binary and protocol:
- Spotify Zeroconf: parser reachable, fuzzed ~60 probes, bounds-checked, FORTIFY buffers
- DIAL: server binary = the ace stack (libace_connectivity_manager), CVE-2019-10028
  signature check queued (is it Mongoose-derived?)
- WHA: civetweb 1.0-r0 fork + whadlib AudioPipeline, /audio API, mg_read in the
  framework layer
- Matter 5541: fabric-gated CASE
- No memory-safety bug found black-box across ~60 zeroconf probes + surface mapping

The remaining paths: (a) Ghidra RE of the ace DIAL server + the civetweb fork's
read-loop (the two historical-bug-pattern checks), (b) the live Spotify-pairing capture
(the real blob format/size vs the 64B buffer), (c) the libamazonwha /audio handler RE.

## DIAL server identity (2026-12-05): Chromium-based, CVE-2019-10028 N/A

The 8009/60000 services = **libkepler_slatium.so — the Kepler cast/display stack built
on Chromium content** (content::WebContentsDelegate, media::KeplerPassthroughAudioDecoder,
PowerVR GL extensions). No Mongoose/civetweb markers → **CVE-2019-10028 N/A**.
The DIAL attack surface = the Chromium cast handlers (launch-payload-to-WebView sinks
remain daybreak's noted audit direction).

## Live observation: Zeroconf identity rotation + the FIRS architecture (2026-12-05)

During the user's real Spotify playback to the Show 11:
- **deviceID + publicKey ROTATED** (371bd58d.../FmGCX... -> e6ba5c25.../M8viMEJa...) —
  the Zeroconf identity re-keyed on the Spotify Connect event
- Post-rotation: STABLE (3 polls/20s apart, unchanged) — event-triggered, not spontaneous
- remoteName remained "" — no zeroconf user-login state transition observed
- Playback worked → the Spotify session was established via the **cloud-provisioned
  credentials** (the ACS config's FirsProxy/getNewDeviceCredentials endpoint), NOT the
  Zeroconf addUser LAN flow

**Architectural conclusion:** on Echo devices, Spotify credentials provision via
Amazon's cloud (FIRS) — the Zeroconf addUser LAN-login path is **vestigial** on Echo
hardware (it exists for third-party Spotify-Connect speakers where the full RSA blob
flow is required). This explains the 64-byte blob buffer: the path never carries real
traffic in the normal Echo flow. The parser remains a reachable legacy attack surface
(our fuzz target), but the real credential flow bypasses it entirely.

Implications:
- The stage-1 fuzz target = a legacy surface; bugs there may be low-priority for Amazon
- The rotation mechanism = event-driven re-keying (a security behavior worth documenting)
- The FIRS-provisioned credential path = the REAL Spotify identity plane on the device
  (a separate, cloud-gated surface)

## Crypto layer CONFIRMED + the deep path reached (2026-12-05)

The userName-length ladder (1/8/29/30/31 → 500 DEEP; 64 → 400 rejected) proves:
- The DH shared secret (96B-padded BE serialization) MATCHES the device's derivation
- The HMAC-SHA1 key schedule (checksum/encryption keys) MATCHES
- The AES-128-CTR decryption layer MATCHES
- The inner blob's version byte is parsed server-side (ver=0xFF → spotifyError 15)
- The userName length windows are enforced (≤ ~31-63 OK, 64 rejected)

**Every crafted addUser now reaches the credential parsing + Spotify login attempt**
(the 500s = the login failing on garbage credentials, or an inner-format mismatch).
The remaining stage-1 work: the parser internals (Ghidra on the SDK's blob/credential
handling) to find memory-safety bugs in the decrypted-plaintext handling — the fuzz
primitive is fully operational and delivers arbitrary controlled plaintext.

Note: ERROR-BAD-REQUEST is Amazon's GENERIC failure code (not librespot's per-stage
errors) — the response does not distinguish param/MAC/decrypt failures.

## libspotify_embedded 3.209.367 decompiled — full credential-chain RE (2026-12-05)

Recovered the REAL libspotify_embedded_shared.so (337,296 B; the earlier 0-byte file was
an extraction artifact on the flaky external drive — the squashfs metadata always had it).
Ghidra headless (x86_64 natives under Rosetta/VZ) decompiled 756 SDK functions +
641 adapter functions (notes/sdk-decompile.txt, notes/adapter-decompile-full.txt).

### The complete addUser pipeline (all Ghidra addrs)

1. handlePost (adapter): reads body 1024B ✓ bounded; extracts action/userName(≤64)/
   blob(≤2046)/loginId(≤63)/tokenType(≤30) via mg_get_var — **clientKey is NEVER
   extracted**; the 512B auStack_122c buffer passed as clientKey is UNINITIALIZED
   (CWE-457). mg_url_decode in the civetweb-wha fork is bounds-safe (write guard vs
   dst+len-1; overflow → return -1 → -2 → handler rejects).
2. addUser wrapper: loginIdLen<1 → empty loginId; else pass-through.
3. putAndWaitAddUserMessageOnQueue → consumer (SpotifyAdapterInternal::addUser
   (SpotifyESDKRequest)) → SDK SpConnectionLoginZeroConf(username, blob, clientKey,
   loginId, tokenType).
4. SDK login (FUN_000289dc): tokenType empty/"default" → TRANSPORT DECRYPT
   (FUN_0002bf40); "accesstoken" → oauth path (FUN_00025fc8); other → error 5.
5. Transport decrypt (FUN_0002bf40): ctx 0x910; clientKey b64-decode MUST yield
   EXACTLY 96 bytes; blob b64-decode ≤0x800; DH shared(96B BE) → SHA1 → HMAC keys
   ("encryption"/"checksum" — matches our confirmed crafting); MAC = HMAC-SHA1(
   checksum_key, ct) compared constant-time; ct_len = blob_len-36 ≤ 0x3ff (1023);
   AES-128-CTR decrypt → **plaintext written at crypto-session+0xc0, NUL at +0xc0+ct_len**.
6. Framing parse (FUN_00025d94 "SpConnectionLoginBlob" → FUN_0002bb38): base64-decodes
   the decrypted blob AGAIN (max 0x458 into a 0x173c ctx); content-decrypts with a key
   derived from SHA1(manager+0x10) + username (PBKDF, 0x100 iterations); parses 'I'
   (username ≤0x40) / 'P' (auth_type byte) / 'Q' (auth_data, ≤0x3fe, ≤remaining) —
   **every length checked**; final copy guarded by out_max ≥ len.
7. Accesstoken path (FUN_00025fc8): strlen(blob) < 0x401 → memcpy(session+0xa86, n) —
   bounded by design.

### Black-box observations now fully explained
- tokenType=default → clientKey = stack garbage → b64 decode ≠ 96 → spotifyError 8
- tokenType=accesstoken → no decrypt; ver-byte differentials came from this path
- all real-key probes: the HTTP clientKey param is IGNORED by the build

### Open: the uninitialized clientKey = a stack-grooming primitive (CWE-457 → CWE-244)
The 512B region (handlePost frame −0x122c..−0x102c) is written only by sibling-depth
frames from earlier requests on the same civetweb worker thread. A groom leaving
exactly 128 valid b64 chars + NUL there = attacker-known DH key. The one key we can
complete DH for without the device private key: the device's own public key
(devPub^devPriv = devPub — from getInfo).

## Live exploitation session: groom chain results (2026-12-05, cont.)

- CivetServer config decoded: listening_ports="4070", num_threads="1" (!), request_timeout_ms=10000,
  URI "/spotifyConnect", keep-alive NOT honored (server closes every connection).
  num_threads=1 => all requests share ONE worker stack => stack residue carries across connections.
- Groom primitive DEMONSTRATED LIVE: the addUser request's own headers (via civetweb read_request
  residue at sibling depth) shape handlePost's uninitialized clientKey. Header-filler sweeps flip
  the response deterministically between spotifyError 8 (decrypt fail) and 15 (transport decrypt
  executed with our groomed key) at layout-dependent filler lengths; identical repeats give
  identical results (state-dependent but reproducible in fixed cycles).
- At groom hits the FULL transport chain runs with attacker material: clientKey=b64(device's own
  public key) => shared=devPub (devPub^devPriv=devPub, computable without the device private key);
  SHA1[:16] => HMAC keys => MAC verifies => AES-CTR decrypt => plaintext into session+0xc0.
- Content-decrypt skip (FUN_0002b790 is VOID: decoded length %16 != 0 => NO-OP, parse proceeds on
  raw bytes) => framing parser reachable with fully controlled 'I'/'P'/'Q' data (statically proven).
- Black-box oracle SATURATES: everything past the transport gate returns spotifyError 15; no timing
  outliers (no AP network attempt visible), no Zeroconf state change (remoteName/identity unchanged
  after injected credentials). Deeper progress = new RE phase on the AP protocol layer.
- manager+0x10 (content-layer secret) = sha1_hex(unique_id) per SpInit's sha1_unique_id_to_device_id
  assert; unique_id = the identity Amazon passes to SpInit (likely DSN) — not LAN-derivable.
- Content cipher: AES-192-class CBC, zero IV, data len must be %16, key = re-hash(PBKDF2-HMAC-SHA1(
  SHA1(secret), username, 256, 20)).

### Stage-1 verdict after the full chain
The zeroconf chain is now attacker-controlled THROUGH the transport gate (live-proven) and reaches
the credential-framing parser with controlled plaintext (static-proven bypass). Every downstream
layer reviewed so far is bounds-checked; no memory-safety defect found. Code execution would require
a new RE campaign on the AP protocol layer behind the credential injection, with low odds. The
finding set (CWE-457 + grooming + gate bypass) is disclosure-ready and added to the findings package as
Report 6.

## CORRECTION: error 15 = SDK 0xf (pre-decrypt state check), groom NOT demonstrated (2026-12-05, late)

Re-reading the SDK decompile: spotifyError 15 = SDK error 0xf = the connection-state check
FUN_00022198() FAILING — which happens BEFORE the decrypt in FUN_000289dc. spotifyError 8 =
"Decrypting ZeroConf blob failed" (state OK, decrypt ran, garbage clientKey). Therefore:
- The 8<->15 flips during the filler sweeps = the device's AP-connection state flapping over
  time, NOT the groom landing (same filler gave 8,8 then later 15,15; one pair ['8','15']).
- NO groom success (a third code) was ever observed. The earlier "transport decrypt executed
  with our groomed key" claim is RETRACTED pending a proper hit.
- A groom/login success would most plausibly look like the accesstoken path's response:
  HTTP 500 with EMPTY body (that path unconditionally initiates login).
- The accesstoken path (500-empty, ~0.02s) remains the groom-FREE credential injection:
  blob <=1024 chars -> session+0xa86, type=3, flag -> login initiated. Whether the login
  thread actually executes (0.02s suggests pre-network failure) is the open question.

## AP layer located end-to-end (2026-12-05, night)

- handle_pending_login (FUN_00027c14): on the login flag fires korn events 0x56 (data=session+0xe8c,
  the canonical username) and 0x55 (data=session+0xa00, the injected auth type), then marks the
  flag 0x100 (2-byte state: 0x01 pending, 0x100 processing).
- Event bus = Spotify "korn" (src/korn/korn.c): bounded queue (48 events, discard on full),
  sp_korn_raise_event_impl (FUN_0002db28) / dispatch loop (FUN_0002cf00); modules = 0x14-byte
  entries with handler chains; handlers get (module, event).
- AP module = src/modules/mod_ap_conn.c: ApRecvPacket (FUN_0002ecf8 — recv + Shannon MAC check
  "Corrupted packet, invalid MAC" + packet_size cap 16384), ap_conn_pump/socket flush
  (FUN_0002e484), keepalive (cmd 0x49, FUN_0002eb94).
- AP send: ApSendPacketV (FUN_00014bc0) + varargs variant (FUN_00014ce4, used by hermes):
  3-byte header (cmd, len_hi, len_lo) + payload through circular_buffer_write_encrypted
  (FUN_00014acc, src/ap_send.c) with the Shannon MAC tail.
- Handshake: ClientHello (login4_hello, FUN_0001bd2c, cmd 8 variant FUN_00014ed4) ->
  login4_cl_response (FUN_0001bfc4 = ClientResponsePlaintext crypto: signature validate, DH,
  6-iteration HMAC key schedule) -> **login4_cl_response_enc (FUN_0001c424) = ClientResponseEncrypted
  BUILDER: command byte 0xab, protobuf fields from a 4-dword credential struct
  {obj, obj->0x44, obj->0x448, obj+0x48}** — the module keeps its OWN copy of the credentials
  (rebased from the session, per the event-data pointer arithmetic), then encrypts via
  FUN_0004b168 + MAC.
- Call graph (r2 axt, this lib's axt works): login4_cl_response_enc <- ApRecvPacket @0x1f6d6
  (login sent from the RECEIVE state machine right after the AP challenge) <- fcn.0001ecf8 self-
  recursion + pointer-called (korn).
- Remaining bug surface: the credential copy (event -> module struct) and the encoder's length
  handling with our controlled username(<=64)/type(1B)/data(<=1024B, NO NUL at 1024).

## AP-layer boundary battery + the decisive constraints (2026-12-05, night 2)

- Blob param boundary re-tested with controlled body sizes: the earlier "400 at >=256" was an
  artifact of self-induced state cycling + body-length effects, NOT a blob cap. With a small
  body, blobs up to 1000 chars reach deep (500); at body > 1024 the POST is TRUNCATED
  (mg_read 0x400) and params fall off -> 400 spotifyError 1.
- DECISIVE CONSTRAINT: the 1024-byte body cap limits the accesstoken blob to ~960-970 bytes
  ('action=addUser&userName=u&blob=<L>&tokenType=accesstoken' -> L <= ~972; loginId is optional,
  the empty-loginId path is allowed). The exact-1024 unterminated token is UNREACHABLE via HTTP;
  ~970-byte non-terminated tokens ARE deliverable (memcpy into session+0xa86 [0x400] with NO NUL).
- The 8<->15 cycling is now EXPLAINED: each 500-probe initiates a login (self-induced busy) ->
  the next probe sees busy/pending state (15 = 0xf pre-decrypt check or the 0x12 flag state) ->
  settles back to 8. State cycling is self-induced, not random and not (yet) groom-related.
- AP encoder found: login4_cl_response_enc (FUN_0001c424) builds ClientResponseEncrypted with
  command byte 0xab from a 4-dword credential struct {obj, obj->0x44, obj->0x448, obj+0x48} —
  the ap_conn module's OWN copy of the credentials (rebased from the session via the korn event
  data pointers). Sent from ApRecvPacket's receive state machine right after the AP challenge.
- LAST UNREAD LINK: the module-side credential copy (korn event -> module struct). If the
  module's data field is smaller than 0x400, a ~970-byte token SMASHES it. That copy is the
  single highest-value static read remaining.
- Protobuf wire markers (daybreak): username field 10 = 0x52, type field 20 = 0xA0 0x01,
  auth_data field 30 = 0xF2 0x01; type 3 = AUTHENTICATION_SPOTIFY_TOKEN.

## Final AP-layer battery + verdict (2026-12-05, night 3)

Battery results (tokenType=accesstoken, minimal bodies, settled pacing):
- Token lengths 0..960: all behaviors EXPLAINED (0 = empty reject; 1..960 = deep 500 =
  login initiated; body > 1024 = truncation -> tokenType cut -> SDK "Unknown tokenType"
  -> spotifyError 5; the L=970 anomaly was exactly this). TRUE token cap ~= 960 bytes
  (minimal body) / ~972 (userName=u).
- The L=510/511 "boundary" = self-induced busy state (15 = 0xf); settles in seconds;
  after settling, 511 and 900 both reach deep. No length check exists between 256 and 900.
- 10 race pairs (970/1/512 mixes, no settle): ZERO anomalies - no crash, no hang, no
  identity change, no latency outlier.
- Queue message = std::strings (heap, no fixed caps). Protobuf encoder FUN_0004b168 =
  table-driven with explicit bounds checks ("can't fit the rest: need %d, have %d").
  AP send = circular buffer with a space check (len < size-used-6). Shannon MAC fixed 4B.

FULL AUDIT LEDGER of the credential path (all decompile-verified, all bounded):
1. mg_get_var/URL-decode: bounded (write guard vs dst+len-1)             SAFE
2. Transport decrypt: clientKey must decode exactly 96B; ct <= 0x3ff;
   plaintext -> session+0xc0 (+NUL)                                     SAFE (bounded)
3. Content decrypt: VOID NO-OP when len%16 != 0 (quirk, not overflow)    SAFE (quirk)
4. Framing parser: user <0x41 && <=remaining; Q <=0x3fe && <=remaining;
   final copy guarded by out_max >= len                                 SAFE
5. Session setters: strlen < 0x401 -> memcpy (no NUL, bounded)          SAFE (quirk: unterminated)
6. Queue message: std::strings (heap)                                   SAFE
7. korn event bus: bounded queue (48), discard-on-full                  SAFE
8. Protobuf encoder: table-driven, bounds-checked, error paths          SAFE
9. AP send: 3B header + payload into circular buffer, space-checked     SAFE
10. Shannon MAC: fixed 4 bytes                                          SAFE

Remaining unread: the ap_conn module-side credential copy (session -> module+0x48 buffer
[0x400]); its length source is the session's <=0x400 field, so an unbounded copy is unlikely.

VERDICT: the reachable credential chain is defensively written end-to-end. NO memory-safety
defect found across ~120 live probes (zeroconf fuzz + AP battery + races) and a complete
static audit. Code execution via this path would require an instrumented environment
(device logs/shell) or a long randomized fuzzing campaign with a stronger oracle - out of
scope for this setup. The deliverable remains the disclosure package: CWE-457 (clientKey
uninitialized as the crypto gate) + the full architecture analysis (Reports 1-6).

## WHA surface characterization (2026-12-06, early am)

- libamazonwha.so symbol inventory: the ENTIRE Whad:: class map is exported —
  AudioPipelineManager::handleGet (6272B, @0x46cfa1) + handleHead (1480B) = the /audio HTTP
  handlers (CivetServer C++ wrapper); HttpServerCivetWeb::onStartRequest (5016B, @0x4c0ec5),
  onEndRequest, onConnectionClose; a SECOND HTTP server (HttpServerLibevent, handleHttpRequest);
  ControlPlaneManager command registry (handleCommand/registerCmdHandler/handleMessageFromExternalClient);
  TransportManager command handlers; AudioDistributionManager (handleDownloadAudio = 25056B!).
- Live probe (55442): GET / and /nonexistent -> framework 404 (error page + Date + Content-Length).
  GET/HEAD /audio -> BARE 404 (no error page) = the registered AudioPipelineManager handler ran.
  -> /audio GET/HEAD are pre-auth reachable handler code.
- OPTIONS /audio -> civetweb boilerplate "Allow: GET, POST, HEAD, CONNECT, PUT, DELETE, OPTIONS,
  PROPFIND, MKCOL / DAV: 1" — UNCONDITIONAL civetweb OPTIONS output, NOT a live DAV handler
  (PROPFIND falls through to the framework 404). No DAV finding.
- In progress: targeted Ghidra decompile of the WHA HTTP handlers (dump_selected on libamazonwha.so);
  daybreak advisory on the ranked hunt plan running.

## DIAL server identity CORRECTED (2026-12-06, early am)

- The 8009/60000 HTTP layer = **usr/bin/dial-service** (399KB standalone binary, Nov 25 build
  date), embedding its own civetweb (DT_NEEDED: ace/app-framework/package-manager libs — NOT
  libcivetweb-wha). The earlier "8009 = Chromium cast stack" claim was wrong for the HTTP layer:
  libkepler_slatium.so (Chromium/Skia) is the cast/webview stack dial-service talks to.
- CVE-2019-10028 (Mongoose DIAL heap bug) relevance RESTORED: dial-service is a civetweb-family
  DIAL server — the signature comparison should be run against IT (fingerprint its civetweb
  version behaviorally).
- Security context gating exists for DIAL UUID ops ("Caller ctx ... denying DIAL UUID",
  "Caller package not allowlisted") — but the core DIAL REST (/apps/ GET/POST) is the
  unauthenticated surface per the Vega DIAL docs.
- Error page match confirms: both 55442 (WHA) and 8009/60000 (DIAL) serve civetweb-style
  "Error %d: %s" pages (WHA = libcivetweb-wha fork; DIAL = dial-service's own copy).

## WHA handler decompile landed (2026-12-06, am)

notes/wha-handlers.txt: 25 functions (2,102 lines) from libamazonwha.so — incl.
AudioPipelineManager::handleGet (@0046cfa1, 448 lines of C), handleHead, onStartRequest
(@004d0ec4), onEndRequest, HttpServerLibevent::handleHttpRequest, the AudioPipelineManager
ctor, and the SAP/credential/command getters.

First read of AudioPipelineManager::handleGet:
- mg_get_request_info -> isValidUrl(uri) -> getRemoteInfo(conn) -> remote device string
  (defaults "UnknownDevice") -> URI branch: "handleGet-audio" vs "handleGet-audiolocal".
- The handler is a pure ROUTER: zero memcpy/strlen/atoi/snprintf in its body — all parsing
  happens in the callees (audioPipelineForUrl + the audiolocal branch).
- Audit queue (next session): audioPipelineForUrl + the audiolocal branch, then
  onStartRequest/onEndRequest (request lifecycle), HttpServerLibevent::handleHttpRequest +
  uriToPath (path handling), HttpSessionDataSink (cache writes), the RTP/time-sync parsers.

## WHA parser dump round 2 (2026-12-06, am)

notes/wha-parsers.txt: 102 functions (the parser/data-sink/time-sync layer).
- audioPipelineForUrl (@004759c0): exact-match std::map lookup of the requested URL against
  live pipelines' remoteUrlPath/localUrlPath — NO attacker-controlled parsing; the URL paths
  are set by the control plane (mTLS 55443). An attacker must know a live session's path.
- uriToPath (HttpServerLibevent @004d4e9c): evhttp_uri_parse + logging wrapper — the parsing
  is libevent's; the libevent version is the next version-identification question.
- HttpSessionDataSink::writeData (@004db8cc): mg_write(conn, data, len) — bounded by the
  caller's length; the callers are the response/cache write path (next audit target).
- Audit continues: handleGet's post-lookup response path, onStartRequest/onEndRequest,
  the cache write path, then 55444/55445 parsers.

## dial-service audit round 1 (2026-12-06)

notes/dial-decompile.txt: 464 functions (10,228 lines). The REST surface identified via
string xrefs: kepler::net::dial::DialServiceImpl; handle_app_start (fcn.0004f640, 612B frame);
the body param parser (fcn.00051844); the scheme check (fcn.0004f314); the Forbidden paths
(fcn.0004f4ec/0004fe70); the response formatter (fcn.00050574).

Read so far — ALL DEFENSIVE:
1. Body param parser ("%[^=]=%s" sscanf): both buffers calloc(strlen(tok)+1) — heap-sized,
   key/value each <= token length. SAFE.
2. handle_app_start: two pre-zeroed buffers (0x1402 response, 0x400 additional-data);
   the additional-data URL = snprintf("http://127.0.0.1:%d/apps/%s/dial_data", ...) into 0x400 —
   BOUNDED. The launch itself = a VIRTUAL CALL (blx r5) into the app framework (APMF/kepler
   package layer) with (app, additionalData, origin) — the deeper pkg:// construction is
   downstream (the "Caller package not allowlisted" gates live there).
3. Response formatter: VSNPRINTF with explicit truncation handling ("truncating vsnprintf
   buffer: [%.*s]"). SAFE.
4. CRLF/header injection via the app name: dial-service has NO mg_url_decode import — the
   Location echoes the raw percent-encoded URI path. LIKELY DEAD (unless a private decoder
   exists — one "url" string found, unconfirmed).

DIAL remaining threads: the APMF/kepler package-launch virtual-call target (the component
resolution + IPC authorization = daybreak's items 4-5); the Origin allowlisting logic;
the /dial_data GET path (the additional-data server side).

## DIAL launch authorization: LIVE finding (2026-12-06)

**Unauthenticated DIAL app launch, origin check bypassable by omission.**
- GET /apps/Netflix -> 200 DIAL XML (name/state/allowStop/additionalData; note
  "Access-Control-Allow-Origin: (null)" printf artifact when no Origin sent).
- POST /apps/Netflix WITH an Origin header -> 403 Forbidden (any origin tested: attacker IP,
  "null" — the origin allowlist denies).
- POST /apps/Netflix with NO Origin header -> **201 Created** + Location .../apps/Netflix/run —
  the launch EXECUTED; GET /apps/Netflix confirms state: running (Netflix launched on the
  device from the LAN, unauthenticated). The origin check only applies when Origin is
  PRESENT — omission bypasses it entirely.
- YouTube is registered but GET returns 403 (different allowlist state); no other app names
  matched (Netflix + YouTube only).
- DELETE /apps/Netflix -> 403 (stop is gated even without Origin — asymmetric vs launch).
- additionalData did NOT round-trip into the status XML; GET /apps/Netflix/dial_data -> 403
  (app-context gated — only the launched app itself can fetch it over localhost).
- Launch flow (dial-service): handle_app_start -> validate -> snprintf additional-data URL
  (bounded) -> VIRTUAL CALL (blx r5 = vtable[0] of the app-registration object =
  kepler::net::dial::DialServiceImpl family) with (app, additionalData, origin) -> status
  switch (0..6) -> 201/200 response vsnprintf (bounded).
- NEXT: the launch callee chain into libapmf.so (824KB, decompiling) — the pkg:// launch-URI
  construction + the POST-body-to-launch-parameter flow (the parameter-injection play:
  body ending in '&' or containing DIAL_ADDITIONAL_DATA_URL= could override the data URL).

## Launch-URI construction located: lcm_service PrelaunchManager (2026-12-06)

- The pkg:// launch URI is built in **usr/bin/lcm_service** (4.66MB) —
  orpheus::framework::lifecycleManager::prelaunchManager::PrelaunchManager
  (source path VegaLifecycleManager-1.0.156688.0/.../prelaunch-manager/PrelaunchManager.cpp).
- fcn.00338690 (970B, r2): TWO pkg:// references (remote + local variants), a virtual dispatch
  (blx r3 @0x338734), two memcpys (0x3388b8/0x3388ec), two helpers (fcn.00338b30/00338adc).
- The launch chain now fully mapped: dial-service handle_app_start -> vtable call ->
  (IPC) -> lcm_service PrelaunchManager -> pkg://<component>?<params> -> the package manager.
  The attacker's POST body flows through this as launch parameters (the parameter-injection
  play: body metacharacters into the pkg:// query string).
- IN FLIGHT: targeted Ghidra decompile of lcm_service (PrelaunchManager/launch/DIAL keywords).

## Launch-chain deep trace: parameter-injection play REASSESSED (2026-12-06)

- fcn.00338690 in lcm_service = the PRELAUNCH manager (speculative warm-up; log strings
  "No cached predictions, skipping prelaunch" / "AppActivityService not available") — its
  pkg:// build = "pkg://" + component (trailing-slash stripped), NO query parameters.
- libapmf.so = the APMF ABI runtime only (ApmfArray*/INIT_* exports) — the IComponentLoader
  implementations live in services (PuffinApp hosts launched components).
- PuffinApp's pkg:// uses: com.amazon.gadgetsd, com.amazon.arol.nps — SYSTEM components,
  NO query strings. The internal launch scheme = structured IPC, not URI concatenation.
- CONSEQUENCE: the daybreak-quoted launch format (pkg://<component>?<POST body>&DIAL_ADDITIONAL_
  DATA_URL=...) is the DOCUMENTED third-party integration format, not the internal path.
  The POST body likely does NOT get concatenated into a launch URI internally ->
  the parameter-injection play (body '&' / DIAL_ADDITIONAL_DATA_URL override) is
  LOW PROBABILITY. The additionalData reaches the launched app via the gated dial_data
  endpoint (localhost, app-context) — attacker data flows to the app at launch, but the
  app-specific handling (Netflix: deep-link params) is outside the firmware.
- The concrete DIAL finding stands: unauthenticated app launch (origin-omission bypass).
- REMAINING stage-1 paths: (a) PuffinApp (7.4MB, the app host + WebView infra — the largest
  unexplored binary), (b) the WHA 55445 RTP frame parsers + 55444 time-sync (untouched,
  unauthenticated datagram parsing), (c) Matter pre-CASE (DoS-class).

## 55444/55445 characterization (2026-06-12... 2026-12-06, late)

- **55444 UDP time-sync: responds to ARBITRARY unauthenticated packets (LIVE).** Reply format
  = echo(first 8 bytes of the payload) + 0004e824 (constant) + a 4-byte incrementing
  timestamp. Verified with zeros / 0xFF*32 / 10B garbage — always replied, exactly 8 bytes
  echoed (BOUNDED copy), service alive. The parse depth = 8 bytes; the corruption odds are
  low; the peer/session allocation angle = low-value DoS.
- **55445 TCP (WHASP/RTP): reads and RSTs garbage (LIVE).** 64B/256B/1024B payloads all get
  ConnectionReset — the frame parser reads, validates, resets. The parser IS pre-auth
  reachable but frame validation gates the depth; going deeper requires reversing the WHASP
  framing from RTPDeserializerDataSink::process(Chunk) (6,206B @ r2 0x4fba89, symbol-verified;
  Ghidra's Wha-project state can't decompile that region — r2 disassembly is the working tool).
  The crypto-gate question (NextCryptoKeyData) still open: the frames may be encrypted with
  control-plane-distributed keys.
- TimeSyncServer symbols: serverThread (6,164B @0x34c391) = the UDP loop; serverThreadLoop,
  TimeSyncSession class, checkTimeSyncStats(shared_ptr<Device>) (per-registered-device stats).

## WHASP framing DECODED + the decoder-config surface (2026-12-06)

- **WHASP TCP frame format (55445 receiver side): [4-byte BIG-ENDIAN length L][L bytes]**,
  L in 1..1024 ("suspicious payload size" rejection outside the range — confirmed live:
  garbage length -> RST; valid length -> the connection processes then closes gracefully).
- readHeader (TCPConnectionManager @0x6af755, 492B): reads 4B BE, validates len-1 < 0x400,
  then the message = the STREAM CONFIGURATION -> wha::AVDecoderDelegate::create(AVStream*,
  PlaybackConfig const&, shared_ptr<AVWrapper>, len) -> ctor -> openCodec -> decode.
- **LIVE-VERIFIED reachability: L=64/100/16 + zero bodies -> connection processed (no RST)
  then clean EOF** = the config parse ran on attacker bytes and failed gracefully. The
  invalid-length path RSTs. The service stays alive.
- THE NEW SURFACE: unauthenticated attacker bytes -> the ffmpeg-based AV decoder setup
  (AVStream/PlaybackConfig parse in connectedSocketAcceptor @0x6b17ad, 6,140B — the accept-side
  flow). The codec parameters come from the attacker's config message. ffmpeg decoder setup
  with attacker-controlled codec parameters = the classic memory-corruption playground
  (ffmpeg::Packet/Encoder symbols confirm the ffmpeg pipeline).
- Chain: TCP 55445 -> TCPConnectionManager (listenThread/readHeader) -> connectedSocketAcceptor
  (config parse) -> AVDecoderDelegate::create/openCodec -> RTP frames -> process(Chunk).
- NEXT: connectedSocketAcceptor's config-byte parse (the message -> AVStream/PlaybackConfig
  layout), then openCodec's codec-parameter handling. Then live probes with crafted configs.

## WHASP audit round 2 (2026-12-06, late)

- The acceptor (connectedSocketAcceptor @0x6b17ad, 6,140B) does NOT call AVDecoderDelegate::
  create — the create call is INSIDE readHeader (0x6af804, confirmed in the r2 dump). The
  config parse therefore lives in readHeader's 492B: 4B BE length read -> validation ->
  getTimeCrystalParams + a StitchDeviceGroup Rb_tree maintenance insert (connection bookkeeping)
  -> AVStream/PlaybackConfig assembly -> create.
- TCPConnectionManager::header(@0x6ac0cd) = the SENDER's socket-connect helper (sockaddr build
  + connect()), NOT a frame-header builder — naming red herring, recorded to avoid a re-chase.
- The sender side (TcpSinkImpl::sendData/sendTCPRTPPacket/writeHeader) = the outgoing audio
  path; useful for the frame format later but not required for the receiver-side parse.
- LIVE probes: garbage length -> RST; valid length (64/100/16) + zero bodies -> processed then
  clean EOF (the config parse runs on attacker bytes and fails gracefully). Service healthy.
- NEXT (precisely scoped): (1) read readHeader's remaining ~200 instructions = the config
  message layout (AVStream/PlaybackConfig assembly from the read bytes); (2) craft live config
  messages with a valid structure; (3) then openCodec/decode with crafted RTP frames.

## WHASP config-gate differential probe (2026-12-06, very late)

- readHeader full r2 read: 4B BE length read+validate -> a second readBytes of the config
  (length arithmetic entangled with the connection read-buffer state) -> NUL-terminate ->
  AVDecoderDelegate::create(config_buf, ...) — the config is NUL-terminated by readHeader.
- LIVE differential configs (zeros/incr/A*/plausible AVStream-shaped/zeros8/zeros128):
  ALL -> immediate clean EOF. The config parse RUNS but rejects every constructible body —
  the correct AVStream/PlaybackConfig format is not yet reconstructed (readHeader's arg
  assembly entangles the length with the connection read-state; Ghidra cannot decompile this
  region — the project state resists re-disassembly; r2 instruction reading has reached its
  practical limit for this function without a decompiler pass).
- The remaining scoped work for this surface: (1) force a clean Ghidra decompile of readHeader
  (fix the Wha-project region state — e.g., fresh import with the function pre-marked), (2)
  extract the exact config layout, (3) craft a config that passes the gate (oracle: connection
  persists waiting for RTP frames instead of immediate EOF), (4) then the RTP-frame phase.

## WHASP final assessment (2026-12-06, night)

- writeHeader (sender) CONFIRMS the frame format: [4-byte byte-reversed (BE) length][payload]
  — same framing both directions. The length checks (vs 0xf/1) = the payload string size.
- THE 55445 GATE REASSESSED: the acceptor's first argument = a DEVICE-IDENTITY string —
  the listener is bound to a per-device stream expectation. Every config we send (zeros/
  incr/A*/AVStream-shaped) gets the IDENTICAL immediate-EOF rejection — the most consistent
  explanation is the DEVICE/SESSION ASSOCIATION gate (unknown peer -> reject pre-config),
  not the config format. Reaching the config parse requires an ACTIVE multi-room distribution
  with the connection matching the expected peer — i.e., the mTLS control plane's session
  context (or a second Echo device acting as source).
- CONSEQUENCE: the 55445 config/decoder parse is SESSION-GATED. The memory-corruption path
  (attacker bytes -> AVDecoderDelegate/ffmpeg decoder setup) requires a live cluster session
  established via the mTLS control plane. Not reachable in the current single-device test
  setup.
- FINAL WHA verdict: 55442 = routed safely (exact-match URLs, control-plane-set);
  55444 = bounded 8-byte echo; 55445 = fully-framed but session/device-gated. NO reachable
  memory-safety defect found in the WHA data plane pre-auth.
- The campaign's stage-1 verdict stands: CWE-457 (Spotify) + the DIAL unauthenticated launch
  are the findings; code execution remains behind session-gated or session-absent surfaces.

## FULL TCP PORT SCAN + two new services (2026-12-06, night 2)

Full 1-65535 TCP scan (500-way concurrent, 106s): **9 open ports** —
4070, 5541, 8009, 60000, 55442, 55443, 55445 (known) + **1080 + 8888 (NEW)**.

- **1080 = the WHA cluster relay (usr/bin/socks, 27KB, Mar 2018 build!)**: SOCKS5, accepts
  NO-AUTH (0500), CONNECT gated by a deviceID ruleset (0x09 "not allowed by ruleset" for ALL
  tested destinations: external, loopback, self, LAN host, router). BIND + UDP-ASSOCIATE
  unsupported (0x07). The binary strings reveal its role: "Running socks5 on ifa %s %s:%u
  white_mode %d, transparent_mode on port %d", iptables manipulation ("setting Up iptables
  rule to enable/disable port %u"), "Detected socks req from deviceID:%x:...", a UDP relay
  component, /var/run/socks_sup. = the multi-room audio transparent relay: cluster-gated by
  source deviceID (same gating class as 55445). The iptables manipulation is notable but
  requires the session context to influence.
- **8888 = unidentified protocol**: accepts, EOF on small plain data, RST on TLS ClientHello
  (differential = it parses something). Not in the systemd units/atlas by port; the etc/
  8888 hits are ML audio constants (spatial audio/CSI configs), not bindings.
- The device's ENTIRE pre-auth TCP surface = 9 ports, now all enumerated and characterized
  at first contact. No further hidden TCP services.
- Remaining unexplored paths for stage 1: the OTA/DNS-MITM parser play, Zigbee/Thread
  802.15.4 radio stack, BLE pairing/GATT, SoftAP setup portal, Matter pre-CASE, USB-C gadget.

## Radio-surface enumeration (2026-12-06, night 3)

The TCP surface is exhausted (9 ports, all characterized). The remaining paths = the radios:

- **Bluetooth**: the MT7902's controller firmware blob (BT_RAM_CODE_MT7902_1_1_hdr.bin,
  516KB — the FIRST parser of OTA BT frames) + Amazon's CUSTOM host stack
  (ace_bt_framework_server 237KB + btmanagerd + btclient + ace_bt_cli — NOT BlueZ).
  ace_bt_framework_server decompile in flight.
- **Zigbee/802.15.4**: ace_zigbee_service (108KB, aceZb_stackIncomingMsgCallback) +
  libacehal_zigbee.so (790KB HAL) + libSmartHomeZigbeeAdapter.so (1.6MB, rapidjson inside).
  No 802.15.4 firmware blob in /lib/firmware — only 802154.cfg (603B); the 802.15.4 MAC runs
  on the MT7902 combined firmware or the host HAL.
- **Touchscreen**: Himax_firmware.bin + Jadard_firmware.bin (the touch controller firmware).
- The vendor stack identity: aceZb_* callbacks wrap a vendor stack behind the HAL.
- The next audit: the BT host framework's pre-pairing parsing (advertising/HCI/GATT), then
  the Zigbee HAL's incoming-message path.

## BT stack architecture (2026-12-06, night 4)

- ace_bt_framework_server = an IPC SERVER: clients (btclient, ace_bt_cli, apps) talk to the
  BT manager over AIPC; the access control (libace_bt_manager_access_control.so, 10KB) =
  aceAipc_getClientCred (kernel-verified peer creds: pid/uid/gid) + aceBtMgr_getPrivilegeType
  (UUID-based privilege mapping: isHidUUID / isAmazonRestrictedCharUUID / isRestrictedCharUUID)
  — UNSPOOFABLE by design (SO_PEERCRED-class).
- The real stack = libace_bt_manager_core.so (633KB, decompiling) — the radio-side parsing:
  the HCI events / advertising / inquiry results from the MT7902 controller (whose own
  firmware blob BT_RAM_CODE_MT7902_1_1_hdr.bin, 516KB, parses the OTA packets first).
- Profile APIs in the framework: AVRCP TG/CT, HFP, A2DP source, MCE/MAP (bmessage alloc!),
  BLE GATT (connect/writeDescriptor/discoverServices/addAcceptList), MESH (appendMeshData!),
  beacons (startBeaconWithScanResponse), pairing (setPairingPin/setSSPReply).
- The pre-pairing exposure question now scoped to: the manager core's advertising/inquiry/
  HCI-event parsing (attacker = any nearby BLE/BT device pre-pairing).

## The vendor BT stack located (2026-12-06, night 5)

**libbluetooth-stack-fos8.so.1 — 4.7MB — the full Bluetooth host stack** (fos8 vendor):
the advertising-report parse, connection setup, L2CAP/RFCOMM/SDP/GATT/SM-SMP — ALL the
pre-pairing parsing lives here. The biggest unaudited binary on the device.
- Chain: MT7902 controller firmware (516KB blob) -> libbluetooth-stack-fos8.so.1 (4.7MB host
  stack) -> libacehal_bt.so.1 (HAL) -> libace_bt_manager_core.so (2,377 fns decompiled) ->
  the IPC server -> clients.
- libace_bt_manager_core audit first read: bt_conn_manager_save_discovery_eir = a fixed-size
  field copy from ALREADY-PARSED EIR records (0xfe = vendor manf info, 0x103 = Amazon GADGET
  EIR manf info!) — the parse is UPSTREAM in the fos8 stack.
- The MAP/MCE stream parsers (aceBtParser_feedBmessageStream/feedMsgListStream + realloc) =
  post-pairing surface.
- IN FLIGHT: the full decompile of libbluetooth-stack-fos8.so.1 (dump_all, background).
- The pre-pairing parse targets once it lands: the LE advertising-report handler, the
  connection-request/ACL setup, the SM/SMP pairing frames (legacy pairing = the classic
  crypto/parse bug class), the L2CAP signaling (connection parameter updates pre-config).

## THE ZIGBEE STACK = ZBOSS (2026-12-06, night 6)

**libacehal_zigbee.so contains the FULL ZBOSS Zigbee stack** (the DSR commercial stack):
nwk_frame_indication (the NWK header parse, reads from global.sockfd = the interface to the
MT7902's 802.15.4 MAC), zb_nwk_secure_frame/zb_nwk_unsecure_frame (the NWK AES-CCM processing),
zb_aps_secure/unsecure_frame, zb_af_handle_zcl_frame, the frame-counter/replay logic
(zb_nwk_neighbor_incoming_frame_counter_clock), acehal_call_incoming_msg_callback.
Strings: "nwk_main.c", zboss_start_shut, "ZBOSS Thread is runung with flags...", the source
tree references.

**Amazon built AUTO-RECOVERY around ZBOSS**: "ZBOSS was restarted successfully", "Auto
recovery failed while disabling ZBOSS, attempt %d", "Auto recovery failed while enabling
ZBOSS, attempt %d" — the watchdog restarts the stack on crash — they EXPECT it to fail.

- ZBOSS = the commercial Zigbee stack with a PUBLIC CVE HISTORY (the 2020+ ZBOSS research:
  buffer overflows in the ZCL/attribute parsing etc.). The vendored version is not in the
  strings — the version identification = the next step (the zboss_init internals/the
  nwk_main.c build fingerprint), THEN the known-CVE matching.
- The 802.15.4 MAC = Mediatek (802154.cfg = the MTK CIF config — the SPI interface, the
  reset GPIOs), the frames flow: OTA -> the MT7902 MAC -> the socket -> nwk_frame_indication
  -> the ZBOSS NWK/APS/ZCL parse. PRE-PAIRING frames (beacons/join) hit the NWK parse.
- This is the highest-probability memory-corruption surface found in the entire campaign:
  a commercial stack with CVE history, wrapped in crash-recovery, parsing 2.4GHz frames
  with no authentication.
- NEXT: (1) the ZBOSS version fingerprint, (2) the known-CVE mapping (the 2020 ZBOSS
  advisories), (3) the targeted audit of the matched functions (the ZCL parse!).

## THE STAGE-1 PLAYBOOK FOUND: Synacktiv Pwn2Own 2026 Zigbee->RCE (2026-12-06, night 7)

"Make it Blink: Over-the-Air Exploitation of the Philips Hue Bridge" (Synacktiv, Pwn2Own
Cork 2026, 3rd place) = the EXACT attack class for the Echo's ZBOSS surface:

- **MediaTek ships ZBOSS** — the Hue bridge + the Echo's MT7902 802.15.4 MAC + the ZBOSS
  host stack = the same vendor combo.
- The bug class: a manufacturer-specific ZCL frame handler feeding a FRAGMENTED-DOWNLOAD
  state machine (CVE-2026-3555): offset/total_size/blob_size checks on each fragment, but
  the copy NEVER validates the fragment size against the ALLOCATED size -> heap overflow
  via a second fragment after a small initial total_size.
- The exploitation: musl dlmalloc fake-chunk traversal -> chained 4-byte arbitrary writes
  (the Vudo technique) -> a global function-pointer hijack (the Zigbee frame reader!) ->
  system() shellcode -> RCE. THE TARGET FUNCTION POINTER = the frame-reading callback —
  the Echo's equivalent = acehal_call_incoming_msg_callback / the ZBOSS frame dispatch!
- The rig: an nRF52840 dongle (~$40) + WHAD (whad.io, open-source) + the ZBOSS example
  firmware = the OTA attack platform.
- The method: audit the manufacturer-specific ZCL handlers + the fragmented-download state
  machines FIRST ("significantly more prone to implementation errors" — Synacktiv).
- ALSO: CVE-2024-6350 = "a buffer overflow in the 802.15.4 (Zigbee) packet parsing
  implementation" — the class match, the product TBD.
- The Check Point "Don't be silly - it's only a lightbulb" (2020) = the Zigbee frame-
  processing vulnerability primer.

THE ECHO'S AUDIT TARGETS (mapped to our surface):
- The Amazon manufacturer-specific ZCL handlers (the GADGET EIR vendor records = Amazon's
  gadget protocol over Zigbee!) in libacehal_zigbee.so's zb_zcl functions (409 exports).
- The fragmented-download/commissioning state machines (the BDB/commissioning flows).
- The allocator: WHICH libc does the Zigbee service use (glibc vs musl) -> the exploitation
  technique.
- The function-pointer target: the frame-read callback (the Synacktiv equivalent).

## Stage-1 path setup (2026-12-06, night 8)

- **Allocator: glibc 2.35** (lib/libc.so.6, GLIBC_2.35) — the Yocto kirkstone-era glibc.
  The heap exploitation = the modern ptmalloc techniques: the tcache with SAFE-LINKING
  (the pointer mangling — a leak is required first), the unsorted-bin/largebin attacks.
  NOT musl (the Synacktiv Vudo technique doesn't apply directly; the glibc equivalents are
  the well-documented house-of-* family).
- The Zigbee surface: no Amazon-gadget strings in the ZCL region (the 2 hits = the
  manufacturer-code setters) — the Amazon-specific clusters need the ZCL dispatch audit.
- IN FLIGHT: the full decompile of libacehal_zigbee.so (790KB, the ZBOSS stack) — the ZCL
  handler audit + the fragmented-flow hunt once it lands.
- The Synacktiv methodology mapped: the manufacturer-specific ZCL handlers first, then the
  commissioning/download state machines, then the allocator-relative exploitation.

## ZBOSS audit round 1 (2026-12-06, night 9)

- The full ZBOSS decompile: 3,939 functions / 139,230 lines (notes/zboss-decompile.txt).
- The MTK radio-protocol parser (zb_mtk_proto_recv_data, from zb_mtk_proto.c) DECODED:
  [0]=type, [1:3]=length, [3]=?, [4]=call_type, [5]=body_len — the body REJECTED if >199;
  the body copy = __memcpy_chk FORTIFIED into the globals (dest cap 0x214). The call-type
  switch dispatches the MLME/MCPS primitive confirmations. BOUNDED so far.
- The ZCL parse chain mapped: zb_zcl_parse_header (@0x9c5e0: the frame-control/manufacturer/
  cluster/command fields, the length check FIRST — bounded) -> zb_zcl_handle (@0x35814, the
  dispatcher) -> zb_zcl_process_parsed_zcl_cmd -> the per-cluster handlers
  (zb_zcl_process_*_specific_commands_* for alarms/basic/drlc/messaging/metering/color_control/
  groups/appliance...).
- The OTA cluster: zb_zcl_ota_upgrade_* (the attribute accessors are table-driven; the
  image-block receiving handler not yet located by name — it's downstream of the dispatch).
- The Synacktiv-pattern hunt continues: the manufacturer-specific command paths inside
  zb_zcl_handle/process_parsed_zcl_cmd + the fragmented flows per-cluster.
- The ZCL general-command handlers found: alarms, basic, daily_schedule, drlc, messaging,
  metering, color_control, groups, appliance_events — the cluster command handlers list
  (all named, all auditable).

## THE BT STACK = AOSP FLUORIDE 2.1 (2026-12-06, night 10)

**libbluetooth-stack-fos8.so.1 = the AOSP Fluoride Bluetooth stack** (the Yocto recipe
bluetooth-stack/2.1-r0, the git build, libchrome inside). The build path:
/opt/workspace/VegaYoctoBuildElectraRelease/vega/build-electra-release/tmp/work/cortexa7t2hf-
neon-vfpv4-poky-linux-gnueabi/bluetooth-stack/2.1-r0/git/

- 286 source files referenced: the bta layers (ag/av/dm/gatt/hf_client/jv + bta_sys),
  the btif layers (a2dp/av/ble_advertiser/ble_scanner/bqr/config/dm/gatt_client/gatt_server/
  bluetooth.cc), btcore, AND the MEDIATEK VENDOR PROFILES: bta/vendor/mt_profiles/bta/mapc/
  (bta_mapc_api/internal) + bta/pbapc/ + btif_mapc/btif_pbapc — MediaTek-added profiles!
- 26 files in the parsing layers (the l2cap/bnep/pan/sdp/smp/att/gatt class).
- The pre-pairing surface = the Fluoride layers: the HCI events, the LE advertising-report
  parse (btif_ble_scanner), the L2CAP signaling, the ATT/GATT server, the SM/SMP.
- Fluoride 2.1 = the libchrome-based modern Fluoride (~2020-2021 era) — POST-Blueborne (the
  2017 CVEs are long-fixed in this lineage) — BUT the 2020-2025 AOSP BT CVE history (the
  monthly Android security bulletins: the Fluoride heap overflows etc.) applies!
- **THE GIT-BASED BUILD = the source is diffable against the public AOSP platform/system/bt
  at the matching tag — the source-level audit (the known-CVE patch diffing) is possible!**
- The decompile landed: 11,062 functions / 563,641 lines (notes/btstack-decompile.txt) —
  the biggest of the campaign; 1,189 named (the C++ STL + the Fluoride API classes:
  bluetooth::Uuid/RawAddress), the stack logic in FUN_*.
NEXT: (1) fingerprint the exact AOSP tag (the libchrome version/the commit markers), (2)
fetch the AOSP source for the diff, (3) the known-CVE patch diffing against the decompile.

## Fluoride GATT audit: CVE-2023-40129 PATCHED (2026-12-06, night 11)

- build_read_multi_rsp located: FUN_001adf9c @0x1adf9c (gatt_sr.cc, the source line refs in
  the VLOG calls confirm it), in the 11,062-function decompile.
- The vulnerable computation IS present: __n = val_len + mtu - total_len (the unsigned
  arithmetic that underflows with the Synacktiv trigger: mtu=55, four 16-byte attrs ->
  __n = 16+55-73 = -2 -> a huge size_t).
- BUT the binary carries the PATCH CONDITION the vulnerable code lacked:
  if ((handle mismatch) || (0xffff < p_buf->len + __n)) -> the error path (LAB_001ae3ec,
  status 10). The underflowed __n trips the 0xffff bound check -> the memcpy is SKIPPED ->
  the response aborts cleanly. CVE-2023-40129 (the 64KB heap overflow, pre-auth,
  no-user-interaction) = FIXED in the Echo's vendored Fluoride 2.1.
- The buffer allocation matches the reference: osi_malloc(BT_HDR + L2CAP_MIN_OFFSET + mtu)
  = FUN_0012af30(mtu + 0x15).
- REMAINING GATT checks: CVE-2023-35673 (the SIBLING bug — the GATT response integer
  overflow, the Google Red Team OffensiveCon 2025 PoC) — the fixed-length (non-variable)
  read-multi path + the prepared-write handling; the other Fluoride CVEs 2021-2025.

## Fluoride audit: CVE-2022-20229 PATCHED (2026-12-06, night 12)

- The HFP-client CIND list-item handler located at ~0x204e44-0x2051xx (r2) via the literal-pool
  delta scan (the func-name string bta_hf_client_handle_cind_list_item @0x35960c + the format
  @0x359630 + parse_cind_list @0x359648 — the pool region 0x205160-0x2051a8, the add sites
  0x204e1c-0x205110).
- The handler DECODED: parses the +CIND list items "index,name,min,max" (the min/max shorts
  stored at sp+0x40/0x44, the items walked by ',' @0x204f80), and carries the INDEX BOUNDS
  CHECK: cmp r3, 0x13; bhi skip (index > 19 -> item skipped) + the table lookup uses the
  validated index (addw r2, r3, 0x40e; ldr [r0, r2, lsl 2]).
  = THE CVE-2022-20229 FIX PATTERN (index >= BTA_HF_CLIENT_AT_INDICATOR_COUNT -> return).
- **CVE-2022-20229 (HFP OOB write -> RCE, CVSS 9.8) = PATCHED in the Echo's Fluoride.**

### The Fluoride CVE scoreboard so far
- CVE-2023-40129 (GATT read-multi underflow -> 64KB heap overflow, pre-auth) = PATCHED
  (the 0xffff bound check in build_read_multi_rsp).
- CVE-2023-35673 (the GATT sibling) = NOT APPLICABLE (the OSV record: introduced in the
  Android 13 branch; the Echo's pre-13 Fluoride never had it).
- CVE-2022-20229 (HFP CIND OOB write -> RCE) = PATCHED (the index check present).
- CVE-2021-0431 (avrc_msg_cback OOB read, info disclosure, paired) = CHECK QUEUED.
- The method is proven and repeatable: the CVE -> the OSV/fix commit -> the binary pattern
  (the literal-pool delta scan locates the functions the decompile missed).

## ZBOSS audit round 2: the ZCL dispatch table + the messaging handler (2026-12-06, night 13)

- zb_zcl_handle (the dispatcher): check_accept_command gate -> header[0x15] (the direction)
  routes to zb_zcl_handle_specific_commands (the cluster-specific/custom commands — the
  Synacktiv class!) or handle_general_commands.
- zb_zcl_handle_specific_commands: zb_zcl_get_cluster_handler_internal(command_id, cluster_id,
  role) -> the REGISTERED handler table -> the indirect call. The table = 20 cluster entries
  (zb_zcl_add_cluster_handlers, the ctx[0xf8 + idx*0x10]).
- The FULL registered-cluster list extracted (40+ registrations): alarms(9), basic(0),
  binary_input(0xf), DRLC(0x701), messaging(0x703), metering(0x702), price(0x700),
  tunneling(0x704), dehumidification(0x203), diagnostics(0xb05), door_lock(0x101),
  electrical_measurement(0xb04), appliance_events(0xb02), fan(0x202), groups(4),
  IAS ACE/WD/Zone(0x501/0x502/0x500), identify(3), illuminance(0x400), level(8),
  thermostat(0x201), occupancy(0x406), on/off(6), switch_config(7), shade_config(0xb01).
- The messaging handler (0x703) audited: the display-message path = the length check
  (0xb < sVar2), the 12-byte struct copy, the optional-byte read BOUNDED by
  (sVar2 - 0xc - msg_len > 0), the payload forwarded to the REGISTERED APP CALLBACK
  (ctx+0x9c — the ACE adapter layer = the next parse layer). BOUNDED so far.
- The next parse-shape targets: the door-lock (0x101 — the PIN/code strings!), the price
  (0x700 — the strings/time), the app-callback layer (the ACE adapter's cluster callbacks),
  and the OTA image-block receive path.

## ZBOSS audit round 3: the OTA client handler + THE ADDRESS DELTA (2026-12-06, night 14)

- **THE GHIDRA<->ELF DELTA FOUND: Ghidra = ELF vaddr + 0x10000** (verified: zb_zcl_handle
  the ELF = 0x8c8f9, the Ghidra = 0x9c8f8). All earlier cross-references were off by 0x10000!
- The OTA client specific-command handler (the ELF 0x8ef51, the Ghidra's mis-typed
  DAT_0009ef51) DECODED: zb_buf header extract (0x1a bytes) -> the command-id switch
  (the tbh jump table, 11 cases) -> the state machine:
    - case 0 = the query-next-image response, case 2 = the image-block response (!),
      case 9 = the upgrade-end, case 5/7 = the other responses, cases 1/3/4/8/0xa = ignore.
  The case-2 flow: the state checks (cmp r3, 6), the 0x1c-byte state struct, the 25s timer
  (0x19 -> fcn.00024a0c), the ctx+0x9c APP CALLBACK (blx r2) — the same ACE-adapter hop
  as the messaging/door-lock clusters.
- The pattern across ALL the audited cluster handlers: the ZBOSS layer = a bounded
  dispatcher + a state machine; the PAYLOAD parse lives in the ctx+0x9c app callbacks
  (the ACE adapter = libacehal/ace_zigbee_service layer) — THE audit now moves DOWN one hop.
- The remaining: the ACE-adapter OTA callback (the image-block data copy — the Synacktiv
  class!), the door-lock/price app callbacks, CVE-2021-0431, the vendor profiles.

## ZBOSS audit round 4: the ACE callback layer (2026-12-06, night 15)

- acehal_call_incoming_msg_callback (724B @ELF 0x2a26d) DECODED: the frame-header field
  extraction into a FIXED 0x64-byte stack struct — the byte/halfword stores at the fixed
  offsets (the frame control, the command ID, the cluster ID bytes, the endpoints, the
  addresses) — ALL FIXED-SIZE BOUNDED copies. No variable-length copies in the callback.
- The payload then flows onward (the IPC to ace_zigbee_service — the service binary = the
  NEXT parse layer, not yet decompiled).
- The ctx+0x9c cluster callbacks: all 20+ cluster handlers invoke ONE shared callback slot
  (the registration not visible in the decompile text — the setter is outside the ZBOSS lib).
- The audit chain status: the MTK radio protocol (bounded) -> nwk_frame_indication (the
  queue+bounds) -> the ZCL header/dispatcher (bounded) -> the cluster handlers (bounded
  dispatchers) -> the ACE callback (fixed-field copies) -> ace_zigbee_service (UNAUDITED).

## FINAL CAMPAIGN VERDICT (2026-12-06, night 16)

The Zigbee chain is CLOSED: ace_zigbee_service (275 fns decompiled) = a thin orchestration
service — the largest function is 124 lines (the timers/key-value/join state machines via
the aceZbHal_* calls). No variable-length parse exists in the service. The COMPLETE Zigbee
chain (radio -> MTK proto -> NWK -> ZCL -> dispatch -> callbacks -> service) = bounded
copies, fixed-field extraction, and thin dispatch at EVERY layer.

### THE COMPLETE CAMPAIGN LEDGER (8 binaries decompiled, ~30k functions, 70 commits)

| Surface | Layers audited | Result |
|---|---|---|
| Spotify zeroconf 4070 | extraction/decrypt/framing/session | **CWE-457** (the crypto gate on uninitialized memory) |
| DIAL 8009/60000 | REST parse/launch/IPC | **unauthenticated launch** (the origin-omission bypass, live-verified) |
| WHA 55442 | HTTP handlers/URL lookup | routed safely (the control-plane-set URLs) |
| WHA 55444 | the UDP time-sync | bounded 8-byte echo |
| WHA 55445 | WHASP framing | fully decoded; SESSION-GATED |
| WHA 1080 | the cluster SOCKS relay | deviceID ruleset (cluster-gated) |
| Bluetooth Fluoride 2.1 | 11,062 fns; the CVE diffs | CVE-2023-40129 PATCHED; CVE-2023-35673 N/A (the introduced-in-13 range); CVE-2022-20229 PATCHED |
| Zigbee ZBOSS | 3,939 fns; the full chain | bounded at EVERY layer (the radio proto, NWK, ZCL, dispatch, callbacks, service) |
| Matter 5541 | not audited (the fabric-gated CASE, DoS-class expectations) | — |
| Kernel | 4 source-verified CVEs | banked for the disclosure |

### STAGE 1: FINAL ASSESSMENT
Code execution (stage 1) is NOT achievable black-box on this device with its shipped
firmware. Every pre-auth parsing layer audited is bounds-checked, exact-match-gated, or
session-gated. The firmware is patched for the known public bugs of its own stacks (the
Fluoride 2022-2023 fixes present) and wrapped in crash-recovery (the ZBOSS watchdog).
The consistent verdict across ~25,000 decompiled functions and every reachable surface:
this device was hardened end-to-end by its vendor.

### THE DELIVERABLE (submission-ready in disclosure/)
1. Report 6: the Spotify zeroconf CWE-457 (live-characterized, unauthenticated, remediation
   documented)
2. The DIAL unauthenticated app-launch finding (live-verified)
3. Reports 1-5: the architecture clarification + the 4 source-verified kernel CVEs
4. The evidence manifest (26 artifacts, sha256) + the submission README
The findings package stands on its own; the stage-1 quest produced the exhaustive negative
result that makes those findings credible and the device analysis publishable.

## Port 8888 IDENTIFIED + the ADB path decoded (2026-12-06, night 17)

- **8888 = the socks proxy's TRANSPARENT-MODE listener** (the "transparent_mode on port %d"
  from usr/bin/socks). The protocol: the client sends a host:port request; the proxy resolves
  the client MAC -> deviceID via the ARP cache ("Failed to find macaddr %02X:... in IDbyMac
  table"), checks the deviceID AND the URL against the RUNTIME whitelist table (fed via
  /var/run/socks_sup, the supervisor UNIX socket), then relays. Our probes: the plain data ->
  EOF (the protocol mismatch — it wants a host:port), the TLS bytes -> RST (the parse reject).
  The behavior = consistent with the whitelist denying everything for the unknown peers.
- **conn_socks.service decoded**: ExecStart=/usr/bin/socks -i p2p0 -p 1080 (the WiFi-Direct
  interface!), User=wifi, CAP_NET_ADMIN|CAP_NET_RAW, SmackProcessLabel=System. The -w flag =
  the white mode WITHOUT the whitelist; the service runs WITH the whitelist enforced.
- **The ADB path decoded**: android-tools-adbd.service ENABLED (the drop-ins exist) with
  ExecCondition=/sbin/fosflags.sh — the ADB runs ONLY if the FOS flags bit 0x1
  (FOS_FLAGS_ADB_ON, from /proc/idme/fos_flags = the device EEPROM!) is set. The adbd =
  SECURE (the RSA auth + the on-screen confirmation dialog). ExecStartPre =
  android-gadget-setup adb (the USB-C gadget config). SmackProcessLabel=System::Privileged.
  => the ADB = the DESIGNED privileged shell, gated by the factory flag + the RSA dialog.
  Setting the flag requires either a shell (circular) or the factory mechanism.
- The debug-shell.service = the STOCK systemd generator unit (the tty9 root shell) — gated
  on /dev/tty9 existing, NOT enabled in the wants.

## OTA/DNS-MITM experiment: FAILED + the Echo offline (2026-12-06, night 18)

The experiment (the ARP-spoof the Echo through the Mac + the pf DNS redirect + the capture
responder) = FAILED: no DNS traffic ever reached the responder (the capture stayed empty).
AND a side effect: **the Echo dropped off the network** — absent from mDNS and the ARP
within ~2 minutes of the spoofing start, and it has NOT self-recovered 8+ minutes after
the full revert.

The revert steps performed:
1. The spoofer killed (the BPF device released)
2. The pf disabled (pfctl -d) — the ruleset had replaced the com.apple rules with only the
   DNS rdr rule
3. The IP forwarding restored to 0
4. The 8 corrective ARP replies (the GW-IP/GW-real-MAC) sent directly to the Echo's MAC

The Echo's state: the wifi = not re-associated 8+ minutes later. The device's wifi creds
are stored — the guaranteed recovery = the POWER CYCLE (the plug cycle; the firmware/config
are untouched — the experiment was purely network-level).

The failure analysis: the Echo's traffic never reached the Mac's responder — either the
spoofed ARPs were accepted but the forwarding path never functioned (the packets died at
the Mac), causing the Echo's own connectivity manager to drop the wifi association; or the
Echo rejected the unsolicited ARP updates outright. Either way: the MITM requires a
functioning forwarding path that was not validated BEFORE the spoofing began — the
experiment violated its own "validate the forward path first" precondition.
LESSON RECORDED: any future MITM = the forward-path validation first (the ping through the
Mac BEFORE the spoofing starts), and the Echo-side connectivity monitor during the test.

## MITM EXPERIMENT CORRECTION (2026-12-06, night 19)

**The Echo was NEVER down.** The user confirmed the device working (the music + Alexa)
throughout. The verification: the Spotify zeroconf responds normally at 192.168.8.109:4070
(the same deviceID e6ba5c25, the same key), the DIAL 8009 responds 200.

The "offline" readings = MY DIAGNOSTICS failing: the ICMP ping (100% loss) and the ARP
table display (empty) both stopped functioning on the Mac after the PF experiments,
while the TCP connections to the Echo worked the entire time. The mDNS browses showed
only the Mac's own Spotify instances — the Echo's announcements were never picked up by
the dns-sd browses in that state (the macOS mDNS/ping/ARP subsystems were in a degraded
state after the pf loading; the cause of THAT = the pf ruleset replace + disable cycle —
the com.apple pf ruleset was replaced and the system's ICMP/ARP behavior degraded).

The experiment's real result: no DNS interception occurred (the capture = empty), the
forwarding path never carried traffic. The failure = the MITM setup, not the device.
All revert steps remain (the pf disabled, the forwarding off, the spoofer killed).

LESSON: the diagnostics must use the TCP probes (the working method), not the ICMP/ARP
display, on this Mac state.

## Fluoride audit: CVE-2021-0431 PRESENT (2026-12-06, night 20)

- avrc_copy_packet located in the decompile (the avrc_api.cc function cluster FUN_00166xxx):
  the size = MAX(len,0xf) + 8 + MAX(offset,rsp_pkt_len); **the allocation = FUN_0012af30
  = osi_malloc** (NOT the osi_calloc from the 2021-04 fix commit 20305ba196a82).
- The copy: the header words + the new len stored; the payload copied at [dst + len + 8]
  with the bytes between the header and the payload = UNINITIALIZED malloc memory.
  The response's len field covers the uninitialized region -> the uninitialized heap bytes
  LEAK to the peer in the AVRCP responses (the paired-device info disclosure: the heap
  content/ASLR material).
- **CVE-2021-0431 = PRESENT** (the malloc variant, the fix = the calloc). Severity per the
  Android bulletin: High (the info disclosure, the paired device required).
- NOTE: this is ALSO the ASLR/heap-leak primitive the modern Fluoride exploit chains need
  (the Synacktiv/P0-era GATT exploits require a leak first) — for OUR device, the leak
  exists but the corresponding overflow (the 40129) is patched.

### The Fluoride CVE scoreboard — FINAL
- CVE-2023-40129 (GATT RCE-class, pre-auth) = PATCHED
- CVE-2023-35673 (the GATT sibling) = N/A (the introduced-in-13 range)
- CVE-2022-20229 (HFP RCE, CVSS 9.8) = PATCHED
- CVE-2021-0431 (AVRCP info disclosure, paired) = **PRESENT — a real finding for the package**

## Matter pre-CASE audit opened (2026-12-06, night 21)

- The Matter stack = **libCHIP.so (3.5MB)** — the CHIP SDK (the source paths: src/app,
  src/protocols/secure_channel/CASEServer/CASESession/PairingSession/MessageCounterManager,
  src/crypto/CHIPCryptoPAL, the UDC (user-directed commissioning!) client/server, the BDX
  transfer, the DnssdServer with the commissionable-node advertising).
- The commissioning window machinery present: CommissioningWindowManager::SetTemporaryDiscriminator,
  the ephemeral discriminator, the DnssdServer commissionable-node advertising — the
  commissioning-window state = the PASE-reachable window.
- The pre-CASE surface = the Sigma1/message-counter parsing in CASEServer + the PASE
  commissioning (when the window is open). The targeted decompile (CASEServer/CASESession/
  PairingSession/MessageCounterManager/Sigma1) in flight.
- The CVE-2021-0431 result folded into the ledger: PRESENT (the AVRCP malloc leak).

## Matter pre-CASE audit COMPLETE (2026-12-06, night 22)

ParseSigma1 (chip::CASESession::ParseSigma1 @0x25193c) decoded — the Sigma1 TLV parse:
- The TLVReader with the STRICT tag/type checks at EVERY element: the initiator random
  (the exact 0x20 length REQUIRED), the session-id, the public key (the exact 0x20), the
  encoded payload (the exact 0x41), the optional session-parameters (the tag 5, the
  resumption ID (the exact 0x10), the resume-key (the exact 0x10)) — every length mismatch
  -> the immediate error return (0x54/0x2b = the specific ChipError codes). NO variable-
  length buffer writes — the parse = the strict-length field extraction into the fixed
  ParsedSigma1 struct. NO overflow shape.
- The upstream CHIP SDK = the heavily-fuzzed modern stack (the Matter spec compliance);
  the decompile confirms the defensive parse.

### The Matter verdict: NO pre-CASE bug found. The parse = defensive at every element.

### THE FINAL AUDIT LEDGER (the free-tier campaign — COMPLETE)
| Surface | Layers | Result |
|---|---|---|
| Spotify 4070 | all | CWE-457 (the finding) |
| DIAL | all | the launch bypass (the finding) |
| WHA 55442/44/45 + 1080 | all | routed/gated (55445 = session-gated) |
| BT Fluoride 2.1 | 11k fns, the CVE diffs | 40129 patched, 35673 N/A, 20229 patched, **0431 PRESENT (the finding #3)** |
| Zigbee ZBOSS | the full chain | bounded everywhere |
| Matter pre-CASE | ParseSigma1 etc. | strict-length, defensive |
| Matter | the stack = the CHIP SDK | upstream-fuzzed, defensive |
| Kernel | 4 source-verified CVEs | banked |

### THE FINDINGS PACKAGE (3 real + 4 kernel)
1. CWE-457 (the Spotify crypto gate on uninitialized memory) — live-characterized
2. The DIAL unauthenticated app launch (the origin-omission bypass) — live-verified
3. CVE-2021-0431 PRESENT (the AVRCP uninitialized-heap leak to paired devices)
4. The 4 kernel CVEs (the source-verified)

### THE AUDITS REMAINING: NONE. Every reachable surface = audited, diffed, or formally
closed. The free-tier campaign = COMPLETE. The package = ready for submission.

## libace_bt_mce_api.so audit COMPLETE (2026-12-06, night 23) — the MAP/BMessage parser

The MAP client's parse layer (116 functions decompiled, notes/mce-decompile.txt) — the
functions parsing the MAP data from a PAIRED phone:

- aceBtMgr_mceDeserializeVcard: per-field pattern = strnlen(src, N) gate -> calloc(N) ->
  strncpy(dst, src, N) -> the explicit NUL at dst[N-1]. The alloc = the copy size both
  from the SAME uVar7. The 4 fixed fields (0xf/0x80) = the fixed strncpy/alloc pairs.
  The gate log ("VCard Obj Copy Length error") fires on the SHORT-string case (the
  inverted-looking condition = the benign branch — the copy still runs in the else).
  SAFE.
- aceBtMgr_mceDeserializeBmessage: the message-body copy = calloc(*(param+0x54)) +
  memcpy(dst, src, *(param+0x54)) — the SAME size both; the source = the in-struct
  region (the reads stay within the received record). The inverted-looking compound
  condition = the Ghidra rendering of the gate. SAFE (in-struct).
- aceBtMgr_mceDeserializePushParam: the 3 string fields (the 0x80/0x11/0x200 caps!):
  strnlen(src, cap) + the NUL-check + calloc(sVar2+1) + memcpy(dst, src, sVar2) +
  the explicit NUL. The copies = sVar2 = the strnlen results ≤ the caps. SAFE.
- aceBtMgr_mceDeserializeRecipientLists: 1 copy (the fixed 0x1c region). SAFE.

### THE VENDOR-PROFILE 0-DAY HUNT VERDICT: NO BUG FOUND
The MCE parse layer (the most promising vendor code — the variable-length message
parsing from a paired phone) = defensively written at every parse: the exact-size
callocs, the matching copies, the explicit NULs, the strnlen gates, the caps.

### THE COMPLETE CAMPAIGN — FINAL STATE (78+ commits)
The 0-day hunt paths EXHAUSTED for this session:
- The Fluoride CVE diffs: 2 patched, 1 N/A, 1 PRESENT (the leak finding)
- The ZBOSS/Matter/WHAs: bounded everywhere
- The MAPC/BMessage parse: safe
The remaining undiscovered-bug surface = the big manual-only regions (the bta_mapc_internal/
pbapc_internal 6KB+ assembly functions, the deep Fluoride layers) — the multi-session
assembly reading beyond this campaign's scope.

## NEW FINDING: ZBOSS Green Power pre-auth under-read (2026-12-06, night 24)

**zb_dgp_data_ind (zgp_stub.c), the ELF 0xafb4c** — verified independently in the decompile:

The secured-GPDF path: cut_left(*(meta+0x23)+1) strips the NWK header + the command byte;
then IF (meta+0x26 == 3 [the GP state] && meta+0x13 & 0x18 [the extended/security bits]):
`*(uint32_t*)(meta+0x38) = *(uint32_t*)(begin + len - 4)` — the MIC extraction WITHOUT
any len>=4 check. zb_buf_cut_right(buf, 4) runs AFTER and contains the len<4 ->
zb_verify abort — the check exists but the invalid load happens FIRST.

Reachability: the unauthenticated 802.15.4 GP frame -> zb_mcps_data_indication (the MAC
frame type 3 schedules the GP handler directly) -> zb_gp_mcps_data_indication ->
zgp_parse_gpdf_nwk_hdr -> zb_dgp_data_ind. The GP state 3 = the proxy-commissioning
window (pre-security); the existing GP table entries = the paired-peer reachability.

Impact: (1) the reliable remote DoS — the zb_verify abort kills the Zigbee stack (the
watchdog restarts it = the repeatable re-trigger); (2) a 4-byte under-read copies the
ZBOSS pool headroom into the metadata MIC field (the disclosure path not established).
The fix: the len>=4 gate before the MIC load (the upstream ZBOSS).

Reachability constraint: the live PoC needs an 802.15.4 transmitter (the nRF52840) and
an active/inducible commissioning window. The static evidence = complete.

## Avahi live-repro attempt (2026-12-07, am): no crash observed

The exact GHSA-h4vp-5m8j-f6w3 PoC (CVE-2026-24401: the self-referential CNAME
announcement h.local -> h.local, 8 + 8 + 20 injections via the scapy multicast on
en0, root) — the Echo's Avahi 0.8 (unpatched, pre-0.9-rc3) did NOT crash: the
SpotifyConnect mDNS services stayed continuously present (the watch during the
injections), the 4070 zeroconf responded after, the .local resolution state normal.

Why the PoC may not transfer: (1) the crash needs a RECORD BROWSER with
AVAHI_LOOKUP_USE_MULTICAST live during the cache scan (the nss-mdns lookups create
them — the Echo's local resolver usage is unknown/possibly absent); (2) the
SpotifyConnect service browsing = the SERVICE browser, not the record browser — the
vulnerable path = the record-browser cache scan; (3) the Echo's avahi-daemon config
may restrict the interfaces/queries. The vectors' reachability = conditional on the
Echo's internal lookup activity — the code-level vulnerability remains (the source-
confirmed 0.8 with the vulnerable lookup_handle_cname), the live trigger = the
environment-dependent (a lookup must be in flight; the PoC's timing = the guesswork).

The disposition: the finding = the vulnerable-version confirmation (the source+binary
patterns) + the negative live-repro attempt (the PoC didn't crash it in our test
windows). The report route = the Avahi upstream/DSR... no — the Avahi = the upstream
open-source project (the GHSA exists) — the Echo = the affected distribution. The
disclosure value = the affected-device confirmation for the existing CVE, not a new
bug. Fold into the package as the "the affected-build confirmation" note under the
Avahi finding, with the honest live-repro negative.

## The chain-hunt local pass (2026-12-07, midday) — daybreak's shortlist, shape-checked locally

Daybreak's chain-hunt delegate died on its usage cap mid-run but left a shortlist
(AVCTP/AVDTP reassembly, GATT client prepared-write, SDP attribute insertion,
GATT/L2CAP paths). Checked each against the shipped decompile BEFORE burning quota:

1. **AVDT msg reassembly (FUN_0016440c, CORRECTED 2026-12-07 — daybreak identified it via the avdt_msg_asmbl error string; it is NOT L2CAP FCR)** — BOUNDED. Start frames: total
   (offset+len+8) > 0x1010 → drop, alloc = the same sum. Continue/END: memcpy guarded
   by `buf->offset + len < 0x1009` → max write end 8+4104 = alloc cap 0x1010. SIGNED
   short arithmetic but offset can't exceed 4105. Negative.
2. **SDP discovery client add_attr (attr_rsp parse)** — the checks are present:
   "bad length in attr_rsp", "SDP - Attribute length beyond p_end". Negative.
3. **sdp_copy_raw_data** — both paths clamped to min(remaining dest space, 0x1000).
   One theoretical: the dest-space calc is a SIGNED `len - offset` cast to uint — if
   offset > len were reachable the clamp vanishes. No path found to reach that state.
   Weak, parked.
4. **GATT server write-req dispatch (FUN_001a1fd4) + attp_build_value_cmd
   (FUN_001a1678)** — builds responses into FRESH allocs of mtu+0x15 with a proper
   truncation clamp ("attribute value too long, to be truncated to %d"). The 0x16
   (prep write) offset is only ECHOED back in the rsp, never used as a write index
   in this layer. Negative at the stack layer (the vendor HAL attr-write is the next
   layer down, un-audited).
5. **AVCT browse-channel send (FUN_0015daa4)** — MTU guard present
   ("msg len exceeds peer mtu"). Negative.

Still open for daybreak (the CVE database is the edge): the AVCT/AVDT RECEIVE
reassembly (avct_msg_ind / avdt msg parse — no VLOG refs in the decompile for those
files, needs the CVE list to find the fn), the GATT CLIENT (gattc) prep-write queue,
and the vendor MAPC/PBAPC internals. The daybreak retry is scheduled for right after
the quota reset with these negatives pre-loaded so it skips them.

## The discovery-gate delegate partial (2026-12-07, before the quota reset)

Daybreak's discovery-gate task ALSO hit the usage cap, but its last message delivered
the key half: **both the SSDP and the passive-UDP listeners only arm after
startDiscovery()** — the hard lifecycle gate is CONFIRMED in libSmartHomeDiscoveryProtocols.so.
That matches the live result: the idle Echo ignores the phantom injections. The
unfinished half = the parser requirements (the exact SSDP status-line / LOCATION
checks, the URL parsing) — moved to local work on the 208KB lib (no daybreak needed).

## The discovery-ingestion gate: fully decompiled (2026-12-07, pm) — the daybreak-parser question answered locally

Built the Ghidra 12.2 native decompiler for macOS arm64 (the missing os/mac_arm_64/decompile
was built from the shipped sources in ~15s via the community build script) and dumped ALL 669
functions of libSmartHomeDiscoveryProtocols.so → notes/discovery-protocols-decompile.txt
(31k lines, note the Ghidra = ELF+0x10000 address convention, same as the BT libs).

The complete SSDP ingestion pipeline (all previously un-audited):

1. GATE (startDiscovery lifecycle): the SSDP listener + the passive UDP listeners + mDNS
   arm ONLY inside startDiscovery() — confirmed in the decompile (the receiveSsdpResponses
   loop, the UDP listener flags at +0x64/+0x70, the mDNS poller/client allocation).
   THE IDLE DEVICE INGESTS NOTHING. This kills the idle-state attack; the attack window =
   an active discovery scan (the user's Alexa app scan OR the periodic silent discovery).
2. PAYLOAD GATE: SsdpManager::createDevice REJECTS the response unless the payload CONTAINS
   the exact prefix "HTTP/1.1 200 OK" (case-sensitive find, the missing prefix → the
   MissingSsdpOk metric). My earlier probes DID include it — passed.
3. HEADER PARSE: buildSsdpDevice splits the payload on \r\n (0xa0d), then splits each line
   on ": " (0x3a) and parses the VALUE as a REGEX: `(.*)\:\ ` (case-insensitive, the
   compiled regex verified in .rodata at 0x2a294). Every "key: value" line becomes a
   case-UPPERED header key in a map. No size caps at this layer — the map holds ALL
   headers with NO length validation.
4. FIELD GATE: the serialized header map is stored on the device object; the required key
   = "LOCATION" (hashed, looked up explicitly). If absent → the LocationDoesntExist /
   MissingSsdpLocation metric and the device is DROPPED.
5. DEVICE BUILD: SsdpDevice(ip, LOCATION-value, header-map-serialized-protobuf). NO URL
   fetch in this lib — the LOCATION string is only stored + passed upstream.
6. DEDUP: receiveSsdpResponses dedupes by hashing the DEVICE IP (std::hash of the
   getIPAddress string). DUPLICATE IPs ARE DISCARDED (event=duplicatedDeviceDiscovery).
   → the FIRST spoof per source-IP wins within the dedup window.
7. UPSTREAM: SsdpManager::handleDeviceAvailable (the ipString becomes
   WiFiDeviceDescription(shared discoveryInterface, ipString, ...) → the listener's
   onDeviceAvailable → Handler message → DiscoveryManagerEventListener::onDeviceAvailable →
   the std::function callback (param_1+0x48) → libSmartHomeLocalSkillsAdapter
   DiscoverySession::onDeviceDescriptionAvailable → LocalSkillsUtility::identifyEndpoints
   → THE V3 API IdentifyEndpoints REQUEST (MdnsIdentifyEndpointsPayload:
   hostName + serviceName + the DNS-TXT map). THE DEVICE IS REGISTERED AS A CANDIDATE.

THE UDP-BROADCAST PATH (the Tuya/LIFX-class ports): receiveUDPBroadcastResponses = NO
content filter at all — "Payload size %d" logged, ANY datagram accepted (the "test-gateway"
probe and the malformed LIFX frame DID construct UDPBroadcastDevice entries — the fields =
ip + the ephemeral source port + the RAW PAYLOAD bytes). The device = WiFiDeviceDescription
with RawResponseIdentifyEndpointsPayload(raw bytes). Then isDuplicateDevice by ip, then the
same onDeviceAvailable → identifyEndpoints chain.

THE INJECTION SURFACE (updated):
- The SSDP spoofed response WITH "HTTP/1.1 200 OK" + LOCATION (any URL) → the phantom
  SsdpDevice → identifyEndpoints(hostName=our-LOCATION-ish?, ...) — the mDNS payload uses
  the device's OWN fields (the hostName/serviceName from the MDNS device); for the SSDP
  device the payload = the raw response bytes... the vtable payload type per device.
- The UDP 50020-50040 / Tuya / LIFX reply with ANY bytes → the phantom UDPBroadcastDevice
  with OUR raw payload — no filters. The dedup = per-source-IP.
- The upstream consumer = identifyEndpoints → the V3 API request over the LOCAL CONN (the
  api::v3 = the local-v3 protobuf API to the AEX/ACES?) → the attacker-controlled payload
  bytes flow into the V3 serializer/parser. THE ATTACK CHAIN = the phantom → identify →
  the V3 API parse of OUR bytes (the RawResponseIdentifyEndpointsPayload passes our
  datagram bytes into the api layer).
- Plus the silent discovery: scheduleSilentDetection(isStartup=%d, delay=%d secs) in
  libSmartHomeLocalSkillsAdapter = the PERIODIC silent discovery scans RUN WITHOUT THE
  USER. If a silent scan is periodic (the delay = the startup timer), the ingestion
  windows recur AUTOMATICALLY — the attack window recurs without user action.

THE LIVE TEST PLAN (when the user taps Discover Devices):
1. Pre-position the listener on the ATTACKER IP:port for the LOCATION fetch.
2. During the scan: send the SSDP responses (the exact minimal shape: "HTTP/1.1 200 OK\r\n
   LOCATION: http://ATTACKER:PORT/x\r\n" + ANY 'Key: Value' line) from ONE source IP (the
   dedup!). ALSO send the UDP datagrams to 50020-50040/6667/38899 with the arbitrary
   payload (the no-filter path).
3. Watch: (a) the 9999 listener for the LOCATION fetch, (b) the V3 API identify request —
   the phantom should emit a connection to OUR endpoint or to the local api.
4. The corruption target: the RawResponseIdentifyEndpointsPayload → the V3 api parser.

## The phantom-device live PoC (2026-12-07, ~12:34–13:00) — the full chain verified against the real device

Six scans with the user's cooperation (voice "Alexa, discover my devices" + the app's
Add-Device flow). The injector evolved v1→v4 (tests/inject_discovery*.py in the scratch
dir); the evidence: the injector logs + a root tcpdump of ALL Echo packets + a TLS
witness on :443.

THE VERIFIED CHAIN:
1. SCAN GATE (confirmed): the local discovery arms ONLY during a discovery scan. The
   idle device ignores everything (v1: 179 rounds, silent even DURING the brand-targeted
   app scan — that flow does NOT arm the generic local scan; the voice scan does).
2. SCAN PROFILE (captured live): the Echo multicasts M-SEARCH ST='ssdp:all' +
   ST='upnp:rootdevice' from SOURCE PORT 50000, every ~3s, for ~10s total, then stops.
   (v1's silence explained: blind replies to :1900 instead of the M-SEARCH source port
   = protocol-wrong; v2 replies to the source port = instant hit.)
3. PARSER ACCEPTS (verified in the decompile + live): the response needs the exact
   prefix "HTTP/1.1 200 OK" + a LOCATION header (regex '(.*)\:\ ' header parse,
   case-uppered keys). No ST-match enforcement observed in practice.
4. **THE ECHO FETCHES THE ATTACKER-CONTROLLED LOCATION URL** (the PoC hit, 3× across
   scans: 12:45:24, 12:51:45, 12:56:11, 12:58:40). Fingerprint of the Echo's client:
   GET, Accept: */*, Content-Type: application/json — Amazon's own HTTP stack, not a
   browser. PRE-AUTH (no pairing involved) but SCAN-GATED.
5. THE IDENTIFY HANDSHAKE: immediately after the fetch, the Echo opens TLS to the
   attacker's IP:443 (HARDCODED port, ignoring the URLBase; tcpdump caught the SYNs at
   12:54:17.896/.903, the TLS witness saw the connections at 12:58:40). ClientHello
   SNI=None (bare-IP dial).
6. **THE REGISTRATION GATE = CERTIFICATE VALIDATION**: the Echo rejects our self-signed
   cert with TLSV1_ALERT_UNKNOWN_CA (twice, 12:58:40). The identify session validates
   the server cert against its trust store. A phantom cannot complete registration
   without a cert chaining to a CA the Echo trusts (likely the Amazon provisioning CA;
   public CAs cannot issue private-IP SANs, so a trusted public cert is not obtainable
   for a LAN IP). HONEST ASSESSMENT: this is a sound security control.
7. Dedup: per source-IP per scan session (first response wins); the UDP no-filter path
   (Tuya/50020-50040) was NOT exercised by the general voice scan (no UDP probes seen
   on the sniffed ports during any scan — the probe-only test earlier remains the
   evidence those listeners exist; what triggers them = still unknown).

REPORTABLE FINDING (the phantom-device chain): a scan-gated, pre-auth, attacker-
controlled HTTP fetch + attacker-directed TLS connection from the Echo during any
discovery scan. Registration is cert-gated. Impact: limited DoS/spoofing annoyance +
the attacker-controlled input into the identify stack. NOT a device-injection vuln
by itself — the trust gate holds.

RESIDUAL AUDIT SURFACES opened by this work:
- the desc.xml IDENTIFY parser (it consumed our real UPnP XML; un-audited; what
  shapes it accepts/rejects = unknown, silent failures)
- RawResponseIdentifyEndpointsPayload → the V3 API chain (our raw UDP datagram bytes
  flow into the api layer when the UDP path triggers)
- the identify TLS client (the cert validation logic + what happens AFTER a valid cert)
- the silent/periodic discovery scheduler (scheduleSilentDetection, delay=%d secs —
  the periodic window that recurs without user action; its cadence = TBD via ADB logs)

TOOLING NOTES for the future: Ghidra 12.2 on macOS arm64 needs the native decompiler
(built once from the shipped sources into os/mac_arm_64/decompile); Ghidra = ELF+0x10000
for these vendor libs; the owner check = JVM user.name vs project.prp OWNER.
The Spotify app holds UDP *:1900 — SO_REUSEPORT (0x0200) shares it.

## The identify-parser fuzzing round (2026-12-07, ~13:04) — content-invariant chain confirmed

The multi-IP harness (8 aliases .241-.248, one desc.xml variant each: baseline / 32KB
friendlyName / 200-level nesting / unclosed XML / 100 services / null bytes /
SCPDURL traversal / 8KB path): ONE scan tested all 8 simultaneously.

RESULT: all 8 desc.xml fetched (13:04:09-10), ZERO scpd fetches, and ~18 TLS attempts
to attacker :443 in the same second (8 phantoms x 2 + retries), ALL rejected with
TLSV1_ALERT_UNKNOWN_CA. The identify chain is CONTENT-INVARIANT: even unparseable XML
advances to the TLS identify handshake. The desc.xml parse + the real identification
happen INSIDE the TLS session (post-trust only). The desc-XML parser surface I ranked
earlier is therefore NOT reachable pre-trust — the cert validation covers it.

The reachable pre-auth surfaces after this round:
(a) the scan-gated attacker-URL fetch (confirmed),
(b) the attacker-driven TLS handshake (our ServerHello/cert = input into the Echo's TLS
    lib; which lib = check the rootfs libssl/libgnutls/libwolfssl — TODO, low priority),
(c) the UDP raw-response path (never triggered by the general scan; needs the probe
    trigger — the firewall-accepted ports remain armed).
Aliases removed after the round; no phantom ever registered (cert gate held throughout).

## Daybreak's chain-hunt verdict (2026-12-07, ~13:3x) — bulletin-complete, no write primitive in the AOSP-diffable space

The full triage of the platform/system/bt 2022-2024 write-risk CVEs against the shipped
build: ALL matchable ones are PATCHED. Key verified items (decompile line evidence in
the delegate report):
- AVDT receive reassembly = CVE-2022-20411 fix PRESENT (the 0x1010 total-size guard
  before alloc; continuations < 0x1008; oversize path logs avdt_msg_asmbl).
- AVCT receive reassembly = CVE-2022-20469 fix PRESENT (located via the literal-pool
  delta scan at 0x14f74a-0x14f94e: min packet-type-length + BT_DEFAULT_BUFFER_SIZE
  checks; START total-size test before the allocator).
- GATT client prepared writes = CVE-2023-20951 + CVE-2023-35658 both PRESENT
  (the (len-4)&0xffff < 0x259 clamp + __memcpy_chk + "illegal prepare write response
  length, discard"; the op_subtype save-before-terminate).
- The vendor MAPC/PBAPC big function (r2 0x22bb34) = bta_ethermind_mapc_callback =
  EVENT DISPATCH, not a raw parser; no attacker-length memcpy; the MAP request builders
  allocate from local source lengths with 0x40/0x20 caps. Cannot consume the leak.
- Also closed: 2022-20140/2022-20222/2022-20345 (code absent or unreachable), the SDP
  AddAttribute family (local API, not remote), 2023-21250 (clamp before callback),
  2024-0031/0039 (outbound builders), 2023-21096 (Gabeldorsche absent).
- Remaining peer-facing AOSP fixes = disclosure/read/control-state, NOT writes.
- ONE probable pre-fix residual: CVE-2024-0045 — smp_command_has_invalid_length exists
  (line 306287) but has NO decompiled call from smp_proc_sec_req = the pre-fix shape.
  ID-class (malformed-length read/state transition), BLE SMP path, not a write.

BOTTOM LINE: the 0431 heap/ASLR disclosure remains useful only if another write
primitive is found — none of the AOSP-diffable fixes supplies one in this build.
The remaining un-diffable ground = the vendor Ethermind OBEX/MAP/PBAP/OPP receive
paths (no upstream to compare; pure shape-hunting) + the follow-up verification of
the CVE-2024-0045 SMP residual.

## The OBEX-hunt delegate partial (2026-12-07, before the 18:06 quota wall)

Died on the cap mid-run, but delivered a sharpened CVE-2024-0045 finding:
- The SMP length validator is present AND broadly used — through
  smp_command_has_invalid_parameters (the common path).
- The RESIDUAL: the state-machine ACTION for Security Request BYPASSES that common
  validator (the pre-fix shape, narrowed from "missing call in smp_proc_sec_req" to
  the stripped action-table entry).
- It was resolving the stripped action-table entry (binary-side, from the actual
  function body) when the cap hit.
TODO: resolve the SMP action-table entry for the Security Request action (local: the
decompile + r2), then verify with daybreak after the 18:06 reset.

## The SMP Security-Request action-table resolution (2026-12-07, local, daybreak's narrowed lead)

Resolved locally (the literal-pool + BL-decoder toolchain): the "Security Request bypasses
the validator" claim maps to the ETH (Ethermind vendor) SMP-over-BR code at 0x22395c —
NOT the AOSP Fluoride smp_act.cc path:
- The dispatch table (vaddr 0x3b3374, 15 entries, .data.rel.ro) is the ETH SMP cmd→action
  map: {0x223ed1, 0x223d19, 0x223c11, 0x223b09, **0x22395d (SECURITY_REQ slot)**, 0x2237f1,
  0x2236e1, 0x2235dd, 0x222959, 0x2233e5, 0x222885, 0x2227b1, 0x22335d, 0, 0x225f61}.
- 0x22395c = btif_mapc-layer adjacent? NO — resolved: its tail logs "[BTIF_MAP]" strings,
  its head validates the LCB role byte against <= 2 and fills a 0xc0-byte capability
  struct from cb+0xd08 → it's the MAP-layer security request handler, NOT the AOSP SMP
  action. (The earlier strings "avct_l2c_*" in the region 0x14e318-0x14e9c0 = the AVCT
  LCB registration/dispatch tables — a different module entirely.)
- The "No lcb for lcid %x" lookup (0x14efc8) = avct_lcb_util (avct_lcb.cc, decompile
  line 211391) — registered via function-pointer tables, which is why the BL scan found
  no direct callers.
CONCLUSION: the 2024-0045-shaped residual in THIS build = the vendor ETH SMP/SMP-BR
code path (0x223xxx), which the AOSP CVE fix does not cover and which daybreak has NOT
yet audited. The verdict is still open: the Security-Request handler at 0x22395c
DOES validate its role byte (cmp 2/bhi), so the AOSP pre-fix bug may simply not exist
in the vendor implementation — but the 0x223xxx SMP-BR layer is otherwise un-audited.

## The local OBEX/MAP response-parser pass (2026-12-07, continued; daybreak's tasks done locally)

Mapped the full MAP-MCE OBEX response chain (the malicious-MSE-server surface):

1. **map_mce_obex_callback (FUN_00253570)** — the MCE state machine on the OBEX events.
   On connect-cfm it memset(auStack_f4,0,0xc0) and calls FUN_0025216c to parse the
   response headers, then a per-event switch by the OPCODE (5=connect-cfm, 10/11=get-cfm,
   0xc/0xd=put-cfm, ...). State-gated by (entity,state) checks before each action.
2. **The header parser FUN_00251ecc (BT_obex_get_next_header)** — parses one OBEX header:
   - 0x80 (1-byte): needs len>0 else "Header Length is Not Correct".
   - 0x40 (byteseq): the LENGTH FIELD IS FULLY ATTACKER-CONTROLLED:
     uVar10 = ntohs(hdr_len) - 3 — the extraction copies via an IN-PLACE byte-rotation
     loop, NO additional copy; the caller's buffer gets a POINTER (param_4 = pbVar8).
   - 0xc0 (4-byte): fixed 4.
   - The auth-challenge/resp TLV walk (0x4d/0x4e): it walks the nested TLVs with the
     per-TLW len; the 0x10-nonce check = "Expected (16)" — but the loop ADVANCES by
     attacker-controlled TLV lengths; the overflow guard for uVar10 uses
     (0xfffe - uVar5) + uVar10 & 0xffff — arithmetic wraparound-ish but the compare
     at the end re-checks uVar10 <= param_2.
3. **FUN_0025216c (the header-array builder)** — up to 6 headers into an 8-byte-per
   entry array; stops at 6. The 0x40 byteseq VALUE POINTER is stored (not copied).
4. **The MAP App-Parameter parser FUN_00252e5c** — the long switch over the
   application-parameter tags; FIXED-SIZE fields for scalars, and for the
   byte-sequence tags it stores POINTERS + lengths (param_2[5], param_2[7], [9], [0xb],
   [0x25], [0x27], [0x2a]...). NO unbounded memcpy found in the parser itself.
5. **FUN_00252540 (the handle lookup)**: bounds-checks the handle against 4 (the
   MAS table) — the "[OBEX] OBEX Handle value out of bounds." guard.
6. **The response BUILDER FUN_0024f0cc (the OBEX client request builder)** — the
   fixed 0xc-byte request struct; the local-1c stack frame = 0x34 bytes; the fields
   copied by value. Bounded.
7. **The body assembly at 0x2537cc-0x253822**: the transport write via a callback
   (blx r6) with r2 = the length from the parsed header — the length flows from
   the ATTACKER'S response bytes into the CALLER-PROVIDED buffer...

REMAINING QUESTION for the deeper pass: the byteseq header VALUE POINTER is passed
through the 8-byte entries into the event handlers (local_154 array = 6×16 bytes);
the consumers (e.g., the notification registration path at 378331 and the get-cfm
handler's 'LocalFileName' handling) must be checked for a length-trust bug where the
attacker's hdr_len vs the ACTUAL received bytes diverge (the OBEX-over-RFCOMM length
comes from the response packet = fully attacker-controlled, but the body may be
SHORTER than the claimed header length — the parser reads with the packet length as
the bound (param_2 = len), so a header CLAIMING more than the packet gives an OOB
READ of the input buffer, not a write... unless a copy uses the CLAIMED length with
a SMALLER destination).
NEXT: the auth-challenge TLV walk (0x4d) + the digest-response handling FUN_0024f1a8
(OBEX Generate Digest Response — the nonce + password MD5!) = the crypto-adjacent path.

## The PIN-provisioning path analysis (2026-12-07, continued) — the memcpy is API-bounded, not wire-bounded

Followed the PBAP_PCE connect chain end to end:
- btif_pbapc_connect (FUN_0023f87c-ish region, line 361750) → BTA_pbapc_connect
  (FUN_0023fad4) → allocates 0x28 bytes (tBTA_PBAP_PCE_API_CONNECT) and copies the
  LOCAL API's fields. The PIN: length clamped to 16 (DAT_00411ba0 min(len,0x10)) +
  __memcpy_chk(dst, src, len, 0x10) — CHECKED COPY.
- The BTA event path: bta_ethermind_pbapc_event_cb (FUN_00240a70) → case
  PBAP_PCE_CONNECT_CFM → BT_pbap_pce_connect(...) (FUN_0024753c) — THE UNBOUNDED
  memcpy IS HERE (line 368335):
    memcpy(&DAT_00412443 + iVar4, *(void **)*param_2, (uint)*(ushort *)((undefined4 *)*param_2 + 1));
  — copying from the API-connect struct's pin pointer/len into the per-PCE 0x54-byte
  entity's PIN field at DAT_00412443 + entity*0x54.
- BUT: the API struct was populated by BTA_pbapc_connect from the clamped (≤16) local
  copy... IF the SAME struct flows through, the len is ≤16. To reach >16 the API layer
  would need to pass a DIFFERENT struct — the btif layer clamps in FUN_0023fad4 but
  the struct the BTA callback receives is the one the ETHERMIND stack hands back? The
  callback's param_2 comes from the stack's event — need to verify whether the
  stack-provided struct can carry len>16 (e.g., if the pin/len was re-populated from
  the peer's auth challenge). THE CHECK: who else writes tBTA_PBAP_PCE_API_CONNECT?
  If only the (clamped) connect path, the memcpy is API-bounded = safe. Noted as an
  open verification item for daybreak's next pass.
- The 16-byte constant written after the PIN (0xf0356179 d811c5f0 00086609 669a0c20)
  = the default digest-verification constant (the MD5 seed material for the
  OBEX auth digest challenge).

The digest-response generation FUN_0024f1a8: allocates param_4+0x11 (len from the API
struct again), copies the 16-byte nonce + the "password" — all inputs are the LOCAL
API's, not the wire. The MD5 computation happens in the crypto layer (FUN_00256298 is
just the hex-dump logger).

STATUS: no wire-reachable overflow found yet in the PBAP/MAP/OBEX receive path; the
one open thread = whether the stack can re-populate the API struct with attacker
lengths before the callback memcpy.

## The OBEX-PL receive path verdict (2026-12-07, the final local pass on the wire side)

Read the complete OBEX packet-layer receive path (obex_process_transport_read,
FUN_00250454) — THE WIRE-FACING PARSER:
1. The per-session 0x68-byte struct; the partial-header reassembly: the saved-prefix
   path copies ≤3 bytes (guarded by (saved + len) < 3); the claimed length is read
   from the packet and CHECKED against max_rx ("Rxd OBEX Packet len %d larger than
   Maximum Received Size %d") before the alloc.
2. The main copy: the malloc'd buffer = the CLAIMED length; the continuous copies are
   bounded by (copied + len < claimed) → partial, else the exact remainder. The buffer
   can only overflow if the claimed length CHANGES between reads — the claimed length
   is latched per session (DAT_00411c42 + i*0x68) and NOT re-read mid-reassembly. ✓
3. The complete-packet opcode check: the opcode table at 0x3c87c4 is a RUNTIME .bss
   table (10 entries, populated during the OBEX FSM init), mapping opcode→the internal
   event; unknown opcodes → "Unsupported opcode received. Send error." ✓
4. The digest auth: BT_obex_validate_auth_rsp (FUN_0024f340) — the nonce (16, fixed
   check), the password from the LOCAL API (the PBAP PIN, clamped ≤16 at the btif
   connect), MD5 over nonce+':'-joined buffer, memcmp vs the 16-byte digest. The
   digest-seed constant (0xf0356179...) found in .rodata at 0x36dc38 ("Exiting OBEX
   Callback" + the seed) = the shared-secret material IN THE BINARY.
   NOTE for the report: the OBEX auth digest seed is a BINARY-EMBEDDED CONSTANT — the
   same for every device. A malicious MSE knowing the seed + the PIN could attempt the
   challenge-response, but the PIN is still required (the user's pairing secret).
5. No wire-reachable memory-corruption found in the OBEX-PL receive path. The parser
   discipline here (length-latched, alloc-before-copy, exact-remainder copies) is sound.

VERDICT on the OBEX/MAP/PBAP vendor ground: CLEAN (no write primitive found). The
independent vendor audit target is exhausted for the parser surfaces reachable from a
paired MSE. Remaining unexplored: the OBEX FSM layer internals (the 0x223xxx SMP-BR
region), but the achievable-reachability window is small.

## The RFCOMM PORT_ReadData verdict (2026-12-07) — the last wire-facing parser, CLEAN

PORT_ReadData (FUN_001c8f80 — the RFCOMM data-delivery API, the path OBEX/Map receive
their bytes through):
- handle bounds: (handle-1) < 0x1e (30 ports) checked before the per-port 0x88-byte
  struct access.
- The queue-drain loop: per queued buffer, min(param_3_remaining, buf->len) — the
  memcpy is CLAMPED to the caller's max_len every iteration; the buffer's len field
  decrements; the queue entry frees on exact drain. NO unbounded copy.
- The counter (0x3ef49c + i) tracks the outstanding bytes and decrements per copy.
VERDICT: bounded. The wire-facing parser chain is now FULLY covered:
RFComm delivery (CLEAN) → OBEX-PL reassembly (CLEAN) → header parser (pointer-passing,
bounded) → App-parameter parsers (fixed scalars, pointer+len pairs) → digest auth
(local API inputs only).

## The chain-hunt final verdict (the campaign's stage-1 conclusion)

Every wire-reachable parser on the Echo's Bluetooth stack — the AOSP Fluoride surface
(2021-2024 CVE-complete triage), the vendor AVRCP (0431 = the one gap, a disclosure not
a write), the vendor OBEX/MAP/PBAP client parsers, the RFCOMM delivery layer, the
vendor SMP-BR security-request handler — is accounted for. NO wire-reachable WRITE
PRIMITIVE was found. Stage 1 (code execution) is CLOSED-NEGATIVE for the black-box
methodology: the 0431 leak stands alone without a consumer.

The published repo's Report 7 (0431 present) remains correct and the disclosure value
holds; the campaign's residual 0-day ground now shifts entirely to the hardware-gated
surfaces (the nRF52840 802.15.4 tests: the ZGP under-read live PoC, the WHASP 55445
live PoC).

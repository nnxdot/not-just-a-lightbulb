# WHA binary analysis — first pass (2026-12 (early Dec))

Binaries (all 32-bit ARM armhf, **stripped**, from the production rootfs):
- `usr/bin/civetweb-wha` — the WHA HTTP/TLS server (civetweb-based, links libcrypto)
- `usr/lib/libcivetweb-wha.so` — civetweb core (215 exports: mg_start/mg_stop,
  CivetServer C++ class, **TLS_server_method + TLS_client_method** — TLS-capable)
- `usr/lib/libamazonwha.so` — the WHA logic library (**7,970 exported symbols**)

## Version

Version string is a format template (`Civetweb v%s, built on %s`) — the digits are
runtime-populated; no literal version found in strings. The binary carries the full
civetweb CLI (`civetweb [config_file]`, `-A <htpasswd_file> <realm> <user> <passwd>`)
and reads `civetweb.conf`. CVE mapping therefore needs a version fingerprint by
behavior/strings, not a literal. The GPL drop does NOT include the WHA package
(checked: zero civetweb/wha entries in the 197k-file listing) — proprietary.

## The audio daemon's embedded stack (from dynsym of libamazonwha.so)

- **WhadWeblab** — Amazon Weblab A/B experimentation client embedded in the audio plane:
  `WeblabClient::getTreatmentAssignment`, `WeblabRuntimeConfiguration`,
  `CustomerSessionInfo`, observers/wake-locks
- **Arcus** — `ArcusManager`, `ArcusManagerBuilder::withNetworkFetcher`,
  `RemoteConfigurationFetcher`, `ArcusStorage` — **Samsung Tizen's remote-configuration
  framework** (second Tizen-lineage component after security-manager/libsmack)
- **`orpheus::audio::framework::AudioManager`** — Amazon's audio stack codename: volume,
  parameters, event handlers
- **FFmpeg** (avformat/av_audio_fifo/av_find_best_stream) + **Opus**
  (opus_multistream_decode/decoder_create) — full media decode pipeline
- **`Media::Sourcer::MediaFetcherInterface::create`** with `MediaConfig`,
  `Network::DownloadListenerInterface`, `PlaybackContextHeaderType` map — **a network
  media fetcher inside the audio daemon**
- `aceWifiMgr_saveConfig`, `amazon::util::dcs::DeviceConfigServiceClient`,
  TLSv1_2_server_method

## Security-relevant reads

1. The audio plane is not a thin audio server — it carries experimentation (Weblab),
   remote configuration (Arcus), device-config clients (DCS), and a network media
   fetcher. Each is an input surface reachable from the WHA context.
2. **Network::DownloadListenerInterface** — a downloader inside the audio plane is a
   parser + fetch target (malformed media/config from the network).
3. Arcus remote-config fetch = config-injection surface if fetch origins are
   spoofable or parsers weak.
4. TLS server + client methods in civetweb-wha: the mTLS behavior observed on 55443
   is implemented here; the 55445 non-mTLS path (daybreak's observation) likely maps
   to the WHASP streaming plane (binary protocol, no TLS wrapper).
5. Zero file capabilities + SMACK labels via rules — the WHA daemon's own Smack label
   is not yet confirmed (xattr pass showed nothing on these binaries → rules-based).

## Follow-ups

- Extract the full WhadWeblab/Arcus/orpheus symbol inventory (7,970 exports →
  demangle → class map) into `matrix/wha-symbols.txt`
- Locate the civetweb handler registration table (mg_start callbacks → URI map) —
  the route table for 55442/55443
- Find the WHA launch unit/config (civetweb.conf path, TLS cert sources) — the
  launcher was not in the systemd units; likely spawned by another daemon
- Version fingerprint: match civetweb behavior strings against upstream releases
  for the CVE map

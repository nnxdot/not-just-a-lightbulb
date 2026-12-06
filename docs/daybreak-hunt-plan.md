# Daybreak advisory: ranked hunt plan for more Echo Vega findings (2026-12 (Dec))

## Identification win
libcivetweb-wha.so = **CivetWeb 1.6 exactly**: mg_version() -> "1.6" @ file 0xd10c; API matches
(mg_get_ports/mg_upload/mg_get_var2 present; mg_get_context/mg_get_user_data absent — the 1.7+
additions). Verified locally. Source path /usr/src/debug/civetweb-wha/1.0-r0/git/src/civetweb.c.

## CVE mapping (1.6)
- APPLICABLE: CVE-2018-12684 (send_ssi_file OOB read, through 1.10) — only if WHA processes
  attacker-influenced SSI files; probe with a harmless .shtml request.
- NOT APPLICABLE: CVE-2020-27304 + CVE-2025-9648 (mg_handle_form_request, 1.8+), CVE-2025-55763
  (URI parser, 1.14-1.16), CVE-2026-29035 (compressed WS, USE_ZLIB absent), CVE-2026-124040
  (HTTP/2, absent in 1.6), CVE-2026-5789 (Windows).
- Conclusion: CVE matching is LOW YIELD. The target = the boundary between the 1.6 parser and
  Amazon's custom handlers.

## Ranking
1. WHA 55442/55444/55445 — highest native memory-safety x VRP value (55443 = mTLS, separate).
2. DIAL 8009/60000 — highest logic/authorization odds: the launch URI is
   pkg://<component>?<POST body>&DIAL_ADDITIONAL_DATA_URL=http://127.0.0.1:8009/apps/<id>/dial_data
   — attacker POST body concatenated into a PRIVILEGED LAUNCH URI. Audit: app-name normalization
   (. / .. / encodings / NUL / unicode), launch-URI injection (& # ? %26 %3f DIAL_ADDITIONAL_DATA_URL
   injection), origin allowlisting, component resolution/IPC, WebView sinks (javascript:/data:/file:,
   postMessage origins, permission persistence). Precedents: 2026 Chromium DIAL ".." app-name ->
   path traversal + privileged LAN SSRF; Bitdefender Fire OS chain CVE-2023-1385 (J-PAKE/PIN),
   -1384 (media source -> loadUrl/WebView), -1383 (device-manager service registration) as
   architectural motifs.
3. Matter 5541 pre-CASE — DoS-class (CVE-2024-3297 Sigma1 replay/session-exhaustion precedent);
   audit after WHA/DIAL; use valid CASE/PASE corpora + stateful mutation, not random TLV.
4. libSpotifyAdapter.so — lifetime/ownership audit only (callback races, streamData arithmetic).
5. Avahi — version/CVE compare first; low expected value.

## WHA unauth parser targets (daybreak + local)
- 55442: method/URI, range headers, session+cache identifiers, content lengths, connection reuse,
  premature EOF, cache lifecycle (HttpSessionDataSink::writeData/sendHeaders, uriToPath,
  HttpServerLibevent::handleHttpRequest).
- 55444 (time sync): timestamp arithmetic, sequence IDs, slot indices, replay handling,
  peer/session allocation (TimeSyncServer receive loop).
- 55445 (WHASP/RTP data plane): frame length, RTP extension/header counts, sample/channel metadata,
  fragmentation, reorder windows, sequence wrap, transport fallback (RTPDeserializerDataSink,
  TCPRTPDeserializer). Confirm port bindings before assigning transports.
- RapidJSON embedded with parseFlags=0 — the full-precision parser bug class NOT enabled.

## Methodology
Targeted Ghidra first (symbol-rich; no full 9.1MB dump needed) -> protocol capture of one valid
multi-room session -> structured mutation of identified length/state fields with a
process-liveness oracle. Blind HTTP fuzzing LAST. DIAL: protocol RE + one valid launch, then
the route->launch-URI->IPC static chain. Matter: version-identify CHIP SDK, diff known fixes.

## CivetWeb 1.6 confirmation probes
- Chunked request decoding (introduced 1.7): a valid chunked POST distinguishes 1.6 from >=1.7.
- Invalid raw URI chars: tightened ~1.9. Dot-segment normalization: ~1.12. HTTP/2/WS-compression:
  absent here.

## Local verification (2026-12 (Dec))
- CivetWeb 1.6 CONFIRMED (mg_version string @0xd10c; mg_upload present; mg_get_context absent).
- CVE-2018-12684 DEAD: no SSI symbols compiled in the fork (send_ssi_file absent; the "ssi"
  symbol grep hits were assign/SessionInfo false positives). All mapped civetweb CVEs now N/A.
- Chunked POST probe: 404 via the framework path — inconclusive for version fingerprinting;
  the mg_version() identification is authoritative.
- THE TARGET: CivetWeb 1.6 framework <-> Amazon custom handlers (AudioPipelineManager::handleGet
  etc.) boundary. Awaiting the Ghidra handler dump (8GB VM re-run in progress).

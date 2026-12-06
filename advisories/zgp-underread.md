# Advisory (draft): ZBOSS Green Power secured-GPDF MIC under-read in the Echo Show 11

**Status:** verified statically (decompile + assembly); the live PoC requires an
802.15.4 transmitter. **Coordinated disclosure recommended** before publication: the
ZBOSS stack is DSR Corporation's product and Amazon ships it in the Echo Show 11
(Vega OS). Contact both. **Severity:** Medium (the remote DoS of the Zigbee stack from
radio range during commissioning windows; a 4-byte info-leak into the packet metadata).

## The bug

`zb_dgp_data_ind` (zgp_stub.c, ELF 0xafb4c): after `zb_buf_cut_left(header_len + 1)`
removes the Green Power frame header and command byte, the secured-GPDF branch extracts
a 4-byte MIC via `*(uint32_t*)(begin + len - 4)` without checking that 4 bytes remain.
`zb_buf_cut_right(buf, 4)` performs the length check only after the load, and its
failure path is a non-returning `zb_verify` (the stack abort).

## The trigger

A syntactically valid secured GPDF with a valid NWK/extended header, one command byte,
and 0-3 trailing bytes. After the cut_left, len becomes 0-3 and the load reads before
the packet start.

## The reachability

Unauthenticated 802.15.4 frame -> zb_mcps_data_indication -> zb_gp_mcps_data_indication
-> zgp_parse_gpdf_nwk_hdr -> zb_dgp_data_ind. The GP state 3 (the proxy commissioning)
is set before the vulnerable block; the pre-security commissioning/join window is
reachable; the existing GP table entries give the paired-peer reachability.

## The impact

1. Remote DoS: the zb_verify abort terminates the Zigbee stack (the watchdog restarts
   it, enabling the repeatable re-trigger).
2. A 4-byte read of the preceding pool headroom copied into the packet metadata MIC
   field (no network-disclosure path established for the value).

## The fix

`if (zb_buf_len_func(buf) < header_len + 1 + mic_len) drop_frame();` at minimum,
`if (zb_buf_len_func(buf) < 4) drop_frame();` before the MIC load.

## The report route

DSR Corporation (the ZBOSS vendor, dsr-corporation.com — the security contact) +
Amazon (the Echo ships the vendored build). The CVE reservation: via DSR as the CNA,
or the GHSA on this repo if unresponsive.

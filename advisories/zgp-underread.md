# Advisory: ZBOSS Green Power secured-GPDF MIC under-read in the Echo Show 11

**Discovered by Mei S.** — filed as [GHSA-7xhc-4vgj-f2cr](https://github.com/nnxdot/not-just-a-lightbulb/security/advisories/GHSA-7xhc-4vgj-f2cr) (CVE pending).

**Severity:** Medium. A pre-authenticated 4-byte buffer under-read in the ZBOSS Green
Power commissioning path (`zb_dgp_data_ind`, ELF 0xafb4c in `libacehal_zigbee.so`),
reachable from radio range during commissioning windows. Enables a repeatable remote
DoS of the Zigbee stack plus a 4-byte info-leak into packet metadata. Verified
statically (decompile + assembly); the live radio PoC requires an 802.15.4
transmitter, which was out of scope for this campaign's black-box phase.

## The bug

`zb_dgp_data_ind` (zgp_stub.c, ELF 0xafb4c): after `zb_buf_cut_left(header_len + 1)`
removes the Green Power frame header and command byte, the secured-GPDF branch extracts
a 4-byte MIC via `*(uint32_t*)(begin + len - 4)` without checking that 4 bytes remain.
`zb_buf_cut_right(buf, 4)` performs the length check only after the load, and its
failure path is a non-returning `zb_verify` (the stack abort).

Decompiled shape (the marker `0xbfb4c` in the Ghidra listing):

```c
*(uint32_t*)(meta + 0x38) = *(uint32_t*)(begin + len - 4);  // no length gate
// ...zb_buf_cut_right(buf, 4) checks AFTER the load; failure = zb_verify (abort)
```

## The trigger

A syntactically valid secured GPDF with a valid NWK/extended header, one command byte,
and 0-3 trailing bytes. After the cut_left, len becomes 0-3 and the load reads before
the packet start.

## The reachability

Unauthenticated 802.15.4 frame → `zb_mcps_data_indication` → `zb_gp_mcps_data_indication`
→ `zgp_parse_gpdf_nwk_hdr` → `zb_dgp_data_ind`. The GP state 3 (the proxy commissioning)
is set before the vulnerable block; the pre-security commissioning/join window is
reachable; the existing GP table entries give the paired-peer reachability.

## The impact

1. Remote DoS: the `zb_verify` abort terminates the Zigbee stack (the watchdog restarts
   it, enabling the repeatable re-trigger).
2. A 4-byte read of the preceding pool headroom copied into the packet metadata MIC
   field (no network-disclosure path established for the value).

## The fix

`if (zb_buf_len_func(buf) < header_len + 1 + mic_len) drop_frame();` at minimum,
`if (zb_buf_len_func(buf) < 4) drop_frame();` before the MIC load.

## The vendor

The ZBOSS stack is DSR Corporation's product; Amazon ships the vendored build in the
Echo Show 11 (Vega OS). The fix belongs upstream in ZBOSS, with Amazon carrying it into
the Echo's `libacehal_zigbee.so`.

## Filing

Filed as [GHSA-7xhc-4vgj-f2cr](https://github.com/nnxdot/not-just-a-lightbulb/security/advisories/GHSA-7xhc-4vgj-f2cr)
(published 2026-12-06), CVE requested via GitHub's advisory process.

- CVSS 3.1: 6.5 (Moderate) — `AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`
- CWE: CWE-125 (out-of-bounds read), CWE-754 (improper check for unusual conditions)

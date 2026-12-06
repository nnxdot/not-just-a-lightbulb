# Electra Smack policy analysis (2026-12 (early Dec))

Based on deepseek-flash's Smack-format research (kernel docs, smackload(8), libsmack 1.3.1,
Samsung security-manager source) + our extracted `platform-config.conf`.

## Correction to earlier framing

The shipped rules `~PROCESS~ System -w-----` / `~PROCESS~ System::Privileged -w-----` are
**the TIGHT variant, not "weak rules"**: under Smack, ordinary file open requires READ even
for write-only opens (`smack_file_open` calls MAY_READ unconditionally), so `-w-----`
grants only signal delivery and socket/packet writes — no file writes, no reads, no exec,
no ptrace (PTRACE_MODE_ATTACH needs read+write). Amazon's template is *tighter than the
Tizen upstream default* (Tizen uses `wx`; Amazon dropped `x`).

## Decoded semantics (subject → object → access)

| Rule | Meaning |
|---|---|
| `System::Privileged ~PROCESS~ rwxat--` | The privileged platform domain can read/write/exec/append/transmute **every app's** objects — the TCB app-management rule (identical to Tizen default). |
| `~PROCESS~ System -w-----` | Each app may only signal/socket-write to `System`. Deliberately no `x` (hardened vs Tizen). |
| `~PROCESS~ System::Privileged -w-----` | Each app may only signal/socket-write to the privileged domain. |

`~PROCESS~` is **not a wildcard** — it's the Samsung security-manager template token
(`SMACK_PROCESS_LABEL_TEMPLATE`), expanded per-app to e.g. `User::Pkg::<pkg>` at rule
generation. Amazon's `securitymgrd` is a Tizen security-manager derivative (config
filename, token vocabulary, libsmack 1.3.1, and the loader/service split all match).
Unexpanded, the rules would be inert (literal label `~PROCESS~` matches nothing).

7-column strings (`rwxat--`) indicate a **custom 7-column serializer** in
`smack-rule-loader` (stock libsmack 1.3.1 emits 6, `rwxatl`, and rejects `b`). 7th column
never exercised in the samples; interpretation unaffected.

## The dev-script rewrite = TCB-boundary removal, not a tweak

`-w----- → rwx----` per app against `System` and `System::Privileged` grants:
1. **Read** of System/privileged files (confidentiality),
2. **Real file write** (r is required for write-opens),
3. **Execute** of privileged/System binaries — and if any carries SMACK64EXEC
   (we found 4: smartboxctl, smartbox_cli, vsh, acr_core_dump_native → System::Privileged),
   executing them **transitions the app into the privileged label**,
4. **PTRACE_MODE_ATTACH** at the Smack layer (needs r+w; UID/Yama/caps still apply).

Combined with the standing `System::Privileged ~PROCESS~ rwxat--` rule, the rewrite
creates a **bidirectional collapse**: any app → privileged domain → every app.
Cross-app isolation collapses transitively even without a full compromise.
Daybreak's assessment stands: TCB-boundary removal, disclosure-relevant as a design
observation; exploitability on retail requires executing the script (root) or an
equivalent path.

## privilege domains and the onlycap gate

- `CAP_MAC_OVERRIDE` bypasses Smack access checks; `CAP_MAC_ADMIN` mutates policy/labels.
- **Both are gated by `/sys/fs/smackfs/onlycap`**: if onlycap = `System::Privileged`, only
  processes under that label can use those caps. Vega ships an `onlycap-post.service`
  unit — strongly suggests the Tizen hardening pattern is present (verify on device:
  `cat /sys/fs/smackfs/onlycap`).
- **Same-label access is always allowed**: all services running as `System::Privileged`
  are mutually unisolated — the domain's security = its least-trusted member. The atlas
  must enumerate which units carry that label (14 units have
  `SmackProcessLabel=System::Privileged` in the systemd sweep).
- systemd `SmackProcessLabel=` sets the *initial* label; a SMACK64EXEC-carrying executable
  transitions again at exec (systemd docs). The 4 transition binaries therefore matter
  for any process that can exec them.

## Prior art (directly relevant)

- **Samsung Smart TV Q60T root (Synacktiv, Sthack 2022)**: `/dev/sdp_mem` with object
  label `*` (Smack star = universal allow as object) + world-writable → arbitrary
  physical memory. Label-misconfiguration class. (calif.io documented a similar recent
  `/dev/ntksys` case.)
- **Galaxy Watch Active 2 root (Tizen 5.5)**: malicious systemd unit with
  `SmackProcessLabel=System::Privileged` + `AmbientCapabilities=CAP_SYS_ADMIN
  CAP_MAC_OVERRIDE CAP_MAC_ADMIN` → privileged shell. Demonstrates the TCB = the label
  + the caps, and that `onlycap` is the gate. (Also confirms retail Tizen ships
  `onlycap=System::Privileged`.)
- MDPI (2021) Tizen security-model analysis; HITB 2015 Tizen talk; LSS EU 2022
  "Finally, a Smack Reference Policy" (authoritative access-semantics reference).
- **No public research on Amazon's `~PROCESS~` format or securitymgrd exists** — the
  template-token analysis here is (to public knowledge) novel.

## Source availability — UNBLOCKED

deepseek found Amazon's official Echo Show 11 GPL source release:
- **`Echo_Show_11_Source_Release_1571.tar.gz`** — 13,850,930,839 bytes, 2026-09-26,
  `https://fireos-audio-src.s3.amazonaws.com/g29ZZl1m5aWes2RDYWUQqw0Gbw/Echo_Show_11_Source_Release_1571.tar.gz`
- Contains `Echo_Show_11/linux-azma-6.1-r0/` — **the exact kernel tree** (GhostLock
  `remove_waiter()` diff now possible), plus likely libsmack/smack-utils.
- `securitymgrd` is likely proprietary/absent from the GPL drop (check via streaming
  `tar tz` — in progress; no full extraction needed).

## On-device falsification set (when a live device is acceptable)

`cat /sys/fs/smackfs/load2 | grep PROCESS` (expanded or inert?);
`cat /sys/fs/smackfs/onlycap`; `systemctl cat security-manager smack-rule-loader onlycap-post`;
`strings` securitymgrd/smack-rule-loader for token vocabulary;
per-process label walk via /proc/*/attr/current; `smackaccess` queries.

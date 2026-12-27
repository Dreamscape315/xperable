# Static analysis of additional Sony Xperia families

Scope: decide whether the `xperable` / CVE-2021-1931 fastboot-buffer
overflow approach can be ported to:

- Xperia XA2 (H3123 samples; XA2 Plus firmware not in the desktop set)
- Xperia 10 / 10 Plus (I3123/I4113 and I3223/I4213)
- Xperia 1 III / 5 III (SM8350: XQ-BC62, XQ-BC72, XQ-BQ62)
- Xperia 1 IV (SOG06, pdx223, SM8450)

All analysis is static (firmware extraction + PE/ARM64 disassembly). No
device-side tests were run for this report.

---

## 1. Firmware sources and extraction

Desktop packages analyzed:

| Package | Family / model | Bootloader version string |
|---|---|---|
| `H3123_50.1.A.13.123_R15A_CustomizedUS.7z` | Xperia XA2 (H3123), Oreo | `X_Boot_SDM630_LA1_0_O_123` |
| `H3123_Customized US_50.2.A.3.77-R6B.7z` | Xperia XA2 (H3123), Pie | `X_Boot_SDM630_LA3_0_P_38` |
| `I3123_Customized_US_53.1.A.3.134-R8C` | Xperia 10 (Kirin), 53.1.A.3.134 | `X_Boot_SDM630_LA3_0_1_P_404` |
| `I3223_Customized_US_53.1.A.3.134-R9C` | Xperia 10 Plus (Mermaid), 53.1.A.3.134 | `X_Boot_SDM630_LA3_0_1_P_404` |
| `I4113_Customized_EU_53.1.A.5.13-R12C` | Xperia 10 (Kirin), 53.1.A.5.13 | `X_Boot_SDM630_LA3_0_1_P_404` |
| `I4213_Customized_EU_53.1.A.5.13-R5C` | Xperia 10 Plus (Mermaid), 53.1.A.5.13 | `X_Boot_SDM630_LA3_0_1_P_404` |
| `XQ-BC62_61.0.A.23.20_CUS Nov2021.7z` | Xperia 1 III (pdx215), 61.0.A.23.20 | `X_Boot_SM8350_LA1_0_R_31` |
| `XQ-BC72_Customized CN_61.0.A.4.42.7z` | Xperia 1 III (CN), 61.0.A.4.42 | `X_Boot_SM8350_LA1_0_R_25` |
| `XQ-BQ62_61.0.A.15.45_EDIT.7z` | Xperia 5 III, 61.0.A.15.45 | `X_Boot_SM8350_LA1_0_R_31` |
| `SOG06_KDDI JP_64.0.D.5.48.zip` | Xperia 1 IV (SOG06 / pdx223), 64.0.D.5.48 | `X_Boot_SM8450_LA1_0_S_33` |

Extraction path (all working files under `work/newdev/`):

1. XA2 / Xperia 10 bootloader `.sin`: gzip -> tar -> `bootloader.000`
   (tar) -> `abl_*.mbn` + `xfl_*.mbn` etc. The ABL ELF contains a compressed
   UEFI firmware volume; `uefi-firmware-parser -b -e` yields the LinuxLoader
   `section1.pe`.
2. SM8350 / SM8450 bootloader `.sin`: gzip -> tar -> `bootloader.000`.
   `bootloader.000` is a Sony container: magic `3cd61ace`, version 1, name
   `X_BOOT_...` at `+0x08`; table at `0x4c` with `0x50`-byte entries
   (`name[64]` + `{u32 0, u32 0, u32 offset, u32 size}`). The `abl` entry is
   at offset `0x1000` (`0x53000` bytes on SM8350, `0x51d58` on SOG06).
3. ABL contains a GUID-defined LZMA-compressed FV. On SM8350,
   `uefi-firmware-parser -b -e` extracts LinuxLoader directly. On SOG06 the
   outer volume is FFS3 and the parser stops at the GUID-defined section; the
   LZMA stream was decompressed manually (210,649,288 bytes). That blob is an
   FFS3 large-file record wrapping an FV (`_FVH` at `+0x30`); the LinuxLoader
   PE32 section starts at blob offset `0xc4` (`MZ`) and its size is derived
   from its PE section table.

Reference helpers added in this workspace:

- `porting/ll_analyze.py` - existing PE/string/xref/disasm helper.
- `porting/pe_scan.py` - new quick anchor scanner: recovers the fastboot
  command table (`prefix -> handler`), download handler's size-parser helper
  call and `stage1_cont`, the fastboot RX/TX buffer size constants, and RPMB
  state-commit helper candidates.

Full scan output is saved at `work/newdev/pe_scan_report.txt`.

---

## 2. LinuxLoader PE inventory

| Target / firmware | Image size | .text | .data | .reloc | PE bytes | SHA-256 |
|---|---:|---:|---:|---:|---:|---|
| XA2 Oreo `LA1_0_O_123` | `0xf1000` | `0xdf000` | `0xe000` | `0x3000` | 987,136 | `9f11569778a1fd7531ab457abae69c8e7eb07495f3246cea6be18eafd8a5b8c1` |
| XA2 Pie `LA3_0_P_38` | `0x114000` | `0xf9000` | `0x16000` | `0x4000` | 1,130,496 | `28b3dd3addf83271d5adb024ad7ee3f2b62e84807f8317c4f6fbfa92fd2a8beb` |
| Xperia 10 / 10 Plus `LA3_0_1_P_404` | `0x114000` | `0xf9000` | `0x16000` | `0x4000` | 1,130,496 | `9e7367ed1b0bf87a2686dff47939a8ecf5787c29b3ffaaa42c43762a4727b7b3` |
| Xperia 1 III + 5 III `LA1_0_R_31` | `0xc5000` | `0xa7000` | `0x1c000` | `0x1000` | 806,912 | `f432fa51e4fefc226f9b339bbc5355b727b0d1575ae8a4e199fd7e8269403971` |
| Xperia 1 III CN `LA1_0_R_25` | `0xc4000` | `0xa7000` | `0x1b000` | `0x1000` | 802,816 | `0b34bd44c9442e430f2db8da31336a60999a6d56931849f6b6459609c30f5231` |
| Xperia 1 IV `LA1_0_S_33` | `0xc8e4000` | `0xc6000` | `0xc81c000` | `0x1000` | 210,649,088 | `5430a6e22c91f9216bbc4bbf6b0d5e72586c68d63ea275f5223c761f01a10b25` |
| reference p114 `LA2_0_P_114` | `0x101000` | `0xe6000` | `0x16000` | `0x4000` | 1,052,672 | `e8919094432714805980fd113806faaa65648dc9fabd7ae5912540579ef1e51b` |
| reference p118 `LA2_0_P_118` | `0x115000` | `0xfa000` | `0x16000` | `0x4000` | 1,134,592 | `14fb6ddeef4086f76145ae25a1987f7f9af5243f3edf47efadcd22702220ed3a` |
| reference q51 `LA1.0.1_Q_51` | `0xb7000` | `0x99000` | `0x1c000` | `0x1000` | 749,568 | `a4402fad027e0ef4d7ab63e417778c8a9a15eb862016edaf5a1faa440f7c93f9` |

Key identity findings:

- All four Xperia 10 / 10 Plus firmware folders produce the **byte-identical**
  LinuxLoader PE (`9e7367ed...`) despite the 10 and 10 Plus bootloader `.sin`
  files having different hashes (other bootloader components / config differ).
  One target should cover Xperia 10 and 10 Plus.
- Xperia 1 III (XQ-BC62) and Xperia 5 III (XQ-BQ62) on `LA1_0_R_31` also
  produce the **byte-identical** LinuxLoader PE (`f432fa51...`).
- XA2 Pie `LA3_0_P_38` and Xperia 10 `LA3_0_1_P_404` have nearly the same
  LinuxLoader: all exploit-relevant regions checked (`0x330b4` download
  handler, `0x5358` helper, `0x1564c` OEM handler, `0x201d0` commit helper,
  `0x306cc` flash handler, `0x2edc4` Download-Finished handler) are identical
  or differ by a handful of bytes. The larger differences are later in the
  image (tables/config strings and some code).
- XA2 Oreo `LA1_0_O_123` is a genuinely older, smaller build: different
  command-handler RVAs, different download-state layout, separate code cave.
  It needs its own target constants.
- Xperia 1 IV's LinuxLoader has an anomalous `.data` raw size of `0xc81c000`
  (~200 MB, almost entirely zeros). It is probably a huge zero/BSS section
  materialized by the build; the image still maps normally. Its PE is
  210,649,088 bytes, and because it is loaded as one image this also affects
  memory layout considerations.

---

## 3. The critical finding: fastboot RX buffer size changed after 2020

In the fastboot main loop (`"Fastboot: Processing commands"` function) the
transport object is asked to allocate two buffers with a method call shaped
like:

```asm
mov  w0, #<size>          ; size argument
...  ldr x8, [state]      ; transport vtable
...  ldr x8, [x8, #0x20]  ; alloc(size, &ptr)
     blr x8
```

The first allocation stores its pointer at `transport_state + 8` - this is
the fastboot RX buffer `U` used for incoming USB bulk transfers. The second
stores at `transport_state + 0x10` - the fastboot response/TX buffer.

| Target | Bootloader | RX buffer (`[state+8]`) | TX/response buffer (`[state+0x10]`) | Allocation sites |
|---|---|---:|---:|---|
| XA2 Oreo | `LA1_0_O_123` | **1 MB** (`0x100000`) | 1 MB | `0x1dbd8`, `0x1dbf0` |
| XA2 Pie | `LA3_0_P_38` | **1 MB** | 1 MB | `0x2dda0`, `0x2ddb8` |
| Xperia 10 / 10 Plus | `LA3_0_1_P_404` | **1 MB** | 1 MB | `0x2dda0`, `0x2ddb8` |
| p118 (reference) | `LA2_0_P_118` | **1 MB** | 1 MB | `0x2d080`, `0x2d098` |
| p114 (reference) | `LA2_0_P_114` | **1 MB** | 1 MB | `0x23f64`, `0x23f7c` |
| q51 (reference) | `LA1.0.1_Q_51` | **1 MB** | 1 MB | `0x31fbc`, `0x31fd8` |
| Xperia 1 III / 5 III R25 | `LA1_0_R_25` | **16 MB** (`0x1000000`) | 100 MB (`0x6400000`) | `0x38184`, `0x381a0` |
| Xperia 1 III / 5 III R31 | `LA1_0_R_31` | **16 MB** | 100 MB | `0x382dc`, `0x382f8` |
| Xperia 1 IV S33 | `LA1_0_S_33` | **16 MB** | 100 MB | `0x51fb4` / call `0x52000` (16 MB path), `0x5200c` / call `0x52018` (TX) |

Notes:

- The RX buffer is the buffer `U` that the `Download Finished` handler
  receives (`x1 = [transport_state+8]`, argument `(len, buf)`), and it is the
  buffer whose overflow in p114/p118/q51 lands in adjacent LinuxLoader code.
- q51 confirms the map: RX buffer is 1 MB and LinuxLoader is loaded exactly
  `0x100000` above `U`.
- S33 has an apparent conditional `0x400000` (4 MB) RX path at `0x51ff8`.
  It is guarded by a call to `0x21830`, which is a stack-canary checker that
  always returns 0 on the normal path (`beq 0x51fb4` then selects 16 MB).
  In practice the 16 MB branch is taken.
- The 16 MB RX size is exactly the single-bulk-transfer limit of
  WinUSB/libusb on Windows (16 MB, `0x1000000`). A 16 MB transfer fills the
  buffer but does not cross it, so the old xperable first-phase overflow
  cannot reach anything past the RX buffer on these builds.
- **The 16 MB cap is also enforced by the bootloader itself, not just by
  Windows.** Every analyzed LinuxLoader has a USB receive-length helper that
  returns `min(download_remaining, 0x1000000)` while a download is active,
  otherwise `0x1000000`. The helper is recognizable by the
  `mov wN, #0x1000000` + `csel x0, remaining, 0x1000000` sequence:

  | Target | Helper RVA | `#0x1000000` immediate |
  |---|---:|---:|
  | XA2 Oreo | around `0x1e578` | `0x1e5b0` |
  | XA2 Pie / Xperia 10 | `0x2e304` | `0x2e34c` |
  | p118 | `0x2d5e4` | `0x2d62c` |
  | q51 | `0x3250c` | `0x32548` |
  | Xperia 1 III / 5 III R31 | around `0x388e0` | `0x3892c` |
  | Xperia 1 III R25 | around `0x38788` | `0x387d4` |
  | Xperia 1 IV S33 | `0x52438` | `0x52484` / `0x524b8` (16 MB; `0x5248c` / `0x524c0` is the 4 MB alternative) |

  On the old 1 MB-RX builds this 16 MB receive request is what overflows the
  buffer (up to almost 16 MB). On R25/R31/S33 the RX buffer is 16 MB, so the
  same 16 MB request fits exactly with no overflow. Sending **more than
  16 MB from Linux cannot help**: the bootloader only requests 16 MB per USB
  transfer, so extra host data becomes a separate transfer (or is not
  accepted as part of that transfer), and xperable's `-b` chunking likewise
  splits the data into separate transfers that each start at the beginning
  of the RX buffer, not a cumulative overflow.
- The 2021+ builds (R25/R31/S33) are also the ones after the late-2020
  CVE-2021-1931 fix window. The 2018-2020 builds (LA1/LA2/LA3, 1 MB RX) all
  match the known-vulnerable p114/p118/q51 buffer sizes.

This is the main go/no-go result of the static analysis:

- **XA2, Xperia 10/10 Plus: same 1 MB RX buffer / same handler design as
  p118/q51 -> old-style code-overwrite exploit is plausible; port + measure
  distance `D` on hardware.**
- **Xperia 1 III / 5 III / 1 IV: 16 MB RX buffer -> the simple xperable
  LinuxLoader code-overwrite is mitigated. Not a straightforward target
  port.**

---

## 4. Exploit-relevant anchors per target

### 4.1 Xperia 10 / 10 Plus and XA2 Pie (shared layout)

Fastboot / first phase:

| Item | RVA |
|---|---:|
| `"Fastboot: Processing commands"` string / ref | `0xc5610` / `0x2ddec` |
| Transport state (holds RX buf at `+8`) | `0x1076e0` |
| Fastboot RX buffer pointer slot | `0x1076e8` (`[0x1076e0+8]`) |
| Fastboot buffer sizes | 1 MB / 1 MB at `0x2dda0` / `0x2ddb8` |
| `"Download Finished"` string / ref | `0xc59e8` / `0x2ee6c` |
| Download-finished / USB completion handler | `0x2edc4` |
| `"Handling Cmd: %a"` string / ref | `0xc5abb` / `0x2f070` |
| Download command handler | `0x330b4` |
| Download size-parser helper | `0x5358` |
| `bl 0x5358` call / `stage1_cont` | `0x3311c` / `0x33120` |
| Download state base | `0x10e780` |
| Download active flag | `0x107778` (byte) |
| Download size / progress / destination-buf pointer | `state+0x18` / `state+0x20` / `state+0x38` |
| Max-download constant checked in handler | `0x20000001` |
| Download destination-buf getter | `0x30480` (`ldr x0,[state+0x38]`) |

Second phase / flash:

| Item | RVA |
|---|---:|
| `"flash:"` handler | `0x306cc` |
| `"Flashing is not allowed in Lock State"` ref | `0x3081c` |
| `"No such partition."` refs | `0x3080c`, `0x32690` |
| 16-byte `flash:` prefix table entry | `0xc7100` |
| `.text` zero code cave (end of text) | `0xf91f0`, length `0xe10` |
| Additional zero cave | `0xcd291`, length `0x217` |

OEM unlock / RPMB:

| Item | RVA |
|---|---:|
| OEM unlock handler (body) | `0x1564c` |
| OEM unlock wrapper that calls it | `0x13390` |
| `"Device already unlocked"` string / ref | `0xbf87b` / `0x15874` |
| Lock-byte check (`ldrb [sp+4]; cmp #2; b.ne`) | `0x1584c` |
| Argument getter (`bl 0x68e8`) inside handler | `0x1568c` |
| Boot-state struct | `0x106d30` |
| Bootloader unlock flag | `state+0xd` |
| RPMB state commit helper | `0x201d0` (called as `(1, state, 0x998)`) |
| Setter that writes `state+0xd` | around `0x28734` |

The "Download Finished" handler for the second-phase cache maintenance patch
can be located by the `"Download Finished"` ref at `0x2ee6c`: the handler
starts at `0x2edc4`, prints `"Download Finished"` at `0x2ee6c..0x2ee78`, and
continues into the data/progress logic around `0x2ee7c`.

### 4.2 XA2 Pie (`LA3_0_P_38`) compared to Xperia 10

- Bootloader version string differs: `X_Boot_SDM630_LA3_0_P_38` vs
  `X_Boot_SDM630_LA3_0_1_P_404`.
- LinuxLoader PE differs in hash/size of some later regions, but the whole
  fastboot download/flash/OEM handler region listed above is byte-identical
  or near-identical to Xperia 10. The same RVAs apply to both PEs (verified
  for `0x306cc`, `0x330b4`, `0x5358`, `0x1564c`, `0x201d0`, `0x2edc4`).
- XA2 Pie and Xperia 10 should therefore share one target implementation
  (probably keyed on either bootloader string, or both registered to the same
  target struct).

### 4.3 XA2 Oreo (`LA1_0_O_123`)

Older, separate build. Anchor summary:

| Item | RVA |
|---|---:|
| `"Fastboot: Processing commands"` string / ref | `0xab789` / `0x1dc24` |
| Transport state / RX buf pointer slot | `0xecbd0` / `0xecbd8` |
| Fastboot buffer sizes | 1 MB / 1 MB at `0x1dbd8` / `0x1dbf0` |
| `"Download Finished"` string / ref | `0xac58b` / `0x20a90` |
| Download-finished handler | `0x209e8` |
| Download command handler | `0x2320c` |
| Download size helper call / `stage1_cont` | `0x23238` (`bl 0x4820`) / `0x2323c` |
| Download state base | `0xecc70` |
| Download active flag | `0xecc68` (`state-8`) |
| Download size / progress / destination-buf pointer | `state+0x20` / `state+0x28` / `state+0x40` |
| Destination-buf getter | `0x21ad8` (`ldr x0,[state+0x40]`) |
| `"flash:"` handler | `0x21d58` |
| `"Flashing is not allowed in Lock State"` ref | `0x21e9c` |
| `"No such partition."` refs | `0x20e40`, `0x21e84`, `0x222e8`, `0x22870` |
| `.text` zero code cave | `0xdf438`, length `0xbc8` |
| OEM unlock handler (body) | `0xa334` |
| OEM unlock wrapper | `0x8228` |
| `"Device already unlocked"` string / ref | `0xa64ed` / `0xa558` |
| Lock-byte check | `0xa530` (`ldrb w0,[sp,#4]; cmp #2`) |
| Argument getter (`bl 0x5870`) inside handler | `0xa374` |
| Boot-state struct / unlock flag | `0xec1e0` / `state+0xd` |
| RPMB state commit helper | `0x11300` |
| `state+0xd` setter | around `0x1848c` |

The Oreo build also has a different boot-state struct base and different
state offsets than Pie, so it should be treated as its own target rather
than overloading the Pie constants.

Additional anchors verified during hardware bring-up:

| Item | RVA / address |
|---|---:|
| Fastboot `"oem unlock"` name string / registration | `0xb7469` / `0x46974` (handler `0x469c4`) |
| Fastboot `"Device already unlocked"` string / ref | `0xb750d` / `0x46a44` |
| Fastboot OEM handler `X`/`Y` patch site / OKAY path | `0x469fc` / `0x46b8c` |
| Fastboot OEM handler argument | `x19 = command + 10` (`" Y"` / `" X"`) |
| Unlock flag byte / commit helper | `0xec1e0 + 0xd` / `0x11300` |
| `0x18448` unlock setter (stock path) | sets `state+0xd` and commits `0x998` bytes |
| Download final-only success branch | `0x20b48` (cache-invalidation hook) |

Note that the boot-time unlock applier at `0xa334` / wrapper `0x8228` is
separate from the fastboot `"oem unlock"` command handler at `0x469c4`. The
latter is the one that must be patched for `oem unlock X` / `Y`.

---

## 5. Newer SM8350 / SM8450 builds: why the old approach stops working

For Xperia 1 III / 5 III (`LA1_0_R_25` / `LA1_0_R_31`) and Xperia 1 IV
(`LA1_0_S_33`):

- The fastboot command/flash handlers and OEM unlock / RPMB commit code are
  still present. Example command table / handler RVAs are available from
  `pe_scan_report.txt`:
  - R31: download handler `0x3ea54`, helper `0x420c`, `stage1_cont`
    `0x3eaac`, commit helper `0x22d90`.
  - R25: download handler `0x3e8b0`, helper `0x41d0`, `stage1_cont`
    `0x3e908`, commit helper `0x22c30`.
  - S33: download handler `0x589ec`, helper `0x42d8`, `stage1_cont`
    `0x58a40`, commit helper `0x2f248`.
- But the fastboot RX buffer is now **16 MB** (and the response buffer
  100 MB) instead of 1 MB. A normal xperable download/test3 payload
  (~1 MB) no longer reaches LinuxLoader code; it simply fills part of the
  RX buffer.
- The old code-overwrite method also relies on the RX buffer being adjacent
  to LinuxLoader in the same heap. Community research on Snapdragon 855
  (Xperia 5 SO-01M, aomsin2526 `xperia_5_bl_unlocker_poc`) reports that on
  that device the USB buffer and the heap holding LinuxLoader are separated
  by huge gaps (example `usbBuf=0xFFC04000`, `abl=0x1FD5A8000`). This is
  model/firmware-dependent: the SM8250 Xperia 5 II works with a 1 MB gap, and
  an SM8350 UEFI log shows LinuxLoader at `0x09C7A8000` (low memory), so heap
  separation on SM8350 itself is unverified.
- WinUSB/libusb on Windows also caps a single bulk transfer at 16 MB, but
  even bypassing that host limit on Linux does not help here: the bootloader
  itself only requests at most 16 MB per transfer (receive-length helper
  above), and the RX buffer is now 16 MB. Sending >16 MB from Linux with a
  larger-transfer kernel patch cannot spill past the 16 MB buffer because the
  bootloader never posts a receive longer than 16 MB; any extra host bytes
  would be a separate transfer (or rejected), and `-b` chunking likewise
  splits into separate transfers starting at the buffer base. That route
  would only be relevant for heap-data corruption research, not the simple
  xperable target port.
- The Xperia 5 (SM8150) proof-of-concept took the heap-corruption route
  (overwriting `RPMBListenerParams` / `RPMBProtocol` and using a ClockDxe
  bit-clear primitive to build a write primitive and a fake fastboot command
  list), and its author notes it needed UART serial logs and model/firmware
  specific addresses. That is a substantially larger research project than a
  target port and would require a device with serial access.

Conclusion for the newer families: do not start a target port expecting the
old code-overwrite exploit to work. The 16 MB RX buffer removes the easy
path. If these devices are of interest later, treat it as a separate
heap-corruption research project (and expect serial access to be required).

---

## 6. Per-family conclusions

| Family | Old-style xperable port? | Why |
|---|---|---|
| Xperia XA2 (Oreo) | **Yes — verified on hardware (unlock + relock)** | 1 MB RX buffer; measured deterministic `D = 0x100000`; test4 two-phase exploit and full `oem unlock Y`/`X` cycle verified on H3123 `LA1.0_O_123` (see 6.2) |
| Xperia XA2 (Pie) | **No (for old approach) — hardware distance > 16 MB on sampled boots** | 1 MB RX buffer and matching handler layout, but `D = LinuxLoader − USB buffer` was beyond the 16 MB receive cap on every tested boot (see 6.1); earlier FAIL responses traced to heap corruption, not LinuxLoader hits |
| Xperia 10 / 10 Plus | **Plausible statically, unverified on hardware** | Byte-identical LinuxLoader across all 4 sample packages; key regions match XA2 Pie; heap distance on real units still unknown |
| Xperia 1 III / 5 III | **No (for old approach)** | Device-side receive cap is 16 MB and RX buffer is 16 MB (fits exactly; no overflow); after late-2020 fix window |
| Xperia 1 IV | **No (for old approach)** | Same 16 MB receive cap / 16 MB RX buffer; huge image `.data`; 2022 firmware |

### 6.1 XA2 hardware probe results (H3123, unlocked, `LA3.0_P_38`)

The connected Xperia XA2 (H3123, serial `CQ30005RS8`, bootloader
`1310-0301_X_Boot_SDM630_LA3.0_P_38`, `unlocked:yes`) was used to measure
`D` with a `test3` probe payload based on the anchors in 4.1:

- `xperable` correctly selected the XA2 target and the 1 MB / 16 MB
  fastboot receive-length path matched static analysis.
- Repeated full sweeps of transfer size `0x100000..0x1000000` (16 MB, the
  bootloader's per-transfer receive cap) on fresh boots returned only the
  normal `DATA` / `test3 not hit` response: LinuxLoader was not reached.
  The distance `D` was therefore **greater than the ~15.9 MB maximum the
  bug can reach** on those boots.
- On one boot a transfer size around `0x120000` produced a fastboot `FAIL`
  with `Failed to get the number of bytes to download`; this initially
  looked like a helper hit, but further tests showed it was **heap
  corruption** in the gap after the USB buffer, not LinuxLoader code
  execution:
  - the result persisted for smaller transfers (even 4 KB) once the heap
    object was corrupted on that boot;
  - LinuxLoader's download/flash handlers remained intact at large sizes;
  - neither block-alignment assumption (0x00/0x58 mod 0x100) changed it;
  - the effect disappeared after a device reboot.
- Consequence: the old `xperable` two-phase code-overwrite method requires
  LinuxLoader to be within the take-over window below the 16 MB receive cap.
  On the tested XA2 firmware the USB buffer and LinuxLoader are allocated
  far apart (heap distance across boots exceeded 16 MB), so this bug cannot
  reach LinuxLoader on XA2. An XA2 port would need a different primitive
  (e.g., adjacent heap object corruption) rather than the q51/p118 method.
  Xperia 10 / 10 Plus share the LinuxLoader image but their memory layout
  has not been measured on hardware.

Open items / blockers:

- **XA2 Plus** firmware is not in the desktop set; only XA2 (H3123) was
  analyzed. Need an XA2 Plus FTF to confirm whether its LinuxLoader matches
  XA2 Pie or Xperia 10.
- The overflow distance `D = LinuxLoader - USB buffer` and ASLR behaviour
  cannot be derived statically. XA2 hardware measurements show `D` is
  randomized per boot and beyond 16 MB on sampled boots.
- XZ2C experience says: reboot to a fresh fastboot (`reboot-bootloader`)
  between failed attempts to avoid stale i-cache/state.

### 6.2 XA2 Oreo hardware results (H3123, `LA1.0_O_123`)

The same connected H3123 (serial `CQ30005RS8`) was downgraded to the Oreo
bootloader `1310-0301_X_Boot_SDM630_LA1.0_O_123` and tested with the
`xa2o` target:

- **Distance / layout:** the `test3` hardware marker probe confirmed helper
  RVA `0x4820` and a deterministic `D = LinuxLoader − USB buffer = 0x100000`
  (`test3` distance `0x104820`) across fresh boots. LinuxLoader base varied
  per boot in the sampled `0x99d53000..0x99d60000` range, while `D` and the
  first-phase transfer size `0x106000` stayed constant. Unlike XZ2C/p118,
  no locked-vs-unlocked size/offset shift was observed on this Oreo build:
  the same `0x106000` size worked both when `unlocked:yes` and after relock.
- **Two-phase test4:** preserved low LinuxLoader PE bytes with
  `ll_offset = 0x100000`, copy size `0x6000`, transfer `size = 0x106000`,
  helper patch at `0x4820`, state buffer slot `0xeccb0`; phase 2 sends the
  patched `0xe0000`-byte PE image and `flash:fb` runs the shellcode at
  `0xdf438`, reporting e.g. `99d59000/99c59000` (`distance = 0x00100000`).
- **Important cache caveat (Oreo):** the download-completion callback runs
  repeatedly while the payload arrives. Patching its common path
  (`0x20a74`, or early final-path instructions such as `0x20aa0`) leaves
  stale instructions in I-cache, so patched code such as the OEM handler
  entry at `0x469fc` may remain invisible even though `flash:fb` works.
  Fix: hook the final-only success branch at `0x20b48` -> code cave
  `0xdf600`, where the target runs `dc civac` over
  `[state+0x40, state+0x20)` + `dsb sy` + `ic iallu` + `isb`, then resumes
  at `0x20c8c`. This made both `flash:fb` and the OEM handler patches
  reliable across fresh boots.
- **Full OEM unlock patch (p118-style):** at `0x469fc`, read the argument
  byte `[x19+1]`, map `'X'` -> 0 (locked) and `'Y'` -> 1 (unlocked), write
  `0xec1e0+0xd`, call `0x11300(1, 0xec1e0, 0x998)` to commit, then jump via
  the original `"Device already unlocked"` path; patch `0x46a4c` to branch
  to the OKAY response call at `0x46b8c` instead of the FAIL path. Other
  arguments still fall through to the original validation at `0x46a50`.
- **Verified unlock/relock cycle:** on unlocked device, test4 + `oem unlock
  X` returns `OKAYDevice already unlocked` (fastboot response payload) and
  after `fastboot reboot-bootloader`, `getvar unlocked` reports `no`; on
  the now-locked device, fresh test4 + `oem unlock Y` returns OKAY and after
  reboot `getvar unlocked` reports `yes`. `getvar unlocked` is cached per
  boot (the variable is registered at LinuxLoader startup), so the reboot
  is required before checking the new state.
- **Pie remains not viable:** the Pie bootloader (`LA3.0_P_38`) on the same
  phone did not have a reachable LinuxLoader within the 16 MB receive cap
  (see 6.1), so the Oreo result does not revive the Pie target.

---

## 7. Suggested next steps

1. **XA2 Pie (`LA3_0_P_38`)**: hardware test shows the old code-overwrite
   approach does not reach LinuxLoader within the 16 MB receive cap. Do not
   prioritize further `xperable` target porting for XA2 unless a different
   heap-corruption primitive is pursued (would require serial/UART access
   for diagnostics).
2. **Xperia 10 / 10 Plus**: the LinuxLoader image is byte-identical to XA2
   Pie (`X_Boot_SDM630_LA3_0_1_P_404`), so the same heap-distance caveat
   applies until measured on a real unit. If hardware becomes available,
   run the same `test3` distance sweep first; only proceed with a target if
   a reachable `D` (< 16 MB) is observed.
3. **XA2 Oreo**: verified on hardware (`D = 0x100000`, test4 + full
   unlock/relock cycle works). Keep the `xa2o` target; remember the
   `0x20b48`/`0xdf600` cache-maintenance hook is required for reliable
   patching on this build.
4. **Xperia 1 III / 5 III / 1 IV**: leave out of the xperable target work
   unless pursuing a separate heap-corruption research project with serial
   access.
5. Keep all extracted Sony blobs (`work/newdev/...`) out of git; only the
   analysis notes, hashes, and scripts belong in the repository.

# q51 xperable port — verified working (bootloader unlock succeeded)

Devices verified:
- Sony Xperia 5 II SOG02 (KDDI/au, `pdx206`), SM8250, firmware
  `58.0.C.11.160`
- Sony Xperia 5 II XQ-AS62, SM8250, firmware `58.0.A.28.51` (tested by the
  author, same q51 target/LinuxLoader blob and same memory layout)

Bootloader: `1320-2827_X_Boot_SM8250_LA1.0.1_Q_51`.

## Final result

Bootloader unlock completed on device (2026-12-26) using the Windows build of this fork with `target-q51.c`:

```text
[+] LinuxLoader @ 0x994b4000 patched successfully (usb buff @ 0x993b4000, distance = 0x00100000)
...
oem unlock Y -> OKAY
reboot -> OKAY
```

After reboot:

```text
unlocked:yes
secure:no
version-bootloader:1320-2827_X_Boot_SM8250_LA1.0.1_Q_51
product:SOG02
```

Boot serial log also shows:

```text
androidboot.verifiedbootstate=orange
androidboot.vbmeta.device_state=unlocked
B: RWDeviceState: Succeed using rpmb!
VB: RWDeviceState: Succeed using rpmb!
```

## Corrected memory layout / target constants

- LinuxLoader base `L` and fastboot USB buffer `U` have constant gap
  `D = L - U = 0x100000`.
  Observed pairs include `(0x994AB000, 0x993AB000)`, `(0x994A3000, 0x993A3000)`,
  and final successful run `(0x994B4000, 0x993B4000)`.
- `U + i` receives transfer buffer byte `i`, so transfer byte at file offset
  `0x100000 + r` lands at LinuxLoader `L + r`.
- Target defaults:
  - `q51_offset = 0x80004` (where buffer construction starts, inside USB buffer)
  - `q51_size = 0x105000` (overwrites LinuxLoader RVAs `0x0..0x4fff`)
  - `q51_stage1_cont = 0x369e8`
  - download-size helper call: `bl 0x4904` at `0x369e4` (return `0x369e8`)
  - download state base: `0xb4f50`
  - download buffer pointer slot: `base + 0xb4f88` (state+0x38)
  - download size slot: `base + 0xb4f68` (state+0x18)
  - max-download check slot: `base + 0xb4f98` (state+0x48)
  - second-phase shellcode restores saved original buffer pointer to
    `base + 0xb4f90` (state+0x40)

Earlier values `offset = 0x2800bc`, `size = 0x36b000`, and D ~ `0x366000`
were wrong.

## test3 verification (distance probe)

`test3` fills blocks with self-locating code; success output on device:

```text
[+] Starting test3 size = 0x105000, offset = 0x80004, cmd = 'download:00000010'
[+] test3 succeeded: distance = 0x104904, hit from 0x0369e4, base = 0x994b4000
```

The hit block was at transfer offset `0x104904`, i.e. LinuxLoader RVA `0x4904`
(call return from `0x369e4`). Note: the first large transfer's response times
out; the host retries with the 17-byte command and receives the response.

## Working test4 first-phase design (key fix)

The earlier test4/test5 payloads filled RVAs `0x0..0x4fff` with `ret`/stub
blocks. That destroys low helpers used by the stock response formatter and
copy path (e.g. `0x2800`, `0x282c`, `0x3cfc`, `0x4474`, `0x32c0`, `0x297c`),
causing the fastboot handler to hang (phone had to be force-rebooted).

Final working approach in `q51_setup_test4()`:

1. `load_pe()` has already placed the unrelocated LinuxLoader PE image in the
   transfer buffer before `setup_test4()` is called.
2. Copy the original image bytes `buff[0..0x4fff]` to transfer offsets
   `0x100000..0x104fff` (i.e. into LinuxLoader RVAs `0x0..0x4fff`). This
   preserves all low code/helpers exactly as loaded.
3. Patch only RVA `0x4904` with a small handler:
   - check `LR & 0xfff == 0x9e8` (return address `0x369e8`), else `ret`
   - compute `base = LR - 0x369e8`
   - load original `[base+0xb4f88]` into `x12`, store `base` there
     (next payload transfer will be written over LinuxLoader image)
   - compute `x15 = base + 0x11111111`
   - `stp x15, x12, [x19]` where `x19 = U+9`:
     - `U+9..U+0x10`: base marker (`0x11` low byte, zero high half)
     - `U+0x11..U+0x18`: saved original buffer pointer read later by the
       second-phase shellcode at `[x19_flash + 0xb]` (`U+0x11`)
   - `ldr w0, literal` = `payloadsize` (0x9a000), `ret` to `0x369e8`.

Then the stock handler continues normally:
- stores `x0 = 0x9a000` into `[state+0x18]`
- runs intact formatter `0x390f4`
- response path calls intact `0x43bc` on `x19` (marker has zero at byte 4),
  gets length 4, copies 4 marker bytes with intact `0x32c0` into the response
- sends `DATA` + `11 51 5c aa` → host computes
  `base = 0xaa5c5111 - 0x11111111 = 0x994b4000`
- host uploads patched PE (0x9a000 bytes) to LinuxLoader base
- stock/new download-finished cache-clean patch takes effect (i-cache cold for
  that line), then host sends `flash:fb`; patched flash handler runs shellcode
  and reports `FAIL<base>/<usb>`.

Verified verbose output (`docs/evidence/serial_t4c-success.log`):

```text
[+] Starting test4 size = 0x105000, offset = 0x80004, payloadsize = 0x9a000
      {00105000->00105000:OK} "download:0009a010..."
      {00000040<-00000000:TO} ""          (expected first-transfer timeout)
      {00000011->00000011:OK} "download:0009a010"
      {00000040<-0000000d:OK} "DATA\x11\x51\x5c\xaa..."
[+] Got LinuxLoader base addr 0x994b4000 (0xaa5c5111)
      {0009a000->0009a000:OK} "MZ..."
      {00000040<-00000004:OK} "OKAY"
      {00000008->00000008:OK} "flash:fb"
      {00000040<-00000016:OK} "FAIL994b4000/993b4000."
[+] LinuxLoader @ 0x994b4000 patched successfully (usb buff @ 0x993b4000, distance = 0x00100000)
```

Note: the first response timeout after the 0x105000-byte transfer is normal in
this flow; the host's retry with the 17-byte command receives the `DATA`
marker response.

## Flash-handler / second-phase patches (verified)

- Flash handler check-skip: `0x3468c: b 0x346bc` (`0x1400000c`)
- Unknown partition branch: `0x34728: b 0x9907c` (`0x14019255`)
- Second-phase shellcode at `.text` hole `0x9907c`:
  - `dc civac` loop over `base..base+0x9a000`, `ic iallu`, `isb`
  - load saved original buffer ptr from `[x19+0xb]` (flash handler `x19` is
    `U+6`, so `U+0x11`), store to `base+0xb4f90`
  - manually format `base/usb` hex string at `sp+0x30`
  - branch to `0x34650` fastboot fail path (`bl 0x3256c`)
- Download-finished cache clean patch at `0x32e98..0x32eb8`: loops `dc civac`
  over `[state+0x38]` for size, `dsb sy`, `ic iallu`, `isb`.
- OEM unlock handler patch at `0x59128` (12 instructions):
  - `ldrb w2,[x19,#1]; sub w2,w2,#0x58; cmp w2,#1; b.hi 0x591a4`
    (`'Y'`→1, `'X'`→0; invalid arg fails)
  - `adrp x1,#0xad000; add x1,x1,#0x500; strb w2,[x1,#0xd]` (0xad50d)
  - `mov w2,#0x998; mov w0,#1; bl 0x1ecb0` (RPMB commit)
  - `cbnz w0, 0x59114` (fail); `b 0x5919c` (existing OKAY tail)
- `x19` for the OEM unlock handler has the `X`/`Y` character at offset 1
  (same convention as p118); this was confirmed by `oem unlock Y` returning
  `OKAY` and RPMB logs succeeding.

## Successful unlock procedure

1. Boot SOG02 into fastboot mode.
2. Run test4 from the repository root:
   ```powershell
   .\xperable.exe -v -v -v -V -V -B -U -4
   ```
   Wait for:
   ```text
   LinuxLoader @ 0x994b4000 patched successfully (usb buff @ 0x993b4000, distance = 0x00100000)
   ```
3. Without rebooting (RAM patch is volatile), send unlock + reboot:
   ```powershell
   .\xperable.exe -c "oem unlock Y" -1 -c reboot -1
   ```
   Both commands return `OKAY`. RPMB serial logs:
   `B: RWDeviceState: Succeed using rpmb!` /
   `VB: RWDeviceState: Succeed using rpmb!`
4. After reboot verify:
   ```powershell
   .\xperable.exe -A
   ```
   Expected: `unlocked:yes`, `secure:no`.
   Boot cmdline shows `androidboot.verifiedbootstate=orange` and
   `androidboot.vbmeta.device_state=unlocked`.

Note: `getvar unlocked` queried in the same fastboot session before reboot may
still report `no` (cached at boot); the RPMB commit is verified after reboot.

## Reliability / final tooling

- `xperable` stays generic/multi-device: no device-specific auto-unlock
  option was kept. The supported workflow is the standard explicit two-step
  flow, same style as XZ1/XZ2:
  1. `xperable.exe -v -v -v -V -V -B -U -4` (target defaults offset/size;
     `-o`/`-s` overridable)
  2. `xperable.exe -c "oem unlock Y" -1 -c reboot -1`
- Release `unlock-sog02.bat` runs step 1, then asks Y/N confirmation before
  running step 2 (not automatic).
- Standard two-step flow validated end-to-end on device; after reboot
  `unlocked:yes`, `secure:no` (base `0x994a3000`).
- `test5` now uses the same preserved-PE first-phase payload with marker
  addend `0x369e8` and was validated once on a fresh boot
  (`base=0x994ab000`, patched successfully).
- Repeated `test4` across 7 fresh `reboot-bootloader` boots: 7/7 success.
  Observed bases: `0x994a3000`, `0x994ab000`, `0x994b4000`; distance always
  `0x00100000`.

## Known caveats

- RAM patch is volatile; never reboot between test4 and `oem unlock Y`.
  Run the unlock command immediately after test4 succeeds (the batch
  wrapper asks for confirmation before doing so).
- Use a fresh fastboot boot for test4; if a handler hangs, force-reboot by
  holding Power until reset, then hold the fastboot/Volume key.
- `test6`–`test9` and extended patches remain unimplemented/stubs.
- Tested downgrade/relock finding: phone originally on 58.2.x firmware ->
  flashed older 58.0 fastboot/bootloader (58.0 has no rollback prevention on
  this exploit path) -> unlocked -> flashed older firmware -> relocked.
  After relocking, rollback protection rejected the older firmware before
  Android/userdata loaded ("device is corrupt"). The generic community
  unlock->downgrade->relock index reset did not work with the exploit's
  direct-state relock path; recovery is flashing firmware at/above the
  original 58.2.x version/rollback index. `set_active:a` cleared the
  resulting `slot-unbootable:a:yes`, and fastbootd `erase metadata` can
  recover encryption-metadata state, but neither bypasses rollback protection.
- Authoritative target: `target-q51.c`
- LinuxLoader PE: not shipped; extracted from stock SOG02 firmware
  (`LinuxLoader-q51.pe`, expected sha256
  `a4402fad027e0ef4d7ab63e417778c8a9a15eb862016edaf5a1faa440f7c93f9`)
- Successful test4 verbose + serial log: `docs/evidence/serial_t4c-success.log`
- Boot log after unlock/reboot: `docs/evidence/serial_after_unlock_reboot.log`
- Reliability runs: `docs/evidence/reliability_2_4.log`,
  `docs/evidence/reliability_5_7.log`

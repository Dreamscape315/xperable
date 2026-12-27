# XZ2C / Tama p118 reliability notes

Findings from testing on an already-unlocked Xperia XZ2 Compact (XZ2C) with
bootloader `1310-7079_X_Boot_SDM845_LA2.0_P_118` (LinuxLoader-p118.pe).

## Memory layout

- On a **locked** Tama device running the 58.0-era/`LA2_0_P_118` setup, the
  LinuxLoader image sits around `D = LinuxLoader - USB_buffer ≈ 0x3f7000`
  from the fastboot USB buffer, which is why the middle p118 default size is
  `0x400f90` (offset `0x2a7000`).
- On this **already-unlocked** XZ2C, the layout is randomized differently:
  observed distances were `0xb1d000`, `0xb26000`, `0xb28000`, `0xb29000`,
  `0xb2b000`, `0xb2d000`. The layout remains page aligned, and the
  LinuxLoader base varied around `0x988b7000..0x988c5000` with the USB buffer
  around `0x97d8c000..0x97da2000`.
- A transfer size of `0xb40f90` reaches the low LinuxLoader helpers for this
  unlocked layout and was verified with p118 test5.

## Host auto-size for unlocked Tama

`target-p118.c` now defines `p118_unlocked_size = 0xb40f90`. In `xperable.c`,
the `-B`/`-A` target-selection paths query `getvar:unlocked`; when it returns
`yes`, the default size becomes `0xb40f90` instead of the locked-layout
`0x400f90`. An explicit `-s` still overrides the default.

So on an unlocked XZ2C, this works without manually choosing a size:

```powershell
.\xperable -v -v -v -V -V -B -U -5
```

(`-B -U -5` is the recommended Tama flow; test5 is the Tama patch path used by
upstream docs.)

## Helper stubs in p118 test5

`p118_setup_test5()` fills the overflow pages with a trap branch and
previously placed hitcode only for the download-size parser (`0x6bf8`) and
formatter (`0x1f30`), etc. Other low helpers called during the fastboot
download/response path were overwritten by the fill:

- `0x6258` — strlen-like helper used before and after the size parser
- `0x4f2c` — bounded copy helper used for the response marker
- `0x447c` / `0x44c0` — checks called after response send

Previously these only worked when their original code happened to still be in
i-cache from prior fastboot commands. Tama test5 now places working stubs at
the corresponding page-relative offsets in every overflow page:

- page offset `0x258`: simple byte strlen stub
- page offset `0xf2c`: branch to a copy stub at page offset `0x300`
- page offset `0x47c` / `0x4c0`: `mov w0,#0; ret` stubs

This removes the stale-cache dependency for those helpers and improved fresh
boot reliability on XZ2C.

## Reboot between attempts

The remaining cache caveat: if a first phase attempt fails and leaves original
helper code cached (for example a failed test4/test5), a retry in the *same*
fastboot boot can execute stale cached helper code instead of the newly
overwritten hitcode and silently miss.

Always reboot back to fastboot between exploit attempts:

```powershell
.\xperable -c reboot-bootloader -1
```

`reboot-bootloader` was verified working on the unlocked XZ2C.

## Verification summary

On the unlocked XZ2C with `p118_unlocked_size` + helper stubs:

- Fresh boot, explicit `-s 0xb40f90 -5`: 6/6 successful `patched successfully`
- Fresh boot, auto-size `-B -U -5` (no `-s`): 2/2 successful, size reported
  `0xb40f90`, bases `0x988be000` / `0x988ba000`, distances `0xb2b000`
- Earlier same-boot retries without reboot failed (stale i-cache), and the
  default locked-layout size `0x400f90` did not reach the unlocked layout.

## Relock / unlock state toggling reliability

On the unlocked XZ2C, four full relock/unlock cycles were run across fresh
`reboot-bootloader` boots:

- relock: fresh boot -> test5 patch (auto size `0xb40f90`, unlocked layout)
  -> `oem unlock X` -> `reboot-bootloader` -> `getvar:unlocked` = `no` (4/4)
- unlock: fresh boot (auto size `0x400f90`, locked layout) -> test5 patch
  -> `oem unlock Y` -> `reboot-bootloader` -> `getvar:unlocked` = `yes` (4/4)

Observed quirks:

- The patched p118 OEM handler can reply `Device already unlocked` for both
  `oem unlock X` and `oem unlock Y` while still changing the stored state;
  verify with `getvar:unlocked` after reboot rather than relying on the reply
  text alone.
- In one unlock cycle the `oem unlock Y` USB reply was lost to a brief
  pipe-error/disconnect, but the state was `unlocked:yes` after the reboot.
  Scripts should verify the post-reboot state.
- The auto-size logic selected `0xb40f90` on unlocked boots and `0x400f90`
  on locked boots, with observed unlocked distances ~`0xb1d000..0xb2b000`
  and locked distances ~`0x3f3000..0x3fd000`.
## Locked-layout shift after slot/custom-ROM state changes (2026-12-27)

Further testing on the same XZ2C (SO-05K Docomo, serial `BH90113ND1`) showed
that the **unlocked** layout stayed stable (`D` around `0xb1d000..0xb2d000`,
auto size `0xb40f90` continued to work), while the **locked** layout shifted:

- Original locked-cycle runs: `D ~= 0x3f3000..0x3fd000` with `size=0x400f90`.
- Later locked boots (after custom-ROM install attempts / slot-state changes):
  `D = 0x316000`, `0x32e000`, and `0x356000`.
  - `size=0x340000` hit when `D` was `0x316000`/`0x32e000`.
  - `size=0x360000` hit when `D` was `0x356000`.
  - `size=0x400f90` crashed with a Pipe error when `D` was lower, because
    overshooting LinuxLoader by roughly `0xa0000+` overwrote code needed
    before the hitcode returned.
- Clearing `slot-unbootable` while unlocked via
  `fastboot set_active a`, `set_active b`, `set_active a` cleared both slot
  flags (`slot-unbootable:a/b:no`) but did **not** restore the old
  `~0x3f3000` layout; `0x400f90` still crashed on the next locked boot and
  locked `D` measured `~0x356000`.

So `p118_unlocked_size = 0xb40f90` remains valid, but the fixed locked default
`0x400f90` is not safe across firmware/slot changes. Until an adaptive
locked-size probe is implemented, avoid blind relocks with the release script
and use the observed fresh-boot distances or explicit smaller `test5` sizes
(`-s 0x340000` / `-s 0x360000`) with a reboot between attempts.

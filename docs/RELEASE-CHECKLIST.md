# Public release checklist — SOG02 (q51) xperable fork

Use this before tagging/pushing a public release.

## 1. What belongs in git vs. release assets

**Commit to git (source + docs only):**

- `target-q51.c`
- `xperable.c` (q51 registration + `test3_baseadj`)
- `target-p114.c` / `target-p118.c` (one-line `test3_baseadj` addition)
- `Makefile` (q51 target and stock-firmware extraction rule)
- `.gitignore` (excludes `LinuxLoader-q51.pe`, `boot/`, firmware folders,
  build outputs)
- `README.rst` (SOG02 / XQ-AS62 section)
- `docs/` and `tools/ll_analyze.py`
- `LICENSE` (GPL-3.0-or-later, unchanged)

**Do NOT commit Sony firmware-derived blobs:**

- `LinuxLoader-q51.pe` (extracted from Sony bootloader)
- `bootloader_*.sin`, `bootloader.000`, `.mbn` firmware files
- extracted `boot/` trees
- `xperable.exe` / other compiled binaries (build products; attach to GitHub
  Releases if desired)

Check before committing/tagging:

```powershell
git ls-files | Select-String -Pattern 'LinuxLoader.*\.pe$|^boot/|\.sin$|\.mbn$|xperable\.exe$'
```

Should produce no output. Also confirm `.gitignore` covers the above and run
`git status --ignored --short` to see local blobs are ignored.

## 2. Blob / licensing note

Sony bootloader and XFL files are proprietary Sony firmware. Upstream
`xperable` does not redistribute them; its Makefile extracts LinuxLoader from
stock firmware supplied by the user, and the old Yoshino p114 XFL blob is
hosted separately (XDA thread / SourceForge) because it cannot be extracted
from current firmware. The SOG02 target needs **no XFL blob/downgrade** — only
`LinuxLoader-q51.pe`, which is extracted from stock SOG02 firmware:

```text
58.0.C.11.160/boot.zip  (SOG02; 58.0.A.28.51 for XQ-AS62 also yields same PE)
  bootloader_X_BOOT_SM8250_LA1_0_1_Q_51_X-FLASH-ALL-2389.sin  (or *-5EDA.sin)
    -> LinuxLoader-q51.pe
       sha256: a4402fad027e0ef4d7ab63e417778c8a9a15eb862016edaf5a1faa440f7c93f9
```

If you want to offer a ready-to-run package for users who do not want to
extract firmware, follow the upstream pattern: keep the git repo clean and
host any firmware-derived blob separately (with a clear note about its source
and hash). Do not put it in the git history.

GPL-3.0-or-later: keep `LICENSE`; the fork is source-available in this repo,
which satisfies the source offer for any prebuilt `xperable.exe` release
assets built from it. Mention upstream j4nn and the fork modifications in the
release notes.

## 3. Suggested git/tag workflow

1. Review `git diff` and untracked docs/tools.
2. Commit on a branch or master, e.g.:
   ```text
   Add SM8250/Xperia 5 II (SOG02, q51) target with preserved-PE first phase
   ```
3. Tag the release (e.g. `sog02-v1.0`) and push to your fork
   (`https://github.com/jacc-droid-hub/xperable`).
4. Optionally create a GitHub Release with:
   - release notes (supported SOG02 firmware/bootloader, two-step usage,
     reliability summary, caveats, blob-extraction note, credits);
   - built `xperable.exe` (only if you want to provide binaries; link source
     tag and LICENSE);
   - checksums (`SHA256SUMS`).
   Do not attach Sony blobs directly to the git tree; if you attach a helper
   zip, keep the firmware module extraction instructions clear.

## 4. Documentation / accuracy checks

- README states supported devices/firmware/bootloader (SOG02 on
  `58.0.C.11.160` and XQ-AS62 on `58.0.A.28.51`, both
  `X_Boot_SM8250_LA1.0.1_Q_51`) and that other models need a port.
- Two-step workflow is documented (no device-specific `-u` option):
  ```powershell
  .\xperable -v -v -v -V -V -B -U -4
  .\xperable -c "oem unlock Y" -1 -c reboot -1
  ```
- Note that one 5-second response timeout on the first transfer is normal.
- Tama p118 reliability changes are documented/tested: unlocked auto-size
  (`getvar:unlocked` -> `0xb40f90`), test5 low-helper stubs, reboot between
  attempts (XZ2C fresh-boot 8/8 success after fixes).
- Recovery from "device is corrupt" is documented with both causes:
  rollback/downgrade protection rejecting older firmware (flash firmware at/above
  rollback index or relock to reset index) and unbootable slot/encryption
  metadata (`fastboot set_active a`, then `fastboot reboot fastboot` +
  `fastboot erase metadata` in fastbootd; does not bypass rollback protection).
- `docs/SOG02-unlock-writeup.md`, `docs/PORTING-GUIDE.md`,
  `docs/q51-port-verified-notes.md` are present and consistent with code.
- Mention that `test6` through `test9` and extended patches are not implemented
  for q51. Both `oem unlock X` (re-lock) and `oem unlock Y` (unlock) toggle
  state. On a phone originally on 58.2.x firmware, the older 58.0
  fastboot/bootloader is flashed first to run the exploit; downgrading to
  older firmware and then relocking triggers rollback protection rejecting the
  older firmware before userdata loads ("device is corrupt"). The patched
  relock did not reset the rollback index; recovery requires flashing firmware
  at/above the original 58.2.x version.

## 5. Build / test evidence to record in release notes

- `test4` succeeded 7/7 across fresh `reboot-bootloader` boots.
- Observed bases: `0x994a3000`, `0x994ab000`, `0x994b4000`; `distance`
  always `0x00100000`.
- `test5` succeeded on a fresh boot (`base=0x994ab000`).
- Standard two-step unlock validated end-to-end (base `0x994a3000`/`0x994ab000`)
  → after reboot `unlocked:yes`, `secure:no`, boot cmdline
  `androidboot.verifiedbootstate=orange`,
  `androidboot.vbmeta.device_state=unlocked`.
- RPMB serial logs: `RWDeviceState: Succeed using rpmb!`.
- Downgrade/relock testing on the SOG02 family: original 58.2.x -> flash 58.0
  fastboot/bootloader -> unlock -> flash older firmware -> relock showed the
  older firmware rejected by rollback protection before userdata; `set_active:a`
  cleared `slot-unbootable:a`, and `fastboot reboot fastboot` +
  `fastboot erase metadata` recovered the unbootable-slot/encryption-metadata
  state (not a rollback bypass). Recovery from rollback rejection requires
  flashing firmware at/above the original 58.2.x version.
- XQ-AS62 on firmware `58.0.A.28.51` unlocked with the same q51 blob and
  memory layout (`D = 0x00100000`), confirming portability across Xperia 5 II
  regional firmware variants.
- Build verification: clean clone with stock firmware extraction (or matching
  `LinuxLoader-q51.pe` hash above) builds successfully.

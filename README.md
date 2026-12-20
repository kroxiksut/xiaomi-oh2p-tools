# Xiaomi OH2P Tools

[Русская документация](README.ru.md)

Read-only diagnostic and backup utilities for **Xiaomi Smart Speaker Pro OH2P**, tested with stock firmware **1.62.41** on Windows 10 and the Amlogic USB Burning Tool `update.exe` (reported as `Ver 0.8.1` inside Amlogic Flash Tool 6.0.0).

**Status: experimental.** Designed around measurements from **one physical OH2P unit**. Do not copy the partition sizes to other revisions, LX06 or other speakers without verifying the hardware and layout. This repository does **not** contain Xiaomi firmware or Amlogic binaries, and does not provide a tested flashing/recovery procedure.

## What is included

| Script | Purpose | Device commands |
|---|---|---|
| `scripts/catch_burn_window.py` | Catch the short Amlogic startup window | `identify` only **unless** `--run` is explicitly supplied |
| `scripts/oh2p_nand_backup.py` | Logical read of eight named partitions; two passes, hashes, log and manifest | `identify`, `mread` |
| `scripts/verify_backup.py` | Verify backed-up files and coverage, offline | None |
| `scripts/build_ssh_rootfs.py` | Build a flashable SSH-enabled rootfs from the stock one (Linux/WSL2, root) | None |
| `scripts/verify_ssh_rootfs.py` | Independent verification of a built SSH rootfs image | None |
| `tools/fdtdump.py` | Inspect FDT structure in a local DTB dump | None |
| `tools/ubifs_names.py` | Inspect UBIFS directory metadata of local `data.bin` | None |

Python 3.8+ (standard library only). Official Amlogic tools and required USB driver must be installed separately. A verified USB **data** cable is essential: during testing one working no-name USB-C cable did not enumerate the speaker, whereas a different cable did. Charging speed is **not** a reliable verification of USB data capability. The OH2P also needs its **separate DC power supply**; USB-C does not power it.

## Catch the bootloader window (part 01: diagnostics)

In the Windows shell, run the script **first**, then disconnect the DC plug from the speaker, wait until its light is off (plus roughly 10 seconds), and reconnect DC, leaving USB-C connected to the PC.

```powershell
python scripts/catch_burn_window.py --tool "C:\path\to\Amlogic_Flash_Tool_v6.0.0\bin\update.exe"
```

A successful connection was observed with USB ID `1B8E:C003` and the response `This firmware version is 0-7-0-16` (the **bootloader protocol**, not Xiaomi's OTA version). With the stock OS running, the device instead enumerates as USB Audio `2717:D002`.

**Important:** the optional `--run` flag executes an arbitrary shell command after capturing the window and **may modify or erase flash memory**. Do not use it for read-only diagnostics. The helper is deliberately separate from the backup script.

## Back up NAND logical partitions (part 02)

Start the script and then fully power-cycle the speaker as instructed. Use an ASCII-only local output path and plenty of free disk space. Explicitly point to the tool if it is not in the default Desktop location.

```powershell
python scripts/oh2p_nand_backup.py --tool "C:\path\to\Amlogic_Flash_Tool_v6.0.0\bin\update.exe" --out "D:\oh2p-private\backup-YYYYMMDD" --no-probes
python scripts/verify_backup.py "D:\oh2p-private\backup-YYYYMMDD"
```

The tool's device operations are limited to `identify` and `mread` by the code. However, **read-only commands can still hang the device until a full DC power-cycle**, and an interrupted read is not a verified dump. Never rely on file presence alone; check manifest, full coverage, repeated hashes and verification result.

Readings on the tested unit: 256 MiB logical capacity; eight named partitions (`bootloader`, `tpl`, `boot0`, `boot1`, `system0`, `system1`, `_aml_dtb`, `data`), ~250 MiB total. **This is not a physical whole-chip dump.** Bootloader environment, some service data, NAND OOB/ECC and bad-block table are not included. See [backup details](docs/backup.md) and [limitations](docs/known-limitations.md).

## Build an SSH-enabled rootfs (part 03)

On Linux/WSL2 as root, from the stock `root.squashfs` of a **verified** firmware
(1.62.41 supported, recognized by SHA-256):

```bash
sudo python3 scripts/build_ssh_rootfs.py --rootfs seg/1.62.41/root.squashfs --interactive
sudo python3 scripts/verify_ssh_rootfs.py --image out/root-patched.squashfs \
     --rootfs seg/1.62.41/root.squashfs --manifest out/rootfs-manifest.json
```

The four pinned patches in `patches/` change exactly eight files; the build aborts on any
fuzz, leftover or unexpected change. The password never comes from argv and never goes to
logs or Git; the hash defaults to sha512crypt (`$6$`, supported by the device's glibc 2.25
libcrypt in both dropbear and pam_unix), with the stock-compatible `$1$` as `--hash md5`.
The root filesystem is read-only SquashFS, so `passwd` on the running speaker does not
persist — see [first SSH login](docs/first-ssh-login.md) for persistent options. Details:
[build instructions](docs/build-ssh-rootfs.md), [limitations](docs/known-limitations.md).
**Nothing in this repository flashes the image**; keep a verified NAND backup first.

## Local-only inspection

```powershell
python tools/fdtdump.py "D:\oh2p-private\backup-YYYYMMDD\pass1\_aml_dtb.bin"
python tools/ubifs_names.py "D:\oh2p-private\backup-YYYYMMDD\pass1\data.bin"
```

**Privacy:** `data.bin` may contain Wi-Fi credentials, Xiaomi account/device tokens, unique identifiers and Bluetooth settings. Do not commit any binary dump, exported filesystem, manifests or command logs; `.gitignore` is only a safety net, not a substitute for checking `git status` and `git diff --cached`.

## Tests

```powershell
python -m unittest discover -s tests -v
```

Offline only. `tests/test_safety.py` checks syntax, CLI handling and key safety assumptions;
`tests/test_build_helpers.py` checks password-hash formats, generated-password strength and
repository hygiene (no binaries, no real password hashes outside the public stock one,
`.gitignore` rules present); `tests/test_scenarios.py` runs the failure-injection suite from
`scenarios/` — a software stand-in (`scenarios/stub_update.py`) mimics `update.exe` answers,
stalls, short reads and confused sessions, and every scenario verifies that only
`identify`/`mread` were ever issued. No USB device is accessed during these tests.

## License and attribution

Scripts and original documentation in this repository: [MIT](LICENSE) © 2026 kroxiksut. Third-party firmware, Amlogic tools and upstream projects remain under their own respective licenses; MIT here does not relicense those materials.

Related research: [cxjava/open-xiaoai](https://github.com/cxjava/open-xiaoai), [idootop/open-xiaoai](https://github.com/idootop/open-xiaoai), [eastwoodnet/xiaoai-flash-linux](https://github.com/eastwoodnet/xiaoai-flash-linux).

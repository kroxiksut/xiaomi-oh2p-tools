# Known limitations and scope

- **Read-only is not risk-free.** A stalled transfer may make the USB boot session unresponsive until a full DC power-cycle.
- The eight named partitions are a **logical** copy, not a raw physical NAND image. About 6 MiB of unaddressed/service space, the exact U-Boot environment, physical bad-block map and OOB/ECC were not captured.
- `tpl` responded to oversized reads with high-entropy extra data; its ownership and semantics are uncertain. The declared 8 MiB backup excludes that unexplained area.
- Read sizes and inferred offsets were investigated on **one unit**. Other hardware revisions can differ.
- A valid backup does not imply a **tested restore path**. Nothing in this repository has been validated as a safe NAND write procedure on OH2P.
- U-Boot environment or boot-slot changes are not part of the backup workflow.
- `catch_burn_window.py --run` is an explicit shell execution hook. The default mode (`--tool` without `--run`) sends only `identify`.
- Third-party USB tools and device drivers are not bundled; use original sources and verify checksums.
- Original ZCode test harness was not supplied; included tests are narrower smoke tests.

## SSH rootfs builder

- **Password persistence**: the root filesystem is read-only SquashFS with no `/etc` overlay, so `passwd` on the running speaker cannot persist. Persistent access requires rebuilding the image (verified statically) or the `/data/init.sh` hook (reasoned from the boot scripts, **not verified on hardware**).
- **Hash format**: `$6$` (sha512crypt) is chosen from static evidence — glibc 2.25 libcrypt linked into both dropbear and pam_unix. It has not been exercised on a live unit; `--hash md5` reproduces the exact stock format if that matters more than strength.
- The OTA-disabling patches (`03-ota`) block firmware self-upgrade by design; the speaker will not receive official updates while a patched image is installed.
- The builder verifies the image statically. **Boot behaviour of the built image has not been tested on hardware**; nothing in this repository flashes it.

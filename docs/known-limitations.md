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

# Logical backup of the tested OH2P unit

**Device:** Xiaomi Smart Speaker Pro OH2P, original firmware 1.62.41 at backup time. All values are from one unit; verify on any other revision.

| Partition | Bytes (hex) | Description |
|---|---|---|
| bootloader | `0x200000` | initial boot components; sensitive to corruption |
| tpl | `0x800000` | U-Boot payload |
| boot0, boot1 | `0x600000` each | A/B kernel boot images |
| system0, system1 | `0x2800000` each | A/B SquashFS root filesystems |
| _aml_dtb | `0x20000` | device-tree data |
| data | `0x9400000` | UBI/UBIFS; device-specific secrets |

Two full logical readings of the eight named partitions were reported on 2026-12-19, with matching SHA-256 for each pair. The report notes that the currently active factory OTA (1.62.41) corresponded to `boot1/system1`, and the other slot held an earlier build. This is a **reported experiment**, not a warranty of recoverability.

The tool was run with only `identify` / `mread`. It observed broken streams and sessions requiring full power removal. It did not issue any writes. Files may hold personal/secret data; preserve them securely and offline. Do **not** upload dumps or logs to Issues.

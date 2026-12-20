# Building an SSH-enabled rootfs for the OH2P

`scripts/build_ssh_rootfs.py` turns the **stock** `root.squashfs` of an official firmware
into a flashable image with SSH access — verified offline at every step, without the speaker
being connected.

Verified with firmware **1.62.41** (`mico_all_3c21565bd_1.62.41.bin`). The stock rootfs must
be extracted first with the Open-XiaoAI extractor:

```bash
python3 -I extract.py -e mico_all_3c21565bd_1.62.41.bin -d seg/1.62.41
```

The builder recognizes the official 1.62.41 image by SHA-256 and warns on anything else.

## Requirements

Linux or WSL2, **root** (`sudo`, or `wsl -u root` — owners, modes and `/dev/console` do not
survive otherwise), plus `squashfs-tools` and `patch`:

```bash
sudo apt-get install -y squashfs-tools patch
```

Tested on Ubuntu 24.04 (WSL2); any modern distribution with Python 3.8+ should work.

## Password modes

The password never comes from a command line and never lands in logs, the manifest or Git.

| mode | invocation | what happens |
|---|---|---|
| interactive | `--interactive` | asks twice with hidden input, minimum length 10 (`--min-password-length`) |
| generated | `--generate-initial-password` | creates a unique ~120-bit password; prints it once and/or saves it with mode 600 (`--save-password-to FILE`) |
| from a file | `--password-file FILE` | reads the first line of FILE |

**Hash format.** Default is sha512crypt (`$6$`). The device runs glibc 2.25, and both its
`dropbear` and `pam_unix` verify through `libcrypt`, which has supported `$6$` since glibc
2.7. The stock firmware itself uses md5crypt (`$1$`); if you prefer the exact stock format,
pass `--hash md5` — weaker, but bit-identical to what the factory image carries.

## Example

```bash
sudo python3 scripts/build_ssh_rootfs.py \
    --rootfs seg/1.62.41/root.squashfs \
    --generate-initial-password \
    --save-password-to ~/.oh2p-ssh/password.txt --no-echo-password \
    --out out
```

Output: `out/root-patched.squashfs` (≈ 32.5 MB, must stay below the 40 MiB `system0`
partition) and `out/rootfs-manifest.json` (sizes, SHA-256, patch hashes — never the password).

## What the builder checks

1. every patch is dry-run first: any error or **fuzz aborts the build**; offsets are reported;
2. no `.orig`/`.rej` leftovers;
3. exactly the eight documented files change — anything else aborts the build
   (plus `etc/dropbear/authorized_keys` and `root/.ssh/authorized_keys` when
   `--authorized-key FILE` is used);
4. `etc/shadow`: root line with a well-formed `$6$`/`$1$` hash, mode 600;
5. mtimes are restored from the original tree and `mksquashfs` runs with `-mkfs-time 0`,
   so identical inputs give an identical SHA-256;
6. the finished image is unpacked again and compared with both the built tree and the
   original tree: content, modes, owners, symlinks, `dev/console` (character device `5:1`,
   mode 600), no protected file turned empty, size below the partition limit.

`scripts/verify_ssh_rootfs.py` re-implements these checks independently and can verify any
image + original pair after the fact:

```bash
sudo python3 scripts/verify_ssh_rootfs.py --image out/root-patched.squashfs \
    --rootfs seg/1.62.41/root.squashfs --manifest out/rootfs-manifest.json
```

## Flashing

The image is **not** a flashing tool. See `docs/first-ssh-login.md` for what happens after
the first boot, and the backup docs before touching any partition: back the NAND up first
(`scripts/oh2p_nand_backup.py`), and keep a verified copy of the slot you are about to
overwrite.

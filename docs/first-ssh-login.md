# First SSH login and making access persistent

Facts below are established **statically** from the stock 1.62.41 firmware and the patches —
anything not yet confirmed on real hardware is marked **[unverified on hardware]**.

## 1. Connect

After flashing the built image and booting, the speaker appears on your LAN (check the router
or scan for port 22):

```bash
ssh root@<speaker-ip>          # password: the one from the build
```

Dropbear listens on port 22 (`/etc/config/dropbear`: `PasswordAuth 1`, `RootPasswordAuth 1`).
Host keys live in `/data/etc/dropbear/`, so they survive reboots and re-flashes of the system
slot — expect the usual host-key prompt only once per install.

## 2. Check who you are

```bash
id                 # uid=0(root)
mount | head       # rootfs on /: squashfs, read-only
df /data           # ubifs — the persistent partition
```

## 3. Why `passwd` does NOT persist — and what to do instead

The root filesystem is a read-only SquashFS; `/init` mounts it and never overlays `/etc`
(`/var` is a symlink to the tmpfs `/tmp`). Therefore:

- `passwd` writes to `/etc/shadow` on a read-only filesystem — it fails or silently goes
  nowhere, and in any case **a reboot discards it**;
- the same holds for any runtime change under `/etc` and `/root`.

Persistent options, in recommended order:

1. **Rebuild the image** with a new password (`--interactive`) or with your SSH public key
   (`--authorized-key ~/.ssh/id_ed25519.pub`) and re-flash the system slot. This is the
   statically verified path supported by `scripts/build_ssh_rootfs.py`.
2. **`/data/init.sh` hook** (added by `04-start.patch`): executed as root at every boot if
   present. Example that adds your key without rebuilding — keep the factory key line and
   bind-mount a combined file over the read-only one:

   ```sh
   # on the speaker, once:
   mkdir -p /data/etc/dropbear
   cat /etc/dropbear/authorized_keys > /data/etc/dropbear/authorized_keys
   echo "ssh-ed25519 AAAA… you@host" >> /data/etc/dropbear/authorized_keys
   cat > /data/init.sh <<'EOF'
   mount --bind /data/etc/dropbear/authorized_keys /etc/dropbear/authorized_keys
   /etc/init.d/dropbear restart
   EOF
   chmod 700 /data/init.sh
   ```

   **[unverified on hardware]** the bind-mount and restart behaviour is reasoned from the
   scripts, not observed on a running unit; test before relying on it.

Changing the password at runtime is therefore **not** offered as a solution — see
`docs/known-limitations.md`.

## 4. Reboot and confirm

```bash
reboot             # then log in again and check that your key still works
```

For the image-based path nothing needs confirming beyond a normal login; for the
`/data/init.sh` path verify that your key works after the reboot.

## 5. Restricting network exposure

- the speaker has no firewall rules by default and SSH listens on all interfaces — keep it
  on the home LAN, never forward port 22 from the internet;
- if your router supports it, put the speaker in an isolated IoT VLAN;
- prefer key-only access: rebuild with `--authorized-key` and consider removing password
  login by editing `/etc/config/dropbear` in the tree before building
  (`option PasswordAuth '0'`) — with the read-only root you cannot do it at runtime.

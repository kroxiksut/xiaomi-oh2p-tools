# Build input patches

These four patches come from [cxjava/open-xiaoai](https://github.com/cxjava/open-xiaoai)
(`tools/client-patch/patches/`, commit `52a2ac04b6490462d154294eff7e8796df07e8ca`, MIT license)
and are copied here so that a build needs nothing else and the exact input is pinned by SHA-256
in `rootfs-manifest.json`.

They change exactly eight files of the stock firmware:

| patch | files | what it does |
|---|---|---|
| `01-ssh.patch` | `etc/init.d/dropbear` | starts dropbear unconditionally (the stock script starts it only when a factory flag is set), host keys stay in `/data` |
| `02-login.patch` | `etc/shadow`, `etc/inittab`, `etc/pam.d/common-auth` | root password hash (`{SSH_PASSWORD}` is replaced at build time), serial console shell, PAM switched from the Xiaomi module to `pam_unix` |
| `03-ota.patch` | `bin/ota`, `bin/flash.sh`, `etc/init.d/wireless` | disables over-the-air self-upgrade (so the modified system is not replaced) |
| `04-start.patch` | `etc/rc.local` | runs `/data/init.sh` at boot if present — the persistent user hook |

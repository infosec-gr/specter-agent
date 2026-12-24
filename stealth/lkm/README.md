# SPECTER hide module (S3)

`specter_hide.ko` hides one PID from `getdents64()` output, so the process is
invisible to `ls /proc`, `ps`, `top`, `htop` — **including root**.

## How it works

- kretprobe on `__x64_sys_getdents64` / `__arm64_sys_getdents64`
- the entry handler stores the user buffer/count from the syscall `pt_regs`
  (`regs->di` points to the user pt_regs on x86_64; `regs->regs[0]` on arm64),
  because the return handler's caller-saved registers are clobbered
- filters the numeric dirent equal to `hidden_pid`
- compacts the returned buffer in-place and fixes the syscall return length

Requires Linux 5.8+ (`copy_from_user_nofault`). Direct `cat /proc/<pid>/...`
still works if the PID is known; this is a listing-hide, not a PID-namespace
isolation.

## Verified

- Built against Ubuntu 24.04 headers (`linux-headers-6.8.0-136-generic`).
- Loaded on a real Ubuntu 24.04 kernel (`6.8.0-136-generic`) in QEMU/KVM:
  `ls /proc` no longer lists the target PID while `/proc/<pid>/comm` still
  works; `rmmod` restores the listing.
- Secure Boot (OVMF + shim 15.8 + grub + 6.8.0-136-generic, lockdown
  `integrity`): unsigned `specter_hide.ko` is rejected with
  `Key was rejected by service`; the MOK-signed module loads and hides the PID.
- DKMS 3.2.2 (`dkms add/build/install`) builds and installs the module.

## Install

```bash
# agent must already be running (normally via systemd)
sudo ./stealth/lkm/install.sh              # build + load (signs on Secure Boot)
sudo ./stealth/lkm/install.sh --dkms       # also register with DKMS
sudo ./stealth/lkm/install.sh --enroll-mok # queue MOK enrollment if needed
ps -eo pid,comm          # no entry for the agent PID
```

The installer:

1. builds and loads the module with the agent's current `MainPID`
   (with `--dkms` it registers `/usr/src/specter-hide-1.0.0` and lets DKMS
   rebuild/sign on every kernel upgrade);
2. installs `specter-hide.service` (oneshot, after `specter-agent.service`) so
   the module is reloaded with the new PID on every boot.

## Secure Boot (MOK)

On Secure Boot systems (`mokutil --sb-state` → `SecureBoot enabled`) the kernel
rejects unsigned modules (`Key was rejected by service`). `install.sh` signs
the module with a Machine Owner Key in `/var/lib/specter/mok/`:

```bash
# automatic queue for next boot (password: specter, or SPECTER_MOK_PASSWORD)
sudo ./stealth/lkm/install.sh --enroll-mok
# or manually:
sudo mokutil --import /var/lib/specter/mok/MOK.der
sudo reboot   # in MOK Manager: Enroll MOK -> Continue -> enter password -> reboot
```

On a headless server the MOK Manager prompt needs a local console once
(`mokutil --import` + reboot); after enrollment, kernel upgrades re-sign
automatically through DKMS (`/etc/dkms/framework.conf.d/specter-hide.conf`).

Manual sign command (if you only built the module):

```bash
sudo ./stealth/lkm/mok-sign.sh ./stealth/lkm/specter_hide.ko
```

## DKMS

```bash
sudo ./stealth/lkm/install.sh --dkms
# or manually:
sudo cp -r . /usr/src/specter-hide-1.0.0
sudo dkms add specter-hide/1.0.0
sudo dkms build -m specter-hide -v 1.0.0 -k "$(uname -r)"
sudo dkms install -m specter-hide -v 1.0.0 -k "$(uname -r)"
```

`dkms.conf` builds against `KDIR=/lib/modules/${kernelver}/build`; the module
is installed under `/lib/modules/<ver>/updates/dkms/specter_hide.ko`.

## Uninstall

```bash
sudo ./stealth/lkm/uninstall.sh
```

## Notes / risks

- Hooks a syscall return path with a per-call kmalloc; overhead is small but
  measurable on very getdents-heavy workloads.
- Filters any numeric dirent equal to the PID, in any directory. A file named
  exactly like the PID elsewhere would also be hidden (rare).
- `hidden_pid=0` makes the module a no-op; useful for testing.
- Kernel ABI: builds against the running kernel's headers; DKMS handles
  upgrades automatically.

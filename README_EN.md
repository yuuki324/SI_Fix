# SI_Fix

[简体中文](README.md) | **English**

An open-source (GPL-3.0) add-on fix module for **Storage Isolation (Zygisk Enhanced Mode v29.0.1 & Core Service v355)**, supporting **Magisk 24.0+**, **KernelSU**, and **APatch**.

## What It Fixes

1. **Background apps losing media access & folder detachment (Android 13+)**
   - Handles supported IVold remount and unmount requests for isolated UIDs.
   - Rechecks shared mounts when the media service starts. Recovery requires a verifiable isolation root.
   - Adapts service and provider hooks for newer Android versions (including Direct Boot and multi-user system provider resolution). OEM behavior needs device testing.
   - Adjusts media permission handling without forcing undeclared media AppOps for legacy apps or overriding Android 14+ selected-photo grants.
2. **Preventing storage isolation leaks through system providers**
   - Checks covered media and download operations, including file opens and batches. Ambiguous writes can be rejected, including legitimate requests on some providers.
3. **100% CPU usage & battery drain (Android 16+ / ColorOS)**
   - Fixes an infinite loop in the Zygisk companion when an app process disconnects unexpectedly.
4. **Empty app list in Manager (Android 17)**
   - Adapts app-list queries to the updated package manager return type.
5. **Stability & security hardening**
   - Restricts unprivileged startup Binder exposure, prevents race conditions when the core service restarts or during boot daemon restoration, fixes a file descriptor leak when creating `.nomedia`, adds null-safety guards for media/download queries, restricts unauthorized file-monitor log writes, and preserves SELinux labels during atomic file replacement.

## How It Works

- **No upstream binaries or code included:** This repository and its release ZIP contain **zero** original Storage Isolation files, native libraries, or binary diffs of upstream code.
- **On-device patching at install time:** When you flash the module, the built-in open-source patcher verifies the exact checksums of the official v29.0.1 / v355 files already installed on your device, applies our clean-room patches locally, and saves backups to a root-only folder.
- **Runtime costs** include startup identity checks, provider checks and event-driven mount inspection. See [verification and limits](AUDIT_FIXES.md).
- **Licensing untouched:** Official app signatures and licensing checks are never modified.

## Installation

1. Install official **Storage Isolation** (Core Service **v355**) and **Zygisk Enhanced Mode v29.0.1**. The daemon patch requires the matching **arm64** build. Other ABIs receive only applicable module patches.
2. Download `SI_Fix-v29.0.1.zip` from **Releases** (or **Actions** artifacts).
3. Flash it in Magisk, KernelSU, or APatch Manager and reboot.
4. Uninstall and reboot to request rollback. Only matching targets with verified original backups are restored. Unknown modifications or missing originals may block upgrades or cause a file to be skipped. If necessary, reinstall the matching official components.

## Building

Push to GitHub to build automatically via GitHub Actions, or build locally with JDK 11+ and Android SDK (`ANDROID_HOME` set):

```bash
python3 scripts/build.py
```

The flashable package is written to `dist/SI_Fix-v29.0.1.zip`.

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
This project is an independent community fix and is not affiliated with the original Storage Isolation authors.

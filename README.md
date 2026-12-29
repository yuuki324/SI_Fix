# SI_Fix

[简体中文](README_ZH.md) | **English**

An open-source (GPL-3.0) add-on fix module for **Storage Isolation (Zygisk Enhanced Mode v29.0.1 & Core Service v355)**, supporting **Magisk 24.0+**, **KernelSU**, and **APatch**.

## What It Fixes

1. **Background apps losing media access & folder detachment (Android 13+)**
   - Prevents system remount events and background cache reclamation from detaching isolated storage mounts.
   - Automatically recovers shared folder mounts for running isolated apps if the system media service restarts, without running any extra background daemon or polling loop.
   - Keeps system service and media provider hooks working across Android 14–17.
   - Fixes missing media permission updates on Android 13+ (including Android 14+ selected-photo access).
2. **Preventing storage isolation leaks through system providers**
   - Blocks isolated apps from reading, modifying, or writing files outside their allowed folders through system media and download providers (including batch operations, file-handle opens, and path traversal tricks).
3. **100% CPU usage & battery drain (Android 16+ / ColorOS)**
   - Fixes an infinite loop in the Zygisk companion when an app process disconnects unexpectedly.
4. **Empty app list in Manager (Android 17)**
   - Adapts app-list queries to Android 17's updated package manager return type so the list loads at full native speed.
5. **Stability & security hardening**
   - Prevents race conditions when the core service restarts, fixes a file descriptor leak when creating `.nomedia`, adds null-safety guards for media/download queries, restricts unauthorized file-monitor log writes, and preserves SELinux labels during atomic file replacement.

## How It Works (Zero Copyright Conflict)

- **No upstream binaries or code included:** This repository and its release ZIP contain **zero** original Storage Isolation files, native libraries, or binary diffs of upstream code.
- **On-device patching at install time:** When you flash the module, the built-in open-source patcher verifies the exact checksums of the official v29.0.1 / v355 files already installed on your device, applies our clean-room patches locally, and saves backups to a root-only folder.
- **Zero runtime overhead & clean rollback:** The patcher only runs once during installation. Uninstalling the module automatically restores all original files.
- **Licensing untouched:** Official app signatures and licensing checks are never modified.

## Installation

1. Install the official **Storage Isolation** app (Core Service **v355**) and the official **Zygisk Enhanced Mode v29.0.1** module first.
2. Download `SI_Fix-v29.0.1.zip` from **Releases** (or **Actions** artifacts).
3. Flash it in Magisk, KernelSU, or APatch Manager and reboot.
4. To revert everything, simply uninstall `SI_Fix` and reboot.

## Building

Push to GitHub to build automatically via GitHub Actions, or build locally with JDK 11+ and Android SDK (`ANDROID_HOME` set):

```bash
python3 scripts/build.py
```

The flashable package is written to `dist/SI_Fix-v29.0.1.zip`.

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
This project is an independent community fix and is not affiliated with the original Storage Isolation authors.

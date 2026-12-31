SKIPUNZIP=0
if [ -n "$TMPDIR" ] && [ -d "$TMPDIR" ] && [ -w "$TMPDIR" ]; then
  TMP_WORK="$TMPDIR/si_fix_work_$$"
else
  TMP_WORK="$MODPATH/.si_fix_work_$$"
fi
mkdir -p "$TMP_WORK"

. "$MODPATH/helper.sh"
detect_arch

# Abort cleanly if Storage Isolation itself has an unapplied pending update
if [ -d "$SI_MOD_UPD" ]; then
  rm -rf "$TMP_WORK"
  abort "! Pending update for Storage Isolation detected. Please reboot once first, then flash SI_Fix."
fi

# Preserve existing backups across upgrades
OLD_MOD="/data/adb/modules/si-v29-compat-fix"
if [ -d "$OLD_MOD/backup" ]; then
  ui_print "- Preserving existing original backups"
  mkdir -p "$MODPATH/backup"
  cp -af "$OLD_MOD/backup/." "$MODPATH/backup/"
fi

# Verify official Storage Isolation Zygisk v29.0.1 is installed
if [ ! -d "$SI_MOD" ] || [ ! -f "$SI_MOD/module.prop" ]; then
  rm -rf "$TMP_WORK"
  abort "! Storage Isolation Zygisk module ($SI_MOD) not found. Install official v29.0.1 first."
fi

SI_VER=$(grep '^version=' "$SI_MOD/module.prop" | head -n 1 | cut -d= -f2 | tr -d '\r')
SI_CODE=$(grep '^versionCode=' "$SI_MOD/module.prop" | head -n 1 | cut -d= -f2 | tr -d '\r')
ui_print "- Detected Storage Isolation module: $SI_VER (versionCode=$SI_CODE)"
if [ "$SI_CODE" != "89" ]; then
  rm -rf "$TMP_WORK"
  abort "! SI_Fix targets v29.0.1 (versionCode=89), found versionCode=$SI_CODE"
fi

# 1. Patch Zygisk native companion libraries (CPU spin fix)
PATCHED_ANY_SO=0
for ABI in arm64-v8a armeabi-v7a x86 x86_64; do
  SO_FILE="$SI_MOD/zygisk/$ABI.so"
  if [ -f "$SO_FILE" ]; then
    patch_so_file "$ABI" "$SO_FILE" "$MODPATH" || rollback_and_abort "! Failed to patch $SO_FILE"
    PATCHED_ANY_SO=1
  fi
done
[ "$PATCHED_ANY_SO" -eq 1 ] || rollback_and_abort "! No zygisk/*.so found in $SI_MOD/zygisk"

# 2. Patch main.dex (Android 13-17 compatibility + stability hardening)
patch_main_dex_file "$SI_MOD/main.dex" "$MODPATH" || rollback_and_abort "! Failed to patch main.dex"

# 3. Fix 'og -p w' typo in v29.0.1 post-fs-data.sh
if [ -f "$SI_MOD/post-fs-data.sh" ] && grep -q '^og -p w ' "$SI_MOD/post-fs-data.sh"; then
  BK="$MODPATH/backup/post-fs-data.sh"
  backup_once "$SI_MOD/post-fs-data.sh" "$BK"
  TMP_PFSD="$TMP_WORK/post-fs-data.sh.fixed"
  snapshot_and_record "$SI_MOD/post-fs-data.sh" 0755 \
    && sed 's/^og -p w /log -p w /' "$SI_MOD/post-fs-data.sh" > "$TMP_PFSD" \
    && atomic_replace "$TMP_PFSD" "$SI_MOD/post-fs-data.sh" 0755 \
    || rollback_and_abort "! Failed to patch post-fs-data.sh"
  rm -f "$TMP_PFSD"
  ui_print "- post-fs-data.sh: fixed logging command typo"
fi

# 4. Patch arm64 daemon-v355 (mount isolation + embedded server fixes)
DAEMON_PATCHED=0
if [ "$ARCH" = "arm64" ]; then
  if [ -f "$SI_CFG/.server_version" ]; then
    SRV_VER=$(tr -d '\r\n' < "$SI_CFG/.server_version")
    ui_print "- Detected Storage Isolation core service: v$SRV_VER"
    if [ "$SRV_VER" = "355" ] && [ -f "$SI_CFG/bin/daemon-v355" ]; then
      patch_daemon_file "$MODPATH" || rollback_and_abort "! Failed to patch daemon-v355"
      DAEMON_PATCHED=1
    else
      ui_print "! Core service is not v355 (or daemon-v355 missing), skipped daemon patch"
    fi
  else
    ui_print "! Core service not installed yet ($SI_CFG/.server_version missing), skipped daemon patch"
  fi
fi

# Lock down permissions (keep backup & cache root-only AFTER set_perm_recursive)
set_perm_recursive "$MODPATH" 0 0 0755 0644
chmod 0755 "$MODPATH/post-fs-data.sh" "$MODPATH/uninstall.sh"
chmod 0444 "$MODPATH/patcher.dex" "$MODPATH/compat_main.dex" "$MODPATH/compat_server.dex"
if [ -d "$MODPATH/backup" ]; then
  find "$MODPATH/backup" -type d -exec chmod 0700 {} +
  find "$MODPATH/backup" -type f -exec chmod 0600 {} +
fi
if [ -d "$MODPATH/cache" ]; then
  chmod 0700 "$MODPATH/cache"
  [ -f "$MODPATH/cache/daemon-v355" ] && chmod 0700 "$MODPATH/cache/daemon-v355"
  [ -f "$MODPATH/cache/daemon-v355.sha256" ] && chmod 0600 "$MODPATH/cache/daemon-v355.sha256"
fi
rm -rf "$TMP_WORK"
if [ "$DAEMON_PATCHED" -eq 1 ]; then
  ui_print "- All patches verified! Please reboot to apply."
else
  ui_print "- Zygisk/main.dex patches verified! Re-flash this module after installing core service v355 to patch daemon-v355."
fi

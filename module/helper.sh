# Shared helper for SI_Fix (si-v29-compat-fix)
SI_MOD="/data/adb/modules/zygisk-storage-isolation"
SI_MOD_UPD="/data/adb/modules_update/zygisk-storage-isolation"
SI_CFG="/data/adb/storage-isolation"
DAEMON_ORIG_SHA256="ce07241dfd81e4e3617256574af65117c44d7966d24892623176397e2b9db206"

detect_arch() {
  if [ -z "$ARCH" ]; then
    case "$(uname -m)" in
      aarch64*|arm64*) ARCH="arm64" ;;
      arm*)            ARCH="arm" ;;
      x86_64*)         ARCH="x64" ;;
      i*86*)           ARCH="x86" ;;
    esac
  fi
}

# Ensure ART runtime environment variables are populated even under minimal
# KernelSU / APatch / recovery shells where init.environ.rc was not inherited.
ensure_art_env() {
  [ -n "$_ART_ENV_READY" ] && return 0
  _ART_ENV_READY=1
  if [ -r "/init.environ.rc" ]; then
    while IFS= read -r LINE || [ -n "$LINE" ]; do
      LINE=$(printf '%s' "$LINE" | tr -d '\r')
      case "$LINE" in
        "    export "*|"	export "*|"export "*)
          TRIM=${LINE#*export }
          KEY=${TRIM%% *}
          VAL=${TRIM#* }
          case "$KEY" in
            BOOTCLASSPATH)        [ -z "$BOOTCLASSPATH" ] && export BOOTCLASSPATH="$VAL" ;;
            DEX2OATBOOTCLASSPATH) [ -z "$DEX2OATBOOTCLASSPATH" ] && export DEX2OATBOOTCLASSPATH="$VAL" ;;
            ANDROID_ROOT)         [ -z "$ANDROID_ROOT" ] && export ANDROID_ROOT="$VAL" ;;
            ANDROID_ART_ROOT)     [ -z "$ANDROID_ART_ROOT" ] && export ANDROID_ART_ROOT="$VAL" ;;
            ANDROID_RUNTIME_ROOT) [ -z "$ANDROID_RUNTIME_ROOT" ] && export ANDROID_RUNTIME_ROOT="$VAL" ;;
            ANDROID_I18N_ROOT)    [ -z "$ANDROID_I18N_ROOT" ] && export ANDROID_I18N_ROOT="$VAL" ;;
            ANDROID_TZDATA_ROOT)  [ -z "$ANDROID_TZDATA_ROOT" ] && export ANDROID_TZDATA_ROOT="$VAL" ;;
          esac
          ;;
      esac
    done < /init.environ.rc
  fi
  [ -z "$ANDROID_ROOT" ] && export ANDROID_ROOT="/system"
  [ -z "$ANDROID_ART_ROOT" ] && [ -d "/apex/com.android.art" ] && export ANDROID_ART_ROOT="/apex/com.android.art"
  [ -z "$ANDROID_RUNTIME_ROOT" ] && [ -d "/apex/com.android.runtime" ] && export ANDROID_RUNTIME_ROOT="/apex/com.android.runtime"
  [ -z "$ANDROID_I18N_ROOT" ] && [ -d "/apex/com.android.i18n" ] && export ANDROID_I18N_ROOT="/apex/com.android.i18n"
  [ -z "$ANDROID_TZDATA_ROOT" ] && [ -d "/apex/com.android.tzdata" ] && export ANDROID_TZDATA_ROOT="/apex/com.android.tzdata"
}

run_patcher() {
  DEX_PATH="$1"
  shift
  ART_DATA="$TMP_WORK/art"
  mkdir -p "$ART_DATA/dalvik-cache/arm64" "$ART_DATA/dalvik-cache/arm" "$ART_DATA/dalvik-cache/x86_64" "$ART_DATA/dalvik-cache/x86"
  chmod 0444 "$DEX_PATH"
  ensure_art_env

  for VM in /apex/com.android.art/bin/dalvikvm /apex/com.android.runtime/bin/dalvikvm /system/bin/dalvikvm /system/bin/dalvikvm64 /system/bin/dalvikvm32; do
    if [ -x "$VM" ]; then
      ANDROID_DATA="$ART_DATA" "$VM" -Xnoimage-dex2oat -Xmx128m -cp "$DEX_PATH" si.patcher.Main "$@"
      RC=$?
      case "$RC" in
        0|10|11|2|3) return $RC ;;
      esac
      ANDROID_DATA="$ART_DATA" "$VM" -Xmx128m -cp "$DEX_PATH" si.patcher.Main "$@"
      RC=$?
      case "$RC" in
        0|10|11|2|3) return $RC ;;
      esac
    fi
  done

  for AP in /system/bin/app_process64 /system/bin/app_process32 /system/bin/app_process; do
    if [ -x "$AP" ]; then
      ANDROID_DATA="$ART_DATA" CLASSPATH="$DEX_PATH" "$AP" /system/bin si.patcher.Main "$@"
      RC=$?
      case "$RC" in
        0|10|11|2|3) return $RC ;;
      esac
    fi
  done
  return 127
}

file_sha256() {
  sha256sum "$1" 2>/dev/null | cut -d' ' -f1
}

# Atomically replace target file preserving owner (0:0), mode, and SELinux context
atomic_replace() {
  SRC="$1"
  DST="$2"
  MODE="$3"
  TMP="$DST.patchtmp.$$"
  rm -f "$TMP"
  if ! cp -f "$SRC" "$TMP"; then
    rm -f "$TMP"
    return 1
  fi
  chown 0:0 "$TMP" 2>/dev/null || true
  if ! chmod "$MODE" "$TMP"; then
    rm -f "$TMP"
    return 1
  fi
  if [ -e "$DST" ]; then
    if ! chcon --reference="$DST" "$TMP" 2>/dev/null; then
      CTX=$(ls -Z "$DST" 2>/dev/null)
      CTX=${CTX%% *}
      [ -n "$CTX" ] && chcon "$CTX" "$TMP" 2>/dev/null || true
    fi
  fi
  if ! mv -f "$TMP" "$DST"; then
    rm -f "$TMP"
    return 1
  fi
  return 0
}

# Track exact pre-run file snapshots so rollback_and_abort restores the prior state
# (previous patched version on upgrade, or stock original on fresh install)
TOUCHED_LIST="$TMP_WORK/touched.list"
RB_IDX=0

snapshot_and_record() {
  TARGET="$1"
  MODE="$2"
  RB_IDX=$((RB_IDX + 1))
  RB="$TMP_WORK/rb.$RB_IDX"
  if ! cp -f "$TARGET" "$RB"; then
    rm -f "$RB"
    return 1
  fi
  echo "$RB|$TARGET|$MODE" >> "$TOUCHED_LIST"
  return 0
}

record_touched() {
  echo "$1|$2|$3" >> "$TOUCHED_LIST"
}

rollback_and_abort() {
  MSG="$1"
  if [ -f "$TOUCHED_LIST" ]; then
    ui_print "! Rolling back partial changes..."
    while IFS='|' read -r BK DST MODE; do
      if [ -f "$BK" ] && [ -d "$(dirname "$DST")" ]; then
        atomic_replace "$BK" "$DST" "$MODE" || true
      fi
    done < "$TOUCHED_LIST"
  fi
  rm -rf "$TMP_WORK"
  abort "$MSG"
}

backup_once() {
  TARGET="$1"
  BK="$2"
  if [ ! -f "$BK" ]; then
    mkdir -p "$(dirname "$BK")"
    cp -f "$TARGET" "$BK"
    chmod 0600 "$BK"
  fi
}

patch_so_file() {
  ABI="$1"
  TARGET="$2"
  MOD_ROOT="$3"
  [ -f "$TARGET" ] || return 0
  TMP_OUT="$TMP_WORK/$ABI.so.tmp"
  BK="$MOD_ROOT/backup/zygisk/$ABI.so"
  rm -f "$TMP_OUT"
  run_patcher "$MOD_ROOT/patcher.dex" patch-so "$ABI" "$TARGET" "$TMP_OUT"
  RC=$?
  if [ "$RC" -eq 10 ]; then
    if [ -f "$BK" ]; then
      run_patcher "$MOD_ROOT/patcher.dex" patch-so "$ABI" "$BK" "$TMP_OUT"
      BK_RC=$?
      if [ "$BK_RC" -eq 0 ]; then
        if [ "$(file_sha256 "$TMP_OUT")" = "$(file_sha256 "$TARGET")" ]; then
          rm -f "$TMP_OUT"
          ui_print "- zygisk/$ABI.so: already up to date, skip"
          return 0
        fi
        if ! snapshot_and_record "$TARGET" 0644; then
          rm -f "$TMP_OUT"
          ui_print "! zygisk/$ABI.so: failed to snapshot target for rollback"
          return 1
        fi
        if ! atomic_replace "$TMP_OUT" "$TARGET" 0644; then
          rm -f "$TMP_OUT"
          ui_print "! zygisk/$ABI.so: atomic replace failed"
          return 1
        fi
        rm -f "$TMP_OUT"
        ui_print "- zygisk/$ABI.so: updated from backup & verified"
        return 0
      fi
      rm -f "$TMP_OUT"
      ui_print "! zygisk/$ABI.so: failed to re-patch from backup (rc=$BK_RC)"
      return $BK_RC
    fi
    ui_print "- zygisk/$ABI.so: already patched, skip"
    return 0
  elif [ "$RC" -eq 0 ]; then
    backup_once "$TARGET" "$BK"
    if ! snapshot_and_record "$TARGET" 0644; then
      rm -f "$TMP_OUT"
      ui_print "! zygisk/$ABI.so: failed to snapshot target for rollback"
      return 1
    fi
    if ! atomic_replace "$TMP_OUT" "$TARGET" 0644; then
      rm -f "$TMP_OUT"
      ui_print "! zygisk/$ABI.so: atomic replace failed"
      return 1
    fi
    rm -f "$TMP_OUT"
    ui_print "- zygisk/$ABI.so: patched & verified"
    return 0
  else
    rm -f "$TMP_OUT"
    ui_print "! zygisk/$ABI.so: patch failed (rc=$RC, version mismatch or modified file)"
    return $RC
  fi
}

patch_main_dex_file() {
  TARGET="$1"
  MOD_ROOT="$2"
  [ -f "$TARGET" ] || return 1
  TMP_OUT="$TMP_WORK/main.dex.tmp"
  BK="$MOD_ROOT/backup/main.dex"
  rm -f "$TMP_OUT"
  run_patcher "$MOD_ROOT/patcher.dex" patch-main-dex "$TARGET" "$MOD_ROOT/compat_main.dex" "$TMP_OUT"
  RC=$?
  if [ "$RC" -eq 10 ] || [ "$RC" -eq 11 ]; then
    if [ -f "$BK" ]; then
      run_patcher "$MOD_ROOT/patcher.dex" patch-main-dex "$BK" "$MOD_ROOT/compat_main.dex" "$TMP_OUT"
      BK_RC=$?
      if [ "$BK_RC" -eq 0 ]; then
        if [ "$(file_sha256 "$TMP_OUT")" = "$(file_sha256 "$TARGET")" ]; then
          rm -f "$TMP_OUT"
          ui_print "- main.dex: already up to date, skip"
          return 0
        fi
        if ! snapshot_and_record "$TARGET" 0644; then
          rm -f "$TMP_OUT"
          ui_print "! main.dex: failed to snapshot target for rollback"
          return 1
        fi
        if ! atomic_replace "$TMP_OUT" "$TARGET" 0644; then
          rm -f "$TMP_OUT"
          ui_print "! main.dex: atomic replace failed"
          return 1
        fi
        rm -f "$TMP_OUT"
        ui_print "- main.dex: updated from backup & verified"
        return 0
      fi
      rm -f "$TMP_OUT"
      ui_print "! main.dex: failed to re-patch from backup (rc=$BK_RC)"
      return $BK_RC
    fi
    if [ "$RC" -eq 11 ]; then
      ui_print "! main.dex: older patch detected without original backup."
      ui_print "! Reinstall official Zygisk v29.0.1 module first, then re-flash SI_Fix."
      return 2
    fi
    ui_print "- main.dex: already patched, skip"
    return 0
  elif [ "$RC" -eq 0 ]; then
    backup_once "$TARGET" "$BK"
    if ! snapshot_and_record "$TARGET" 0644; then
      rm -f "$TMP_OUT"
      ui_print "! main.dex: failed to snapshot target for rollback"
      return 1
    fi
    if ! atomic_replace "$TMP_OUT" "$TARGET" 0644; then
      rm -f "$TMP_OUT"
      ui_print "! main.dex: atomic replace failed"
      return 1
    fi
    rm -f "$TMP_OUT"
    ui_print "- main.dex: patched & verified"
    return 0
  else
    rm -f "$TMP_OUT"
    ui_print "! main.dex: patch failed (rc=$RC, version mismatch or modified file)"
    return $RC
  fi
}

cache_patched_daemon() {
  SRC_DAEMON="$1"
  MOD_ROOT="$2"
  mkdir -p "$MOD_ROOT/cache"
  chmod 0700 "$MOD_ROOT/cache"
  cp -f "$SRC_DAEMON" "$MOD_ROOT/cache/daemon-v355"
  chmod 0700 "$MOD_ROOT/cache/daemon-v355"
  file_sha256 "$MOD_ROOT/cache/daemon-v355" > "$MOD_ROOT/cache/daemon-v355.sha256"
  chmod 0600 "$MOD_ROOT/cache/daemon-v355.sha256"
}

# Recover stock v355 daemon into backup if missing (SHA-256 verified against official v355)
recover_stock_daemon_backup() {
  BK="$1"
  [ -f "$BK" ] && [ "$(file_sha256 "$BK")" = "$DAEMON_ORIG_SHA256" ] && return 0

  # 1. Check backup left by a previous direct-patched zygisk-storage-isolation module
  LEGACY_BK="$SI_MOD/backup/daemon-v355.orig"
  if [ -f "$LEGACY_BK" ] && [ "$(file_sha256 "$LEGACY_BK")" = "$DAEMON_ORIG_SHA256" ]; then
    mkdir -p "$(dirname "$BK")"
    cp -f "$LEGACY_BK" "$BK"
    chmod 0600 "$BK"
    ui_print "- daemon-v355: recovered original backup from $SI_MOD/backup"
    return 0
  fi

  # 2. Check official Storage Isolation APK(s) installed on this device (supports split APKs)
  if command -v unzip >/dev/null 2>&1; then
    PM_PATHS="$TMP_WORK/pm_paths.txt"
    pm path moe.shizuku.redirectstorage 2>/dev/null | tr -d '\r' > "$PM_PATHS"
    while IFS= read -r LINE || [ -n "$LINE" ]; do
      APK_PATH=${LINE#package:}
      if [ -n "$APK_PATH" ] && [ -f "$APK_PATH" ]; then
        TMP_EXT="$TMP_WORK/stock_daemon.tmp"
        rm -f "$TMP_EXT"
        if unzip -p "$APK_PATH" assets/arm64-v8a/daemon > "$TMP_EXT" 2>/dev/null \
           && [ "$(file_sha256 "$TMP_EXT")" = "$DAEMON_ORIG_SHA256" ]; then
          mkdir -p "$(dirname "$BK")"
          cp -f "$TMP_EXT" "$BK"
          chmod 0600 "$BK"
          rm -f "$TMP_EXT" "$PM_PATHS"
          ui_print "- daemon-v355: recovered stock v355 binary from installed Manager APK"
          return 0
        fi
        rm -f "$TMP_EXT"
      fi
    done < "$PM_PATHS"
    rm -f "$PM_PATHS"
  fi
  return 1
}

patch_daemon_file() {
  MOD_ROOT="$1"
  TARGET="$SI_CFG/bin/daemon-v355"
  [ -f "$TARGET" ] || return 0
  TMP_OUT="$TMP_WORK/daemon.tmp"
  BK="$MOD_ROOT/backup/daemon-v355.orig"
  rm -f "$TMP_OUT"
  run_patcher "$MOD_ROOT/patcher.dex" patch-daemon "$TARGET" "$MOD_ROOT/compat_server.dex" "$TMP_OUT"
  RC=$?
  if [ "$RC" -eq 10 ] || [ "$RC" -eq 11 ]; then
    if recover_stock_daemon_backup "$BK"; then
      run_patcher "$MOD_ROOT/patcher.dex" patch-daemon "$BK" "$MOD_ROOT/compat_server.dex" "$TMP_OUT"
      BK_RC=$?
      if [ "$BK_RC" -eq 0 ]; then
        if [ "$(file_sha256 "$TMP_OUT")" = "$(file_sha256 "$TARGET")" ]; then
          cache_patched_daemon "$TARGET" "$MOD_ROOT"
          rm -f "$TMP_OUT"
          ui_print "- daemon-v355: already up to date, skip"
          return 0
        fi
        cache_patched_daemon "$TMP_OUT" "$MOD_ROOT"
        if ! snapshot_and_record "$TARGET" 0700; then
          rm -f "$TMP_OUT"
          ui_print "! daemon-v355: failed to snapshot target for rollback"
          return 1
        fi
        if ! atomic_replace "$TMP_OUT" "$TARGET" 0700; then
          rm -f "$TMP_OUT"
          ui_print "! daemon-v355: atomic replace failed"
          return 1
        fi
        rm -f "$TMP_OUT"
        ui_print "- daemon-v355: updated from backup & verified"
        return 0
      fi
      rm -f "$TMP_OUT"
      ui_print "! daemon-v355: failed to re-patch from backup (rc=$BK_RC)"
      return $BK_RC
    fi
    if [ "$RC" -eq 11 ]; then
      ui_print "! daemon-v355: older patch detected without valid original backup."
      ui_print "! Please reinstall core service v355 in Storage Isolation Manager, then re-flash SI_Fix."
      return 2
    fi
    cache_patched_daemon "$TARGET" "$MOD_ROOT"
    ui_print "- daemon-v355: already patched, skip"
    return 0
  elif [ "$RC" -eq 0 ]; then
    backup_once "$TARGET" "$BK"
    cache_patched_daemon "$TMP_OUT" "$MOD_ROOT"
    if ! snapshot_and_record "$TARGET" 0700; then
      rm -f "$TMP_OUT"
      ui_print "! daemon-v355: failed to snapshot target for rollback"
      return 1
    fi
    if ! atomic_replace "$TMP_OUT" "$TARGET" 0700; then
      rm -f "$TMP_OUT"
      ui_print "! daemon-v355: atomic replace failed"
      return 1
    fi
    rm -f "$TMP_OUT"
    ui_print "- daemon-v355: patched & verified"
    return 0
  else
    rm -f "$TMP_OUT"
    ui_print "! daemon-v355: patch failed (rc=$RC, version mismatch or modified file)"
    return $RC
  fi
}

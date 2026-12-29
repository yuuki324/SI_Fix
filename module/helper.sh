# Shared helper for SI_Fix (si-v29-compat-fix)
SI_MOD="/data/adb/modules/zygisk-storage-isolation"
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

run_patcher() {
  DEX_PATH="$1"
  shift
  ART_DATA="$TMP_WORK/art"
  mkdir -p "$ART_DATA/dalvik-cache"
  chmod 0444 "$DEX_PATH"
  [ -z "$ANDROID_ROOT" ] && export ANDROID_ROOT="/system"
  [ -z "$ANDROID_ART_ROOT" ] && [ -d "/apex/com.android.art" ] && export ANDROID_ART_ROOT="/apex/com.android.art"

  for VM in /apex/com.android.art/bin/dalvikvm /system/bin/dalvikvm /system/bin/dalvikvm64 /system/bin/dalvikvm32; do
    if [ -x "$VM" ]; then
      ANDROID_DATA="$ART_DATA" "$VM" -cp "$DEX_PATH" si.patcher.Main "$@"
      RC=$?
      [ "$RC" -eq 0 ] || [ "$RC" -eq 10 ] || [ "$RC" -eq 2 ] && return $RC
    fi
  done

  if [ -x "/system/bin/app_process" ]; then
    ANDROID_DATA="$ART_DATA" CLASSPATH="$DEX_PATH" /system/bin/app_process /system/bin si.patcher.Main "$@"
    return $?
  fi
  return 127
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

TOUCHED_LIST="$TMP_WORK/touched.list"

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
  rm -f "$TMP_OUT"
  run_patcher "$MOD_ROOT/patcher.dex" patch-so "$ABI" "$TARGET" "$TMP_OUT"
  RC=$?
  if [ "$RC" -eq 10 ]; then
    ui_print "- zygisk/$ABI.so: already patched, skip"
    return 0
  elif [ "$RC" -eq 0 ]; then
    BK="$MOD_ROOT/backup/zygisk/$ABI.so"
    backup_once "$TARGET" "$BK"
    if ! atomic_replace "$TMP_OUT" "$TARGET" 0644; then
      rm -f "$TMP_OUT"
      ui_print "! zygisk/$ABI.so: atomic replace failed"
      return 1
    fi
    rm -f "$TMP_OUT"
    record_touched "$BK" "$TARGET" 0644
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
  rm -f "$TMP_OUT"
  run_patcher "$MOD_ROOT/patcher.dex" patch-main-dex "$TARGET" "$MOD_ROOT/compat_main.dex" "$TMP_OUT"
  RC=$?
  if [ "$RC" -eq 10 ]; then
    ui_print "- main.dex: already patched, skip"
    return 0
  elif [ "$RC" -eq 0 ]; then
    BK="$MOD_ROOT/backup/main.dex"
    backup_once "$TARGET" "$BK"
    if ! atomic_replace "$TMP_OUT" "$TARGET" 0644; then
      rm -f "$TMP_OUT"
      ui_print "! main.dex: atomic replace failed"
      return 1
    fi
    rm -f "$TMP_OUT"
    record_touched "$BK" "$TARGET" 0644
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
  sha256sum "$MOD_ROOT/cache/daemon-v355" 2>/dev/null | cut -d' ' -f1 > "$MOD_ROOT/cache/daemon-v355.sha256"
  chmod 0600 "$MOD_ROOT/cache/daemon-v355.sha256"
}

patch_daemon_file() {
  MOD_ROOT="$1"
  TARGET="$SI_CFG/bin/daemon-v355"
  [ -f "$TARGET" ] || return 0
  TMP_OUT="$TMP_WORK/daemon.tmp"
  rm -f "$TMP_OUT"
  run_patcher "$MOD_ROOT/patcher.dex" patch-daemon "$TARGET" "$MOD_ROOT/compat_server.dex" "$TMP_OUT"
  RC=$?
  if [ "$RC" -eq 10 ]; then
    cache_patched_daemon "$TARGET" "$MOD_ROOT"
    ui_print "- daemon-v355: already patched, skip"
    return 0
  elif [ "$RC" -eq 0 ]; then
    BK="$MOD_ROOT/backup/daemon-v355.orig"
    backup_once "$TARGET" "$BK"
    cache_patched_daemon "$TMP_OUT" "$MOD_ROOT"
    if ! atomic_replace "$TMP_OUT" "$TARGET" 0700; then
      rm -f "$TMP_OUT"
      ui_print "! daemon-v355: atomic replace failed"
      return 1
    fi
    rm -f "$TMP_OUT"
    record_touched "$BK" "$TARGET" 0700
    ui_print "- daemon-v355: patched & verified"
    return 0
  else
    rm -f "$TMP_OUT"
    ui_print "! daemon-v355: patch failed (rc=$RC, version mismatch or modified file)"
    return $RC
  fi
}

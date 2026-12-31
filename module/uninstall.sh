#!/system/bin/sh
MODDIR=${0%/*}
SI_MOD="/data/adb/modules/zygisk-storage-isolation"
SI_CFG="/data/adb/storage-isolation"

restore_file() {
  SRC="$1"
  DST="$2"
  MODE="$3"
  if [ -f "$SRC" ] && [ -d "$(dirname "$DST")" ]; then
    TMP_R="$DST.restoretmp.$$"
    rm -f "$TMP_R"
    if cp -f "$SRC" "$TMP_R"; then
      chown 0:0 "$TMP_R" 2>/dev/null || true
      if chmod "$MODE" "$TMP_R"; then
        if [ -e "$DST" ]; then
          if ! chcon --reference="$DST" "$TMP_R" 2>/dev/null; then
            CTX=$(ls -Z "$DST" 2>/dev/null)
            CTX=${CTX%% *}
            [ -n "$CTX" ] && chcon "$CTX" "$TMP_R" 2>/dev/null || true
          fi
        fi
        mv -f "$TMP_R" "$DST" || rm -f "$TMP_R"
      else
        rm -f "$TMP_R"
      fi
    fi
  fi
}

# Only restore Zygisk v29.0.1 files if v29.0.1 (versionCode=89) is still installed
if [ -f "$SI_MOD/module.prop" ]; then
  SI_CODE=$(grep '^versionCode=' "$SI_MOD/module.prop" | head -n 1 | cut -d= -f2 | tr -d '\r')
  if [ "$SI_CODE" = "89" ]; then
    for ABI in arm64-v8a armeabi-v7a x86 x86_64; do
      restore_file "$MODDIR/backup/zygisk/$ABI.so" "$SI_MOD/zygisk/$ABI.so" 0644
    done
    restore_file "$MODDIR/backup/main.dex" "$SI_MOD/main.dex" 0644
    # Only restore post-fs-data.sh if it still matches our exact patched copy (preserve user edits)
    if [ -f "$MODDIR/backup/post-fs-data.sh" ] && [ -f "$SI_MOD/post-fs-data.sh" ]; then
      EXP_PFSD="$(sed 's/^og -p w /log -p w /' "$MODDIR/backup/post-fs-data.sh")"
      CUR_PFSD="$(cat "$SI_MOD/post-fs-data.sh")"
      if [ "$CUR_PFSD" = "$EXP_PFSD" ]; then
        restore_file "$MODDIR/backup/post-fs-data.sh" "$SI_MOD/post-fs-data.sh" 0755
      fi
    fi
  fi
fi

# Only restore daemon-v355 if core service v355 is still installed
if [ -f "$SI_CFG/.server_version" ] && [ "$(tr -d '\r\n' < "$SI_CFG/.server_version")" = "355" ]; then
  TARGET_D="$SI_CFG/bin/daemon-v355"
  if [ -f "$TARGET_D" ]; then
    EXP_SHA=$(cat "$MODDIR/cache/daemon-v355.sha256" 2>/dev/null)
    CUR_SHA=$(sha256sum "$TARGET_D" 2>/dev/null | cut -d' ' -f1)
    if [ -n "$EXP_SHA" ] && [ "$CUR_SHA" = "$EXP_SHA" ]; then
      restore_file "$MODDIR/backup/daemon-v355.orig" "$TARGET_D" 0700
    fi
  fi
fi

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

for ABI in arm64-v8a armeabi-v7a x86 x86_64; do
  restore_file "$MODDIR/backup/zygisk/$ABI.so" "$SI_MOD/zygisk/$ABI.so" 0644
done
restore_file "$MODDIR/backup/main.dex" "$SI_MOD/main.dex" 0644
restore_file "$MODDIR/backup/post-fs-data.sh" "$SI_MOD/post-fs-data.sh" 0755
restore_file "$MODDIR/backup/daemon-v355.orig" "$SI_CFG/bin/daemon-v355" 0700

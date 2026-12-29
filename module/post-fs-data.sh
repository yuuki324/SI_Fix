#!/system/bin/sh
# Pure-shell boot guard (<2 ms, zero Java overhead):
# If "Reinstall core service" resets daemon-v355 back to stock v355,
# restore the locally patched daemon-v355 cached during installation.
MODDIR=${0%/*}
SI_CFG="/data/adb/storage-isolation"
DAEMON_ORIG_SHA256="ce07241dfd81e4e3617256574af65117c44d7966d24892623176397e2b9db206"

case "$(uname -m)" in
  aarch64*|arm64*) ;;
  *) exit 0 ;;
esac

if [ -f "$MODDIR/cache/daemon-v355" ] && [ -f "$MODDIR/cache/daemon-v355.sha256" ] \
    && [ -f "$SI_CFG/.server_version" ] && [ "$(tr -d '\r\n' < "$SI_CFG/.server_version")" = "355" ]; then
  TARGET="$SI_CFG/bin/daemon-v355"
  if [ -f "$TARGET" ]; then
    CUR_SHA=$(sha256sum "$TARGET" 2>/dev/null | cut -d' ' -f1)
    if [ "$CUR_SHA" = "$DAEMON_ORIG_SHA256" ]; then
      EXP_SHA=$(cat "$MODDIR/cache/daemon-v355.sha256" 2>/dev/null)
      CACHE_SHA=$(sha256sum "$MODDIR/cache/daemon-v355" 2>/dev/null | cut -d' ' -f1)
      if [ -n "$EXP_SHA" ] && [ "$CACHE_SHA" = "$EXP_SHA" ]; then
        TMP_D="$TARGET.tmp.$$"
        rm -f "$TMP_D"
        if cp -f "$MODDIR/cache/daemon-v355" "$TMP_D"; then
          chown 0:0 "$TMP_D" 2>/dev/null || true
          if chmod 0700 "$TMP_D"; then
            if ! chcon --reference="$TARGET" "$TMP_D" 2>/dev/null; then
              CTX=$(ls -Z "$TARGET" 2>/dev/null)
              CTX=${CTX%% *}
              [ -n "$CTX" ] && chcon "$CTX" "$TMP_D" 2>/dev/null || true
            fi
            if mv -f "$TMP_D" "$TARGET"; then
              log -p i -t "SIFix" "re-applied cached patched daemon-v355"
            else
              rm -f "$TMP_D"
            fi
          else
            rm -f "$TMP_D"
          fi
        fi
      fi
    fi
  fi
fi

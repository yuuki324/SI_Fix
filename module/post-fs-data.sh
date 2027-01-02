#!/system/bin/sh
MODDIR=${0%/*}
[ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ] || exit 0
. "$MODDIR/helper.sh" || exit 1
target="$SI_CFG/bin/daemon-v355"
cache="$MODDIR/cache/daemon-v355"
[ -f "$cache" ] && [ -s "$cache.sha256" ] && [ -f "$SI_CFG/.server_version" ] || exit 0
[ "$(tr -d '\r\n' < "$SI_CFG/.server_version")" = 355 ] || exit 0
[ "$(file_sha256 "$target")" = "$DAEMON_ORIG_SHA256" ] || exit 0
expected=$(cat "$cache.sha256")
[ -n "$expected" ] && [ "$(file_sha256 "$cache")" = "$expected" ] &&
  [ "$(file_sha256 "$MODDIR/backup/daemon-v355.orig")" = "$DAEMON_ORIG_SHA256" ] &&
  atomic_replace "$cache" "$target" 0700 || log -p w -t SIFix "Skipped daemon restore"

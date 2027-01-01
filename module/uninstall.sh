#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/helper.sh" || exit 1

restore_verified() {
  bak="$MODDIR/backup/$1"
  [ -f "$bak" ] && [ -f "$2" ] && [ -s "$bak.installed" ] || return 0
  before=$(stock_sha "$1") || return 1
  after=$(cat "$bak.installed")
  if [ -n "$after" ] && [ "$(file_sha256 "$2")" = "$after" ] &&
      [ "$(file_sha256 "$bak")" = "$before" ] && atomic_replace "$bak" "$2" "$3"; then
    return 0
  fi
  log -p w -t SIFix "Skipped $1: modified target, invalid backup or restore failure"
}

if [ -f "$SI_MOD/module.prop" ] && [ ! -d "$SI_MOD_UPD" ] &&
    [ "$(sed -n 's/^versionCode=//p' "$SI_MOD/module.prop" | tr -d '\r')" = 89 ]; then
  for abi in arm64-v8a armeabi-v7a x86 x86_64; do
    restore_verified "zygisk/$abi.so" "$SI_MOD/zygisk/$abi.so" 0644
  done
  restore_verified main.dex "$SI_MOD/main.dex" 0644
  restore_verified post-fs-data.sh "$SI_MOD/post-fs-data.sh" 0755
fi
if [ -f "$SI_CFG/.server_version" ] && [ "$(tr -d '\r\n' < "$SI_CFG/.server_version")" = 355 ]; then
  restore_verified daemon-v355.orig "$SI_CFG/bin/daemon-v355" 0700
fi

#!/usr/bin/env bash
# Only mock the patcher, Android ownership/labels and paths. All copies and hashes are real.
set -eu
module=$(cd "$(dirname "$0")/../module" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p mod live tmp cfg/bin
export MODPATH="$PWD/mod" TMP_WORK="$PWD/tmp"
printf stock > live/main.dex
printf 'versionCode=89\n' > live/module.prop
printf 355 > cfg/.server_version
printf stock > cfg/bin/daemon-v355
digest=$(sha256sum live/main.dex | cut -d' ' -f1)
sed -e "s|^SI_MOD=.*|SI_MOD=./live|" -e "s|^SI_MOD_UPD=.*|SI_MOD_UPD=./pending|" \
    -e "s|^SI_CFG=.*|SI_CFG=./cfg|" -e "s/echo [a-f0-9]\{64\}/echo $digest/g" \
    "$module/helper.sh" > mod/helper.sh
cp "$module/uninstall.sh" mod/
. ./mod/helper.sh
chown() { :; }
chcon() { :; }
log() { :; }
ui_print() { :; }
export -f chown chcon log
build_target() { printf '%s' "$version" > "$3"; }
version=patched
patch_target main.dex live/main.dex 0644
patch_target daemon-v355.orig cfg/bin/daemon-v355 0700
[ "$(cat live/main.dex)" = patched ]
[ "$(cat mod/backup/main.dex)" = stock ]
bash ./mod/uninstall.sh
[ "$(cat live/main.dex)" = stock ]
[ "$(cat cfg/bin/daemon-v355)" = stock ]
patch_target main.dex live/main.dex 0644
patch_target daemon-v355.orig cfg/bin/daemon-v355 0700
printf broken > mod/backup/daemon-v355.orig
printf modified > live/main.dex
bash ./mod/uninstall.sh
[ "$(cat live/main.dex)" = modified ]
[ "$(cat cfg/bin/daemon-v355)" = patched ]
if patch_target main.dex live/main.dex 0644; then exit 1; fi
[ "$(cat live/main.dex)" = modified ]
printf patched > live/main.dex
version=upgrade
TOUCHED_LIST=./missing/list
if patch_target main.dex live/main.dex 0644 2>/dev/null; then exit 1; fi
[ "$(cat live/main.dex)" = patched ]
TOUCHED_LIST=./tmp/rollback
patch_target main.dex live/main.dex 0644
[ "$(cat live/main.dex)" = upgrade ]
abort() { exit 42; }
(rollback_and_abort failure) || [ "$?" = 42 ]
[ "$(cat live/main.dex)" = patched ]
[ "$(cat mod/backup/main.dex.installed)" = "$(file_sha256 live/main.dex)" ]
echo "Install, upgrade, guarded uninstall and rollback checks passed"

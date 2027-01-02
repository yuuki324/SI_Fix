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

# Verify pre-manifest v1.0.0 / v1.0.1 structural probe acceptance & tamper rejection
mkdir -p tmp
TOUCHED_LIST=./tmp/rollback2
rm -f mod/backup/main.dex.installed
printf legacy_custom > live/main.dex
build_target() {
  if [ "$2" = "live/main.dex" ]; then return 10; fi
  printf '%s' "$version" > "$3"
}
version=v103_next
patch_target main.dex live/main.dex 0644
[ "$(cat live/main.dex)" = v103_next ]
[ "$(cat mod/backup/main.dex.installed)" = "$(file_sha256 live/main.dex)" ]

rm -f mod/backup/main.dex.installed
printf foreign_tamper > live/main.dex
build_target() {
  if [ "$2" = "live/main.dex" ]; then return 2; fi
  printf '%s' "$version" > "$3"
}
if patch_target main.dex live/main.dex 0644; then exit 1; fi
[ "$(cat live/main.dex)" = foreign_tamper ]

# Verify actual GitHub Release v1.0.0 & v1.0.1 digest recognition (even without .installed or with stale .installed)
known_previous main.dex d8bafa8df0a010887a001b18ebd85080ce943d05a130abeca9fb8ef606a28e36 mod/backup/main.dex live/main.dex
known_previous daemon-v355.orig 5191a0d827de24887815acc3c82dd0a6e12ac9a2c11ef528389d27aee67d70b8 mod/backup/daemon-v355.orig cfg/bin/daemon-v355
printf stale_digest > mod/backup/main.dex.installed
known_previous main.dex 88587d5b0d96d32a9486384f6fd3d8f32a464329800904c6d720a0881f9ce36d mod/backup/main.dex live/main.dex
known_previous daemon-v355.orig d4d86058b052bea5676d79497b1b0f84416a0fb75cace6804412da5cc4a3e03b mod/backup/daemon-v355.orig cfg/bin/daemon-v355
known_previous post-fs-data.sh 54aa92d3c9041701ebd2dacbc6d7a9fcb6f7b7e9dfacf9928370dd4bed65392d mod/backup/post-fs-data.sh live/post-fs-data.sh

echo "Install, upgrade, guarded uninstall and rollback checks passed"

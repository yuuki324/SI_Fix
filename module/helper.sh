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

stock_sha() {
  case "$1" in
    main.dex) echo a407674bba778267bac3d50bbdf528fa72fc219f46ef0463ad91bc58a56e82b9 ;;
    daemon-v355.orig) echo ce07241dfd81e4e3617256574af65117c44d7966d24892623176397e2b9db206 ;;
    post-fs-data.sh) echo 5a6593e070a1b6c3a36304d1ec758c85ee62b144d06ea29cc2f5553ba7e1069d ;;
    zygisk/arm64-v8a.so) echo 5b904241f9a4e226e0ec53b40599945845c9db5044672ad9c56d7c6301239fee ;;
    zygisk/armeabi-v7a.so) echo 3dc3a70cc2cfdf2dd5170d448db509c670ac64664a23f9f06ce89230b2a1e291 ;;
    zygisk/x86.so) echo 0a94c81ba1a20ba4eeddc344c517f2e3eaffd0cb952cb4bcf957772b32870dc0 ;;
    zygisk/x86_64.so) echo 32b8c6c23c8d634e8325373fd75401fb4627ccc5b0defa4381f93f35d902b30c ;;
    *) return 1 ;;
  esac
}

# Both add-ons use the same module id. Older builds had no per-file installation manifest.
# Include official GitHub Release (v1.0.0 / v1.0.1) and local build digests, plus a structural
# patcher probe strictly for pre-manifest installations (when $backup.installed is absent).
known_previous() {
  case "$1:$2" in
    main.dex:d8bafa8df0a010887a001b18ebd85080ce943d05a130abeca9fb8ef606a28e36|\
    main.dex:e0f30100e2dbaa371fd20b6a2320ed933a0b8115b149326e80aca0540db31df3|\
    main.dex:88587d5b0d96d32a9486384f6fd3d8f32a464329800904c6d720a0881f9ce36d|\
    main.dex:976eddd13f46873dbe09ee56467f78f3eff6c2b874e9929ac6d33b68cd534648|\
    main.dex:627381cdf300e7e52bb30b872e838c5a130db95a6318873580865d63bb6a87ec|\
    main.dex:1a7fcbbf24cb4073f29f8bd29a8a634b7db50ab7a2cb5f0263fb7644fc93ddff|\
    main.dex:22beaf1a32731c17b837b4e64cb7853a89af478b18a085b37618133bccc00bc4|\
    main.dex:d6e3f5d4e4e1e4f5fbbc515f63c2f3de052e1d44e45e86f5069b3dcc6c672b82|\
    main.dex:02c8b09a292b28559f649354534bb96e2502dfaa62697f7958b35d6784706e50) return 0 ;;
    daemon-v355.orig:5191a0d827de24887815acc3c82dd0a6e12ac9a2c11ef528389d27aee67d70b8|\
    daemon-v355.orig:9cf0d2516ae8335600760072ba95caf135bc705d1309095a74425ac9f4d6924e|\
    daemon-v355.orig:d4d86058b052bea5676d79497b1b0f84416a0fb75cace6804412da5cc4a3e03b|\
    daemon-v355.orig:3cece19e085c7c04cbe9482e541dff274a1ed091ea7a8c1cd286daf176f70737|\
    daemon-v355.orig:14399563f535a3d00a7da575f6187006eb0bdf07c40374ae68046db0d645964a|\
    daemon-v355.orig:9450edfa69d33e2524a7d5d6390b211a8478e200abfb33349f28b92074074d61) return 0 ;;
    post-fs-data.sh:54aa92d3c9041701ebd2dacbc6d7a9fcb6f7b7e9dfacf9928370dd4bed65392d) return 0 ;;
  esac
  if [ -s "$3.installed" ]; then
    [ "$(cat "$3.installed")" = "$2" ]
    return $?
  fi
  case "$1" in
    main.dex|daemon-v355.orig|zygisk/*.so)
      if [ -n "$4" ] && [ -f "$4" ]; then
        rm -f "$TMP_WORK/probe"
        if build_target "$1" "$4" "$TMP_WORK/probe" >/dev/null 2>&1; then
          rc=0
        else
          rc=$?
        fi
        rm -f "$TMP_WORK/probe"
        [ "$rc" -eq 10 ] || [ "$rc" -eq 11 ]
        return $?
      fi
      ;;
  esac
  return 1
}

# Only rename a verified copy with the correct label. Unlabelled test filesystems lack ls -Z.
atomic_replace() (
  src=$1 dst=$2 mode=$3 tmp="$2.patchtmp.$$"
  trap 'rm -f "$tmp"' EXIT
  [ -f "$dst" ] && [ ! -L "$dst" ] || exit 1
  cp -f "$src" "$tmp" && chown 0:0 "$tmp" && chmod "$mode" "$tmp" || exit 1
  if ! chcon --reference="$dst" "$tmp" 2>/dev/null; then
    ctx=$(ls -Z "$dst" 2>/dev/null)
    ctx=${ctx%% *}
    case "$ctx" in
      *:*:*) chcon "$ctx" "$tmp" || exit 1 ;;
      *) [ ! -e /sys/fs/selinux/enforce ] || exit 1 ;;
    esac
  fi
  cmp -s "$src" "$tmp" && mv -f "$tmp" "$dst"
)

TOUCHED_LIST="$TMP_WORK/touched.list"
RB_IDX=0
snapshot_and_record() {
  RB_IDX=$((RB_IDX + 1))
  RB="$TMP_WORK/rb.$RB_IDX"
  cp -f "$1" "$RB" && cmp -s "$1" "$RB" &&
    printf '%s|%s|%s\n' "$RB" "$1" "$2" >> "$TOUCHED_LIST"
}

save_metadata() {
  if [ -f "$1" ]; then
    snapshot_and_record "$1" "$2"
  else
    printf '%s|%s|%s\n' NEW "$1" "$2" >> "$TOUCHED_LIST"
  fi
}

rollback_and_abort() {
  failed=0
  if [ -f "$TOUCHED_LIST" ]; then
    while IFS='|' read -r rb target mode; do
      [ -n "$target" ] || continue
      if [ "$rb" = NEW ]; then
        rm -f "$target" || failed=1
      else
        atomic_replace "$rb" "$target" "$mode" || failed=1
      fi
    done < "$TOUCHED_LIST"
  fi
  if [ "$failed" -ne 0 ]; then
    ui_print "! Incomplete rollback. Recovery snapshots retained in $TMP_WORK"
  else
    rm -rf "$TMP_WORK"
  fi
  abort "$1"
}

recover_daemon() (
  old="$SI_MOD/backup/daemon-v355.orig"
  if [ "$(file_sha256 "$old")" = "$DAEMON_ORIG_SHA256" ]; then
    cp -f "$old" "$1"
    exit $?
  fi
  pm path moe.shizuku.redirectstorage 2>/dev/null | tr -d '\r' > "$TMP_WORK/apks"
  while IFS= read -r line; do
    apk=${line#package:}
    if [ -f "$apk" ] && unzip -p "$apk" assets/arm64-v8a/daemon > "$1" 2>/dev/null &&
        [ "$(file_sha256 "$1")" = "$DAEMON_ORIG_SHA256" ]; then
      exit 0
    fi
  done < "$TMP_WORK/apks"
  exit 1
)

# Always rebuild from verified stock. Refuse to replace any unrecognized live file.
patch_target() {
  key=$1 live=$2 perm=$3
  backup="$MODPATH/backup/$key"
  out="$TMP_WORK/new"
  expected=$(stock_sha "$key") || return 1
  current=$(file_sha256 "$live")
  [ -n "$current" ] && [ ! -L "$live" ] && [ ! -L "$backup" ] || return 1
  mkdir -p "$(dirname "$backup")" || return 1
  if [ "$(file_sha256 "$backup")" != "$expected" ]; then
    if [ "$current" = "$expected" ]; then
      cp -f "$live" "$backup.tmp" || return 1
    elif [ "$key" = daemon-v355.orig ]; then
      recover_daemon "$backup.tmp" || return 1
    else
      ui_print "! $key: verified original missing, reinstall stock before updating"
      return 1
    fi
    [ "$(file_sha256 "$backup.tmp")" = "$expected" ] &&
      chmod 0600 "$backup.tmp" && mv -f "$backup.tmp" "$backup" || return 1
  fi
  rm -f "$out"
  build_target "$key" "$backup" "$out" || return 1
  [ -s "$out" ] || return 1
  patched=$(file_sha256 "$out")
  [ -n "$patched" ] && [ "$patched" != "$expected" ] || return 1
  if [ "$current" != "$expected" ] && [ "$current" != "$patched" ] &&
      ! known_previous "$key" "$current" "$backup" "$live"; then
    ui_print "! $key: unrecognized modification, preserving current file"
    return 1
  fi
  save_metadata "$backup.installed" 0600 &&
    printf '%s\n' "$patched" > "$backup.installed" || return 1
  if [ "$key" = daemon-v355.orig ]; then
    mkdir -p "$MODPATH/cache" && chmod 0700 "$MODPATH/cache" &&
      save_metadata "$MODPATH/cache/daemon-v355" 0700 &&
      save_metadata "$MODPATH/cache/daemon-v355.sha256" 0600 &&
      cp -f "$out" "$MODPATH/cache/daemon-v355" &&
      cmp -s "$out" "$MODPATH/cache/daemon-v355" &&
      printf '%s\n' "$patched" > "$MODPATH/cache/daemon-v355.sha256" || return 1
  fi
  if [ "$current" != "$patched" ]; then
    [ "$(file_sha256 "$live")" = "$current" ] &&
      snapshot_and_record "$live" "$perm" &&
      atomic_replace "$out" "$live" "$perm" || return 1
  fi
  ui_print "- $key verified"
}

build_target() (
  case "$1" in
    post-fs-data.sh)
      while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
          'chmod 700 "$MODDIR"/starter')
            printf '%s\n' \
              'FIX_DIR="/data/adb/modules/si-v29-compat-fix"' \
              'if [ -f "$FIX_DIR/post-fs-data.sh" ] && [ ! -f "$FIX_DIR/disable" ] && [ ! -f "$FIX_DIR/remove" ]; then' \
              '  /system/bin/sh "$FIX_DIR/post-fs-data.sh"' \
              'fi' \
              "$line"
            ;;
          'og -p w '*) printf 'l%s\n' "$line" ;;
          *) printf '%s\n' "$line" ;;
        esac
      done < "$2" > "$3"
      ;;
    daemon-v355.orig) run_patcher "$MODPATH/patcher.dex" patch-daemon "$2" "$MODPATH/compat_server.dex" "$3" ;;
    main.dex) run_patcher "$MODPATH/patcher.dex" patch-main-dex "$2" "$MODPATH/compat_main.dex" "$3" ;;
    zygisk/*.so) abi=${1##*/}; run_patcher "$MODPATH/patcher.dex" patch-so "${abi%.so}" "$2" "$3" ;;
  esac
)

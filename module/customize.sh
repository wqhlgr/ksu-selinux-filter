#!/system/bin/sh
SKIPUNZIP=0

ui_print "- Installing KSU SELinux Oracle Filter v2.0.1 (by wqhlgr)"

ARCH_ABI="$(getprop ro.product.cpu.abi)"
KVER="$(uname -r)"
ui_print "- Arch: $ARCH_ABI"
ui_print "- Kernel: $KVER"

case "$ARCH_ABI" in
  arm64*) ;;
  *)
    abort "! Only arm64-v8a devices are supported."
    ;;
esac

detect_ko() {
  _mm="$(echo "$KVER" | sed -n 's/^\([0-9]*\.[0-9]*\)\..*/\1/p')"
  _av="$(echo "$KVER" | sed -n 's/.*-\(android[0-9]*\)-\([0-9]*\).*/\1/p')"
  _kg="$(echo "$KVER" | sed -n 's/.*-\(android[0-9]*\)-\([0-9]*\).*/\2/p')"

  if [ -n "$_av" ] && [ -n "$_mm" ]; then
    if [ -n "$_kg" ] && [ -f "$MODPATH/ko/${_av}-${_mm}-kg${_kg}.ko" ]; then
      echo "$MODPATH/ko/${_av}-${_mm}-kg${_kg}.ko"
      return 0
    fi
    if [ -f "$MODPATH/ko/${_av}-${_mm}.ko" ]; then
      echo "$MODPATH/ko/${_av}-${_mm}.ko"
      return 0
    fi
  fi
  if [ -f "$MODPATH/selinux_filter.ko" ]; then
    echo "$MODPATH/selinux_filter.ko"
    return 0
  fi
  return 1
}

MATCHED_KO="$(detect_ko || true)"
if [ -z "$MATCHED_KO" ]; then
  ui_print "! No matching prebuilt .ko found for kernel: $KVER"
  if [ -d "$MODPATH/ko" ]; then
    ui_print "! Available KMIs in package:"
    for _f in "$MODPATH"/ko/*.ko; do
      [ -f "$_f" ] && ui_print "    - $(basename "$_f" .ko)"
    done
  fi
  abort "! Unsupported KMI. Build via GitHub Actions or place matching .ko in ko/."
fi

ui_print "- Matched kernel module: $(basename "$MATCHED_KO")"

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
[ -f "$MODPATH/bin/sepolicy-diff" ] && set_perm "$MODPATH/bin/sepolicy-diff" 0 0 0755

ui_print "- Dynamic policy-diff engine ready. Reboot to activate, or tap Action to hot-load."

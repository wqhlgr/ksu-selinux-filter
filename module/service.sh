#!/system/bin/sh
# Re-sync dynamic policy diff after boot modules (Zygisk/LSPosed/etc.) inject SELinux rules.
# Performs an immediate late_start sync plus delayed post-boot_completed re-syncs in background
# to catch late-initializing modules without keeping a persistent daemon running.
MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
MODNAME="selinux_filter"
PARAM="/sys/module/${MODNAME}/parameters/rules"
DIFFBIN="$MODDIR/bin/sepolicy-diff"
BASE_DESC="无锁原生透传 SELinux 动态差异过滤（by wqhlgr）：自动对比出厂与实时策略，10 路探针隔离 App 视图，已自动关闭内置 feature 4。"

sync_rules() {
  if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null && [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
    "$DIFFBIN" --apply "$PARAM" 2>/dev/null || true
    STAT="$(head -n 1 "$PARAM" 2>/dev/null)"
    if [ -n "$STAT" ] && [ -f "$PROP" ]; then
      sed -i "s#^description=.*#description=[已生效 (${STAT})] ${BASE_DESC}#" "$PROP" 2>/dev/null || true
    fi
  fi
}

if [ -x /data/adb/ksud ]; then
  /data/adb/ksud feature set 4 0 >/dev/null 2>&1 || true
fi

# 1. Immediate sync at late_start
sync_rules

# 2. Delayed post-boot_completed re-syncs (exits cleanly once done)
(
  _i=0
  while [ "$_i" -lt 60 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    sleep 2
    _i=$((_i + 1))
  done

  sleep 3
  grep -qE "^${MODNAME} " /proc/modules 2>/dev/null || exit 0
  sync_rules

  sleep 10
  grep -qE "^${MODNAME} " /proc/modules 2>/dev/null || exit 0
  sync_rules
) </dev/null >/dev/null 2>&1 &

exit 0

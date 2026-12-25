#!/system/bin/sh
# Re-sync dynamic policy diff after all boot modules (Zygisk/LSPosed/etc.) have injected their SELinux rules
MODDIR="${0%/*}"
PROP="$MODDIR/module.prop"
MODNAME="selinux_filter"
PARAM="/sys/module/${MODNAME}/parameters/rules"
DIFFBIN="$MODDIR/bin/sepolicy-diff"
BASE_DESC="无锁原生透传 SELinux 动态差异过滤（by wqhlgr）：自动对比出厂与实时策略，10 路探针隔离 App 视图，已自动关闭内置 feature 4。"

if [ -x /data/adb/ksud ]; then
  /data/adb/ksud feature set 4 0 >/dev/null 2>&1 || true
fi

if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null && [ -x "$DIFFBIN" ] && [ -w "$PARAM" ]; then
  "$DIFFBIN" --apply "$PARAM" 2>/dev/null || true
  STAT="$(head -n 1 "$PARAM" 2>/dev/null)"
  if [ -n "$STAT" ] && [ -f "$PROP" ]; then
    sed -i "s|^description=.*|description=[已生效 | ${STAT}] ${BASE_DESC}|" "$PROP" 2>/dev/null || true
  fi
fi
exit 0

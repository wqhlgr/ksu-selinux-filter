#!/system/bin/sh
MODNAME="selinux_filter"

if grep -qE "^${MODNAME} " /proc/modules 2>/dev/null; then
  rmmod "$MODNAME" 2>/dev/null || true
fi
exit 0

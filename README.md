# KSU SELinux Oracle Filter (`ksu_selinux_filter`)

- **作者 / Author**: `wqhlgr`
- **版本 / Version**: `v2.0.3` (`versionCode=203`)
- **适用环境**: 官方 KernelSU 及衍生分支（如 FinaSU），支持 Android 12~17 全系列 GKI KMI 自动匹配加载（arm64-v8a）

## 模块简介

面向官方 KernelSU 的**无锁原生透传 + 动态策略差异驱动** SELinux 过滤模块，以独立内核模块（LKM）+ 9 KB 静态差异引擎形式运行，无需人工预设黑名单，支持随时安装、卸载及 KernelSU Manager Action 一键热开关：

1. **零预设自动策略差异引擎（`bin/sepolicy-diff`，v2.0.0 新增，v2.0.3 加固）**：
   - 开机 `post-fs-data.sh` 与 `service.sh` 阶段自动对比系统只读分区出厂二进制策略（`/{odm,vendor,system,system_ext,product}/etc/selinux/precompiled_sepolicy` 及 `/sepolicy`，无则自动回退扫描 `/data/adb/modules/*/sepolicy.rule` 并保底保留 `system_server execmem` 脏边遮罩）与内核实时 `/sys/fs/selinux/policy`；
   - `service.sh` 在 `late_start` 立即同步后，后台等待 `sys.boot_completed=1` 并延迟二次复扫（+3s / +10s 后自然退出，无常驻进程），兜住晚注入策略的 Zygisk / LSPosed 模块；
   - **自动提取全部新增自定义类型**（`T_live - T_stock`）：使用 `CLEAR_ALL` 精确差异模式，仅屏蔽确实不存在于出厂策略的新增类型（无论 KernelSU、Magisk、APatch、任意 LSPosed / Zygisk / 第三方魔改模块），保留 OEM 原厂自带类型（如部分 ROM 出厂内置的 `su`），避免误返 `-EINVAL` 触发检测器 oracle 不可信判定（`ACCESS_UNAVAILABLE`），同时仍通过脏边规则过滤针对原生类型的全部新增权限（如 `zygote -> su`）；
   - **自动提取全部原生类型间新增脏规则**（`AVTAB_live - AVTAB_stock` + `type_attr_map` 等效展开）：支持 ver 20~34（含 ver 33 压缩 filename_trans），自动展开通过 attribute 或 `typeattribute` 授权的新增权限位并消除原厂属性授权导致的误报，内核规则表扩容至 256 类型 / 512 边，且关键检测域（`system_server`、`zygote`、`shell`、`su` 等）优先排序防止被截断；
   - 通过 root 只读/只写接口 `/sys/module/selinux_filter/parameters/rules`（`0600`）双缓冲原子切换进内核，热路径 100% 无锁零等待，支持随时在线重算同步而无需卸载 `.ko`。
2. **10 路无锁原生透传探针（仅对普通应用 UID `uid % 100000 >= 10000` 生效）**：
   - `sel_write_context` / `sel_write_create` / `sel_write_relabel` / `sel_write_user` / `sel_write_member`：原地等长替换动态类型表中的所有新增类型并交由原生内核返回 `-EINVAL`；
   - `sel_write_access`（`kretprobe`）：入口净化新增类型，返回时按动态脏边表清除新增权限位，并将 App 可见的 `avd.seqno` 同步归一化为 `1`；
   - `selinux_setprocattr`（覆盖 `/proc/self/attr/{current,exec,fscreate,sockcreate,keycreate}`）；
   - `selinux_inode_setxattr`（校验 `name == "security.selinux"`，自动兼容 Linux 5.10 与 5.15+ 的参数偏移）；
   - `selinux_setselfattr`（覆盖 Linux 6.8+ 的 `lsm_set_self_attr` 系统调用）；
   - `sel_open_handle_status`（`kretprobe`）：完全放行原生 `sel_open_handle_status`（保留原生 `status_lock`、`wchan` 与全部原生 `read`/`mmap` ABI 校验），仅在返回给 App 时将 `filp->private_data` 指向预分配的只读初始状态页（按内核版本精确对齐原厂值：Linux `< 6.10` 为 `sequence=0, policyload=0`，Linux `>= 6.10` 为 `sequence=4, policyload=1`，其余 `version=1, enforcing=1, deny_unknown=1`），完全不动内核全局状态、对 root 与系统守护进程零影响。
3. **自动解除冲突**：针对内置 PR#4094 `selinux_hide` 的衍生版（如 FinaSU），启动与 Action 加载前自动执行 `/data/adb/ksud feature set 4 0` 关闭冲突特性；纯官方版本自动忽略。
4. **多 GKI KMI 自动匹配**：按 `uname -r` 自动匹配 `ko/<kmi>.ko`（支持 `android12-5.10` 至 `android17-6.18-kg6` 共 9 个 KMI），优先使用 `ksud insmod` 自动适配小版本 `vermagic`。

## 全系列 GKI 一键云编译（GitHub Actions）

本仓库内置 `.github/workflows/build-release.yml`，直接复用 KernelSU 官方同款 `ghcr.io/ylarod/ddk-min` 轻量容器矩阵：

## 本地单版本编译

- 标准 GKI 内核目录编译：`make -C src KDIR=<kernel_build_dir> CC=clang`
- 静态差异工具编译：`clang --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Os -ffreestanding -fno-builtin -fno-stack-protector tools/sepolicy_diff.c -o module/bin/sepolicy-diff`
- Android 17 GKI `6.18.21`（KG5）零头文件快速编译：`./build_gki618.sh`

## 安装与使用

- **安装**：在 KernelSU / FinaSU 管理器中直接刷入 `ksu-selinux-filter-v2.0.3-universal.zip`，重启生效，或点击模块卡片 **Action** 即时热加载并同步策略差异。
- **热开关**：点击 **Action** 在「热卸载 / 热加载并同步」间切换，模块描述栏实时显示匹配的 KMI 及生效的动态规则数量（`types=N edges=M`）。
- **查看当前动态规则（root）**：`cat /sys/module/selinux_filter/parameters/rules`
- **手动在线重同步规则（root）**：`/data/adb/modules/ksu_selinux_filter/bin/sepolicy-diff --apply /sys/module/selinux_filter/parameters/rules`
- **卸载**：在管理器点击卸载，`uninstall.sh` 自动执行 `rmmod selinux_filter` 清理钩子。

## 致谢与协议

- 感谢 [Lun-OS](https://github.com/Lun-OS) 的启发与相关工作支持。
- 多版本 GKI 云编译环境基于 [Ylarod/ddk](https://github.com/Ylarod/ddk)（`ghcr.io/ylarod/ddk-min`）。
- 本项目采用 [GPL-2.0](LICENSE) 开源协议。

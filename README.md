# KSU SELinux Oracle Filter (`ksu_selinux_filter`)

- **作者 / Author**: `wqhlgr`
- **版本 / Version**: `v1.3.0` (`versionCode=130`)
- **适用环境**: 官方 KernelSU 及衍生分支（如 FinaSU），支持 Android 12~17 全系列 GKI KMI 自动匹配加载（arm64-v8a）

## 模块简介

面向官方 KernelSU 的无锁原生透传 SELinux 上下文过滤模块，以独立内核模块（LKM）形式运行，支持随时安装、卸载及 KernelSU Manager Action 一键热开关：

1. **精准过滤、零伪造（10 路探针全覆盖，仅作用于普通应用 UID）**：通过 `kprobe` / `kretprobe` 挂载以下 10 个 SELinux 内核入口，仅对普通应用 UID（`uid % 100000 >= 10000`，含主用户、多用户/工作空间及 `app_zygote`）生效，root 与系统守护进程（`servicemanager`、`system_server`、`init` 等）100% 透传、不改内核全局状态：
   - `sel_write_context` / `sel_write_create` / `sel_write_relabel` / `sel_write_user` / `sel_write_member`：原地等长替换 19 项敏感自定义类型（`ksu`、`ksu_file`、`magisk`、`magisk_file`、`apatch`、`apatch_file`、`su`、`su_file`、`lsposed_file`、`unshare_lock_file`、`yukizygisk_file`、`zygisk_file`、`xposed_file`、`xposed_data`、`droidspacesd`、`msd_daemon`、`msd_app`、`adbroot`、`kp`）并由原生内核返回 `-EINVAL`；
   - `sel_write_access`（`kretprobe`）：入口净化 19 项自定义类型；返回时仅针对 5 条常见原生类型脏策略边（`system_server/zygote execmem`、`system_server -> apk_data_file execute`、`zygote -> adb_data_file search`、`zygote -> system_lib_file execmod`）清除对应单个权限位，并将 App 可见的 `avd.seqno` 同步归一化为 `1`；
   - `selinux_setprocattr`（覆盖 `/proc/self/attr/{current,exec,fscreate,sockcreate,keycreate}`）；
   - `selinux_inode_setxattr`（校验 `name == "security.selinux"`，自动兼容 Linux 5.10 与 5.15+ 的参数偏移）；
   - `selinux_setselfattr`（覆盖 Linux 6.8+ 的 `lsm_set_self_attr` 系统调用）；
   - `sel_open_handle_status`（`kretprobe`）：完全放行原生 `sel_open_handle_status`（保留原生 `status_lock`、`wchan` 与全部原生 `read`/`mmap` ABI 校验），仅在返回给 App 时将 `filp->private_data` 指向模块预分配的只读初始状态页（`version=1, sequence=4, enforcing=1, policyload=1, deny_unknown=1`）。
2. **原生透传所有侧信道**：
   - 不替换 `sel_handle_status_ops.open`、不加锁、不伪造策略树；
   - 非敏感上下文 100% 走原生内核路径，`sidtab_hash_stats`、`avc/cache_stats`、状态页 `mmap` ABI、`status.policyload == access.avd.seqno` 契约及跨 MLS 解析行为全部与原生内核一致。
3. **自动解除冲突**：针对内置了旧版 PR#4094 `selinux_hide` 的 KSU 衍生版（如 FinaSU），`post-fs-data.sh` 与 `action.sh` 会在加载 `.ko` 前自动执行 `/data/adb/ksud feature set 4 0` 关闭冲突功能；纯官方无此 feature 的版本会自动忽略。
4. **多 GKI KMI 自动匹配**：安装及开机脚本根据 `uname -r` 自动选择 `ko/<kmi>.ko`（支持 `android12-5.10`、`android13-5.10`、`android13-5.15`、`android14-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18-kg5`、`android17-6.18-kg6`），单版本包则自动回退 `selinux_filter.ko`。

## 全系列 GKI 一键云编译（GitHub Actions）

本仓库内置 `.github/workflows/build-release.yml`，直接复用 KernelSU 官方同款 `ghcr.io/ylarod/ddk-min` 轻量容器矩阵：

## 本地单版本编译

- 标准 GKI 内核目录编译：`make -C src KDIR=<kernel_build_dir> CC=clang`
- Android 17 GKI `6.18.21`（KG5）零头文件快速编译：`./build_gki618.sh`

## 安装与使用

- **安装**：在 KernelSU / FinaSU 管理器中直接刷入模块 ZIP，重启生效，或点击模块卡片 **Action** 即时热加载。
- **热开关**：点击 **Action** 在「热卸载 / 热加载」间切换，模块描述栏实时同步运行状态与匹配的 KMI。
- **卸载**：在管理器点击卸载，`uninstall.sh` 自动执行 `rmmod selinux_filter` 清理钩子。

## 致谢与协议

- 感谢 [Lun-OS](https://github.com/Lun-OS) 的启发与相关工作支持。
- 多版本 GKI 云编译环境基于 [Ylarod/ddk](https://github.com/Ylarod/ddk)（`ghcr.io/ylarod/ddk-min`）。
- 本项目采用 [GPL-2.0](LICENSE) 开源协议。

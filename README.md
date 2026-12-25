# KSU SELinux Oracle Filter (`ksu_selinux_filter`)

- **作者 / Author**: `wqhlgr`
- **版本 / Version**: `v1.2.0` (`versionCode=120`)
- **适用环境**: 官方 KernelSU 及衍生分支（如 FinaSU），支持 Android 12~17 全系列 GKI KMI 自动匹配加载（arm64-v8a）

## 模块简介

面向官方 KernelSU 的无锁原生透传 SELinux 上下文过滤模块，以独立内核模块（LKM）形式运行，支持随时安装、卸载及 KernelSU Manager Action 一键热开关：

1. **精准过滤、零伪造（9 探针全覆盖）**：通过 `kprobe` 挂载以下 9 个 SELinux 上下文入口，仅对普通应用 UID（`uid % 100000 >= 10000`，含主用户、多用户/工作空间及 `app_zygote`）检查内核缓冲区中的敏感上下文类型（`:ksu:`、`:ksu_file:`、`:magisk:`、`:magisk_file:`、`:apatch:`、`:apatch_file:`、`:su:`、`:su_file:`），原地替换为等长无效类型并交由原生内核路径返回 `-EINVAL`：
   - `sel_write_context` / `sel_write_access` / `sel_write_create` / `sel_write_relabel` / `sel_write_user` / `sel_write_member`
   - `selinux_setprocattr`（覆盖 `/proc/self/attr/{current,exec,fscreate,sockcreate,keycreate}`）
   - `selinux_inode_setxattr`（校验 `name == "security.selinux"`，自动兼容 Linux 5.10 与 5.15+ 的参数偏移）
   - `selinux_setselfattr`（覆盖 Linux 6.8+ 的 `lsm_set_self_attr` 系统调用）
2. **原生透传所有侧信道**：
   - 不 Hook `/sys/fs/selinux/status`（无 `mutex`、`wchan` 异常特征）；
   - 非敏感上下文 100% 走原生内核路径，`sidtab_hash_stats`、`avc/cache_stats`、`access` 的 `seqno` 及跨 MLS 解析行为与原生内核完全一致。
3. **自动解除冲突**：针对内置了旧版 PR#4094 `selinux_hide` 的 KSU 衍生版（如 FinaSU），`post-fs-data.sh` 与 `action.sh` 会在加载 `.ko` 前自动执行 `/data/adb/ksud feature set 4 0` 关闭冲突功能；纯官方无此 feature 的版本会自动忽略。
4. **多 GKI KMI 自动匹配**：安装及开机脚本根据 `uname -r` 自动选择 `ko/<kmi>.ko`（支持 `android12-5.10`、`android13-5.10`、`android13-5.15`、`android14-5.15`、`android14-6.1`、`android15-6.6`、`android16-6.12`、`android17-6.18-kg5`、`android17-6.18-kg6`），单版本包则自动回退 `selinux_filter.ko`。

## 全系列 GKI 一键云编译（GitHub Actions）

本仓库内置 `.github/workflows/build-release.yml`，直接复用 KernelSU 官方同款 `ghcr.io/ylarod/ddk-min` 轻量容器矩阵：

1. 将本目录推送到任意 GitHub 仓库；
2. 打开仓库 **Actions -> Build Universal GKI Module -> Run workflow**（或推送 `v*` 标签自动发布 Release）；
3. 约 2~3 分钟即可自动编译全部 9 个 GKI KMI 的 `.ko` 并打成一个通刷包 `ksu-selinux-filter-v1.2.0-universal.zip`（总大小约 50~60 KB）。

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

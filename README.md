# PS Portal 8.0.0 Q-HEN KMTB 工具

# ⚠️⚠️⚠️ 高危警告：修改前必读 / READ BEFORE USE ⚠️⚠️⚠️

> ## **除非你完全明白自己在做什么，并且具备拆机、拆焊 eMMC / 用外部编程器救砖的能力，否则不要运行 `unlock` 或 `restore` 的写入操作。**
>
> ## **这只是 PoC，只在作者这台 PS Portal 8.0.0（`bengal_515`，`8.0.0-20261116.r1-relkey-dwc-rel`）上验证能工作。**
>
> - `unlock` 和 `restore` 会通过 Keymaster TA 写入 RPMB 中的 KMTB，修改 bootloader 解锁状态、AVB user key 和 rollback index。
> - 错误的固件/构建、错误的 TA 地址、ROP/GOT 异常、写入中断或断电都可能让设备无法启动。
> - 本机没有公开的 EDL firehose、bootloader fastboot 或可用的软件救砖路径；严重变砖通常需要拆机、拆焊 eMMC 或使用外部 eMMC 读写/恢复设备。
> - 不要在没有本地 KMTB 备份并确认备份可读之前写入；不要把这个工具用于别的固件或别的设备。
> - 写入类命令默认拒绝执行；只有显式传入 `--i-understand-risk` 才会写入。
>
> **POC ONLY. USE AT YOUR OWN RISK. IF YOU BRICK IT, YOU MAY HAVE TO OPEN THE DEVICE AND DESOLDER THE eMMC TO RECOVER IT.**

## 用途定位与免责声明

本项目是面向上述特定 PS Portal 8.0.0 构建的**严格安全研究 Proof of Concept（PoC）**。

- 仅在自己拥有或明确获准测试的设备上使用。
- 它不是通用解锁服务或受支持的产品，不提供适配性、安全性或无砖保证。
- 写入类操作可能导致设备变砖、数据丢失、保修失效，或违反当地法律、平台规则及服务条款；使用者应自行承担全部责任。
- 作者不对任何设备损坏、数据损失或法律后果承担责任。
- 本仓库不包含设备绑定的 keyblob、明文 key、设备状态备份或用户数据；运行期在 `out/` 下生成的文件仅适用于生成它的设备。
- 本项目与 Sony、Qualcomm、Google 无关联，也未获其背书。基于本项目发布漏洞研究时，请遵循适用法律及厂商/平台披露要求。

## 概述

面向 PS Portal 8.0.0（`bengal_515`，`8.0.0-20261116.r1-relkey-dwc-rel`）的 KMTB（RPMB 中的 `ANDROID-BOOT!` DeviceInfo）备份、Q-HEN 解锁状态写入和还原工具。

整个工具目录是自包含的：TA 堆泄漏、地址发现、ROP 构造、KMTB 解析和设备端读写都从本目录加载，不依赖外部旧脚本目录。

每次命令结束后，工具会在清理阶段删除设备上的 `/data/local/tmp/qhen_kmtb` 和 `/data/local/tmp/kmtb_read`；下一次运行会自动重新部署 `qhen_kmtb`。其中 `/data/local/tmp/kmtb_read` 只是旧版本遗留文件的清理目标，本工具不调用也不依赖它（`kmraw` 的 `kmtb_read()` 是 Python 方法名，通过 `qhen_kmtb` 的 `K R` 命令读取 KMTB）。

## 文件

- `qhen_kmtb.py`：唯一主机端入口（备份 / 解锁 / 还原 / 状态 / 首次引导）。
- `qhen_kmtb`：唯一设备端 aarch64 二进制，同一进程同时提供：
  - QSEECom 原始 ROP 通道（`serve`）；
  - `K R`：通过 Keymaster TA 的 `READ_KM_DEVICE_STATE (0x202)` 读 4096 字节 KMTB；
  - `K W`：通过 `WRITE_KM_DEVICE_STATE (0x203)` 写 KMTB，并自动回读。
- `qhen_kmtb.c`：设备端二进制源码。
- `parse_kmtb.py`：完整 KMTB 解析器，也单独保留在工具目录。
- `testkey_rsa4096.avbpubkey`：Q-HEN 使用的 AOSP RSA-4096 AVB 公钥（1032 字节）。
- `lib/`：打包好的 ROP / TA 泄漏支持模块（`kmportal.py`、`kmbootstrap.py`、`kmraw.py`、`kmrop.py`、`kmropctx.py` 等）；`lib/kmbootstrap.py` 负责设备端 keyblob 的生成、泄漏、校验和缓存。
- `out/ecb_bothpad_blob.bin`：堆泄漏与读原语使用的 194 字节 AES-128-ECB keyblob（首次运行自动生成，设备绑定）。
- `out/ecb_bothpad_key.json`：对应明文的 dump（`key_hex`、`key_sha256`、`blob_sha256` 等元数据，同样首次运行自动生成）。
- `backups/`、`logs/`、`cache/`：运行时生成的主机本地快照、日志和 boot_id 地址缓存（初始可为空）。

## 依赖

- 主机 Python 模块只使用标准库、本目录内的 `lib/` 模块以及第三方 `cryptography`，不导入任何外部旧 `scripts` 目录。
- 设备绑定数据只有运行期生成的两类：`out/` 下的 AES keyblob/明文 key（每次都有本地 `blob_sha256`/`key_sha256` 校验和实时 ENCRYPT/DECRYPT probe）以及 `cache/boot_addresses.json`（按 boot_id/build 缓存）。它们不是随工具发布的静态输入；缺失、损坏、boot_id 变化或来自另一台设备时会自动重新泄漏/生成，不会导致跨设备不可用。

## 前置条件

1. 设备为 `8.0.0-20261116.r1-relkey-dwc-rel`、`ro.product.vendor.device=bengal_515`。
2. 当前已开机并取得临时 root（DirtyFrag / 设备上的 `/data/local/tmp/dfroot`），`/data/local/tmp/su 0 -c id` 返回 `uid=0`。
3. `android.hardware.security.keymint-service-qti` 正在运行（KMTB 的 RPMB listener 0x2000 由 HAL 持有）。
4. 主机 Python 安装了 `cryptography`。
5. 主机可使用 `adb`，并通过环境变量或参数提供设备 serial。

工具不执行提权，也不安装 Q-HEN 的 `init_boot` / `recovery` / `vbmeta` / `vbmeta_system`。它只改 KMTB 状态；Q-HEN Direct 安装和数据擦除仍需后续步骤。

## 用法

以下命令在工具目录执行；尖括号内容是占位符：

```powershell
$env:SERIAL = '<PORTAL_IP>:<ADB_PORT>'
# 如果 adb 不在 PATH，也可设置：$env:ADB = '<ADB_EXECUTABLE>'
$py = '<PYTHON_WITH_CRYPTOGRAPHY>'

# 状态（只读）
& $py -I .\qhen_kmtb.py status

# 首次运行（或 out/ 资产缺失/失效时）会自动执行：
#   GENERATE_KEY -> 操作对象 over-read 泄漏明文 key -> 实时 ENCRYPT/DECRYPT 验证 -> dump 到 out/

# 强制重新生成并 dump 一套新的 per-device blob/key（不读写 KMTB）
& $py -I .\qhen_kmtb.py bootstrap

# 备份当前 KMTB 到主机
& $py -I .\qhen_kmtb.py backup

# 检查将要写入的 Q-HEN 解锁目标，但不写设备
& $py -I .\qhen_kmtb.py unlock --dry-run

# 备份 -> 写入 Q-HEN 解锁状态 -> 回读验证
# 只有确认理解风险、能拆机/拆焊 eMMC 救砖时才加 --i-understand-risk
& $py -I .\qhen_kmtb.py unlock --i-understand-risk

# 还原：默认读取 backups/latest.json；也可指定文件
& $py -I .\qhen_kmtb.py restore --i-understand-risk
& $py -I .\qhen_kmtb.py restore --i-understand-risk --from .\backups\<BACKUP_FILE>
```

设备 serial 也可以用 `--serial <PORTAL_IP>:<ADB_PORT>` 传入；未设置 `SERIAL`/`--serial` 时工具会拒绝运行。`--adb` 优先取参数，其次取 `ADB` 环境变量，再尝试 PATH 中的 `adb` 或本机 Android SDK 路径。

其它可选参数：`--backup-dir`、`--log-dir`、`--refresh-addresses`、`--refresh-bootstrap`、`--skip-build-check`、`--i-understand-risk`。`--refresh-bootstrap` 可配合普通命令强制生成新的 keyblob/key；`--i-understand-risk` 只对真正的写入命令（非 dry-run 的 `unlock`、`restore`）必需。

## 泄漏 keyblob 的自动生成与验证

堆泄漏和任意读原语需要一对“KeyMint keyblob + 已知明文 AES key”。工具不再内置固定 blob，也不在源码中写死 AES key，首次运行自动完成：

1. 通过运行中的 KeyMint TA 发送 `GENERATE_KEY (0x2108)`，属性固定为：AES-128、ECB、`PURPOSE=[0,1]`、`PADDING=[64,1]`、`NO_AUTH_REQUIRED=1`、无 `APPLICATION_ID`，得到 194 字节 `KMKD` keyblob。TA 返回的 keyblob 本身由该设备的 KeyMint 主密钥包裹。
2. 用这份新 keyblob 作为目标执行操作对象越界读：先做 `S=O-0x1140` 几何的安全 selftest，再通过伪造 `GET_KEY_CHARACTERISTICS` 修改 `BUFLEN`，`FINISH` 得到堆窗口密文；随后用同一 keyblob 的 `PURPOSE=1` 操作在 TA 内解密，按 `AES_K(P)==C` 校验从窗口提取原始 16 字节 key。
3. 工具带有一组已验证的堆布局（`fill11+blocker+z2`、`fill12`、`fill8+blocker+z2` 等），按顺序尝试。预置布局在全新 TA 上通常一次成功；TA 被先前命令使用过后会回退到其它填充数量，避免依赖单一堆布局。
4. 生成后用普通 `BEGIN/UPDATE/FINISH` 的 ENCRYPT 与 DECRYPT 路径做实时 probe，确认 blob 可用且 key 匹配，再以临时文件加 `os.replace` 原子写入 `out/ecb_bothpad_blob.bin` 与 `out/ecb_bothpad_key.json`（含 `blob_sha256`、`key_sha256`）。
5. 后续运行会先校验本地文件、`blob_sha256`、`key_sha256` 并做实时 probe；文件缺失、损坏或 probe 不匹配时会自动重新生成。每次产生的临时 filler/blocker key 在操作结束后通过 `DELETE_KEY (0x210D)` 删除，只保留当前使用的 helper keyblob，避免 key 累积改变后续堆布局。

每台设备的 keyblob 不能跨设备使用，也不要把真实设备生成的 `out/` 文件当作通用资产分发；换设备时删除 `out/` 下的两份生成文件，让工具在目标设备上重新生成即可。

### Q-HEN 写入内容

`unlock` 读取当前 KMTB，保留其它全部原厂字节，只做：

```text
is_unlocked            0x00d  = 1
user_public_key_length 0x094  = 1032
user_public_key        0x098  = testkey_rsa4096.avbpubkey（2048 字节槽先清零）
rollback_index[32]     0x898  = 全 0
```

`is_unlock_critical` 保持原值（Q-HEN 的 `provision_unlock_and_testkey_with` 不设置它）。  
写入前强制保存 `kmtb_pre_unlock_*.bin` 并 `fsync`，写入后必须逐字节回读一致。`restore` 默认回到最近一次 `backup`/`pre_unlock` 保存的状态；恢复时请确认目标启动链与目标 KMTB 状态匹配。

## 偏移与重启

- KMTB 结构偏移是官方 ABL `DeviceInfo.h` 固定布局：`0x00d`、`0x094`、`0x098`、`0x898` 等；`parse_kmtb.py` 会解析完整字段。
- TA 的每次启动基址（image / libqsee / heap）**不是固定的**：工具每次对当前 boot_id 自动执行打包在 `lib/` 中的 TA 堆泄漏/读原语，自动得到这些基址，不能用旧启动的地址。当前启动中首次成功后，按 `/proc/sys/kernel/random/boot_id` 缓存，后续命令复用；重启后 boot_id 改变会自动重新泄漏。
- TA 内相对偏移（`qsee_is_sw_fuse_blown` 的 GOT `0x47188`、ret0 gadget `0x1c7c`、命令表项 `0x202 -> image+0x177d8` / `0x203 -> image+0x17adc`）是该固件构建专属常量。工具会校验构建号、ret0 gadget 字节和两个命令表 handler 指针，不匹配就拒绝执行。
- 每次操作临时把 `qsee_is_sw_fuse_blown` 的 GOT 槽指向 `mov w0,wzr; ret`，使 8.0.0 正常启动时已熔断的 SW fuse 检查通过；K R/K W 后先恢复该 GOT，再恢复 ROP handler/GOT 字段。
- **重启后**：KMTB 已写入的状态位于 RPMB，持久保留；但 DirtyFrag 临时 root 不持久，需先重新取得 root，再运行本工具。工具会自动重新泄漏/缓存当前启动的 TA 基址，无需手工改地址。

## 已验证范围与重要限制

- 已在真机验证：
  - 重启后新 boot_id 下自动泄漏当前 TA 基址并成功 `0x202` 读出 KMTB；
  - 同一 boot 内后续调用命中 boot_id 缓存；
  - 用与当前完全相同的 KMTB 字节执行 `restore`（0x203 写入路径），写后回读逐字节一致；
  - 所有临时 GOT/ROP 修改恢复验证通过，设备继续正常 Keymaster 操作。
- 只写 KMTB、未安装 Q-HEN testkey 启动链的状态下重启原厂启动的中间态尚未实测；如果要稳定进入 Q-HEN 环境，应完成 Q-HEN Direct 的 testkey 重签启动链。
- `restore` 到锁定 KMTB 时，如果当前已刷入 Q-HEN 的 testkey 签名启动链，下次启动会 AVB 失败；还原前确认启动链与目标状态匹配。
- 工具只操作 KMTB，不擦除 `metadata`/`userdata`，不修改 GPT、`init_boot`、`recovery`、`vbmeta`。

## 重新编译设备二进制

```powershell
$ndk = '<ANDROID_NDK_HOME>'
$clang = "$ndk\toolchains\llvm\prebuilt\<HOST_TAG>\bin\aarch64-linux-android21-clang.cmd"
& $clang -O2 -fPIE -pie -Wall -Wextra -o .\qhen_kmtb .\qhen_kmtb.c -ldl
```

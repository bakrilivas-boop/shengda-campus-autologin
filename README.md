# 郑州升达经贸管理学院 校园网自动认证与掉线重连工具

专为**郑州升达经贸管理学院**深澜（Srun，`http://218.198.32.106` / `https://renzheng.shengda.edu.cn`）校园网打造的极轻量后台自动登录与断线重连工具。平时事件驱动挂起并结合零发包被动健康感知，掉线、换网、合盖唤醒后毫秒级自适应重连，账号异常自动保护。

> 下载免安装绿色版或查看历史版本：👉 [**GitHub Releases**](https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest)

---

## 安装与使用（两种方式任选其一）

### 方式一：下载免安装绿色版（推荐，无需装 Python）

1. 打开 [**Releases 页面**](https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest)，同时下载最新的 `shengda-campus-autologin-win64-*.zip` 与 `SHA256SUMS.txt`（已剥离冗余 OpenSSL 加密库，压缩包约 `6.25 MB`）。
2. **先核对 SHA-256 校验值**再解压到固定文件夹（如 `D:\Tools\校园网`，不要直接在压缩包内运行）：
   ```powershell
   Get-FileHash .\shengda-campus-autologin-win64-*.zip -Algorithm SHA256
   Get-Content .\SHA256SUMS.txt
   ```
   确认两侧 64 位 SHA-256 值完全一致后，再右键解压；开源免安装 EXE 未购买商业数字签名，若系统弹出安全提示，请务必确认 SHA-256 与官方 Release 一致后再决定放行。
3. **首次配置账号**：双击 `1_配置账号.bat`，核对或确认目标网关（默认 `http://218.198.32.106`，可选经系统 CA 校验的 `https://renzheng.shengda.edu.cn`）后，按提示输入**学号**和**校园网密码**（输入密码时屏幕不回显字符，输完直接按回车）。
4. **启动后台保活**：双击 `2_启动后台保活.bat`，程序会在后台无窗口静默运行，掉线自动重连。
5. **（可选）开启开机自启**：双击 `5_开启开机自启.bat`，以后每次开机自动在后台运行，无需管理员权限、笔记本用电池也能跑。

---

### 方式二：源码运行（需 Python 3.10+，零第三方依赖）

完全使用 Python 标准库编写，不需要 `pip install` 任何第三方包，即使刚装好系统、连不上外网也能用。

1. 确认电脑已安装 **Python 3.10 及以上版本**（推荐从 [python.org](https://www.python.org/downloads/) 安装，安装界面务必勾选底部 **`Add python.exe to PATH`**）。
2. 在本仓库右上角点击绿色的 **`<> Code`** → **`Download ZIP`** 并解压（或执行 `git clone https://github.com/bakrilivas-boop/shengda-campus-autologin.git`）。
3. 按与上面相同的顺序操作：双击 `1_配置账号.bat` → 双击 `2_启动后台保活.bat` →（可选）双击 `5_开启开机自启.bat`。

---

## 核心特性与设计说明

- **极轻量模块化内核（`srun_core/`）**：使用 Python 内置 `_md5`/`_sha1`/`_sha2` C 模块实现全部协议加密与 HMAC-MD5，启动与守护路径完全不加载 `ssl`、`hashlib`、`hmac`、`urllib.request`、`http.client`、`logging`、`argparse` 等重型模块；便携版彻底移除 `libcrypto-3.dll`（`5.11 MB`），并在进入稳态睡眠后自动整理进程工作集内存（`EmptyWorkingSet`）。
- **四合一 Win32 内核事件总线 + 零发包被动感知**：同时监听网卡/IP/路由变化（`NotifyIpInterfaceChange`、`NotifyRouteChange2`）、系统休眠唤醒（`PowerRegisterSuspendResumeNotification`）、配置文件修改与优雅停止事件。稳态在线期间结合 `GetTcpStatistics` 与 Windows NCSI 状态判断网络健康度，免发冗余 HTTP 心跳并将稳态检测间隔自适应拉长（最高 300 秒）；离校连续不可达时自动挂起定时轮询（切回校园网立即恢复）。
- **0ms 首探、12 秒 Keep-Alive 防过期与精准物理网卡过滤**：网络恢复后立即执行 0ms 首探并按 `(0, 30, 80, 200, 450)ms` 自适应重连；针对校园网网关 `15s` 空闲超时特性，在 `12s` 主动回收旧连接消除死连接双发；基于 `GetAdaptersAddresses` 过滤 `Sangfor aTrust VNIC`、`Wi-Fi Direct`、`VMware`、Clash TUN 等虚拟网卡，优先走真实物理网卡。
- **零 OpenSSL 的原生 WinHTTP HTTPS 支持**：需要传输加密时，可将网关配置为 `https://renzheng.shengda.edu.cn`（注意：`218.198.32.106` 官方证书为 `*.shengda.edu.cn`，请使用域名访问以通过完整系统 CA 证书链校验）。底层直接调用 Windows `winhttp.dll`（Schannel）且不忽略任何证书错误，同时默认绕过系统代理。
- **严格会话核验与服务端限流保护**：识别网关 `E2532` 与 `speed_limit_error` 限流响应并进入冷却；遇到 `ip_already_online_error` 时先核验会话归属，仅在确认非他人占用且可清理时才调用 `/cgi-bin/rad_user_dm` 清理重登。
- **凭据网关绑定、主动下线协调与防锁死**：
  - 密码采用 **DPAPI v2** 将 `portal_url`、`username`、`domain` 与密文共同绑定，阻止将旧密文重用到未确认的新网关；主动执行 `--logout` 后会在运行态快照 `state.json` 记录暂停标志，防止后台立刻抢登（可用 `--resume` 或 `--once` 恢复）。
  - 遇密码错误、欠费、禁用或设备绑定错误（如 `E2553`、`E2616`、`E2611`）时自动暂停后续登录请求，修改 `check_interval` 或其他账号上限不会解除保护。
- **安装目录完全隔离与全链路日志脱敏**：按安装目录哈希隔离互斥量、停止/就绪事件、认证锁、运行锁 `daemon.lock` 与开机自启快捷方式；日志写入前统一对学号、邮箱账号、IPv4/IPv6 与未知错误文本进行脱敏。

---

## 文件说明与命令行用法

| 文件 | 用途 |
|---|---|
| `1_配置账号.bat` | 交互式确认网关、录入或修改学号、密码与检查间隔（默认 30 秒，范围 5–86400 秒） |
| `2_启动后台保活.bat` | 立即在后台无窗口启动自动认证守护并校验就绪状态 |
| `3_查看状态与日志.bat` | 查看当前认证状态、运行态势快照、后台状态、自启状态及最近 20 条日志 |
| `4_停止后台保活.bat` | 通过本目录专属内核停止信号优雅停止后台进程（兼容兜底停止同目录旧版进程） |
| `5_开启开机自启.bat` | 在「启动」文件夹创建并读回校验本目录专属自启快捷方式后立即启动保活 |
| `6_关闭开机自启.bat` | 移除本目录开机自启快捷方式（不影响手动启动或其他目录） |
| `_common.bat` | 公共环境解析脚本（供上述批处理统一识别 EXE 或 Python 3.10+） |
| `srun_autologin.py` / `srun_core/` | 入口脚本与高内聚模块化核心包（绿色版对应 `srun_autologin.exe` / `srun_autologinw.exe`） |

进阶命令行参数（对 `python srun_autologin.py` 或 `srun_autologin.exe` 均适用）：

```text
--setup        交互式确认网关并配置学号与密码
--once         检查一次，仅在明确未认证时尝试认证（同时解除主动下线暂停）
--daemon       启动后台持续守护
--status       查看当前认证状态、运行态势与后台状态
--stop         发送优雅停止信号退出守护
--logout       核验归属后主动下线并暂停自动重连
--resume       解除主动下线暂停，恢复自动重连
--diagnose     生成可直接分享的脱敏运行诊断报告
--tail-log [N] 查看最近 N 条运行日志（默认 20）
--self-test          运行在线自检（含校园网实时网关连通性）
--self-test-offline  运行离线自检（不访问校园网，含 idna 编码与 4 句柄校验）
--wait-running [秒]  等待后台互斥量与就绪事件（批处理启动校验用）
```

---

## 适配其他深澜（Srun）高校

其他同样使用深澜 `http://` 或系统 CA 可信 `https://` 站点根地址网页认证的高校通常也可复用：直接运行 `1_配置账号.bat`，在**第一步提示目标认证网关时先输入学校网关地址**并输入 `yes` 确认绑定，再输入学号与密码；若学校需要运营商域后缀（如 `@cmcc` / `@unicom`）或固定 `ac_id`，可再修改 `config.json` 中对应字段后运行 `1_配置账号.bat` 重新绑定加密保存。

## 运行自动化测试

项目内置纯标准库全隔离离线回归测试（不访问真实校园网、不改动现有配置、不触碰运行中的正式后台）：

```powershell
python -m unittest discover -s tests -v
```

---

## 减少物理闪断（Realtek 有线网卡防掉线建议）

如果宿舍有线连接百兆交换机时频繁出现十几秒的物理断连再重连，可在「设备管理器 → 网络适配器 → Realtek PCIe GbE Family Controller → 属性 → 高级」中关闭以下三项省电设置：
- `节能乙太网路`（EEE）：**关闭**
- `环保节能`（Green Ethernet）：**关闭**
- `Power Saving Mode`：**关闭**

或以**管理员身份**打开 PowerShell 执行：

```powershell
Set-NetAdapterAdvancedProperty -Name "以太网" -RegistryKeyword "*EEE","EnableGreenEthernet","PowerSavingMode" -RegistryValue "0"
```

---

## 卸载方法

1. 双击 `6_关闭开机自启.bat`（移除开机启动项）。
2. 双击 `4_停止后台保活.bat`（停止后台进程）。
3. 删除整个程序文件夹即可，不写任何系统注册表。

---

## 开源协议与免责声明

本项目基于 [MIT License](LICENSE) 开源，仅供个人学习与本校网络便捷认证使用，请勿用于任何未授权网络测试。

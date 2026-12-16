# 郑州升达经贸管理学院 校园网自动认证与掉线重连工具

专为**郑州升达经贸管理学院**深澜（Srun，`http://218.198.32.106`）校园网打造的轻量级后台自动登录与断线重连工具。开机自动在后台静默守护，掉线、换网、合盖唤醒后自动重新认证。

> 下载免安装绿色版或查看历史版本：👉 [**GitHub Releases**](https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest)

---

## 安装与使用（两种方式任选其一）

### 方式一：下载免安装绿色版（推荐，无需装 Python）

1. 打开 [**Releases 页面**](https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest)，下载最新的 `shengda-campus-autologin-win64-*.zip`。
2. **完整解压**到一个固定不会删除的文件夹（例如 `D:\Tools\校园网` 或桌面文件夹，不要直接在压缩包内双击运行）。
3. **首次配置账号**：双击 `1_配置账号.bat`，按提示输入你的**学号**和**校园网密码**（输入密码时屏幕不回显字符，输完直接按回车）。
   - *提示*：如果 Windows 弹出“已保护你的电脑”，点击「**更多信息**」→「**仍要运行**」（开源工具未购买商业代码签名）。
4. **启动后台保活**：双击 `2_启动后台保活.bat`，程序会在后台无窗口静默运行，掉线自动重连。
5. **（可选）开启开机自启**：双击 `5_开启开机自启.bat`，以后每次开机自动在后台运行，无需管理员权限、笔记本用电池也能跑。

---

### 方式二：源码运行（需 Python 3.10+，零第三方依赖，零误报）

完全使用 Python 标准库编写，不需要 `pip install` 任何第三方包，即使刚装好系统、连不上外网也能用。

1. 确认电脑已安装 **Python 3.10 及以上版本**（推荐从 [python.org](https://www.python.org/downloads/) 安装，安装界面务必勾选底部 **`Add python.exe to PATH`**）。
2. 在本仓库右上角点击绿色的 **`<> Code`** → **`Download ZIP`** 并解压（或执行 `git clone https://github.com/bakrilivas-boop/shengda-campus-autologin.git`）。
3. 按与上面相同的顺序操作：双击 `1_配置账号.bat` → 双击 `2_启动后台保活.bat` →（可选）双击 `5_开启开机自启.bat`。

---

## 核心特性与设计说明

- **轻量后台占用**：纯标准库瘦身内核（守护路径不加载 `urllib.request`、`http.client`、`ssl`、`logging`、`argparse` 等重型模块）；作者本机实测常驻专用内存约 **14.4 MB**（工作集约 **23.2 MB**），待机 CPU 增量接近 **0%**（不同 Windows 环境会有差异）。
- **四合一 Win32 内核事件总线（零轮询空转）**：同时监听网卡/IP/路由变化（`NotifyIpInterfaceChange`、`NotifyRouteChange2`）、系统休眠唤醒（`PowerRegisterSuspendResumeNotification`）、配置文件修改与优雅停止事件。平时完全挂起等待，插拔网线、Wi-Fi 重连或合盖唤醒后自适应探测网关并重连。
- **Keep-Alive 与虚拟网卡环境回退**：原始 Socket HTTP/1.1 直连网关，强制绕过本机 HTTP 系统代理（如 `127.0.0.1:7897`）；在常见虚拟网卡/TUN 环境下支持自动回退绑定非虚拟 IPv4 出口（实际效果取决于本机多网卡与路由配置）。
- **僵死会话安全核验与自愈**：遇到 `ip_already_online_error` 时先查询网关核实当前账号是否真的在线；确认属于僵死旧会话后才调用 `/cgi-bin/rad_user_dm` 清理并重登（带 60 秒熔断），不会把清理失败或他人占线误报为成功。
- **凭据安全与改密保护**：
  - 密码默认通过当前 Windows 用户的 **DPAPI** 加密保存在同目录 `config.json` 中，不落盘明文。需注意：DPAPI 保护的是“配置文件被直接复制后泄露的风险”，同一 Windows 用户身份下运行的其他程序仍可能调用系统接口解密当前用户范围内的凭据。
  - **传输协议边界**：当前学校网关为 `http://` 明文通道，本工具仅复现网关前端同款 `srun_bx1` 签名与编码协议，不具备 HTTPS/TLS 的服务器证书验证与传输机密性能力；请勿将公共测试配置或来路不明的 `portal_url` 填入生产配置。
  - **账号防锁死与热重载**：遇密码错误、欠费、禁用或设备绑定错误（如 `E2553`、`E2616`、`E2611`）时，会**自动暂停后续登录请求**，即使切网或唤醒也不会反复提交错误密码；运行 `1_配置账号.bat` 更新密码时会**完整保留原有的 `portal_url` / `ac_id` / `domain` 配置**，并立即在运行中的后台热重载恢复。
- **日志自动脱敏**：`srun_autologin.log` 默认对学号与 IP 脱敏（如 `2025****0226`、`172.21.*.*`），降低分享日志排错时泄露个人信息的风险。

---

## 文件说明与命令行用法

| 文件 | 用途 |
|---|---|
| `1_配置账号.bat` | 交互式录入或修改学号、密码与检查间隔（默认 30 秒，最低 5 秒） |
| `2_启动后台保活.bat` | 立即在后台无窗口启动自动认证守护 |
| `3_查看状态与日志.bat` | 查看当前认证状态、流量时长、后台状态、自启状态及最近 20 条日志 |
| `4_停止后台保活.bat` | 通过内核停止信号毫秒级优雅停止后台进程 |
| `5_开启开机自启.bat` | 在当前用户 Windows「启动」文件夹创建自启快捷方式并立即启动保活 |
| `6_关闭开机自启.bat` | 移除开机自启快捷方式（不影响手动启动） |
| `srun_autologin.py` | 核心程序（绿色版中为 `srun_autologin.exe` / `srun_autologinw.exe`） |

进阶命令行参数（对 `python srun_autologin.py` 或 `srun_autologin.exe` 均适用）：

```text
--setup        交互式配置学号与密码
--once         检查一次，未登录则立即认证
--daemon       启动后台持续守护
--status       查看当前认证状态与后台状态
--stop         发送优雅停止信号退出守护
--logout       主动下线当前设备
--tail-log [N] 查看最近 N 条运行日志（默认 20）
--self-test          运行在线自检（含校园网实时网关连通性）
--self-test-offline  运行离线自检（不访问校园网，供无校网或 CI 环境使用）
--wait-running [秒]  等待后台互斥量就绪（批处理启动校验用）
```

---

## 适配其他深澜（Srun）高校

其他同样使用深澜 `http://` 网页认证的高校通常也可复用：先运行一次 `1_配置账号.bat` 生成 `config.json`，再用记事本修改其中的 `portal_url`（必须是 `http://` 网关地址）、`domain`（如需要后缀 `@cmcc` / `@unicom` 等）和 `ac_id`（保持 `"auto"` 即可自动探测）。之后再次运行 `1_配置账号.bat` 改密时，程序会自动保留你修改过的网关与后缀配置并在保存前显示目标地址。

## 运行自动化测试

项目内置纯标准库离线回归测试（不访问真实校园网、不改动现有配置）：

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

## 常见问题

- **输入密码时为什么屏幕上什么都不显示？**
  这是控制台输入密码的安全机制，正常输入后直接按回车即可。
- **改了密码怎么办？**
  直接重新运行 `1_配置账号.bat` 录入新密码即可，运行中的后台守护会在几毫秒内自动热重载生效，无需手动重启。
- **提示超出在线设备数（E2620）怎么办？**
  请登录学校自助服务或在其他已登录设备上先下线；脚本遇到设备上限时会自动按 60s → 120s → 240s 退避重试。
- **提示未找到 Python 怎么办？**
  最简单的方法是直接去 [**Releases**](https://github.com/bakrilivas-boop/shengda-campus-autologin/releases/latest) 下载免安装绿色版 zip；如果使用源码版，请在安装 Python 3.10+ 时勾选 `Add python.exe to PATH`。

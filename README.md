# MacDFIR

MacDFIR 是面向数证杯和实战分析的跨平台综合取证工作台。目标不是简单复刻 LovelyMem，而是在 macOS 原生桌面体验中统一内存取证、主机 artifact、手机取证、网络流量、数据库、IOC/flag 提取、时间线、检测规则和报告。

## 核心能力

- **内存取证**：Volatility 3、隔离 Docker 版 Volatility 2、MemProcFS（Windows 内存）、MemNixFS（Linux AVML/LiME/raw/kdump）
- **Windows 主机 artifact**：EVTX、注册表 hive、Chrome/Edge `History`、Firefox `places.sqlite` 递归识别、结构化解析和行为摘要
- **安全检测**：日志清除、登录爆破/密码喷洒、新服务安装、可疑 PowerShell/certutil/LOLBIN、Run 键、IFEO Debugger、可疑服务路径、危险浏览器下载
- **macOS 主机取证**：mac_apt、Unified Logs、logarchive 自动识别
- **手机取证**：iLEAPP/ALEAPP、MVT、iTunes/Finder 备份（含加密备份解密流程）、Android adb/androidqf
- **磁盘/网络/数据库**：Sleuth Kit 磁盘分区和文件系统递归解析、按 inode 提取文件；PCAP/PCAPNG 会话/DNS/HTTP 提取；SQLite magic 识别和全表导出
- **比赛工作流**：一键分流、插件自动发现、后台任务、全文索引、统一时间线、IOC/flag/密钥提取、跨 artifact 实体关联、比赛线索排序、HTML/PDF 报告
- **证据链**：SHA256、证据校验、任务参数、stdout/stderr、审计日志、案件导出/导入
- **离线环境**：`.dfirpack` 完整工具链包，含 Volatility 符号表、MemNixFS/Volatility2 Docker 镜像和 MVT 公开 IOC

## 快速开始

### 开发模式

```bash
npm install
npm run build
cd src-tauri && cargo check --locked
cd ..
npm run tauri dev
```

Python sidecar 测试：

```bash
PYTHONPATH=sidecar python3 -m unittest discover -s sidecar/tests -v
```

### Linux 成品构建

Linux 平台会自动合并 `src-tauri/tauri.linux.conf.json`，构建 `.deb` 和 `.AppImage`：

```bash
npm install
npm run build:desktop -- --ci
```

产物位置：

```text
src-tauri/target/release/bundle/deb/
src-tauri/target/release/bundle/appimage/
```

当前仓库在 Linux x86_64 验证生产构建；成品包内置精简 Python runtime、sidecar 和工具链清单，不包含测试/pycache。macOS 构建保留 `dmg/app` 配置和 CI 钩子，但签名、公证和真机验证需要 Apple 环境与证书。

### 一键环境

启动应用后进入“案件 / 环境”，点击“一键安装全部”。环境默认安装到：

```text
~/.macdfir/toolchain
```

也可以使用应用内“导出离线包”生成 `.dfirpack`，在离线机器上通过“导入离线包”恢复。离线包按平台和架构校验；Linux x86_64 包不能直接用于 macOS arm64。

## 典型比赛流程

1. 新建案件。
2. 拖入或选择内存镜像、目录、压缩包、PCAP、手机备份、数据库或注册表/EVTX 文件。
3. 在证据表点击“建议”，确认自动识别类别。
4. 点击“后台一键分析并出报告”。
5. 在“分析 / 报告”中执行：
   - 建全文索引
   - 建时间线
   - IOC 摘要 / IOC 关联 / 比赛线索
   - 安全检测
   - 生成报告
6. 对关键进程、用户、URL、文件或 flag 点击“标记发现”，重新生成最终报告。

## Windows artifact 说明

Windows artifact 扫描支持单文件或目录递归扫描，最多默认扫描前 5000 个候选文件，并按来源限制行数，避免目录过大导致界面卡死。支持：

| 类型 | 输入 | 输出 |
|---|---|---|
| EVTX | `.evtx` 或 `ElfFile` magic | 事件 ID、时间、提供者、计算机、进程、EventData 扁平字段 |
| 注册表 | `regf` magic、`SAM/SYSTEM/SECURITY/SOFTWARE/NTUSER.DAT/USRCLASS.DAT` | key 路径、last-write 时间、值列表 |
| Chromium | `History` SQLite | URL、标题、访问次数、访问时间、下载记录 |
| Firefox | `places.sqlite` | URL、标题、访问次数、访问时间 |

扫描后可直接运行“安全检测”，检测结果保存为 `security_detection` artifact 并自动进入报告和时间线。

## 内存镜像说明

- Windows：优先 Volatility 3 + MemProcFS；老镜像或符号缺失时使用 Volatility 2 profile。
- Linux：使用 AVML/LiME/raw/kdump，MemNixFS 可导出 `/sys`、`/forensic`、`/search`；Volatility Linux 分析依赖匹配符号表。
- macOS：Volatility 3 `mac.*` 插件可分析已有镜像；现代 macOS 实时完整内存采集受 SIP/kext/Apple Silicon 限制，不作为开源能力承诺。

AVML 示例：

```bash
sudo avml --compress --source /proc/kcore memory.avml
```

大内存主机采集和分析可能需要数十 GB 磁盘与较长 CPU 时间，建议使用后台任务。

## 当前验证状态

已在 Linux x86_64 离线环境验证：

- 33/33 Python sidecar tests、TypeScript production build、Rust cargo check
- Windows 7 / Server 2008 内存：Volatility 2/3、MemProcFS forensic、IOC、时间线
- Alpine Linux 1GB QEMU raw 内存：MemNixFS 一键分流、124 个 artifact / 162,550 行
- Windows EVTX/注册表/浏览器 artifact、行为摘要、安全检测
- ext4/NTFS 磁盘镜像：分区/文件递归解析、inode 文件提取、flag 验证
- Android 模拟器逻辑采集 + ALEAPP；iTunes/iOS 备份 fixture + iLEAPP/MVT
- macOS 文件系统 fixture + mac_apt；Big Sur logarchive + Unified Logs，HTML/PDF 报告
- 23 组件 `.dfirpack` 离线包隔离导入，5 个 Docker 镜像和 MemNixFS 符号缓存恢复（v7 包 871MB，SHA256 `6e987697eafa1c5bd35773c5e88772b428e6c3b7ce831ba22cad7bc8470520c7`）
- Linux `.deb`/`.AppImage` 成品构建、启动和内置 Python sidecar 烟测

仍需外部环境补验：真实 macOS 编译/DMG 签名公证、真机 iOS 采集、真实加密 iTunes 备份密码解密、APFS 镜像深度解析。上述项目受 Apple 环境、真机或检材可用性限制，不影响当前 Linux 离线比赛工作台使用。

## 安全与隐私

- API Key 只用于单次请求，不写入案件或磁盘。
- iTunes 备份密码通过子进程 stdin 或环境变量传递，不进入命令行参数和任务参数文件。
- 压缩包解包包含路径穿越、链接逃逸、嵌套层级和 zip-bomb 限额。
- 使用 OpenAI 兼容 API 会把案件摘要和样本行发送到用户填写的服务；默认离线规则模式不外发。

## 许可证注意

项目通过 sidecar/CLI 调用多个外部取证工具。发布成品时需要分别审查 Volatility、MemProcFS、MemNixFS、iLEAPP/ALEAPP、mac_apt、MVT 等上游许可证；不要直接复制 LovelyMem 代码。

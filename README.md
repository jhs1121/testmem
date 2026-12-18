# MacDFIR

MacDFIR 是面向数证杯和实战分析的跨平台综合取证工作台。目标不是简单复刻 LovelyMem，而是在 macOS 原生桌面体验中统一内存取证、主机 artifact、手机取证、网络流量、数据库、IOC/flag 提取、时间线、检测规则和报告。

## 核心能力

- **内存取证**：Volatility 3、隔离 Docker 版 Volatility 2、MemProcFS（Windows 内存）、MemNixFS（Linux AVML/LiME/raw/kdump）
- **Windows 主机 artifact**：EVTX、注册表 hive、Chrome/Edge `History`、Firefox `places.sqlite` 递归识别、结构化解析和行为摘要
- **安全检测**：日志清除、登录爆破/密码喷洒、新服务安装、可疑 PowerShell/certutil/LOLBIN、Run 键、IFEO Debugger、可疑服务路径、危险浏览器下载
- **macOS 主机取证**：mac_apt、Unified Logs、logarchive 自动识别
- **手机取证**：iLEAPP/ALEAPP、MVT、iTunes/Finder 备份（含加密备份解密/文件重建）、Android adb/androidqf、现代 IM 深度恢复、应用保险箱与隐私空间人工接手证据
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

## 现代手机与中文应用深挖

移动端扫描不是只输出“数据库已加密”。可人工接手的能力包括：

- QQ NT/WeChat 4.x：内存/混淆 Config.Cipher 密钥候选、SQLCipher/WAL 认证解密、消息/群聊/联系人和跨库时间线索引；密钥本体不落盘，仅保留哈希用于匹配。
- WeChat 4.x 媒体：分段 `.dat` AES/XOR 混合格式、文件/视频 MD5 关联、SILK 语音离线转 WAV、附件和图片受控导出。
- 经典微信：`EnMicroMsg.db` 候选口令认证、群发送者、系统消息模板、朋友圈 protobuf、头像/图片/语音/文件关联。
- QQ/流行国产应用：QQ 附件导出、schema 保真投影，抖音/快手/支付宝/淘宝/美团/钉钉/企业微信/Lark 的 SQLite、行为日志和 JSON 业务实体摘要。
- Android/iOS 系统证据：legacy gesture/PIN 离线恢复、Android 多用户/隐私空间 XML、私密相册首字节/XOR 修复、iOS legacy Restrictions PIN、Find My/三星 SQLCipher/加密 iTunes/Android backup 认证解密。
- 所有重要流程生成 `*_analyst_handoff.md/json`：包含导出文件、来源、偏移/表/文件路径、SHA256、变换链、置信度限制和下一步人工分析建议。

真实公开现代 IM 密钥样本极少，因此 QQ NT/WeChat 4.x 的深度能力主要以公开格式研究、参考实现和合成认证样本验证；没有认证成功时不会把密文误报为明文。

## 公开题库与验证规模

仓库持续索引公开国内外 CTF/DFIR 题目、writeup、样本与远程数据集清单。当前压缩索引已超过 62,000 个条目 / 66,000 个题目单元，覆盖内存、磁盘、Windows、Linux、macOS、手机、浏览器、流量、工控、车辆、无人机、勒索软件、隐写、数据库和中文比赛题型。大型证据文件保留在 `/tmp/public-forensic-corpus` 等一次性本机目录，不提交 git；仓库提交下载 manifest、哈希索引、覆盖矩阵、验证摘要、脚本和产品修复。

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

- 211 项 Python sidecar tests 通过、12 项按外部依赖跳过、TypeScript production build、Rust cargo check
- Windows 7 / Server 2008 内存：Volatility 2/3、MemProcFS forensic、IOC、时间线
- Alpine Linux 1GB QEMU raw 内存：MemNixFS 一键分流、124 个 artifact / 162,550 行
- Windows EVTX/注册表/浏览器 artifact、行为摘要、安全检测
- ext4/NTFS 磁盘镜像：分区/文件递归解析、inode 文件提取、flag 验证
- Android 模拟器逻辑采集 + ALEAPP；iTunes/iOS 备份 fixture + iLEAPP/MVT
- macOS 文件系统 fixture + mac_apt；Big Sur logarchive + Unified Logs，HTML/PDF 报告
- `.dfirpack` 离线包隔离导入/工具链恢复流程（具体组件数和哈希以最新发布包为准）
- Linux `.deb`/`.AppImage` 成品构建、启动和内置 Python sidecar 烟测

仍需外部环境补验：真实 macOS 编译/DMG 签名公证、真机 iOS 采集、真实加密 iTunes 备份密码解密、APFS 镜像深度解析。上述项目受 Apple 环境、真机或检材可用性限制，不影响当前 Linux 离线比赛工作台使用。

## 安全与隐私

- API Key 只用于单次请求，不写入案件或磁盘。
- iTunes 备份密码通过子进程 stdin 或环境变量传递，不进入命令行参数和任务参数文件。
- 压缩包解包包含路径穿越、链接逃逸、嵌套层级和 zip-bomb 限额。
- 使用 OpenAI 兼容 API 会把案件摘要和样本行发送到用户填写的服务；默认离线规则模式不外发。

## 许可证注意

项目通过 sidecar/CLI 调用多个外部取证工具。发布成品时需要分别审查 Volatility、MemProcFS、MemNixFS、iLEAPP/ALEAPP、mac_apt、MVT 等上游许可证；不要直接复制 LovelyMem 代码。

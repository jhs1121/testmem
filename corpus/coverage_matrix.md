# 数证杯与国际公开赛题能力覆盖矩阵

> 最新索引规模：**69,223 个条目 / 73,325 个题目或挑战单元**，覆盖 **3,991 个比赛/组织/远程数据集来源**。其中 XD Forensics Wiki 收录 36 个国内赛事公开题解，折算 3,284 道题；CyberDefenders BlueYard Labs 元数据索引 271 个实验；Internet Archive DFIR 索引扩至 56 个远程数据集；第39轮加入 165 个云/移动/macOS/无人机/逆向/恶意软件/Linux 题解仓库；第40轮再加入 192 个云 incident response、移动采集、Cellebrite/UFED、iOS/Android/macOS artifact 解析相关公开仓库。

本矩阵来自两类来源：

- [2026 数证杯主赛道实操题公开练习](https://www.digiforensics.cn/challenges/shuzheng-cup-2026-practical)：68 题，当前无公开下载入口。
- [第二届数证杯初赛公开题解](https://forensics.xidian.edu.cn/writeups/Shuzheng2025Preliminary/)：服务器、流量、APK、二进制、计算机、内存、物联网、移动终端和数据分析。
- `sajjadium/ctf-archives` 公开 forensic/dfir 稀疏语料，叠加 US Cyber Open、BloodCodeCTF、FAST NUCES DF Lab、Watchlist CTF、CTF Training、CyberDefenders writeups：截至本次索引，44,257 道挑战/实验/题解/数据集条目、48,359 个题目单元，另含长安杯 53 个带答案题、蓝帽杯 43 个取证题、AutoForensicAI 69 个国内题和数证杯 AI 10 个真实题；NIST CFReDS Portal API 另索引 272 个公开数据集（含 2025/2026 MVS、MSAB、Cellebrite、Magnet CTF 远程下载链接），另索引 Ashemery/Internet Archive 38 个 DFIR 实战案例及其远程文件清单，详见 `index/summary.md`。

## 2026 数证杯公开题目映射

| 题号 | 题型/考点 | 当前能力 | 状态 | 优先级 |
|---:|---|---|---|---|
| 1-3 | Linux/Deepin 主机取证、systemd 自启服务、应用配置 | systemd unit、cron、shell 启动项、账号、fstab、nginx 配置、auth.log 已可自动提取；应用业务配置仍需按题定制 | 基本覆盖 | P1 |
| 4 | 苹果加密备份口令发现/破解 | 支持输入密码解密备份；John Jumbo `itunes_backup2john` 口令提取与字典破解已接入一键分流 | 基本覆盖 | P1 |
| 5-9, 28-32 | 文档、邮件、日历、VeraCrypt 外层/隐藏卷、加密 RAR、账本交叉分析 | PDF/Office/邮件/日历文本与元数据已结构化；RAR/7z/ZIP 口令候选与 John 字典破解已实现；VeraCrypt/TrueCrypt 已知口令解密、隐藏卷和明文磁盘递归分流已用公开 NCS 样本验证；账本语义仍缺口 | 部分覆盖 | P0 |
| 10, 14-20, 26-27, 34 | iOS 备份、账号、序列号、照片位置、微信/文件闪传/WPS | iLEAPP + MVT + IOC 已覆盖通用备份；微信/文件闪传/国产应用依赖专用解析规则 | 部分覆盖 | P0 |
| 11-13, 21-25, 33 | U 盘/华为备份、聊天记录、转账凭证、删除文件恢复、钱包地址 | 磁盘扫描、删除条目、雕刻、IOC 已覆盖基础；删除文件内容恢复和手机中文应用语义仍需增强 | 部分覆盖 | P0 |
| 35-39 | 通话、短信、邮箱、Safari | iLEAPP/ALEAPP 通用链路已覆盖 | 已覆盖 | P1 |
| 40-44 | 漫阅/漫画平台、登录凭据、内容源 | 无该应用专用解析器；需按 SQLite/plist/protobuf 定制 | 缺口 | P0 |
| 45-48 | Duolingo plist/FeatureFlags 统计 | bplist/XML plist 递归展开、键值索引和 true/false/number/string 统计已实现 | 已覆盖 | P2 |
| 49-52 | PE 静态/逆向、DLL import、XOR、内嵌 payload、加密逻辑仿真 | PE imports/sections/imphash/entropy、可疑字符串和单字节 XOR 候选已实现；复杂加密逻辑仿真仍缺口 | 部分覆盖 | P0 |
| 53-58 | HTTP 爆破、后台账号、任意文件读取、Redis 配置/写公钥、业务数据 | TCP/HTTP 流重组、表单字段、响应配对、登录成功候选、爆破统计、路径穿越、敏感配置和 Redis 流量指标已实现；业务数据语义仍需按题定制 | 基本覆盖 | P1 |
| 59 | 视频画面/配音相似比对 | 有媒体基础信息，无视频指纹/音轨比对 | 缺口 | P1 |
| 60-62 | Web 工作台账号、分享链接、下载时间 | 通用日志/数据库可用，但无服务器应用语义重建 | 缺口 | P0 |
| 63 | 服务器删除文件恢复与授权编号提取 | Sleuth Kit + 雕刻基础已覆盖；删除内容恢复工作流需加强 | 部分覆盖 | P0 |
| 64 | Git 目录历史回滚/工单号 | commit/reflog/patch、unreachable/dangling blob 内容提取已实现，可直接恢复历史删除文本 | 已覆盖 | P2 |
| 65 | LVM/fstab/UUID/逻辑卷 | fstab/挂载点/文件系统类型自动提取；LVM 物理卷/卷组结构仍缺口 | 部分覆盖 | P0 |
| 66 | nginx server_name | nginx server_name/listen/root/proxy_pass 自动结构化提取 | 已覆盖 | P2 |
| 67 | MySQL 出库单篡改还原 | MySQL binlog 事件、QUERY SQL、表映射和行事件可见字符串已解析；`.ibd`/undo 页级恢复仍缺口 | 部分覆盖 | P0 |
| 68 | SSH 密码登录成功次数 | auth.log/secure 中 Accepted/Failed password/publickey 已结构化，可直接聚合统计 | 已覆盖 | P2 |

## 2025 公开题解映射

| 题目部分 | 典型考点 | 当前状态 |
|---|---|---|
| 服务器取证 | 多 E01、k8s、Docker OverlayFS、NFS、MySQL/Redis、服务重建 | systemd/nginx/账号/持久化 + Docker container/compose/应用配置/MySQL 配置提取已实现；binlog SQL/事件可解析，OverlayFS 合并和 InnoDB 页级恢复仍不足 |
| 流量包分析 | HTTP 统计、路由器/DNS 劫持、后台命令、反弹 shell | PCAP 基础元数据和 IOC 可用；协议对象/攻击链重构不足 |
| APK 程序分析 | 反编译、权限、签名、网络端点、硬编码密钥、逻辑还原 | APK manifest、package/version/activity、permission、dex/native/cert、imports/字符串已静态结构化；dex 深度反编译仍不足 |
| 二进制程序分析 | PE/ELF 反汇编、XOR、payload 恢复、算法模拟 | PE sections/imports/imphash/entropy、字符串和单字节 XOR 候选已实现；深度反汇编/动态仿真仍不足 |
| 计算机取证 | 套娃压缩、隐写、加密容器、浏览器/系统痕迹 | 压缩、雕刻、隐写/EXIF、Windows artifact 已覆盖；VeraCrypt/TrueCrypt/LUKS/BitLocker 已知口令解密与明文镜像递归分流已实现，隐藏卷参数已支持；深层文档语义不足 |
| 计算机内存取证 | Windows 内存进程、注入、网络、文件、凭据、恶意代码 | Volatility 2/3、MemProcFS 已覆盖，且真实样本验证通过 |
| 物联网设备取证 | 路由器配置、固件/文件系统、DNS/代理篡改 | 通用文件系统扫描可做；无固件自动解包/路由器语义模块 |
| 移动终端取证 | iOS/Android 备份与应用数据 | iLEAPP/ALEAPP/MVT + Android `.ab` 解包 + SQLite/WAL 压缩数据雕刻 + plist/protobuf 解码；国产应用专用语义仍需扩展 |
| 数据分析 | SQL 表、案件串并、金额/次数统计、LLM 辅助查询 | SQLite 提取、全文索引、AI 助手可用；尚无自然语言转 SQL/业务表分析工作台 |

## 国际公开题库索引覆盖

| 题型 | 已索引挑战数 | 产品当前覆盖 |
|---|---:|---|
| encrypted_archive | 1191 | zip/分卷 z01+zip/tar/gz/xz/7z/rar/多卷压缩解包、截断 tar/gzip 部分恢复、超大 7z 不落盘流式雕刻，7-Zip 25.01 支持 RAR1/2/3/5/7zAES，py7zr 安全通道优先避免密码出现在命令行；口令候选、README 线索词、John Jumbo 字典破解、AES-ZIP fallback 已实现 |
| network | 1600 | PCAP/pcapng、ICMP payload、IPv4 分片重组、TCP/UDP 流重组、HTTP 对象/响应头/Content-Range 重建、DNS TXT 索引块重组、hex/base64/base32/base85/quoted-printable/UTF-16/gzip/zlib/XOR 递归解码、ZIP/TAR 成员递归提取、跨协议 XOR share/parity 恢复、manifest 驱动的 AES-GCM 解密、Covenant C2 SetupAES/RSA/SessionKey 内存-流量联合恢复与任务输出解密、加密 TCP/UDP 流边界导出、攻击指标和 IOC；MALOY 30 个合成 PCAP 全部端到端恢复精确 flag；250 个公开 ICS/OT PCAP 端到端无错误并提取 41,420 行 Modbus/TCP、EtherNet/IP、IEC-104、S7comm、OPC UA、GOOSE、PROFINET、BACnet、MQTT/DNP3 结构化事件 |
| stego_media | 1077 | EXIF、RGB 交错 LSB 长度前缀 payload 提取、zlib/base32/base64/hex 递归解码、位平面、音频频谱、400-1900Hz 十六进制音调 nibble 解码、音频能量/频带指纹、视频关键帧和首帧哈希已实现 |
| disk | 566 | 分区/文件枚举、NTFS ADS 识别/批量内容提取、删除文件自动恢复并递归分流、小型磁盘自动批量文件树提取、inode/批量文件树提取、E01/EWF 自动转 raw、AFF 格式识别、分段 raw `.001-.999` 合并、exFAT GPT 偏移修正、libfsapfs APFS 容器/卷/文件树与批量文件提取、雕刻；VeraCrypt/TrueCrypt/LUKS/BitLocker 已知口令解密导出已实现；btrfs/xfs 仍不足 |
| ics_ot | 854 | Modbus/TCP function/unit/address/value、MQTT topic/publish/subscribe、OPC UA HEL/secure channel、S7comm PDU、DNP3 link/application、EtherNet/IP encapsulation command/session、IEC-104 ASDU/type/COT、BACnet BVLL、GOOSE/Sampled Values/PROFINET/LLDP 二层识别和控制写入指标已实现；支持伪装 `.pcap` 的 5View 捕获自动转换、Modbus 数值字段 printable/Base32/Base64/hex 隐蔽通道提取，真实样本恢复 `c1f_fi1g_1000` |
| email | 387 | EML/MBOX 标准库结构化解析，PST/OST 经 readpst Docker 转换为 folder mbox，提取主题、收发件人、日期、Message-ID、正文预览、附件清单并进入 IOC/时间线；真实 16MB informant.ost 端到端恢复 10 封邮件/3 个附件 |
| memory | 412 | Volatility 2/3、MemProcFS、MemNixFS，自定义符号目录随证据自动发现；Linux AltView 自定义内核样本 Volatility 3 `linux.pslist` 127 行；Volatility 2 legacy fallback 已接入，VirtualBox ELF dump 在 Volatility 3 进程为空时可用 Win7SP1x64 恢复 38 行进程 |
| server_linux | 631 | systemd、cron、fstab、账号、auth.log、nginx、shell 历史、Docker container/compose、.env/PHP 配置、MySQL 配置/binlog 索引提取；MySQL/k8s 深度重建仍不足 |
| program_reverse | 316 | PE/APK imports/组件/权限/sections、可疑字符串和 XOR 候选；深度反汇编/调试仍不足 |
| windows | 315 | EVTX、注册表、浏览器历史/下载/Cookie/登录凭据加密材料/自动填充/书签、LNK 目标路径/参数/时间戳/卷序列号、UserAssist ROT13 程序名/运行次数候选、TypedURLs、MAM/LZXPRESS 解压 Prefetch 程序名/hash/精确运行次数与8次执行时间、Recycle.Bin `$I` 原路径/删除时间/`$R` 配对哈希、Amcache 程序清单、ShimCache 执行新近顺序、ShellBags 文件夹浏览路径、JumpLists 最近/固定打开文件、RunMRU/TypedPaths/RecentDocs/OpenSaveMRU/USB/MountedDevices 注册表活动、SRUM/ESE 应用资源与网络用量、NTFS `$MFT` 全路径/删除标记/SI-FN 双时间戳与高精度 timestomp 线索、USN Journal 创建/删除/重命名/关闭事件及 MFT 路径关联、行为摘要、检测规则已覆盖 |
| mobile | 325 | iOS/Android 通用解析、Android Live Data/dumpsys/usage_stats 事件提取、androguard 4.1.4 APK 静态分析（manifest/权限/组件/证书/文件/DEX URL、IP、域名、凭据、flag 线索）、Android `.ab` 解包、SQLite/WAL deflate carving、plist/protobuf 解码已覆盖；真实 `Misc-maze_game.apk` 与 `app-debug.apk` 端到端无错误；国产应用语义仍需扩展 |
| database | 197 | SQLite 全表提取已覆盖并用 SQLite forensic corpus 批量验证；MySQL binlog 事件/QUERY SQL/表映射/行事件可见字符串已可解析；`.ibd` 页级恢复仍不足 |


- CTF_Archive_CN release assets：扫描组织内公开 release，登记 155 个资产约 3.35GB 到 `corpus/manifests/ctf_archive_cn_assets.json`，本地镜像下载 155/155 无失败；索引扩展到 157 个中国 CTF 公开归档仓库，题库摘要达 4,239 条目/8,341 题目单元/359 个来源。
- 强网杯 2022 `Misc-maze_game.apk`：新增 androguard APK 静态分析后一键分流无错误，恢复 package `com.pxr.MazeGame`、7 个权限、2 个组件、证书、43 个文件和降噪声后的 141 条线索字符串；字节杯 `Mobile-Bronze.Droid.zip` 嵌套 APK 递归识别并解析 755 个 APK 文件项。
- 强网杯 2022 `Misc-take_the_zip_easy.zip`/`Misc-mp3.zip`：递归嵌套分流深度提升到 3 层后，嵌套 ZIP 可继续自动解包，`mp3.zip` 中的 `cipher.mp3` 自动识别为媒体证据并生成媒体分析结果；加密 ZIP 未命中时自动登记密码破解任务状态。
- 长安杯/数证类日志样本 `cnds_logs`：嵌套附件分流后解析 15,297 行 EVTX、23,751 行行为摘要、189 条安全检测、3,812 行时间线，无分流错误。
- 2022 新华联/工控流量样本：伪装 `.pcap` 的 5View 捕获自动转换为标准 PCAP，解析 1,410 条记录、652 个 IP 包、82 个会话、256 行 ICS 事件和 16 条攻击指标；Modbus 数值隐蔽通道恢复 Base32 `MMYWMX3GNEYWOXZRGAYDA===` → `c1f_fi1g_1000`。
- Linux AltView 自定义内核样本：`deb12-5.15.225-default.elf` 邻近 `symbols-5.15` 自动加入 Volatility `--symbol-dirs`，`linux.pslist` 成功恢复 127 行进程；MemNixFS 显式 ISF `/symbols/5.15.225-lab.json.xz` 可加载并枚举 `/fs` 330 目录/1,790 文件。
- 新华联 `CharlieBrown-PC.elf`：Volatility 2 `imageinfo` 正确识别 `Win7SP1x64` 与 VirtualBox ELF core format，直接 `pslist` 恢复 38 行进程；产品已加入 Volatility 3 进程为空/大量失败时自动运行 Volatility 2 fallback（pslist/pstree/cmdline/netscan）。


- WinRM/PSRemoting 加密 SOAP 取证（2026-12-19）：公开 HTB Uni CTF 样本中 39+38 个 NTLM 加密消息全部解密且 77/77 签名验证通过，精确恢复 `HTB{n0th1ng_1s_tru3_3v3ryth1ng_1s_d3crypt3d}`；陇剑杯 EZ_WINRM 样本 44/44 签名验证通过，自动重组 evil-winrm 分块上传的 `1.png`（远端 MD5 一致），导出 OpenSSL salted stdout，并支持人工读取图片中的 `Omar` 后完成 legacy EVP_BytesToKey-MD5 解密，精确恢复 `flag{1ts_4ll_1n_th3_g4m3_th0ugh_r1ght??}`；逐条 SOAP XML、raw/XML PowerShell 片段、上传文件、OpenSSL blob/plaintext、hashcat 5600 行和 chmod-600 受控密钥包全部作为人工接手证据输出，详见 `corpus/validation/winrm_encrypted_soap_forensics_validation.json`。
- SMB3 加密流量取证（2026-12-19）：HackyHoliday SMB3.1.1 333/333 authenticated transform 解密并精确重建 `research.png`；Stone World SMB3.0 两会话 50 条消息解密。无密钥时导出 NTLMv2 hashcat/preauth 交接包，有密钥时生成受控密钥、原始 SMB 消息与按偏移重建文件；详见 `corpus/validation/smb3_encrypted_traffic_forensics_validation.json`。
- 合成 Covenant C2 全链路验证：PCAP 中提取 Type0/任务消息，内存中恢复对齐 raw SetupAESKey，按模数/素数布局重建 RSA 私钥，OAEP 恢复 SessionKey，解密任务输出并恢复 flag；输出 `covenant_messages.jsonl`、`covenant_decrypted/` 和 `covenant_analyst_handoff.md`。
- TCP 部分重叠规避修复：checksum-invalid 短零前缀不再覆盖 checksum-valid TLS/RDP 记录头，Covid 样本客户端方向 TLS record prefix 从 0 恢复为 80 条；加密流导出更适合人工续作。
- 移动应用与 Windows artifact 新增 `mobile_analyst_handoff` / `windows_analyst_handoff`：保留数据库/EVTX/注册表/浏览器源文件路径、SHA256、表/行数、加密库提示和人工续作查询重点。
- Windows 浏览器取证扩展：Chromium/Firefox Cookie、登录凭据加密 blob、自动填充、书签和历史/下载统一导出；`.lnk` 快捷方式解析 relative path、arguments、FILETIME 时间戳、target size 和卷/共享信息，凭据只保留加密材料不臆造明文。
- Android WeChat 半自动密钥恢复：从 `com.tencent.mm_preferences.xml`/systemInfo/compatibleInfo 提取 IMEI/UIN，派生 `md5(imei+uin)[:7]` 候选，优先用首屏 HMAC 快速鉴别 SQLCipher 配置并解密 `EnMicroMsg.db`；合成 sqlcipher2-p1024 集成验证已选中正确 profile 并保留解密中间库。
- 注册表行为解码：UserAssist ROT13 名称、运行次数候选/focus 字段和 TypedURLs 独立成表；真实 Helix NTUSER 样本恢复 3 行 UserAssist 和 TypedURL。
- SQLite 删除记录中间产物：解析 database/WAL leaf page 的 cell pointer 与未分配空间候选记录，保留 rowid、页号、cell offset、values、text_preview 和 recovery_method；`secure_delete=OFF` 合成库已验证恢复被 DELETE 的行。
- Chromium 加密材料续作增强：v10/v11/v20 blob 拆出 AES-GCM nonce/ciphertext/tag，legacy Linux Chrome `peanuts/saltysalt` AES-CBC 可解密时仅记录哈希/长度不落明文。
- Windows Prefetch 中间产物：解析未压缩 SCCA 的程序名、prefetch hash、run-count 候选和 FILETIME 候选，压缩 MAM 样本明确标注待离线解压；合成 v23 样本已验证程序名/run count/last execution。
- WhatsApp crypt12/14/15：crypt14 protobuf 头解析 key signature/IV/密文偏移，GCM tag 按末尾 trailer 前 16 字节验证；真实公开样本已解密为 1,662,976 字节 SQLite 并扫描 199 表/1,106 行；增量包解密为内部 ZIP 并结构化 53 条 JSON/元数据行，同时正确识别密钥轮换 mismatch。crypt12/15 保留多布局回退，密钥不写入产物。
- 独立 SQLite 检材现在也输出 `sqlite_btree_record_candidates.jsonl`，删除/陈旧记录候选带页号、cell offset、rowid 和结构化 values，可直接人工验证。
- `$Recycle.Bin` `$I` v1/v2 元数据解析：恢复原始路径、大小、删除 FILETIME，并自动配对同目录 `$R` 文件的大小/SHA256。
- Windows 10/11 MAM Prefetch 已实现 LZXPRESS Huffman 解压和 v17/23/v26+ 精确偏移解析：Helix 真实目录 133/133 无错误，132 行带执行时间，29 行带 run count；Amcache 121 个程序条目解码成功。
- ShimCache 直接读取未截断 AppCompatCache：Helix 真实 SYSTEM hive 恢复 204 条执行新近顺序记录，并明确标注 modified_time 不是执行时间。
- ShellBags 解析 BagMRU shell items：真实 UsrClass 样本恢复 Quick Access/My Computer/网络共享嵌套路径，并保留 Explorer updated、DOS created/modified/accessed 与 MFT reference。
- JumpLists 解析 DestList 索引和内嵌 LNK：真实 Helix 样本恢复 access time/count/pinned、knownfolder GUID 友好路径及 embedded shortcut 时间戳/参数。
- 注册表活动解码新增 RunMRU、Explorer TypedPaths、RecentDocs、OpenSave/LastVisited MRU、USBSTOR、MountedDevices；Helix 全树 300 个候选文件扫描无错误，覆盖 37,775 EVTX、46,325 registry keys、100,000 USN、133 Prefetch、204 ShimCache、8 JumpList。
- ESE/JET Blue 纯 Python 解析器已接入：Helix SRUDB 15 表/1,863 行无错误，识别 SRUM Application Resource/Network Data/Connectivity/Energy/App Timeline 表，解析 deleted rows/page/tag，并用 SruDbIdMapTable 解析应用路径与用户 SID。
- 真实 WebCacheV01.dat/32MB Windows.edb 验证通过：WebCache 373 行/10 表并恢复 IE/Edge Visited URL 与 UTC AccessedTime；Windows Search Index 4,518 行/41 表并派生 1,183 个文件/文档索引项。
- 压缩格式新增流式 zstd/tar.zst 解包，不写临时大文件且保留递归分流。

## 下一步能力优先级

1. **P0：Linux/服务器深度重建**：LVM、Docker/k8s 元数据关联、MySQL 数据目录/binlog、应用业务配置语义。
2. **P1：PCAP 业务语义与攻击链报告**：对象导出、协议解码、Content-Range/分片重组、编码 payload、XOR/AES-GCM 恢复已实现；业务字段提取模板和攻击链阶段化报告仍需增强。
3. **P0：移动端国产应用专用语义**：通用 plist/sqlite/protobuf/WAL 框架已具备，继续补微信、文件闪传、WPS、漫画等应用 schema/加密字段规则。
4. **P1：加密容器口令恢复与 macOS 原生挂载**：VeraCrypt/TrueCrypt/LUKS/BitLocker 已知口令解密导出已实现；VeraCrypt 高效口令破解、密钥文件和 macOS 原生挂载体验仍需增强；压缩包/Android/iTunes/BitLocker/LUKS 口令哈希提取与 John 字典破解已接入。
5. **P0：程序/APK 静态分析**：PE imports、字符串、XOR 自动尝试、payload 提取、APK 反编译/manifest/端点。
6. **P2：媒体深度取证**：RGB LSB 与音调 nibble 解码已实现；继续增强视频相似度、音轨指纹和更多隐写族。
7. **P1：数据库业务分析**：SQL 自然语言查询、聚合题模板、跨表关联。

## 本轮新增公开样本验证记录

- MALOY PCAP benchmark：30/30 个 synthetic PCAP 端到端分流后在案件 artifact 中恢复精确 flag，覆盖 ICMP/UDP/TCP/HTTP/DNS、gzip/zlib/base64/base32/base85/hex/UTF-16/quoted-printable、HTTP ZIP/PNG/WAV、Content-Range、IPv4 分片、XOR key/share/parity、AES-256-GCM、PNG RGB LSB 和 WAV tone nibble；结果登记在 `corpus/validation/maloy30_results.json`。
- Root-me ch21 DNS hex-subdomain 隧道：跨 label 拼接十六进制子域名、去除 9 字节私有 datagram 头并按包序重组 6,937 字节流，跨分片边界精确雕刻出 6,929 字节 `flag.png`（SHA256 `0f8a3c50e0ebcde4cbdb8b88c94c654f20e9a51794e7d5e86b4fe3f3c81e3f60`）；图片可直接人工读取公开答案 `FLAG{ExF1ltr4tion_15-s0_Bl4ck}`，raw stream、逐 datagram header、包号范围和变换链全部保留为接手证据，详见 `corpus/validation/rootme_ch21_dns_hex_tunnel_validation.json`。
- Root-me ch12 GPP/cpassword：修复未补齐 Base64 与现代 `cryptography` AES 构造兼容性，SMB/XML 中两个未补齐 cpassword 均完成 AES-256-CBC 填充验证和 UTF-16LE 解码，并正确关联 `Helpdesk`/`Administrateur` 用户；结果登记在 `corpus/validation/rootme_ch12_gpp_cpassword_validation.json`。
- LKSP Bangka Belitung 2026 Accountador：真实 18.9MB Security.evtx 解析 29,447 个事件；账号创建链精确输出 `setiabudi\administrator_4720` 及 target `daya.aili`/event record 2585，DCSync GUID 突发聚合精确关联 `setiabudi\aldi.usim`、81 个复制事件、攻击源 `192.168.100.157` 和比赛格式攻击开始时间 `05/07/2025-09:20:43`；机器账号小规模复制/组策略 SYSVOL 噪声降级为上下文；同一样本还聚合出 63 次、21 个用户的密码喷洒及 5 个成功后登录账号，并还原 `Administrator@192.168.100.157` 20,909 次共享访问、`svcctl`/`samr` 远程管道路径和 `wOFsbsvy.exe`/`kkXkytCl.exe` 暂存执行文件，结果登记在 `corpus/validation/lksp2026_windows_security_attack_correlation.json`。
- TryHackMe Overpass2：HTTP multipart 上传、PHP reverse-shell 明文流、SSH 元数据/原始流和下载对象均可人工接手；明文 reverse-shell 双向流已关联成语义会话，精确提取 14 条 shell 命令、`uid=33(www-data)`、`www-data@overpass-production`、TTY 升级和 2 个交互密码输入位置，并导出方向分离 transcript；同时修复 TLS 随机字节在 443 端口被误雕成 TDS LOGIN7 的高危误报，非标准端口合法 TDS 仍通过结构性起始包识别，详见 `corpus/validation/overpass2_network_false_positive_validation.json`。
- DFRWS 2009：`nssal-capture-1.pcap.bz2` 单文件 bzip2 自动解包并递归解析网络流量；`nssal-thumb-fs.dd.bz2` 自动解包 511MB FAT 磁盘并完成分区/文件扫描与小盘文件树提取，全链路无错误。
- DFRWS 2016：`southbound.pcap` 一键分流解析 285 个数据包并生成 287 行网络 artifact、285 行时间线，无错误。
- DFRWS 2023：9 卷 split ZIP final volume `.z01-.z08+.zip` 自动识别并由 7-Zip 解出 2GB Windows 内存，递归分流完成内存分析，10 个 memory artifact / 6,592 行，无错误；修复了 Python `zipfile` 不识别 split-ZIP final volume 导致的格式分流失败。
- Digital Forensics Challenge 2026 已下载数据集：Storage Drive OS Artifacts、User File Analysis、SD Card、Tampering、Verbatim USB、Hash Sets 六个 7z/E01/artifact 数据集均端到端无错误；Verbatim USB E01 自动转换出 8GB raw，识别 3 个分区/167 行文件条目。
- GreyNoise NoiseFest 2023：18/18 个公开 PCAP 端到端无错误。
- ICS/OT 小规模公开数据集：下载 25 个数据集 319 个文件后，对其中 250 个 PCAP/PCAPNG 全部执行一键分流，250/250 无错误；115 个 case 产生 ICS 结构化事件，共 41,420 行，协议分布为 Modbus 29,395、EtherNet/IP 4,768、IEC-104 2,468、S7comm 1,710、OPC UA 1,333、GOOSE 466、PROFINET 429、BACnet 356、MQTT 21。

- CTF-Archives 中国公开题归档：新索引 18 个 2024-2026 国内赛事仓库（长城杯/CISCN、强网杯、陇剑杯、湾区杯、极客少年、江苏赛、HKCERT 等），新增 111 个题目/附件单元；代表样本 `dump.zip`、7.ezLog.zip、`1.find_the_way`、`sql.pcapng` 和 `APK2.apk` 全部端到端无错误，其中 20MB `sql.pcapng` 解析 7,540 个 IP 数据包、477 个会话、390 个 HTTP 请求并导出对象递归分流。
- Frank Xu Digital Forensics Lab：真实 16MB `informant.ost` 通过 readpst Docker 自动转换并结构化解析 10 封邮件/3 个附件，RFC2822 日期进入统一时间线，无错误。
- MemLabs Lab1：Volatility 2 `imageinfo` 自动识别 `Win7SP1x64`，`pslist` 自动选择 profile 并成功输出 48 行进程。
- JerseyCTF 2025 `linux_live_response`：Linux/服务器模块提取 774 个候选文件，生成 584 行 systemd unit、594 行持久化入口、105 行账号和配置 artifact。
- UofTCTF 2025 `poof.pcapng`：544 个数据包重组出 26 个 TCP stream、9 条 HTTP transaction，请求/响应可配对。
- CSCTF 2026 `Operation_Dawn_The_Burnt_Server`：`disk0.img XOR disk2.img` 自动识别 FAT boot sector，恢复出 `disk_image` 子证据并完成 Sleuth Kit 文件系统扫描。

- UCTF 2023 `SmokeTestApp.apk`：APK 静态分析提取 package、version、activity、dex/native/certificate 清单和可疑字符串。
- 合成 XOR/Office 样本：单字节 XOR key `0x42` 自动命中并恢复 flag；DOCX 正文和元数据结构化提取。
- CSCTF 2026 `Operation_Dawn_The_Medics_Phone`：Android `.ab` 自动解包，SQLite protobuf blob 自动识别 raw-deflate，WAL 雕刻恢复被撤回消息并提取公开 flag `CSCTF{03_at_platform_two_6f57d7}`。
- 合成加密 7z/RAR 样本：7-Zip 25.01 工具链自动候选口令解包成功；未加密公开 RAR 提取成功。

- Honeynet `fc01.zip`：README 中 64 位 SHA256 口令自动提取并成功解包；子证据 `.gz` 自动递归进入下一轮分流。
- Digital Corpora legacy Android malware pack：外层 ZIP 解包后自动识别并递归处理嵌套恶意 APK ZIP（`infected` 类常见密码候选），生成 8 个子证据和 27 个 artifact。
- BackdoorCTF 2023 `Sonic_Hide_and_Seek`：`.wav` 自动识别为媒体证据，一键分流生成音频频谱图、RMS/峰值和 32 频带指纹。
- OTRF Security Datasets `apt29/NASHUA.zip`：外层 ZIP → checksum+pcap 目录 → 自动识别嵌套 PCAP，生成 7,284 个 packet、460 个 conversation、52 个 TCP stream、20 个 HTTP transaction；`combined_zeek.log` JSON-lines 解析 2,140 行 Zeek conn 事件。
- 真实 MariaDB binlog：本地启动 MariaDB 写入 insert/update/delete 后，binlog parser 完整解析 17 个事件并恢复 5 条 QUERY SQL（含 UPDATE/DELETE）。
- EVTX Attack Samples `privesc_unquoted_svc_sysmon_1_11.evtx`：Windows artifact parser 0.09 秒解析 87 条 Sysmon 事件。
- NIST CFReDS Basic Memory Images：XP legacy 样本自动识别 `WinXPSP2x86/WinXPSP3x86`，Volatility 2 `pslist` 成功输出 47 行进程。
- DFRWS 2005 Rhino Hunt：`RHINOUSB.dd` 直接完成 FAT 文件系统扫描，识别 USB 根目录条目。
- CFReDS Data Leakage RM#1：74.5MB E01 自动转换为 4GB raw 缓存并完成文件系统扫描（26 个条目）；RM#2 4GB FAT32 raw 镜像扫描 51 个条目。

- Digital Corpora TSK 2024 exFAT：修正新版 `mmls` GPT 表格解析后，`exfat1.E01` 自动转换并扫描 138 个文件系统条目。
- 虚拟磁盘容器链路完成公开 fixture 验证：VMDK monolithicSparse、动态 VHD/vpc、VHDX、QCOW2 均通过 qemu-img 转换为精确虚拟大小的 sparse raw，同时保留 format/backing/cluster/actual-size 元数据和“raw 是派生缓存、原容器仍为准”的人工交接提示。结果见 `corpus/validation/virtual_disk_conversion_validation.json`。
- Digital Corpora TSK 2024 APFS：新增 libfsapfs 后端，`apfs_pool.E01` 自动转换后识别 3 个 APFS 卷、23 个文件/目录条目，并成功提取 `/test2.txt` 内容 `testtest`；批量 APFS 文件树提取 18 个文件且按卷名分隔路径。
- Digital Corpora Android 6 physical image：`data.img`（12.35GB）扫描 8,000 个文件系统条目，批量重建 1,000 个文件/55MB 到 `data/data` 结构；ALEAPP 在重建树上提取 13 个 artifact/160 行（Google 账号、密码管理器、Chromium Cookie、FCM、安装应用等），移动应用 SQLite 扫描 74 个数据库/420 张表/1,176 行语义记录；同时修复 WAL raw-deflate 扫描在大镜像上的无界耗时，扫描降到约 13 秒。

- Digital Corpora File Types NTFS：`NTFS.zip` 一键解包后自动识别独立 `$MFT`/`$MFTMirr`，新增 MFT parser 提取 5,792 条记录（ allocated/deleted、文件名、父记录号、四套时间戳、大小和属性类型）。
- Nascon 2025 `Timemachine`：MFT 现在分离 `$STANDARD_INFORMATION` 与 `$FILE_NAME` 四组时间戳，并输出 `windows_mft_timestomp.jsonl`；公开 `challenge.$MFT` 精确定位 cover.txt record 39/offset 39936，恢复公开答案 `01/01/1980 07:00:00 AM`。复制文件造成的普通 modified 时间不一致性不会误报为高置信 timestomp。结果见 `corpus/validation/ntfs_timestomp_validation.json`。
- Digital Corpora SQLite forensic corpus v2：`sqlite_forensic_corpus_v2.0.zip` 一键递归识别 20 个 `.db` 子证据并全部完成结构化提取，未出现解析错误。

- 合成 split ZIP：`split.z01/.z02/.z03/.zip` 无论选择末端 `.zip` 还是首段 `.z01` 都自动调用 7-Zip 成功恢复完整 3MB 文件；`.aff` 现在正确归类为磁盘镜像。

- Ashemery `NTFS-HiddenFiles.E01`：识别 16 个 NTFS ADS 条目，批量提取 `README.txt:Secrets.txt` 明文密码线索及 `Photos:flag1.jpg`/`Tools:flag2.jpg` 隐藏图片。

- Magnet/CFReDS `Nov17memdump.mem` 2025 Threat Hunting 9.66GB 内存：Volatility 3 自动识别 Windows PDB banner，quick profile 10/10 插件成功，提取 200 进程、155 netscan、3561 服务、9458 LDR 模块和 574 条 malfind 记录。
- Internet Archive `Dardan_Drive.001` FAT32 训练盘：一键分流自动恢复 3 个已删除 PCAP 并递归解析，全案 109 个 artifact、60 组 network artifact/131 行网络结果，无错误。
- Internet Archive Africa DFIR CTF 2021 WK03：`.pcapng.gz` 自动解压并递归解析，48,514 行网络 artifact、447 行 IOC，无错误。
- Internet Archive Africa DFIR CTF 2022 WK04 Android logical dump：外层 ZIP 自动解包；原始 `sdcard.tar.gz` 本身截断，已从损坏流中部分恢复 9.09MB 数据；新增 Android Live Data 解析，提取 109 个 dumpsys/live 文件、750 条设备属性、892 条 usage/wifi 事件。
- Ashemery `ransomcare4.raw` 9.66GB 勒索软件内存：Volatility 3 10/10 quick 插件成功，提取 116 进程、60 netscan、1332 服务和 11 条 malfind 注入候选。

- Internet Archive `LateralTrace.7z`：740MB Windows C 目录全量分流无错误，解析 24,102 行 EVTX、156,163 行注册表、100,000 行 MFT、887 行行为摘要、11 条安全检测和 100,635 行时间线。
- Internet Archive `GhostInjection.zip`：1.15GB Windows artifact 包全量分流无错误，解析 32,789 行 EVTX、148,211 行注册表、101,468 行 MFT、1,812 行行为摘要、14 条安全检测；真实 `$J` USN 1 秒级解析 100,000 条并支持与 MFT record 路径关联。
- Internet Archive `Lazy.zip`：嵌套 2GB `mem.raw` 自动解压、识别为内存并递归跑 Volatility quick，全案 11 组 memory artifact/5,432 行、2,979 行时间线，无错误。
- Ashemery `UNALLOCATED-Case1.7z`：压缩包内 26.15GB sparse unallocated 镜像超过安全提取限额，新增流式雕刻不写全量镜像，84.8 秒完成两遍 52GB 解压扫描/提取，恢复 200 个对象/167.9MB；180 个 PNG 经头结构验证有效，另恢复 ZIP/GIF/JPEG 候选。
- Internet Archive NZCSC `Disk.ad1`：实现 AccessData AD1 logical image v4 低层解析（分段 `.ad1/.ad2`、对象树、zlib chunk、元数据属性），965MB 实案自动解包 3,577 个文件/768MB，并递归产生 22 个证据、188 个 artifact；`$MFT`/`$J` 文件名保留，无错误。
- Internet Archive DFC Linux USB：`Linux.7z` 解出 912MB `Linux USB.E01`，E01 自动转 raw 并完成 Linux 磁盘扫描，提取 67,618 个文件系统条目、217 个 systemd unit 和 300 个 Linux artifact 候选，无错误。
- NCS FM03 公开 VeraCrypt 样本：2MB `dir_volume` 通过高熵启发识别为加密容器，使用公开 writeup 密码 `redwings` 经 cryptsetup 只读解密导出明文镜像，自动 FAT 解析并提取 `/Flag/flag.txt`；隐藏卷/备份头/PIM 参数接口已实现。
- 逆向扫描性能/降噪：递归目录不再把所有无扩展文件当程序扫描，PE/ELF/APK 按 magic 或扩展纳入；XOR 候选只保留解码后具备 MZ/ELF/ZIP 头或高置信 token/长字符串的结果，避免 `$I30` 等 NTFS 索引文件产生大量伪候选。

## 2025/2026 真实移动赛题深化验证

- Evidence Locker：索引 171 个公开数据集（估算约 1.68TB），并解析 53 份 parquet 文件清单，登记 11,354,340 行文件元数据、7,942,638 个文件、约 1.008TiB 文件内容索引；全量总索引扩展到 5,763 条目/9,865 题目单元/455 个比赛组织/约 2.71TiB 附件与远程文件清单。
- Hexordia MVS 2025/2026、MSAB 2026、Magnet Weekly 2020、Cellebrite 官方与 Stark4n6 题解共新增 333 道结构化问答 manifest，其中 MVS 2025 100 题、MVS 2026 86 题、Magnet Weekly 28 题、Cellebrite 70 题、Stark4n6 49 题。
- Hexordia MVS 2026 iPhone 14 Plus 19.65GB full filesystem ZIP：479,943 个 stored ZIP 成员完成全量 inventory；iLEAPP 提取 359 artifact/54,494 行，ZIP 浅层扫描 578,321 行。离线机场库、iLEAPP cached JSON flatten、geolocation、WAL-aware X DM、Signal 日志关联、Session extensionCache、Unified Logs/logd_helper 和结构化小数字答案验证后，16 个 iOS 问题端到端 **16/16** 全部在 artifact 中精确命中；完整验证结果登记在 `corpus/validation/mvs26_ios_validation_v4.json`。
- iOS SplashBoard `AAPL/ATX` 应用快照可经 iLEAPP 既有解码器导出 PNG；media OCR 新增嵌套 `iLEAPP_Output_*` 媒体目录发现，180 张图片/快照完成 OCR 入库。
- X/Twitter `-dmv2.db`：WAL-aware SQLite 只读读取修复后提取私信与已读回执；注意 `immutable=1` 会忽略 WAL 且普通可写连接可能 checkpoint 删除 WAL，因此产品使用 WAL-aware read-only 路径并在真实样本验证中保留源 WAL。，恢复手机号消息 `yeah signal would be good my number is +18024954197` 及已读时间 `2025-12-12T00:40:54.490Z`；不再因普通只读连接 checkpoint 删除取证 WAL。
- Signal iOS：新增应用/NSE 日志结构化解析，恢复 incoming/outgoing data、typing、receipt 事件的毫秒时间戳。第一条 incoming data message 为 `2025-12-12T00:43:26.567Z`；跨平台关联自动计算 X 已读回执到第一条 Signal data message 的间隔 `00:02:32.077`，精确对应官方 `Take Your Time` 答案。
- Session iOS：`Session.sqlite` 识别为 SQLCipher 加密数据库，消息明文仍依赖 keychain/keybag 解密；但 `extensionCache/conversations` 缓存目录可在无密钥条件下恢复会话结构。真实样本发现 4 个会话，其中 1 个 dump-only 高置信自会话，自动估计外部联系人/同事数 `3`，与官方 `What a caring coworker` 答案一致；该结果标记为 heuristic，不伪装成明文消息解析。
- iOS 诊断日志：新增 `/private/var/db/diagnostics/*.tracev3` 自动提取和 macos-UnifiedLogs 批量解析。真实样本 137 个 tracev3/73.7MB 可解析出 1,879,947 行 unified log，保留 gzip 全量并生成高价值 filtered artifact；`shutdown initiated` 事件可定位到 `2025-12-22T15:42:54.382529280Z`。高价值 `.log/.txt/.json/.xml/.csv` 同步自动 staging，`logd_helper` 中的 shutdown harvest UUID `7FF3F498-1C03-3CB5-B102-51CC57580B9C` 可直接入库，覆盖官方 `Lights Out` 证据路径。
- 小型高价值应用缓存文件（尤其 Session extensionCache）现按路径优先级限量 staging，避免被海量 AppGroup 小文件挤出 1000 文件预算。

- MVS 2026 iOS 端到端最终复测：19.65GB full-filesystem ZIP 从原始证据重新建案，371 个 artifact 文件参与答案验证，官方 16 个 iOS 问题全部命中，包含 5 分 Session 外部联系人估计 `3`、75 分 shutdown harvest UUID `7FF3F498-1C03-3CB5-B102-51CC57580B9C` 和 100 分跨平台精确时差 `00:02:32.077`；耗时 614.743 秒。



- AutoForensicAI 国内公开案例库：新索引 2025 平航杯与 2026FIC，生成 69 道高质量中文结构化问答 manifest，其中 54 题带公开答案；覆盖 Windows/BitLocker/AI 换脸/Neo4j/虚拟货币、Android 木马 APK、蓝牙/USB 流量、Linux/Trojan/TPshop/Neo4j、Deepin/OpenRouter/自定义加密容器等真实国内赛题场景。
- SQLCipher：新增纯 Python SQLCipher 页面解密器，支持现代 SQLCipher4 默认参数、SQLCipher2/3 兼容 profile、raw key/Signal iOS 48-byte key spec、WAL replay 和 HMAC 验证；合成 SQLCipher4 数据库已用密码解密出可读 SQLite。移动扫描现在能识别高熵无 SQLite magic 的 `.db/.sqlite` 为 SQLCipher 加密数据库，`sqlcipher.decrypt` RPC 支持用户提供 passphrase/raw key 后输出明文副本；没有密钥时不会伪装成已解密。

## 2026 数证杯 AI 图像鉴伪真实样本验证

- 新增公开样本/题解索引：`smallmushrooms7/shuzheng-cup` 2026 数证杯初赛 AI 图像鉴伪，生成 10 题结构化 manifest `corpus/manifests/shuzheng_cup_2026_ai_forgeries.json`，包含公开 writeup 答案、检材路径和公开 evidence ZIP URL。
- 国内 GBK/GB18030 ZIP 文件名兼容：Python `zipfile` 按 CP437 错解中文文件名时自动还原 legacy bytes 并按 GB18030/UTF-8/Big5/Shift-JIS 尝试恢复；真实 `人工智能检材.zip` 28 个文件全部以正确中文目录名解出。
- 新增 `media:aiforensics` 媒体鉴伪/溯源 artifact：文件扩展名-vs-magic 冲突、JPEG EOI 后动态照片尾随段、PNG tEXt/zTXt/iTXt 解析、ComfyUI workflow/seed、Stable Diffusion parameters/seed/steps/sampler/model/denoising strength、raw `ContentProducer`/C2PA/JUMBF/XMP/IPTC/厂商私有影像链字节扫描、EXIF 日期格式注入异常、扫描仪 DPI 异常、ELA 图、8x8 局部纹理/熵异常网格、感知重复区域候选和 byte-identical copy-move 候选。
- 真实样本端到端结果：`IMG_2159.png` 自动识别 `.png` 扩展名与实际 JPEG magic 冲突；`gen_012.png` 自动提取 ComfyUI seed `873421`；`res17.png` 自动提取 Stable Diffusion seed `2585072283`/steps/sampler/model/denoising strength；`IMG_20261117_0002.jpg` 自动识别 slash 分隔 EXIF 日期注入异常；`MVIMG_20260811_184823.jpg` 自动识别小米私有影像链和 JPEG EOI 后动态照片尾随段，避免把厂商动态照片误判为拼接伪造。
- `ContentProducer` 多文件选项自动按自然文件名 A-J 编号聚合，真实样本直接生成精确序列 `ACDFH`；单文件溯源、生成参数、异常 EXIF 和视觉复审证据统一进入 `AI Media Forensics` artifact，并纳入一键分流。
- 视觉真伪题（克隆/AI 消除/五官细节）当前输出 ELA、局部异常网格和重复区域候选供复审，尚不能仅凭元数据给出全自动化高置信判决；这是下一阶段 AI 视觉模型/规则增强重点。










## 2025/2026 国际新题扩展

- 新加入 HI Cyber Con 2026（69 个综合挑战仓库，覆盖 forensics/memory/steg/network/hardware/android/AI）、atHACK CTF 2026、PascalCTF 2026、DEF CON SG 2026 DFIR、QuestCON 2025、Dirty Ledger、Cyber Apocalypse/NullOrigin/NCIIPC writeups 与 UAX 网络取证练习。
- `modern_ctf_2025_2026_questions.json` 已结构化提取 96 题，其中 95 题带公开 flag/答案，可直接进入比赛工作台自动验证。













## Windows 内存凭据与注册表取证增强

- Volatility 3 环境补齐 `pycryptodome/yara-python/pefile`，自动发现插件从 181 增至 **197**：恢复 hashdump/cachedump/lsadump、MFTScan、VAD/全内存 YARA 等此前无法加载的插件族。
- `windows_quick` 新增 HiveList、Hashdump、Cachedump、Lsadump、UserAssist 和 Shimcache；这些结果纳入统一 artifact、IOC、搜索、时间线和报告。
- MemLabs Lab 0 1GB 真实 Windows 内存端到端运行 `windows.registry.hashdump.Hashdump`：34.71 秒提取 3 个用户哈希，包含 `hello` 用户 NTLM `101da33f44e92c27835e64322d72e8b7`。结果见 `corpus/validation/memory_credential_registry_validation.json`。

## USB HID 键盘/鼠标流量取证

- PCAP 分流新增 USBPcap 与 Linux usbmon（mmap 64 字节/legacy 48 字节头） interrupt IN HID 报文解析。
- 键盘流支持 rollover、Shift/修饰键、回退键和多空闲报告去重；鼠标流支持 3/4/5 字节报告、累计轨迹归一化并输出 PNG，同时生成 `xy_i8_i16` 与 packed-12-bit 两种常见坐标解释。
- THJCC 2026 `Afterimage2` 端到端恢复 `THJCC{hid_k3y5tr0k3_l34k}`；BlueHens 2026 `Hens can type` 端到端恢复 `UDCTF{k3y_StR0K3E_1S_7he_wAy}`；ShunyaCTF 鼠标样本可生成轨迹图但语义解码仍需按题意判断。结果见 `corpus/validation/usb_hid_validation.json`。

## USB Mass Storage / SCSI 流量取证

- 新增不依赖 tshark 的 USB Mass Storage 重组：解析 Linux usbmon 189/220 与 USBPcap 249，按 CBW tag → raw bulk data URB → CSW 状态关联 SCSI BOT 传输，保留包号、端点、LBA、传输长度、缺字节数和每段 SHA256。
- WRITE(10)/READ(10) 数据按 `LBA*512` 生成稀疏写入/回读磁盘片段，逐传输导出 byte-exact `.bin`；自动扫描 FAT 32-byte 目录项、删除标记 `0xE5`、首簇/文件大小和嵌入文件 magic，生成 `usb_mass_storage_analyst_handoff.md` 供人工把文件名、FAT 和数据簇继续串起来。
- Wireshark 公开 create/delete 样本精确验证：创建样本恢复 `NEWFIL~1`（cluster 3、4320 bytes）并在稀疏扇区中恢复重复文本；删除样本识别同一目录项被 `0xE5` 覆盖。CrewCTF 2024 `Recursion` USBPcap 样本恢复嵌套 gzip→pcapng，并递归解析出第二层 USB 传输与 `LAYER3.7Z` 等目录证据。结果见 `corpus/validation/usb_mass_storage_forensics_validation.json`。

## Bluetooth HCI/ACL/ATT 中间证据导出

- 蓝牙 HCI 扫描已改为按 pcap/pcapng linktype 187/201 限定，避免 usbmon 批量数据被误判为 HCI；方向 PHDR 保留 host/controller 原始语义。
- 新增 ACL/L2CAP/ATT 导出：连接 handle、PB/broadcast、L2CAP CID/长度、ATT opcode/value/hash/ASCII 预览、逐包 JSONL 和拼接 payload `.bin`，并明确拼接只是人工审阅辅助而非应用消息顺序证明。
- fnet 公开蓝牙样本精确恢复 `flag{ble_ctf}` 与 `Device Name`；USB Mass Storage 回归样本误报 HCI 从噪声降为 0，同时 33 条 USB 传输不受影响。结果见 `corpus/validation/bluetooth_acl_payload_forensics_validation.json`。

## SSH 加密会话元数据与行为取证

- 新增 SSH 重组流协议面解析：双向 banner、protocol/software/comments、SSH binary packet padding/alignment 校验、KEXINIT 十组 name-list（kex/host-key/cipher/MAC/compression/language）和弱算法候选。
- 明确区分“可验证元数据”与“不可恢复密文”：NEWKEYS 后内容只导出带哈希的原始重组流，不伪造命令、密码或登录成功；每行都带人工续作 caveat。
- `ssh_cap.pcap` 精确恢复 OpenSSH_7.6p1/libssh_0.8.1 与双向 curve25519/legacy 算法；`case3_ssh_bruteforce.pcap` 精确识别 10.0.0.66→10.0.0.10 的 15 次短连接及 libssh2_1.10.0/OpenSSH_8.9 指纹，同时保留“不能仅凭次数证明爆破成功”的研判提示。结果见 `corpus/validation/ssh_traffic_forensics_validation.json`。

## DTMF 与 Morse 音频信号解码

- 音频分流新增 DTMF 双音多频识别：帧级双频能量检测、静音分隔、重复数字恢复，并自动尝试 hex、十进制两位/三位 ASCII 解码。
- 新增 Morse 音频解码：自适应能量包络、点/划、字母间隔与单词间隔识别。
- 合成 DTMF 样本自动恢复 `flag{dtmf}`；合成 Morse 样本自动恢复 `FLAG MORSE TEST`，且单音 Morse 不再误报为 DTMF。结果见 `corpus/validation/audio_signal_decode_validation.json`。

## PNG zsteg 风格位平面隐写与位平面 QR

- 新增 PNG 位平面综合扫描：RGB/BGR/RGBA/ABGR 通道顺序、1–4 bit、xy/yx 扫描、MSB/LSB 打包、嵌入文件 magic 与可读字符串评分。
- 每个 RGB 通道自动生成 bit0–bit3 位平面图，并对位平面图执行 QR 解码；同时保留 zsteg 式字节流文本候选。
- RSTCON 2026 `Low Bit Levee` 真实样本恢复 `rstcon{least_significant_secret_bits}`；TJCTF 2025 `hidden_message` 真实样本恢复 `tjctf{steganography_is_fun}`；合成 RGB LSB 样本恢复 `flag{png-zsteg-unit}`。
- IOC flag 识别支持小写赛事前缀（如 `rstcon{...}`），同时继续抑制短 code-like `hello{notflag}` 误报。结果见 `corpus/validation/png_bitplane_validation.json`。

## Steghide JPEG/WAV 隐写提取

- 新增 `steghide` 一键工具链：Ubuntu 官方 `steghide/libmcrypt/libmhash` deb 包 SHA256 校验、无系统包管理器依赖的 ar/tar 解包、私有库路径 wrapper 和 smoke test。
- 媒体分流自动对 JPEG/BMP/WAV/AU 尝试空口令、常见口令、文件名 token、EXIF/二进制可见 `Password:` 线索和 OCR token；成功 payload 写为 artifact 并进入文本递归解码、IOC/flag 索引。
- 口令值不写入 artifact；结果只记录是否使用了口令。
- TryHackMe `c4ptur3th3fl4g/stegosteg.jpg` 真实样本自动提取 `SpaghettiSteg`；合成 JPEG/WAV 分别恢复 `flag{steghide-real-test}` 和 `flag{wav-steghide-test}`，端到端无分流错误。结果见 `corpus/validation/steghide_validation.json`。

## Polyglot / 附加压缩包与嵌入文件雕刻

- 新增非零偏移文件魔数扫描：ZIP、7z、RAR、gzip、XZ、SQLite、PDF、ELF、PE；媒体、PDF 和通用目录分流自动执行。
- ZIP 不按“到文件尾部”粗略截断，而是定位首个合法 EOCD 并精确裁剪；已验证 span 内的后续 local header 不再重复登记为子证据，避免同一压缩包被反复递归。
- 只有 ZIP 可打开、gzip 可解压、SQLite 有表结构等验证通过的雕刻对象才登记为 child evidence；随后自动走原有压缩包解包、目录分流、IOC、全文索引和报告链路。
- Josh Brunty CTF Training 真实 `evidence.jpg` 验证：2,908 字节 JPEG 中自动定位 0x9e1 的附加 ZIP，恢复 `recovered/secret.txt` 并命中精确 flag `CTF{h1dd3n_1n_pl41n_s1ght}`；端到端 2.21 秒、无分流错误。结果见 `corpus/validation/polyglot_embedded_archive_validation.json`。7 个公开 polyglot 样本批量验证全部无分流错误，生成 16 个证据对象/76 个 artifact，并正确识别 5 个 ZIP 与 1 个嵌入 PE；加密 ZIP 会进入密码工作流而不是误报明文。RAMunchers Pixel Perfect 样本进一步验证了“图片 EXIF `Password:` → AES-ZIP 自动试口令 → 解包 flag.txt → 事件前缀 flag IOC”闭环，精确命中 `RAM{m3t4d4t4_n0t_c13an3d}`。

## QR 码识别与损坏 PNG 修复

- 媒体分析新增 OpenCV QR 解码：原图、灰度、反色和小图放大变体；识别结果进入 OCR/LSB artifact，进而被全文索引、IOC 和报告覆盖。公开 BUUCTF QR 样本端到端恢复 `secret is here`；“a-bad-qr-code.png” 可解出 phishing redirect URL 及 Base64 jump 参数。
- 新增 PNG 修复预处理器：逐 chunk 校验 CRC、重组合法 chunk、解压 IDAT 推算 scanline 长度，自动推断被篡改的 IHDR width/height，修复错误 CRC，并在少量非法 filter byte 时归一化。
- VuwCTF 2026 barcode PNG 真实样本验证：原 IHDR CRC 错误且尺寸被写为 29x29；自动根据 3,393 字节解压数据修复为 116x29 并生成可打开 PNG。自定义 barcode 语义仍需后续专用解码，但文件修复和后续分析链路已打通。PNG 修复同时覆盖 magic bytes 损坏：CYBERGON 2023 `Cybergon.jpg` 内嵌 ZIP 解压出的 `flag.png` 同时存在 magic、IHDR CRC 和尺寸三层损坏，自动修复为 1500x1500 后 OCR 命中 `CyberGonCTF{D1m3N510N_c0rRuP73d}`。结果见 `corpus/validation/qr_png_repair_validation.json`。

## PDF 文档结构、加密与隐藏内容取证

- 新增 `pdf_document` 和 `pdf.scan`：对象/stream 统计、多个 `%%EOF` 增量更新、FlateDecode 解压、literal/hex string 解码、附件名、JavaScript/OpenAction/Launch/EmbeddedFiles、不可见文本 `3 Tr`、加密标记和 empty/common password 解密尝试。
- pypdf 解析在 `media-tools` worker 中运行，raw tolerant scanner 同时保留，因此既能处理标准 PDF，也能处理故意损坏、畸形 xref、签名 hex blob 和增量追加的 CTF PDF。
- 真实样本验证：UofTCTF Secret Message 1 自动空密码解密并恢复 `uoftctf{fired_for_leaking_secrets_in_a_pdf}`；OSCTF PDF Puzzle 解压 stream 恢复 `OSCTF{H3il_M3taD4tA}`；KubSTU Last Chance 检测 1 个增量更新并解出签名隐藏片段 `part1_f4k3_s1g`。结果见 `corpus/validation/pdf_forensics_2024_2026.json`。

## Office VBA 宏与恶意文档静态取证

- Office 识别扩展到 `.docm/.xlsm/.pptm`；媒体工具链新增 `oletools`，可提取 OOXML/OLE 中的 VBA module、AutoExec/suspicious keywords、split Base64 concatenation、numeric byte arrays、`Array(...)` payload 和简单 `+N/-N` loop transform。
- 新增 split Base64 → XOR brute-force 排名解码，按 flag pattern、printable ratio、lowercase/readability 排序，覆盖 Eclipse 类 `p1 & p2 & p3 & p4` 拼接载荷。
- 新增常见两阶段 Array-XOR 宏 emulation：第一阶段 `Array(...) XOR numeric key`，第二阶段 `Array(...) XOR stage-one plaintext repeating key`。
- UofTCTF 2024 EnableMe 真实 `invoice.docm` 端到端验证：0.25 秒、无错误，自动恢复 `uoftctf{d0cx_f1l35_c4n_run_c0de_t000}` 和第二阶段提示 `YOU HAVE BEEN HACKED! Just kidding :)`。结果见 `corpus/validation/uoftctf2024_enableme_vba.json`。

## MIDI 音频隐写与音符编码取证

- 新增 `midi_file` 识别和 `midi.scan`：解析 MThd/MTrk、track/meta/lyrics、note pitch/velocity 序列，并支持 CTF 常见的 malformed printable-byte/zero-pair、正反向 ASCII hidden stream。
- 候选结果按 flag pattern、花括号、entropy 和 alphanumeric ratio 排名，避免把正常音符误报成海量伪候选。
- SpringForwardCTF 2024 `cool_songs/coolsong1.mid` 真实样本端到端验证：0.09 秒、3 artifacts、无错误，自动恢复反向隐藏文本 `zpff{5q429825-723p-4q74-8iju-8h1vg1c29067}`。结果见 `corpus/validation/springforward2024_coolsongs_midi.json`。

## 内存反取证雕刻与 ICMP 隐蔽通道重组

- 新增 memory-carve：扫描 EPROCESS-like 记录、进程链表 incoming references、LIST_ENTRY self-link/DKOM unlink、ROOT 标记 `pid/key/len` XOR payload。它不替代 Volatility，而是补充被破坏、裁剪或训练型内存镜像。
- Volatility 自动快速扫描增加 fail-fast：小于典型物理内存镜像或未识别 OS banner 时跳过漫长误扫，仍保留手工 profile/plugin 执行；Memory Liar 16MiB 训练镜像一键分流从可能数十分钟降为 1.41 秒。
- 新增 ICMP covert-channel 流重组：按 src/dst/type/id 分组、按 sequence 拼接 payload，识别单字节 exfil 并生成 `icmp_covert_channel` 高严重度指标。
- HI Cyber Con 2026 真实公开样本验证：Memory Liar 自动发现隐藏 `winxnet.exe` PID 1337 并 XOR 恢复 `hiCTF{dk0m_unl1nk_3pr0c3ss_l1st_cr0ss_ch3ck_7c3a9f}`；Ghost in the Wire 自动重组 26 个 ICMP 单字节包恢复 `hiCTF{1cmp_3xf1l_d3t3ct3d}`。结果见 `corpus/validation/hi2026_memory_network_validation.json`。

## 勒索软件事件密钥恢复与金融表格取证

- 新增 `ransomware_incident` / `ransomware_encrypted_file` 自动识别。对包含 `.enc + EVTX + PCAP/PCAPNG` 的事故目录，一键分流会关联 Windows 事件日志主机名、抓包源 MAC、HTTP C2 JSON `hash/nonce`，识别 decoy payload，恢复 `sha256(hostname|mac)` 密钥并按 AES-CTR initial-counter nonce 解密文件。
- DEF CON SG 2026 真实公开 DFIR ransomware 样本端到端验证：5 个 C2 payload 中命中正确 nonce，自动解密 `database.db.enc` 为 SQLite，恢复 `CYBH4TS{fUll_fL3dg3d_1nvestig4t0r}`；比赛工作台 6/6 题自动命中，coverage 1.0。结果见 `corpus/validation/dcsg2026_ransomware_validation.json`。
- 新增 CSV/TSV `tabular_data` 解析：delimiter/header/row/column type inference、时间/IP/邮箱/电话/金额语义、发票/离岸路由/账号/密钥关键词命中，并纳入通用目录和嵌套证据递归。
- Dirty Ledger 金融欺诈公开案例验证：通用目录一键分流 17.36 秒、23 个 artifact、无错误；截图 OCR 成功提取 WhatsApp 55 entries、JID 和消息文本，CSV ledger 被结构化解析。注意该 repo 多数证据是截图/导出 CSV，而非原始 msgstore/browser SQLite。

## 固件 / 可执行程序 / 硬件逆向

- 已加入 Car Hacking Village badge UF2、固件镜像、二进制挑战和 DEF CON SG 2026 DFIR ransomware challenge corpus。
- 固件静态分析支持 UF2/Intel HEX/RAW：UF2 镜像恢复、section/块元数据、熵区域、内嵌 ZIP/GZIP/SquashFS/ELF/JPEG/PNG/uImage/Android boot magic、AES/MD5/SHA256 常量和敏感字符串。
- 可执行程序静态分析自动识别 PE/ELF 为 `program_binary`，解析 ELF/PE header、sections、编译时间戳、入口点、machine、packer/builder、Go buildinfo/dependencies/build settings、URL/IP/key/flag/命令字符串和内嵌文件魔数。
- 已用真实 Car Hacking Village `chv-badge.uf2`（8,192 blocks / 2,097,152 bytes）验证恢复，`/bin/ls` ELF 与国内 reverse `checkin.exe` PE 验证结构解析；嵌套证据现在也会递归识别 `.exe/.dll/.so/.elf/.uf2/.hex`。

## Office / WPS 文档取证

- 自动识别 `.docx/.xlsx/.pptx/.wps/.et/.dps/.doc/.xls/.ppt` 为 `office_document`，并纳入嵌套证据递归分流。
- OOXML ZIP 文档提取核心/应用/自定义元数据、隐藏工作表、隐藏行列、隐藏文字、批注、修订、外部链接、嵌入对象、媒体文件和 VBA 工程。
- OLE CFB 文档/表格（包括 WPS `.et/.wps`）枚举 stream、提取 ASCII/UTF-16 字符串、定位 AlternativeText/密码/保险柜/flag 等高价值文本。
- 针对 2026 FIC WPS Shape 点阵编码实现逆变换 `x=((value//1000)^85)-100`、`y=((value%1000)^85)-100`，可将数字坐标渲染为点阵图并调用 OCR 辅助识别。
- 已用合成隐藏工作表/隐藏行测试与真实公开 DOCX 样本验证；真实 FIC `.et` 证据未公开下载，点阵解码目前是按公开 writeup 公式实现的支持能力。

## 无人机取证语料

- 已索引 DJI 官方 FlightRecordParsingLib、DJI-Data-Parser 和 DJI Mavic Air flight forensics 案例研究，形成 drone/无人机语料分类（当前索引 62 个命中单元）。
- DJI FlightRecord 二进制深度解密解析仍是产品缺口；官方解析库已定位，但还需真实 `.txt/.DAT/FlightRecord` 样本验证并决定是否封装 C++ 解析器。

## 车联网 / CAN / UDS 取证

- 已加入 Car Hacking Village CTF 公开样本与 DEF CON 30 writeup corpus，包含 106,015 帧真实 candump 日志、BLE/固件/PCAP 挑战材料。
- 自动识别 candump/ASC 风格日志为 `vehicle_can_log`，解析 interface、arbitration ID、帧速率、唯一 payload、payload 熵、变化程度，并可利用相邻 `can_db.json` 解码信号。
- 识别 ISO-TP/UDS 诊断帧，提取 DiagnosticSessionControl、SecurityAccess、WriteDataByIdentifier、RoutineControl、TesterPresent、NegativeResponse 等服务，并给出诊断扫描、高频 ID、快速变化 payload 等安全指标。
- 用 Car Hacking Village 公开日志验证：106,015 帧、94 个 arbitration ID、无错误一键分流；单测覆盖 candump 识别和 UDS SecurityAccess 统计。

## 比赛工作台闭环

- 案件现在支持导入题目 manifest、按证据绑定题目、后台扫描 artifact 自动匹配标准答案、记录命中上下文并导出 CSV 答案表；小数字答案使用边界匹配，避免把 `13` 误判为 `3`。
- 该闭环可直接使用本仓库生成的 MVS/数证杯/长安杯/蓝帽杯/AutoForensicAI/ForensicsKB manifests，形成“题目—证据—artifact 命中—答案导出”的比赛工作流。

## ForensicsKB 国内题库深挖

- `YANGnh/ForensicsKB` 已成功镜像并用机器提取 15 篇高价值国内 Writeup 的 **1,083 个编号题目**，其中 293 题在正文中有显式答案；另提取电子数据取证理论题库 137 题、公开美亚杯 PDF 174 题；覆盖 2024-2026 数证杯、FIC、平航杯、盘古石杯、美亚杯、龙信杯、广西/山东/陕西联赛等。manifest `corpus/manifests/forensicskb_domestic_writeups.json`。
- 2026 平航杯暴露的 HarmonyOS 题型已落地：`.info.json` 版本元数据、kvdb/rdb 结构统计、`vault_prefs` password_hash 提取、ROT16 密码候选和 `.tb` XOR 加密文件自动解密；合成样本端到端验证通过。

## 国内长安杯/蓝帽杯结构化题库

- `长安杯 2021`：从公开民间答案 Excel 提取 53 个带答案题目，覆盖 APK 静态分析、Linux 网站/负载均衡/宝塔面板、Windows 主机和综合资金链分析；manifest `corpus/manifests/changan_cup_2021_answers.json`。
- `蓝帽杯 2023`：从 CTF-Archives 公开 `questions.txt` 提取 43 个题目单元：18 个服务器、8 个内存、7 个 Windows、5 个 APK、5 个手机；manifest `corpus/manifests/bluehat_2023_forensics_questions.json`。
- 题型新增暴露并已补齐/增强：APK 加固与 DCloud/HBuilder/uni-app/Unity 框架识别、APK SHA256/签名序列号/包名/主入口/密钥字符串/Base64 编码 payload；SQL dump/maccms 表重建、整数 IP `INET_NTOA` 语义还原；OpenWrt/LXC/PVE 配置解析；MP4 `stco` 常量偏移篡改检测与修复副本生成。

- 802.11/WPA 取证已覆盖 2025 数证杯初赛题型：识别 BSSID/SSID、M1-M4 EAPOL、有效握手组，导出 hashcat 22000，并用 PBKDF2-MIC 字典验证合成样本中的 password1110。
- Linux/IoT 新补 CUPS 打印取证与向日葵/ToDesk 日志提取：覆盖主机名、PageLog/DocumentRoot、打印用户/任务/文件，以及 Windows/Linux 远控端公网 IP:端口、传输文件名（对应 2025 数证杯/FIC 题型）。
- Linux 服务器/IoT 新补 GitLab 取证（external_url/端口、登录失败计数、仓库下载用户/IP）与 `/proc/mounts`、`/proc/version`、`osrelease`、SSH banner 解析（覆盖 2025 数证杯决赛服务器/路由器题型）。
- Windows 系统通知 `wpndatabase.db` 已语义解析：提取应用、Toast 标题/正文、Wi-Fi 等通知文本、Arrival/Expiry/Handler 时间、WNS 通道 URI 和 payload XML（对应 2025 数证杯决赛系统通知题型）。
- Windows 决赛高频应用 artifact 已补：Everything.ini 运行/搜索历史、泛应用 SQLite schema+样本行（覆盖驱动人生 DownLoadInfo.db）、`.rdp` 远程主机配置、Terminal Server Client MRU、Tcpip 网卡 GUID/IP/DHCP。
- Android Telegram `cache4.db` 已专用解析：45 用户/34 消息真实样本验证，提取消息时间、方向、对话对象、TL 字符串、媒体路径提示，并导出带 SHA256 的原始 TL blob 供人工完整解码。
- Android 手机取证新补 MediaStore 来源应用统计（豆包/微信/Telegram/WPS 等 owner/path 归因）、跨应用文档引用扫描（WPS 最后打开文档/邀请码/报价文件中间产物）和 build.prop 设备序列号/型号/厂商提取。
- Windows WLAN profile XML 已解析：提取 SSID、WPA/WPA2 认证、加密方式、keyMaterial 存在性和哈希证明；明文 Wi-Fi 密码不写入 artifact。
- USBSTOR 已结构化提取 vendor/product/revision/serial number 和 key timestamp，并与 MountedDevices/MFT/ShellBags 交接（对应移动硬盘序列号题型）。
- 口令破解后端补充 KeePass `.kdb/.kdbx` 与 TrueCrypt/VeraCrypt `.tc/.hc` 哈希提取格式（John Jumbo `keepass2john`/`truecrypt2john.py`），仍通过候选口令中间产物交接。

- 网络入侵取证新补 WebLogic XMLDecoder/ProcessBuilder 命令提取、PowerShell 解码、MSF/CS 长随机 stage URI、Cobalt Strike URI checksum（92/93）与 public-domain 1768 Beacon 配置解析；真实 beacon.dll 已提取 license-id `987654321`、C2 `3.78.244.11,/dot.gif`、端口 `8080`；并集成 metadata RSA 解密/raw key/AES/HMAC key 提取（公开示例已恢复 raw key `caeab4f452fe41182d504aa24966fbd0`，且 HMAC 验证后解密/解析 CS task/output 帧，实测恢复 `netsh advfirewall show allprofiles` 和命令输出）。
- 表格数据分析已从“结构画像”升级为话单/资金流聚合：自动识别中英文主被叫、时长、收付款卡号、金额、时间列，预计算通话时长/次数/凌晨/周末、转账排名、流入流出比和资金沉淀卡候选。
- NAS 取证新增 Synology/QNAP 配置、共享目录、型号/序列号、访问日志结构化提取；日志保留原始行、行号、IP/用户候选，适合人工继续判定共享与访问行为。
- Elasticsearch 取证新增配置、索引 UUID、日志和 Lucene segment 二进制字符串证据提取；不伪装完整 Lucene 语义解码，但保留索引路径、字符串、大小和下一步，便于人工继续恢复消息。

- Android Amarok 隐藏文件已按上游源码实现取证还原：识别 `.base64!amk/!amk1/!amk2`，自动恢复原始文件名和 bitwise-NOT 内容，导出可人工打开的图片/文件；实测恢复 `Screenshot_20250925-231717.png`。
- Android Hawk2/密信助手加密 SharedPreferences 已按 Facebook Conceal 格式实现真实解密：从 `crypto.KEY_*.xml` 取 cipher_key，按 format/config+12字节IV+密文+16字节tag拆分，以 `envelope[:2]+preference名` 为 AAD 做 AES-GCM 验证；实测恢复 `LOCK=1596`。
- Android 浏览器/夸克类 Chromium 数据库解析已补：`urls` 历史、`keyword_search_terms/search_terms/searches` 搜索词、`downloads` 下载，自动关联搜索词与 URL/标题/时间，实测恢复 `北京天气`。

- Windows RDP/Terminal Services 事件聚合已补：Security 4624 LogonType 10 与 TerminalServices 通道统一输出来源 IP、用户、主机、事件记录号，公开题型的远控来源 IP 可直接人工核验。
- RDP Bitmap Cache 已解析并导出人工可读画面：`Cache*.bin`（RDP8bmp BGRX）和旧版 `bcache*.bmc`（含 RGB565/固定槽位）均可还原逐块 tile 与 collage.png；真实 dissect.target 样本验证 254+40 tiles，像素 MD5 与上游测试一致。
- RDP Bitmap Cache 已升级为 oracle 级验证：新增独立 Interleaved RLE 解码、8/16/24/32-bit 固定槽位解析和重复 cache-key 保留；Sootmark/imagecache 公开 5 个 synthetic 缓存共 21 个 tile 的 SHA256 像素哈希与 bmc-tools oracle 全部一致，tesserae `Cache0001.bin` 51/51 tile 全部导出；单文件证据可一键分流，目录证据纳入 Windows artifact 扫描。
- Windows Explorer `thumbcache_*.db` 已解析并批量导出嵌入 JPEG/PNG/BMP 缩略图；每行保留 cache_id_hash、identifier、偏移、尺寸和图片 SHA256，可交给分析员对 Windows.edb/文件系统做原始路径关联。
- Windows XP/共享目录 `Thumbs.db` OLE 缩略图已解析并导出：Catalog 中的原始文件名、编号、修改时间和内嵌 JPEG/PNG/BMP 均可人工复核；DFRWS 2011 真实样本已验证。
- BitLocker 恢复密钥格式 IOC 已加入高优先级提取（8×6 数字分组），可与 DOCX/压缩包/OCR/内存字符串中间产物联动；不伪造无法验证的密钥校验。
- Windows DPAPI 中间证据已补：识别 Protect 下 masterkey 文件，提取 GUID/长度/哈希；Chromium os_crypt encrypted_key 进一步解析目标 masterkey GUID，人工可精确接管浏览器 Cookie/密码解密。

- 逆向中间产物补强：所有可疑字符串现在带文件偏移、PowerShell/自删除/密钥/URL/IP/flag 分类和反汇编接手建议，避免只做字符串堆砌。

- Office/WPS 加密文档口令破解链路已接入 John Jumbo `office2john.py`（doc/docx/xls/xlsx/ppt/pptx/odt/ods/odp），可利用手工口令或候选字典，不再只解析未加密 OOXML。
- 加密 Office/WPS 文档解密已实装：检测 `EncryptionInfo/EncryptedPackage`，用案件内 Hawk2/浏览器/文本线索自动生成候选，经 msoffcrypto 验证后导出解密 OOXML/OLE 并递归做隐藏内容分析；明文口令不写入结果行。
- HTTP 分片 XOR 外传已补：`seq/total/q` GET 分片按序重组、hex 解码、频率法 repeating-XOR 恢复并以多个 `filename::base64` 记录强校验；MCSC 2026 Robal 真实样本恢复 60/60 个外泄文件记录并逐个导出，适合人工继续判断恶意模块与敏感内容。
- Git 工作树取证已补：除历史/悬空对象外，还提取已修改文件 diff 和 untracked 文件哈希/受控预览；MCSC Robal 样本直接暴露恶意控制器改动和外泄 key 文件。
- 无线电/音频调制 toolchain 已补 multimon-ng 与 minimodem：POCSAG/FLEX/EAS/AFSK/ZVEI/CCIR/RTTY/TDD 原始解码输出和逐 baud `.bin` 导出均进入人工接手包，合成 AFSK 样本已恢复嵌入文本。
- MP4/MOV 原子取证已补：顶层 atom inventory、非零 free/skip/uuid payload、尾部附加字节和长 hex 编码 ELF/PE/archive 解码导出，保留偏移/SHA256/执行风险警示。
- 信号/无线电人工接手链路已补：立体声 WAV 自动导出逐秒 XY 示波器 tile/contact sheet，可人工识读矢量字符；`.complex/.cf32` complex64 FSK 捕获自动估计 samples-per-symbol、相位对齐和 8 种字节对齐候选，导出 bitstream/payload/marker 内容和字符频率假设；MCSC threestories 真实样本验证通过。
- PNG/JPEG/GIF 尾部附加数据已补：按容器逻辑结束偏移导出 appended raw payload，识别并解出附加 ZIP 成员；同时按 RGB 单通道、MSB/LSB bit order 提取可读 LSB 文本候选，MCSC threestories 能直接拿到三段信号证据文件和“图片无故事”提示。
- Office/VBA stomping 中间证据已补：除 oletools 源码/关键字外，自动调用 pcodedmp 导出隐藏 P-code、标识符和 LitStr，并把 visible VBA 中的 base64 字符串仅标记为假设/诱饵；MCSC AUTOPOSSIBLE 真实样本验证 PaintItBlack 隐藏行为可人工追线。
- Python 混淆恶意脚本第一层解包已补：识别长 hex 编码 zlib payload，导出 hex-decode/zlib-decompress 原始字节、字符串和 exec/marshal/pickle 标记；MCSC AUTOPOSSIBLE 恶意脚本 4,943→81,417 字节解包验证通过，人工可继续做沙箱 AST/pickle hook。
- WinZip AES 口令验证已补：无需调用 zip2john，解析 AE 扩展字段后直接用 PBKDF2-HMAC-SHA1 校验 password verifier，并可结合案件/email/README/challenge 上下文生成任务名、用户名、日期、编号、leet/case 变体候选；候选只在内存中使用，不落盘，适合交付类加密 ZIP 的人工接手链路。
- Git hooks 供应链/投毒中间证据已补：扫描 `.git/hooks` 中非 sample 钩子，导出原文、SHA256、可执行位、与同名 `.sample` 的差异和内容预览；解决恶意 hook 不进入正常 worktree diff 的取证盲区（MCSC FREELANCED 题型）。
- 浏览器行为分析已补：跨 History/Cookies/Downloads 输出 cookie 分类、历史清除但 Cookie 存活、5 分钟爆发访问、僵尸 Cookie、裸 IP/HTTP/粘贴站/文件共享站、危险下载和可执行文件下载风险；每行保留 source_file/domain/URL 与人工 pivot 建议。
- Linux/移动 Chromium/Firefox 浏览器行为分析已复用：Linux root 扫描会把混合 browser SQLite 行规范化后输出 `linux_browser_behavior.jsonl`，同样覆盖历史清除 Cookie 存活、爆发访问、裸 IP/HTTP 风险、Cookie 分类与人工 pivot 建议。
- Bitcoin legacy 交易取证已补：解析 raw transaction export、输入/输出/scriptSig DER 签名、重建 SIGHASH_ALL preimage、检测 ECDSA nonce 重用并尝试低 s 符号组合；只有私钥候选经 secp256k1 公钥精确验证才标记恢复，交接包含 line/input/txid、r/s/z 和手工复核步骤。MCSC 2026 `Bitcoin_Is_Unbreakable` 10,000 笔交易/20,000 个签名中唯一位于 7167 行两个输入的 nonce-reuse 对已验证。
- Ethereum/MEV 中间证据分析已补：识别 mempool/traces/blocks 数据集，解压 `.zst`，结构化 pending transaction、nonce/gas/value、selector、32 字节 ABI word、CREATE2/CALL 扁平调用树、地址频次和 block index；MCSC 2026 `lost forest` 导出 48 条 mempool、73 条 trace、470 个调用行和人工交接包，但不冒充自动 ABI/冷钱包归因。
- Git hook 恶意 shell 静态分析已补：识别样本注释伪装、Discord bot 外传、hex/base64/ROT13 变量重组、OpenSSL AES-256-CBC+SHA512+gzip+base64 链路、1900 字符分块、目标扩展名、masked key 和 shred 反取证；密钥/token 以长度+哈希+脱敏形式记录，不执行 hook、不联系 Discord。MCSC 2026 FREELANCED 真实 WinZip AES 解包后检出 54,403 字节 pre-commit implant 和 20 行结构化行为。
- Windows 防御规避/环境探测检测已补：Set-MpPreference、AmsiScanBuffer/amsi.dll patch、bcdedit safeboot、Set-PSReadlineOption SaveNothing、WMI/VMware/VirtualBox/Hyper-V 探测，以及 `Control\LSA` RunAsPPL=0 凭据保护关闭；HTB Business CTF 2025 Ghost Thread/Smoke & Mirrors/Phantom Check 题型已有规则覆盖。
- PE 静态分析补齐真实 import table 与 TLS directory：解析 DLL/函数导入、TLS callback VA，并关联 CreateToolhelp32Snapshot/OpenProcess/VirtualAllocEx/WriteProcessMemory/CreateRemoteThread/ExitProcess 与目标进程字符串推断 TLS/远程线程注入链；仍要求人工反汇编验证，不把静态特征当成执行证明。公开 `deadweight.exe` 已解出 16 个 DLL、133 个导入函数和 2 个 TLS callback。
- 多阶段比赛链式人工接手证据补强：UDP `FRAME/CHUNK/SEQ/PKT` 编号分片会按序重组并对每个累计前缀独立解码，避免把后续遥测帧误拼进 flag；TCP 大端 `sequence+length` 二进制块会输出缺失序号、逐块 manifest、拼接密文和 crib-drag repeating-XOR 解密候选。CipherNex-301 真实公开样本已恢复 Stage2 flag、Stage3 `--audio-pass`、Stage5 steghide payload，并把 Stage7 两路互补 pcap 的缺失偶/奇 chunk 明确导出供人工合并；另恢复 XOR key `9a4f7c2b1e8d`、token 和 Stage7 flag。见 `corpus/validation/ciphernex301_chain_intermediates_validation.json`。
- SOCKS 代理隧道取证补齐：解析 SOCKS5 方法协商、用户名口令认证（口令只输出长度/SHA256，不落明文）、CONNECT/BIND/UDP-ASSOCIATE 目标、SOCKS4/SOCKS4a、服务端 reply 成功与否；配对后才标记成功隧道，并分别导出握手后的 client/server payload、哈希、magic 和 printable strings 供人工续判。合成端到端验证见 `corpus/validation/socks_tunnel_forensics_validation.json`。
- 云对象存储取证补齐 bucket policy + object index 关联：精确匹配 AWS wildcard 前缀，识别 `public*` 非目录边界导致的匿名可读前缀碰撞、敏感 backup/internal/private 对象、无条件 Deny 覆盖；NCTF 2026 leaky-prefix 精确区分 `assets/public-backup/db-snapshot-note.txt` 可匿名读取而 `internal/old-ctf-note.txt` 不可读，避免误选内部蜜罐 flag。
- QUIC Initial 无 keylog 解密补齐：按 RFC9001/9369 从公开盐+DCID 派生 v1/v2/draft-29 Initial keys，去 AES-128 header protection、AES-GCM 解密 CRYPTO、按 offset 重组 TLS ClientHello，导出 crypto-stream/client-hello 原始字节、SNI/ALPN/JA3、包号/CID/端点和人工接手包；公开 fnet 样本精确恢复 `quic.example.org`、`cdn.example.org` 和 `h3`。结果见 `corpus/validation/quic_initial_decryption_validation.json`。
- VMware 加密虚拟机内存/快照取证补齐：解析 VMX keySafe PBKDF2-HMAC-SHA1 验证器并导出 hashcat 27400/John vmx 格式；密码只经 HMAC 在内存中验证、不落明文，恢复 dataFileKey 后解密 `.vmem/.vmsn/.vmss/.nvram` encobj 页面并流式展开 VMware checkpoint LZ 压缩块，自动生成 chmod-600 受控密钥、配对 vmsn/vmem 和人工接手包。公开 VMX/合成 encobj 验证见 `corpus/validation/vmware_encrypted_memory_forensics_validation.json`。
- AWS CloudTrail 云控制面/数据面取证补齐：自动识别 AWSLogs 目录和 `.json.gz`，规范化 264 条公开事件并保留源文件哈希/eventID/raw-record hash/脱敏请求响应；公开 credential-compromise 案例精确关联 ci-build 创建并赋权 lab-ops-sync、被拒绝的 StopLogging、lab-ops-sync 对 `exports/customers` 的 64 次敏感读取，输出 critical provisioned-identity chain 和 CloudTrail analyst handoff。结果见 `corpus/validation/aws_cloudtrail_forensics_validation.json`。
- NCTF 2026 小批量端到端验证：auth.log 噪声中按同源失败次数 + password 成功 + 同 PID USER_CMD 关联恢复命令；ZIP 中央目录外 orphan local header CRC 验证导出；全零 PNG magic 依据首个 IHDR 结构修复并解压 zTXt；多层 tar/gzip/zip 递归分流；strings-lie 明文假 flag 标记为 decoy 并导出 .rodata hex/objdump 供人工重建真 flag。
- SQLite WAL 取证升级为证据安全 + 历史快照：直接解析 WAL header/frame salt 与累计 checksum，按 commit overlay 重建历史数据库，导出每个快照的 capped 表行 JSONL；通用 SQLite 提取先复制 db/wal/shm 再打开，避免 sqlite3 checkpoint 破坏原始 WAL。合成三提交验证可恢复已删除行：commit2 含 first、commit4 删除后不含 first，原始 WAL 字节不变。该能力直接覆盖 CryoVault “每个 WAL commit 重建快照/不打开原库”的核心取证要求。
- ext4 底层取证补齐：无 Sleuth Kit 依赖解析 superblock/group descriptor/inode table，导出 inode 偏移、类型、crtime 及 `i_crtime_extra` 原始纳秒位，并拼接 unallocated blocks 供删除 git/zlib 对象雕刻；实现 Chronoglyph v1 HMAC 排列/tag 校验/10-bit payload/HMAC 认证解码，合成 160-inode 图像端到端通过，密钥不明文写入 handoff，导出认证 payload 与 inner encrypted region 供人工授权解密。
- Git bundle/隐藏引用取证补齐：发现 `*.bundle` 后先 `git bundle list-heads` 保存原始 object/ref，再把每个隐藏 ref fetch 到案件输出目录的 no-checkout 检查仓库解析 commit/patch，不执行 bundle 内容、不检出工作区；合成 `refs/hidden/drops/final` 验证可恢复隐藏文件片段。与既有 unreachable/dangling blob、reflog、notes ref、annotated tag、worktree dirty diff 和 hook 静态分析共同覆盖 CryoVault Rewritten 的五类 Git object channel 核心 primitive。
- age v1 加密文件取证补齐：纯 Python/cryptography 实现 header/stanza 解析、scrypt passphrase 与 X25519 identity unwrap、header HMAC 校验、STREAM 分块 ChaCha20-Poly1305 认证解密，支持 armor 与 grease stanza；接入统一加密容器解密入口，明文自动登记并递归分流，口令/私钥不落盘，artifact 只保留 recipient 元数据、哈希和人工交接说明。Git unreachable/blob 对象现导出原始字节，避免二进制 age payload 被文本预览破坏。
- Grafana 应用攻击链取证补齐：识别 grafana.db+grafana.log 数据集，复制 SQLite 后只读解析用户表，提取 sqlExpressions、DuckDB `read_blob/read_text/read_csv`、auth token clientIP/userAgent，并按 userID/时间关联 CVE-2024-9264 文件读取路径、攻击 IP 和账号；合成 Midnight Flag Duke's DBar 场景精确还原 `CVE:path:ip:user` 关联链。
- Active Directory MS-SNTP Timeroasting 取证补齐：网络解析保留 UDP payload 即使 Scapy 识别 NTP；识别重复变 Key ID 的认证 NTP 请求/响应，导出 RID、48-byte body、MAC、攻击者/DC IP 和离线 crack 格式；内置纯 Python MD4/NT hash，利用捕获中的机器名字典候选做精确 `MD5(NT_HASH||body)` 验证。合成 8-RID PCAP 端到端恢复 node18。
- Windows EVTX 语义行为补齐：除登录/进程/服务外，行为摘要现在结构化提取 Firewall 2004-2006、Audit Policy 4719、Scheduled Task 4698-4701（含 task XML 中 Command/Arguments）、Defender 1116/1117、PowerShell 4103/4104 和 System 104/Security 1102 日志清除；语义事件保留全部扁平化 event_data 供人工复核。合成 HTB LogJammer 十二问核心事件链测试通过。
- 网络捕获基础元数据补齐：`network_capture_metadata.jsonl` 输出首末包 UTC、持续时长、包数、Top MAC/IP endpoint 频次，并明确 endpoint 频次不等于角色归因；支撑 HawkEye/CyberDefenders 类题目中的 capture duration、most-active endpoint、OUI 人工查询和 victim/network 设备数量前置统计。
- DHCP/主机识别取证补齐：手工解析 BOOTP/DHCP option，导出 discover/offer/request/inform/ack、client MAC/IP、hostname、domain、requested IP、server identifier 和 parameter request list；合成 DHCP Inform 端到端恢复 ACCOUNTING-PC/corp.local，为 HawkEye 类“最活跃主机名称/内网规模”题提供可审计中间证据。
- SMTP/MIME 外传证据补齐：除 SMTP envelope 与凭据外，现在用 stdlib MIME parser 拆 multipart，自动解 base64/quoted-printable 正文，导出附件到 `smtp_mime_attachments/` 并记录文件名、content-type、大小、SHA256、预览和路径；合成 HawkEye 风格 multipart 凭据附件已端到端导出，人工可直接打开附件继续分析。
- OpenSSL `enc` salted 文件取证补齐：识别二进制 `Salted__` 与 base64 `U2FsdGVk` 形态，支持 AES-256-CBC + PBKDF2-HMAC-SHA256（默认可配置 2048 iterations）、key/IV 派生和 PKCS7 padding 校验；接入统一加密容器入口，明文自动导入分流，口令不落盘。合成 THCON KeePass 邮件附件场景精确恢复 PDF 内 KeePass 密码线索。
- Helm/Kubernetes 云取证补齐：识别 `Chart.yaml + templates`，递归提取 AWS access key/secret 引用（掩码+SHA256，不落明文）、EBS snapshot ID、外部服务 IP 和 `.Values` 模板依赖；合成 PwnSec Cloud 10 场景恢复 `AKIA…/REDACTED/snap-…/52.6.102.237` 四类人工续作线索。
- 内存密码管理器/加密线索补齐：内存镜像一键分流新增 KeePass/KDBX/Thunderbird/OpenSSL/PBKDF2 上下文与复杂密码形态候选扫描；候选按偏移、编码、长度、SHA256 和掩码交接，不把明文密钥复制进案件 JSONL。合成 THCON KeePass 内存场景已恢复 OpenSSL 迭代参数上下文和密码候选偏移。
- 网络解析鲁棒性修复：非 DNS payload 命中 UDP/5353（mDNS 常用端口）时不再因 Scapy DNSQR/qname 结构缺失导致 worker 崩溃；DNS query/answer 提取均包裹异常，畸形 mDNS/UDP 流量仍可保留 payload、流和 DHCP/元数据证据。
- KeePass KDBX 解密补齐：`.kdb/.kdbx` 识别为加密容器，windows-artifacts 一键工具链加入 pykeepass；口令经 stdin 传递，解密后导出 chmod-600 受控明文 JSON、附件目录、redacted JSONL 和人工 handoff。合成 THCON Cloud/KeePass 场景精确恢复公开 flag 候选，同时行内只保留密码长度/SHA256不落明文。
- etcd/Kubernetes 控制面取证补齐：识别 bbolt/etcd snapshot，新增 etcd-tools 一键组件（Linux/macOS amd64+arm64 固定哈希下载）；`etcdutl snapshot restore` 后启动隔离本地 etcd，按 revision 批量恢复被覆盖/清空的历史键值，输出 redacted JSONL、chmod-600 controlled plaintext revision states、恢复数据目录和人工 handoff。真实 etcd 3.5.16 合成快照已恢复被清空的 `/cloud10/secrets/aws-creds` 历史值。
- S3 对象版本反取证补齐：解析 `list-object-versions` JSON，提取非 latest 版本、delete marker、VersionId/时间/大小/ETag，自动导出本地保存的历史对象到 `exported_object_versions/`；合成 Cloud 10 `templates/NOTES.txt` 旧版本场景已恢复隐藏 snapshotHandle 线索。
- AD/WMI Windows 事件语义扩展：新增 4662/5136/5141 目录复制与对象修改、Kerberos 4768-4771/NTLM4776、账号/组变更、SIDHistory、4780 高权限 ACL，以及 WMI 5857-5861 永久事件订阅；保留完整 event_data、SPN、对象 DN、ACL/属性、WMI namespace/query/consumer，支撑 DCSync、Roasting 和 WMI persistence 人工研判。
- gMSA 离线密钥恢复补齐：内存扫描新增 MSDS-MANAGEDPASSWORD_BLOB 结构识别（版本/偏移/UTF-16 可打印性校验），恢复当前密码 UTF-16、纯 Python MD4 NT hash；redacted 行只给偏移/长度/掩码/哈希，精确秘密只写 chmod-600 `gmsa_controlled_secrets.json`。合成 HTB Logging 风格 blob 已验证恢复 NT hash `fbeb47c9…`。
- BloodHound/AD 攻击图取证补齐：识别单文件或目录中的 BloodHound/SharpHound JSON，提取对象、SPN/admincount、ACE 控制关系和显式 edge；重点标记 ReadGMSAPassword、WriteDacl/WriteOwner/GenericAll/DCSync/AdminTo 等危险权利及 Domain Admins/DC/krbtgt 高价值目标，输出可审计 JSONL 和人工 handoff。
- ADCS ESC1 图线索补齐：BloodHound 证书模板对象解析 enrolleeSuppliesSubject、manager approval、EKU/schema 字段；当“请求者可提供 SAN + Client Authentication EKU + 无审批”时生成 critical ESC1 线索，同时明确要求继续验证 enrollment rights/CA publication，避免过度结论。
- DCE/RPC 域攻击流量中间证据补齐：离线解析连接型 DCE/RPC PDU、bind/alter-context 接口 UUID（MS-DRSR/LSA/SAMR）、call-id/fragment/auth length/stub hash；关联同流后续 request opnum，识别 DRSGetNCChanges、LSA/SAMR lookup/enumeration 模式并导出人工重建线索。合成 SMB/TCP 445 PCAP 已恢复 `DRSGetNCChanges`，同时修复插入位置导致的 worker 提前返回问题。
- GPP cpassword 文件系统取证补齐：Windows artifact 递归扫描 XML 中的 `cpassword`，用公开静态 AES-256-CBC key/零 IV 确定性解密；redacted 行保留 XML tag/attrs/user/hash/长度/flag候选，明文只写 chmod-600 controlled export。合成 Barbhack GPP XML 已恢复 `brb{gpp_test_flag}`。
- SMB/Raw TCP NTLMSSP 雕刻补齐：除 HTTP/WinRM Authorization 外，现在直接扫描 TCP 流中的 `NTLMSSP\0` type2/type3，重建 server challenge、target/user/domain/workstation、NetNTLMv1/v2 hashcat 行和流偏移；合成 SMB445 PCAP 精确恢复 `alice::CORP:challenge:proof:blob`，并明确“不等于 relay 成功”。
- MSSQL/TDS 网络取证补齐：离线识别 TDS sql_batch/rpc/prelogin/login7/tabular response，提取 SQL 明文批量查询；LOGIN7 用户名/主机/数据库和 nibble-swap+XOR 口令被确定性还原，但明文仅写 chmod-600 controlled export，普通行只保留 hash/长度/掩码。合成 1433 PCAP 精确恢复 `sa`/`SECRET_GOLD` 和 `xp_cmdshell` SQL 链。
- AD graph 攻击原语补强：BloodHound ACE 关系现在显式分类 RBCD（AllowedToAct/WriteAccountRestrictions）、Shadow Credentials（AddKeyCredentialLink）、账号接管（ForceChangePassword/AddMember）和 SPN 滥用；交接说明要求验证 msDS-AllowedToAct/msDS-KeyCredentialLink/PKINIT，不把静态边当成成功利用证明。
- NTDS.dit 离线域控凭据提取补齐：发现 ESE 格式 `ntds.dit` 后自动定位邻近/递归 SYSTEM hive，使用 impacket VSS-method 离线提取账号/RID/NT hash 元数据；普通行只保留掩码和 hash-of-hash，完整 secretsdump 行写 chmod-600 controlled export。Huntress 2023 MFAtigue 公开 NTDS.zip 实测提取 50 个账号 hash 元数据、194 行 controlled secrets。
- NTDS 弱口令第一 pass 自动恢复：离线提取后仅用 RockYou 前 100k 候选做一次性 NT-MD4 对照（计算量与账号数无关）；命中的明文只写 chmod-600 controlled JSON，redacted 行只标记 recovered+掩码。FidgetCube ntdsCrack 公开样本实测 15 账号中 9 个弱口令恢复，`sandy` hash 精确还原为公开题解对应口令。
- CCTV/IoT 网络取证补齐：解析 Hikvision `/ISAPI/Security/userCheck` XML 凭据尝试并关联 403→2xx 猜测成功模式；精确口令只写 chmod-600 controlled export。另解析 RTSP method/URI/401/Digest realm/nonce/qop/authorization 元数据，以及 UDP RTP SSRC/序列丢包/首末包索引摘要。合成 NoSignal 风格 PCAP 精确恢复 admin 成功登录、CAM2 realm 和 30 包 RTP 流。
- GCP 云审计/供应链取证补齐：解析 Cloud Audit CSV/JSONL 的 GenerateAccessToken/IDToken  impersonation、SetIAMPolicy（区分项目级与 service-account-resource 持久化）、CreateServiceAccountKey、storage object create/delete、bucket update、DestroySecretVersion；同时解析 iam_exports、Artifact Registry inventory 最新推送线索、Docker/OCI image config Env（controlled）与危险 layer history。GCSB 2026 Ghost Access/Privilege Chain 合成语义已精确恢复 TokenCreator binding、key id、delegation target、registry/image/tag/env IOC。
- Windows 内存语义层补强：Volatility quick 后自动分析 `svcscan` 中 Microsoft 仿冒但位于 Temp/AppData/ProgramData 等非常规路径的服务，精确输出可疑 executable path；`hashdump` NT hash 进入 controlled export，普通行只留掩码/hash-of-hash，并做 RockYou 前 100k 弱口令第一 pass。GCSB COMfortable 语义合成精确命中 `C:\Temp\Microsoft Cache\updater.exe`。
- Sysmon 行为语义补齐：EVTX 扁平 `data_*` 字段自动归一化，映射 1–29 类 Sysmon 事件；识别 Office/浏览器拉起 shell/script、LOLBIN 编码/下载/IEX、CreateRemoteThread/ProcessAccess/Tampering、WMI 持久化、Run/IFEO/Services 注册表持久化、用户可写目录文件操作和未签名二进制。公开 CVE-2018-15982 Sysmon 样本精确命中 `iexplore.exe -> cmd.exe` critical 和 process-access high。
- IIS Web 服务器取证补齐：`applicationHost.config`/`web.config` 提取 globalModules、站点、绑定/物理路径；非标准模块名或非 inetsrv/Microsoft.NET 路径模块按 persistence lead 高亮；wwwroot ASP/ASP.NET/PHP/JSP 内容做 webshell 原语静态扫描（不执行）；W3C `u_ex*.log` 解析并输出可疑 URI、脚本 POST、server error 和客户端扫描摘要。GCSB Open Wound 语义合成精确命中 `RewriterModule` critical；FLOW 公开 IIS 样本命中 `/kites/files/cmd.aspx?cmd=ipconfig`。
- Windows COM/CLSID 注册表语义补齐：从 hive key/value 中提取 CLSID、InprocServer32/LocalServer32/ScriptletURL；区分 per-user COM shadowing、Temp/Public/Downloads 高风险可写位置、AppData/ProgramData 噪声较高的可写位置和远程 scriptlet 执行。Project Helix 真实用户 hive 提取 105 条 COM 注册并将良性 OneDrive 噪声降为 medium/info（0 high/critical）；合成 Temp COM hijack 与 ScriptletURL 均 critical。
- .NET/C++/CLI 逆向人工接手层补齐：reverse-tools 新增 dnfile；离线提取 assembly/module/version、CLR flags、IL-only vs mixed-mode、strong-name、AssemblyRef、TypeDef/MethodDef RVA/PInvoke、#US user-string heap offset 与危险语义（进程/反射/Base64/网络/加密/服务/IIS native module/注入）。公开 Microsoft.IdentityModel.Tokens.dll 验证 239 types/1665 methods/801 行 metadata，#US URL 精确恢复。
- DPAPI→Chromium 人工接手编排补齐：自动关联 DPAPI masterkey GUID、Chromium `Local State` os_crypt GUID、Login Data/Cookies 加密行和数据库源路径，生成 `windows_dpapi_chromium_handoff.md/json/jsonl`；给出 stdin 密码、受控 plaintext 目录和完整 `dpapi_decrypt.py` 命令链，但不伪造密钥缺失时的解密结果。合成 Chromium fixture 验证 1 个 os_crypt key + 1 行 Login Data 被精确编目。
- Windows 服务注册表持久化语义补齐：聚合 SYSTEM hive `ControlSet*\Services`，提取 ImagePath/ServiceDll/Start/Type/DisplayName；识别 Microsoft/Windows 仿冒路径、Temp/Public/Downloads 高风险位置、AppData/ProgramData 可写位置、ServiceDLL 持久化和 PowerShell/Cmd/MSHTA/Rundll32 等 LOLBin。合成 COMfortable 风格 `Microsoft Updater -> C:\Temp\Microsoft Cache\updater.exe` 精确 critical；Project Helix 真实 SYSTEM 731 服务中 0 high/critical，避免把合法系统驱动/Edge 更新误报为 critical。
- Windows 计划任务取证补齐：解析 extensionless UTF-16 Task XML，提取 RegistrationInfo/URI/author/principal/triggers、Exec command/arguments/working directory 和 ComHandler CLSID/data；识别 Temp/Public/Downloads、AppData/ProgramData、PowerShell encoded/download cradle、非常规 LOLBin、boot/logon persistence。Project Helix 真实 Tasks 245/245 提取动作（151 个 ComHandler），合法系统 rundll32 任务降为 info，仅 OneDrive AppData 启动项 medium；合成 `powershell -enc` critical。
- Windows ASEP/Run 键持久化语义补齐：归一化 Run/RunOnce/RunOnceEx、Winlogon Shell/Userinit、IFEO Debugger/VerifierDlls、AppInit_DLLs；按 Temp/Public/Downloads、AppData/ProgramData、脚本/LOLBin、URL/encoded/download cradle 分级。Project Helix 真实用户 hive 提取 4 条真实启动项并控制 OneDrive 噪声为 medium/info；合成 Temp Run 与 IFEO Debugger 均 critical。
- Sliver C2 流量/内存密钥取证补齐：识别默认 procedural HTTP URI 的 key-exchange/session-message/long-poll/stager 类型，按 HTTP nonce digits mod 101 精确选择 custom Base64/English words/gzip(English)/gzip/gzip+Base64/Base32/Base58/hex 编码器，并保留严格候选解码兜底；支持 dnspb.DNSMessage 自定义 Base32/Base58 子域解析、session 分组和 start-offset 重组；提供密钥时进行认证型 ChaCha20-Poly1305/legacy AES-GCM 解密、透明 gzip、Minisign 前缀重试和 protobuf Envelope/嵌套字符串提取。tdmathison 公开 Sliver pcaps 实测 beacon/session HTTP 精确导出 5/53 个加密候选，DNS TOTP 控制消息结构化命中；无密钥时只交接加密候选，AEAD 认证通过前不伪造明文。同时识别 key-exchange 请求中 32字节 SHA256(implant public key)+NaCl Box nonce/ciphertext/tag framing（公开样本精确符合 34字节 HTTPSessionInit plaintext），保留新版 Age/X25519 去头识别，并区分单字符 encoder nonce 与双字符 OTP query。新增纯 Python 认证型 NaCl Box key-exchange 解密（libsodium 向量逐字节验证），可凭受害者侧 implant private key + server public key 恢复 HTTPSessionInit session key，并自动继续解密后续流量；支持受控 ECC 文件/环境变量/小程序 binary 证据扫描，派生 key 只写 chmod-600 controlled JSON。内存扫描新增 Sliver session-key pattern，行内仅 hash/偏移，hex key 写 chmod-600 controlled export；网络分析会自动复用案件内 controlled key file，AEAD 通过前不落明文密钥。
- Havoc Demon C2 流量取证补齐：按官方实现解析 big-endian HTTP 请求包 `[size][magic][agent][command][request]`，从验证过的 `DEMON_INIT` 提取 AES-256 key/IV、解密 registration 并校验 inner agent ID；后续 agent payload/server jobs 按 AES-CTR fresh keystream 解密，区分空 GET_JOB 心跳、任务条目和服务器 job，解析 COMMAND_PROC UTF-16 进程创建参数。密钥只写 chmod-600 `havoc_controlled_session_keys.json`，普通行保留 hash/端点/命令/明文导出和 CTR 无认证提醒；TryHackMe Mayhem 公开 pcap 实测 175 行、1 个 agent、17 条任务输出、87 个 server job、174 行 framing validated，恢复 ipconfig/systeminfo/添加 administrato 账户/读取 clients.csv 全链路和两个公开 flag。结果见 `corpus/validation/havoc_c2_forensics_validation.json`。
- NetSupport Manager/RAT 流量取证补齐：通用 HTTP 流解析支持 LF-only 报文；识别 TCP/443 上明文 key=value 的 `OPEN/OPEN_REPLY/POLL/ENCD`，导出注册元数据、网关/客户端版本、逐分钟活动 cadence 和精确二进制 ENCD 包。`DATA` 按最终二进制字段解析，LF 字节不截断；密文导出带 SHA256/大小/熵/方向/端点/时间，重复密文仅标注 fixed-message/keepalive 候选，不冒充明文解密。受害主机归因关联 DHCP/NBNS/MS-Browser/CLDAP/Kerberos/SMB-SAMR/link-layer，感染链关联 pre-C2 TLS SNI/DNS/HTTP 对象并保留 JA3/包号/哈希。Malware-Traffic-Analysis 2024-11-26、2026-02-28、2026-11-10 三个公开样本端到端验证，精确恢复 victim IP/MAC/hostname/user/full-name/start-time 和 classicgrand.com、modandcrackedapk.com 线索；GSK 仅写 chmod-600 controlled export，ENCD 仍需 live-client oracle/逆向，不声称离线明文。结果见 `corpus/validation/netsupport_rat_forensics_validation.json`。
- Lumma/fake-update 流量取证补齐：识别 `/api/set_agent` 的 hex victim-session/token、Chrome/Edge agent、`act=log` 与 12 字段浏览器指纹 POST，解析嵌套 system/WebGL/screen/network JSON，生成 per-request、campaign summary 和 `malware_family_analyst_handoff`；session/token 普通行只留 hash/预览，精确值仅在原始证据导出中。HTTP 对象文件名不再泄露 query token，改用路径+目标 hash；请求时间按包级 method-start 精确分配。sonilakshita 公开 Lumma PCAP（51,127 IP 包/623.9 秒）端到端验证，精确恢复 victim `10.1.21.58`、server `153.92.1.49`、Host `whitepepper.su`、Chrome/Edge、两个指纹 POST 和公开 suspicious-domain DNS 答案；家族归因仍标注 candidate，不越过证据。结果见 `corpus/validation/lumma_stealer_traffic_validation.json`。
- AMOS/macOS 恶意样本静态逆向人工接手层补齐：离线解析 thin/universal Mach-O 的 x86_64/arm64 slice、dylib、section entropy、签名、UUID 和低 import 高熵 packing 线索；不执行样本即可静态还原 printf-octal/算术派生 key/xxd hex/OpenSSL AES-128-CTR/gzip dropper 链，导出解码 payload、受控 key（chmod-600）、URL、curl/xattr/chmod 行为和 reverse handoff。MTA 2026-09-10 AMOS 公开样本验证 decoded payload SHA256 `d7019e8f…`，精确恢复 kernel-87/node-slate 端点；见 `corpus/validation/amos_macho_shell_static_validation.json`。
- 匿名 Webmail/威胁信网络调查补齐：TCP 4-tuple 重用按 SYN generation 分离；单包完整 HTTP 请求作为独立 fallback 证据保留，避免重叠/重组失败丢失表单。解析匿名邮件 POST 的收件人、声称发件人、主题、正文、浏览器/OS 指纹、源 IP/MAC、成功页和同 endpoint 的 Google 账号会话线索，输出 webmail handoff；明确“网络归因≠真人身份”。Nitroba CASE04 公开 PCAP 目标 POST 单包验证可精确恢复 `lilytuckrige@yahoo.com`、`you can't find us`、IE6/Windows XP 与 `192.168.15.4` 链。
- Malware-Traffic-Analysis 大规模语料索引与选择性下载落地：索引 2,387 entries / 6,230 zip files / 2,445 pcap-named / 1,944 malware-named；已按高价值规则下载 851 个公开 zip（约 1.5 GiB，14 个下载错误）到本地只读语料，样本不提交 git，索引和清单提交。所有样本按恶意软件处理，仅离线解析不执行。
- Nitroba CASE04 匿名 Webmail 调查完成端到端复测：修复 Ethernet trailer padding 被 scapy 暴露为 TCP/UDP fake payload 的根因，纯 ACK 填充不再破坏流重组；包号改为一基 Wireshark 编号。90,379 包公开 PCAP 现在恢复 4,842 条 HTTP transaction、400 个 HTTP 对象、2 个匿名威胁信 POST、1 个成功页和 1 个归因摘要；精确保留收件人、主题、正文、IE6/Windows XP、源 IP/MAC、请求体 SHA256 与 80614/83601 等包号，fallback 重复为 0。见 `corpus/validation/nitroba_webmail_investigation_validation.json`。
- Lumma/Stealer 感染链人工接手层补强：在 `/api/set_agent` 指纹外传后，自动关联短时间内“此前未出现”的 TLS SNI/IP，按 paste/raw 服务、低成本 TLD、后续重复会话和常见遥测域名打分排序。MTA 2026-01-20 真实样本把公开后续链 `system-monitor.cc` 与 `pastebin.com` 排在前两位，同时保留低置信 temporal-lead 警示，不把时间相邻当成归因证明。见 `corpus/validation/lumma_mta2026_followup_infrastructure_validation.json`。
- Malware-Traffic-Analysis 语料扩展与新版密码规则落地：确认 2026 起 zip 密码为 `infected_YYYYMMDD`；新增 newest-first 下载模式，本地公开样本 zip 从 850 增至 1,035 个，索引 3,640 个成员（1,226 个 pcap、283 个可执行/二进制、1,557 个文档/脚本、180 个嵌套压缩包），只离线分析不执行。
- SHub/macOS AppleScript Stealer 静态逆向补强：无需执行即可解出 heredoc `base64 | gunzip | eval` 第一阶段，并与公开 step-02 SHA256 逐字节一致；自动解码 AppleScript 内联 `echo base64 | base64 -d` 的 gate/debug URL，拼接 `gateUrl & "/exodus-asar"` 等端点，识别钥匙串/浏览器 Cookie/Login Data、Apple Notes、Telegram、钱包注入、压缩暂存和上传外泄行为，导出 40 个 collection target 和 80 个钱包扩展 ID 供人工接手。见 `corpus/validation/shub_macos_stealer_static_validation.json`。
- SecLeaf Q4 Operations CTF 2026 网络题暴露的多阶段链已通用化：HTTP manifest→SMTP key→TCP `record=N;blob=<hex>`、DNS `<seq>.<chunk>.<domain>` 标签外传、UDP `channel/seq/chunk` 十六进制通道、DNS key→UDP ciphertext 的 XOR+严格 Base64 验证链都已实现。虽然原题 PCAP 附件不在公开仓库，测试用公开 writeup 中的精确 oracle bytes 合成流量，端到端恢复 Blackroot/LeafSync/Verdant 三个公开 flag；密钥只写 chmod-600 controlled export，普通结果只保留哈希。见 `corpus/validation/secleaf2026_network_forensics_validation.json`。
- DDoS/反射放大取证补强：自动识别 UDP amplification（victim、reflector 数、服务端口、query/response 尺寸比、每 reflector 包号）、TCP SYN flood、ICMP echo flood、DNS ANY orchestration，并跨向量交集推断 pivot/decoy。合成公开 oracle 形状验证恢复 `10.0.55.200_5_reflectors` 和 `decoy_icmp_pivot_172.16.80.99`；所有结论均标注 spoofing/归因限制并导出人工复核包号。
- ZIP 元数据口令候选补强：即使 ZIP 内容加密，也从 entry modification time 自动派生 YYMMDD/HHMMSS/YYYYMMDD/DDMMYY/MMDDYY/HHMM/组合时间戳候选；常规弱口令现在排在噪声上下文词之前，避免 200 个候选被无关文本挤掉。覆盖 SecLeaf “At Their House” 这类“照片 ZIP 时间即 PIN”题型。
- Ray/AI 集群 Jobs API 入侵链补强：自动提取 `/api/jobs` 提交与状态，分类 whoami/ls/pwd 交互发现、`/dev/tcp/<ip>/<port>` reverse shell、`cat secret/key/config` 文件读取，按 submission id 关联；runtime env 中 token/password/key 会被 redaction，交接包明确区分“API 已接受/状态显示/实际 shell 成功/文件内容返回”四个证据层级。公开 Compromised AI Cluster 文档值合成验证精确恢复 `52.150.25.174:1337` 和 `/home/secret.txt`。见 `corpus/validation/ray_ai_cluster_jobs_validation.json`。
- Remcos/ClickFix 感染链补强：对加密 HTTPS 无法解包的常见情况，自动按时序+入向字节量重建 TLS 基础设施链并标记 payload-host 假设；对周期性加密流按双向 cadence、密文导出、小 payload、持续时间和 TLS 握手缺失生成谨慎 encrypted-C2 线索（不直接冒称家族）。MTA 2026-08-06 真实样本精确恢复 `accounts.google.com -> motionboxstudio.us -> beeflex.online`（最大入向 1,130,515 字节）和 `onboard.radiantfluxstudio.com 185.14.92.102:443`。同时新增 PowerShell 多层 loader 静态解码：hex heredoc XOR → Base64/XOR reflection loader → 十进制 byte-array PE，真实样本恢复 69,120 字节 .NET loader 和 525,824 字节嵌入 PE（285 imports），全程不执行恶意代码，密钥只进 chmod-600 受控文件。见 `corpus/validation/remcos_mta2026_infrastructure_powershell_validation.json`。
- XWorm 完整取证链落地（MTA 2026-09-08 真实样本）：JS dropper 自定义加密（keyed substitution-permutation SBOX + 非标准 AES-like 逆轮 CBC）逐字节静态解出 PowerShell 模板；PowerShell `Read-StreamConfig` 非标准 base-52 打包（10 符号→7 字节大端、尾段映射 9/8/6/5/3/2）与 `_Expand`（IV-XOR/rotate/key-XOR 预变换 + AES-CBC/PKCS7）精确反转，恢复 82,432 字节 RSG_UnityApp.dll 与 33,280 字节 XWormClient.exe（哈希与独立验证一致），识别 RegAsm 进程空洞注入目标；.NET Settings 配置离线解密（Rijndael-ECB，key=md5(mutex)[0:15]+md5(mutex)+\\x00）恢复 C2 `43.228.157.141:7007`、`XWorm V7.1`、USB.exe 持久化名；网络侧解析 ASCII 十进制长度+NUL 帧，用 `md5(utf8 Settings.KEY)` AES-128-ECB 解密全部帧，恢复 INFO（client_id/admin/Win11/Defender）、PING!/pong 心跳与窗口标题。密钥不进普通行/日志，仅写 chmod-600 受控文件与案件级 `artifacts/controlled_key_vault/`，反向工程 job 恢复的密钥可被网络 job 自动接力；无密钥时仍导出精确帧边界/密文/包号/接手包，不误报家族。全程静态解码不执行恶意代码。见 `corpus/validation/xworm_mta_2026_09_08.json`。
- AMOS/Atomic macOS Stealer 取证链落地（MTA 2026-09-10 真实样本）：网络侧新增 ClickFix/stealer panel 行为链分析——按 victim+host 关联 metrics 遥测事件（含 `?event=pasted` 查询参数）、join/register、重复 task 轮询、ack、device-info 上传和加密 feed 拉取，输出按时序排列的阶段时间线、macOS 指纹（os/arch/locale）和 task-id；行为打分不冒称家族，交接包明确提示验证 LaunchAgents/Daemons 主机痕迹。主机侧新增 launchd plist 持久化结构分析：识别 Apple 伪装 label（com.apple.* 指向非系统路径）、解释器执行隐藏点文件、root daemon 执行用户可写路径、/tmp 执行、RunAtLoad+KeepAlive 重生循环；两个恶意 LaunchDaemon 均判 critical。同时修复文件筛选盲区：改名 `.txt` 的 plist（XML/binary magic）此前被 target_files 完全跳过。Mach-O universal 切片、dylib/import/entropy 与 shell dropper 静态解码链（md5-key/xxd-reverse/aes-128-ctr/gunzip）均验证通过。见 `corpus/validation/amos_mta_2026_09_10.json`。
- DowntheDRAIN/Macfinger ClickFix（MTA 2026-12-10，最新 macOS infostealer）验证落地：panel 行为链检测扩展出通用窃密面板模型——`/api/credentials` 重复 POST（64 次判 critical）、紧凑 `/api/t` 遥测（恢复 antivm_pass/binary_start/data_collected/download_ok/exec_ok/exec_start 生命周期）、`{"success":true,"session"}` 面板确认、remote-desktop WebSocket 升级、`src` 字段直接给出 payload 来源 URL；launchd 分析修复直接执行型 plist 的 target 提取盲区，新增 cache 目录执行、/dev/null 输出抑制、intrusive capability 参数检测，两个伪装 plist 判 critical/high。同步新增单字节 XOR 加密流已知明文锚点假设扫描（http/admin/whoami/nul-padding），在 MeshAgent 分节变密钥样本上正确保持零误报、只导出密文交接。ScreenConnect/Guildma/Coruna 样本已入库待深研。见 `corpus/validation/downthedrain_mta_2026_12_10.json`。
- Essential macOS Stealer / Clearfake ClickFix（MTA 2026-11-12）EtherHiding 检测落地：新增区块链 RPC 解析行为分析——受害机在短时间内集中查询多家公开链 RPC 基础设施（bnbchain/binance data-seed/drpc/publicnode/onfinality 等）是 EtherHiding（合约藏 C2）强行为信号；明文 JSON-RPC body 中出现 eth_call 等方法会升级证据。真实样本精确恢复 8 家 RPC host 的高置信爆发序列，并自动过滤内网 DNS 转发造成的 resolver 噪声。交接包提示按 RPC 时序关联紧随其后的首次出现基础设施（解析出的 C2 通常紧跟爆发）。见 `corpus/validation/essential_macos_mta_2026_11_12.json`。
- ScreenConnect RMM 滥用与 Guildma LNK 混淆（MTA 2026-09-14 / 2026-08-31）：新增 RMM 基础设施清点分析——按受害机归集 ScreenConnect/AnyDesk/TeamViewer/RustDesk/MeshCentral/Splashtop/LogMeIn/Ammyy/Supremo 等 30+ RMM 域名，relay/instance 子域名模式（`instance-*-relay.screenconnect.com`）升级为高置信，自动过滤内网 DNS 转发噪声；交接包提示 relay 子域名即攻击者租户标识、高价值溯源 pivot。新增 cmd.exe 延迟扩展变量拼接静态还原（含 LNK 内 UTF-16LE），Guildma `set _x=` 碎片重组精确恢复 `httPs://plosancol.aguamammillaria.cfd/?1/_x` 落地下载 URL，全程静态不执行。见 `corpus/validation/screenconnect_guildma_mta_2026.json`。
- Coruna 类 iOS exploit kit 链（MTA 2026-10-16）：新增 HTML 注入静态分析——离屏/零尺寸/隐藏 iframe（含 JS 动态 createElement 注入）指向外源即为 exploit-kit/恶意广告注入高置信证据；exploit kit 配置标记（`__LAB_EXFIL_DOMAIN__`/`LDY_CONFIG`/`exfilDomain`）与 config 脚本引用直接作为 C2 pivot。真实样本精确还原 auukk.com 诱饵页→`www.8itk5k-3n302ot5eo.store` 落地页的隐藏 iframe 链，落地页 exfil 配置全部提取；页面绝不渲染执行。`.html.txt` 等改后缀 HTML 已纳入内容探测。见 `corpus/validation/coruna_ios_exploit_mta_2026_10_16.json`。
- SmartApeSG ClickFix→RAT→MeshAgent 链（MTA 2026-09-15）：新增 MeshAgent `.msh` 配置解析——plaintext key=value 直出 `MeshServer` wss C2、MeshID/ServerID 租户 pivot，真实样本精确恢复 `wss://maroonexpedition.tech:443/agent.ashx` 与公开 IOC 完全一致；新增 DLL side-loading 目录级启发式——用户可写目录（Documents/Temp/AppData/Downloads/Public）EXE+DLL 混布即产出导入名人工核验交接，真实样本精确标记 `WinWrapIDE.exe`+15 DLL 的 side-loading 目录。`.msh`/`.hta` 已纳入内容探测。见 `corpus/validation/smartapesg_meshagent_mta_2026_09_15.json`。
- Essential macOS Stealer AppleScript 密码链（MTA 2026-11-12）完全静态还原：新增递归 osascript/base64/character-id 数组解码——`character id ((c as integer) + N)` Caesar 整数数组是 mac 窃密木马主流混淆，检测脚本声明位移并自动暴力 ±16 校验可打印比；关键在递归剥层：第一层解出的 plist 内嵌第二层 base64 osascript，继续解码其数组。真实样本从原始初始下载一步还原：持久化 plist `com.Apple.qbowdhgjgedxxrhw.plist`、EtherHiding 合约地址 `0x3445fB8Df432320251f611e691fe6B0C6664C960`、chainlist.org RPC bootstrap curl、eth_call 方法——全部与公开分析精确一致，2 层 12 数组全部导出人工接手。见 `corpus/validation/essential_applescript_chain_mta_2026_11_12.json`。
- VIP Recovery/AgentTesla 类 SMTP 外泄（MTA 2025-05-27）：新增窃密木马 SMTP 外泄邮件结构化解析——受害机主动发 SMTP+主机指纹主题（Pc Name/Client IP/Stub Version）+QP 编码正文 `Recovered From:/URL:/E-Mail:/PSWD:` 块即严重外泄证据；受害机指纹（主机名/地理位置/stub 版本）与凭据结构全自动提取，密码严格不落明文（sha256+长度+字符集指纹）；收件箱为主要归因 pivot。真实样本精确恢复 DESKTOP-WIN11/Brownsville/stub 4.4 和 Outlook 凭据块结构，与公开 IOC 一致。见 `corpus/validation/vip_recovery_mta_2025_05_27.json`。
- XLoader/Formbook 分布式诱饵 C2（MTA 2026-04-13）：新增分布式加密 POST 行为检测——受害机短时间向大量不相关 host 发送统一短随机路径（/abcd/）+ 一致 body 形状（KEY=base64 密文）即诱饵分布式 C2 行为；真实样本精确恢复 232 帖/19 host/统一 `OJ=` 键/随机四字符路径，交接包提示按帖数与响应异常排序区分真面板与无辜诱饵。同时修复两个检测噪声：IPv4 ID 顺序计数器天然产生可打印字节的误报（顺序流跳过原始字节变体）、XOR 0x20 大小写位翻转在任何混合大小写明文上无证据价值的误报。见 `corpus/validation/xloader_mta_2026_04_13.json`。
- XWorm 第二链样本编码容器（MTA 2026-01-20）：新增编码载荷容器提取——反转 base64 文本（padding `==` 在 blob 开头即为反转特征）与图片尾部附加 base64（`-BaseEnd` 标记）均为确定性离线解码；真实样本精确恢复 us.txt 反转 base64→463,360 字节 PE、jpg 附加 base64→434,176 字节 PE，尺寸与研究者手工提取完全一致；解出 .NET PE 时内联尝试 XWorm 配置提取使密钥同 job 进受控库。该变体配置字符串混淆不同，提取未命中——导出件即诚实的人工接手证据。见 `corpus/validation/xworm_chain2_mta_2026_01_20.json`。

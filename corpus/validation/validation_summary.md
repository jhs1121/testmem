# 公开语料库验证摘要

## 端到端分流验证

- 已跑案例：40
- 状态：{"ok": 38, "errors": 2}
- 耗时：117.31 秒

| 挑战 | 类型 | 状态 | artifacts | 错误 |
|---|---|---|---:|---|
| 0xL4ugh/The_Joker | archive | ok | 2 | 0 |
| 0xL4ugh/Batman_The_Dark_Knight | archive | ok | 2 | 0 |
| 0xFUN/Ghost | file | ok | 10 | 0 |
| 0xV01D/Mina_Gallery | archive | ok | 2 | 0 |
| BITSCTF/Queen_Roselias_Diamond | archive | ok | 2 | 0 |
| 0xFUN/Melodie | archive | ok | 2 | 0 |
| 0xV01D/Echoes_in_the_WAL | archive | ok | 2 | 0 |
| Akasec/saveme | archive | ok | 2 | 0 |
| 0xFUN/Bard | file | ok | 10 | 0 |
| 0xFUN/Nothing_Expected | archive | ok | 2 | 0 |
| 1337UP/Logging | archive | ok | 2 | 0 |
| 1753CTF/Where_did_he_go | archive | ok | 2 | 0 |
| AirOverflow/camouflaged | archive | ok | 2 | 0 |
| 0xV01D/Rimal_Capture | archive | ok | 2 | 0 |
| 1753CTF/Rest_In_Peace | archive | ok | 2 | 0 |
| BrunnerCTF/Company_Discount | archive | ok | 2 | 0 |
| CSCTF/Phantom_Drift | archive | ok | 2 | 0 |
| Watchlist CTF/P250-witness | archive | ok | 2 | 0 |
| BlitzCTF/Custom_Tunnel | archive | ok | 2 | 0 |
| 0xFUN/DTMF | archive | ok | 2 | 0 |
| 0xFUN/kd | archive | ok | 2 | 0 |
| BCACTF/Chalkboard_Gag | file | ok | 10 | 0 |
| ApoorvCTF/Ramen_lockdown | archive | errors | 0 | 1 |
| BITSCTF/Finders_Keepers | file | ok | 10 | 0 |
| 0xV01D/NULLSTAR_BREACH | archive | ok | 2 | 0 |
| BackdoorCTF/Forenscript | file | ok | 10 | 0 |
| CREST/Silent_Injection | file | ok | 9 | 0 |
| CyberApocalypse/Thorin_s_Amulet | archive | ok | 2 | 0 |
| BlueHens/RGBinary | archive | ok | 2 | 0 |
| 0xFUN/Lines_of_Contact | archive | ok | 2 | 0 |
| 0xV01D/Sidr_Blackbox | archive | ok | 2 | 0 |
| BCACTF/Mysterious_Melody | archive | ok | 2 | 0 |
| Axiom/Banking_chaos | archive | ok | 2 | 0 |
| BSidesAlgiers/Package_Delivery | archive | errors | 0 | 1 |
| 0xV01D/Two_Sides_of_Midnight | archive | ok | 2 | 0 |
| BackdoorCTF/Sonic_Hide_and_Seek | file | ok | 10 | 0 |
| CSCTF/Last_Commit | archive | ok | 2 | 0 |
| CyberZerk/Night_of_the_13th | archive | ok | 2 | 0 |
| CPCTF/Event_analyze | archive | ok | 2 | 0 |
| 0xL4ugh/Batman_Gothams_Secret | archive | ok | 2 | 0 |

## MALOY PCAP 30 专项验证

- 结果：30/30 端到端精确恢复公开答案 key 中的 flag。
- 覆盖：ICMP/UDP/TCP/HTTP/DNS、HTTP 对象与响应头、Content-Range 重建、IPv4 分片重组、DNS TXT 索引块、ZIP/TAR/gzip/zlib、hex/base64/base32/base85/quoted-printable/UTF-16、XOR key/share/parity、AES-256-GCM、PNG RGB LSB、WAV tone nibble。
- 明细：`maloy30_results.json`。

## DFRWS 代表样本验证

- DFRWS 2009 `nssal-capture-1.pcap.bz2`：bzip2 单文件解压、递归网络分析成功，无错误。
- DFRWS 2009 `nssal-thumb-fs.dd.bz2`：511MB FAT 磁盘解压、分区/文件扫描和小盘文件树提取成功，无错误。
- DFRWS 2016 `southbound.pcap`：285 个数据包、287 行网络 artifact、285 行时间线，无错误。


## CTF-Archives 国内赛事代表样本验证

- 已克隆并索引 18 个 2024-2026 中国/香港公开赛事仓库（长城杯/CISCN、强网杯、陇剑杯、湾区杯、极客少年、江苏省赛、HKCERT 等），新增 111 个题目/附件单元。
- 代表验证 5/5 无错误：`dump.zip` 递归解包/逆向扫描；陇剑杯 `7.ezLog.zip` 解出 8.7MB 日志并完成目录级取证扫描；`1.find_the_way` ELF 静态逆向扫描；极客少年 20MB `sql.pcapng` 解析 7,540 个 IP 数据包、477 个会话、390 个 HTTP 请求并导出对象递归分流；21MB `APK2.apk` 静态分析提取 5 个 import、116 条可疑字符串。

## ICS/OT 与邮件专项验证

- ICS/OT：下载 25 个公开小体量数据集 319 个文件；250/250 个 PCAP/PCAPNG 一键分流无错误。115 个 case 提取 41,420 行结构化 ICS 事件：Modbus 29,395、EtherNet/IP 4,768、IEC-104 2,468、S7comm 1,710、OPC UA 1,333、GOOSE 466、PROFINET 429、BACnet 356、MQTT 21。
- GreyNoise NoiseFest 2023：18/18 个公开 PCAP 端到端无错误。
- DFC 2026：Storage Drive OS Artifacts、User File Analysis、SD Card、Tampering、Verbatim USB、Hash Sets 六个已下载数据集端到端无错误；Verbatim USB E01 自动转换 8GB raw，识别 3 个分区/167 行文件条目。
- DFRWS 2023：split-ZIP `.z01-.z08+.zip` 自动解出 2GB 内存并递归分析，10 个 memory artifact/6,592 行，无错误。
- Frank Xu `informant.ost`：readpst Docker 自动转换，结构化提取 10 封邮件/3 个附件，RFC2822 日期进入统一时间线，无错误。

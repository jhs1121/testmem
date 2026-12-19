from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .analysis import build_timeline, generate_report
from .age_forensics import is_age_file
from .openssl_enc_forensics import looks_like_openssl_encrypted
from .pgp_forensics import looks_like_pgp_encrypted
from .archive_extract import artifact_password_candidates, extract_archive
from .android_backup import extract_android_backup
from .apk_analysis import run_apk_analysis
from .android_live import run_android_live_scan
from .covenant import run_covenant_scan
from .db import connect
from .detections import scan_detections
from .disk import extract_disk_tree, scan_disk_image
from .drone import run_drone_scan
from .encrypted_containers import decrypt_container, run_container_metadata_scan
from .evidence import ARCHIVE_EXTENSIONS, get_evidence, import_evidence
from .filetools import carve_evidence
from .fragments import run_fragment_scan
from .git_forensics import run_git_forensics
from .harmonyos import run_harmonyos_scan
from .email_forensics import run_email_forensics
from .ioc import extract_iocs
from .leapp import run_leapp_parser
from .linux_artifacts import run_linux_artifact_scan
from .log_correlation import run_log_correlation
from .macapt import run_macapt
from .media_analysis import run_media_analysis
from .memnixfs import run_memnixfs_export
from .memory_carve import run_memory_carve
from .memory_secret_leads import run_memory_secret_leads
from .midi_forensics import run_midi_scan
from .pdf_forensics import run_pdf_scan
from .mobile_apps import run_mobile_app_scan
from .mobile_zip_scan import run_mobile_zip_scan
from .mobile_acquisition import run_mobile_acquisition_metadata
from .mvtscan import run_mvt_decrypt_backup, run_mvt_scan
from .mysql_forensics import run_mysql_forensics
from .network import run_network_analysis
from .ransomware import run_ransomware_analysis
from .office import run_office_scan
from .firmware import run_firmware_scan
from .binary_forensics import run_binary_scan
from .blockchain_forensics import run_blockchain_scan
from .ethereum_forensics import run_ethereum_scan
from .cloud_forensics import run_cloud_scan
from .grafana_forensics import run_grafana_scan
from .helm_forensics import run_helm_scan
from .etcd_forensics import run_etcd_scan
from .ad_graph_forensics import run_ad_graph_scan
from .password_crack import crack_ntlm_network_hashes, crack_password, crack_sam_nt_hashes, crack_veracrypt_candidates
from .plist_scan import run_plist_scan
from .polyglot import run_polyglot_scan
from .reverse_analysis import run_reverse_analysis
from .sensitive_data import run_sensitive_data_scan
from .text_transform_forensics import run_text_transform_scan
from .binary_journal_forensics import run_binary_journal_scan
from .xattr_forensics import run_xattr_scan
from .sqlite_extract import extract_sqlite_database
from .sqldump import run_sqldump_parse
from .tabular import run_tabular_scan
from .unifiedlogs import run_unifiedlogs
from .vehicle import run_vehicle_scan
from .vmware_forensics import run_vmware_scan
from .fit_forensics import run_fit_scan
from .rdp_cache_forensics import run_rdp_cache_scan
from .volatility import run_profile
from .volatility2 import run_quick as run_vol2_quick
from .windows_artifacts import run_windows_artifact_scan
from .windows_behavior import build_windows_behavior
from .xor_recovery import scan_xor_pairs
from .zeek import run_zeek_scan
from .yara_scan import run_yara_scan


def recommendations_for(evidence: dict[str, Any]) -> tuple[str, list[dict[str, str]]]:
    evidence_type = str(evidence.get("evidence_type") or "")
    recommendations: list[dict[str, str]] = []

    def add(action: str, title: str, reason: str, priority: str = "medium") -> None:
        recommendations.append({"action": action, "title": title, "reason": reason, "priority": priority})

    if evidence_type in {"vmware_config", "vmware_checkpoint_metadata", "vmware_encrypted_checkpoint"}:
        category = "vmware"
        add("vmware_scan", "VMware 快照/加密内存取证", "解析 VMX PBKDF2 验证器、提取 hashcat/john 哈希、HMAC 验证密码、解密 encobj 并展开 VMware 压缩 checkpoint，输出受控密钥和同 basename 的 vmsn/vmem 交接包。", "high")
    elif evidence_type == "memory_image":
        category = "memory"
        add("memory_carve", "内存反取证雕刻", "扫描 EPROCESS-like 记录、DKOM unlink/self-link、ROOT 标记 XOR payload，补充 Volatility 对破坏或训练型内存镜像的覆盖。", "high")
        add("memory_secret_leads", "内存密码管理器/加密线索", "扫描 KeePass/Thunderbird/OpenSSL/PBKDF2 上下文和复杂密码形态候选，按偏移交接人工继续验证。", "high")
        add("memory_quick", "内存快速画像", "优先运行 Volatility 3 快速插件组，提取进程、命令行、网络和可疑注入。", "high")
        add("memprocfs", "MemProcFS 深度取证", "Windows 内存建议运行 forensic 模式，覆盖进程、注册表、文件、网络和时间线。", "high")
        add("memnixfs", "MemNixFS Linux 深度取证", "Linux 内存建议导出 /sys、/forensic、/search，覆盖进程、文件、内核对象、时间线和 IOC。", "high")
        add("vol2", "Volatility 2 legacy 分析", "老版本 Windows/Linux/macOS 镜像或 Vol3 符号缺失时使用对应 profile。", "medium")
    elif evidence_type in {"ios_backup", "ios_backup_archive", "ios_filesystem_archive"}:
        category = "mobile_ios"
        add("ileapp", "iLEAPP 全量解析", "识别为 iOS 备份，优先提取通讯录、短信、照片、应用、位置和浏览记录。", "high")
        add("mvt", "MVT iOS 入侵检测", "对 iTunes 备份执行 MVT 检查，提取备份/ manifest 元数据并支持后续 IOC 指标比对。", "medium")
        add("plist_scan", "plist/FeatureFlags 结构化扫描", "递归解析 bplist/XML plist，展开键值并统计 true/false/number/string，适合 Duolingo、应用配置和账号线索题。", "high")
        add("mobile_app_scan", "移动应用 SQLite/业务记录扫描", "递归识别应用数据库，枚举表结构和聊天、转账、订单、账号、凭据语义字段，弥补国产应用专用解析空缺。", "high")
        add("ioc", "IOC/flag 自动提取", "对备份文件执行 URL、IP、邮箱、哈希、密钥和 flag 模式扫描。", "high")
    elif evidence_type == "android_apk":
        category = "mobile_apk"
        add("apk_static", "APK 静态取证分析", "解析 AndroidManifest、权限、组件、签名、DEX 字符串、URL、密钥、敏感 API 和 flag 线索。", "high")
        add("reverse_scan", "程序逆向辅助分析", "提取可执行/脚本/配置字符串、XOR 线索、导入表和嵌入文件元数据。", "medium")
        add("ioc", "IOC/flag 自动提取", "对 APK 原始文件和结构化结果执行 URL、IP、域名、密钥和 flag 模式扫描。", "high")
    elif evidence_type in {"android_extraction", "android_archive", "android_backup", "androidqf_acquisition"}:
        category = "mobile_android"
        if evidence_type in {"android_extraction", "android_archive"}:
            add("aleapp", "ALEAPP 全量解析", "识别为 Android 提取包，优先提取应用、账号、消息、浏览器和位置数据。", "high")
        else:
            add("mvt", "MVT Android 入侵检测", "识别为 Android 备份或 androidqf 采集包，自动选择 check-backup/check-androidqf。", "high")
        add("mobile_app_scan", "移动应用 SQLite/业务记录扫描", "递归识别应用数据库，枚举聊天、转账、订单、账号、凭据语义字段。", "high")
        add("ioc", "IOC/flag 自动提取", "对提取文件执行 URL、IP、邮箱、哈希、密钥和 flag 模式扫描。", "high")
    elif evidence_type in {"windows_event_log", "windows_registry_hive", "browser_history"}:
        category = "windows_host_artifact"
        add("windows_scan", "Windows artifact 结构化解析", "识别为 EVTX、注册表 hive 或浏览器历史数据库，自动提取事件、键值、URL、下载和时间字段。", "high")
        add("windows_behavior", "Windows 行为摘要", "将 EVTX、注册表和浏览器记录汇总为登录、进程、服务、持久化、网络和下载行为时间线。", "high")
        add("security_detections", "安全检测规则", "自动检测日志清除、登录爆破、服务安装、可疑命令行、Run 键持久化和危险下载。", "high")
        add("ioc", "IOC/flag 自动提取", "对原始 artifact 和解析结果执行 URL、IP、域名、密钥和 flag 模式扫描。", "high")
    elif evidence_type == "directory":
        category = "directory"
        add("windows_scan", "递归扫描 Windows artifacts", "通用目录可能包含 Windows 用户目录、winevt 日志、注册表 hive 或浏览器 profile，自动递归识别并解析。", "high")
        add("linux_scan", "Linux/服务器 artifact 解析", "提取 systemd、cron、fstab、auth.log、nginx、账号、shell 历史、Docker/k8s/MySQL 线索。", "high")
        add("log_correlation", "Web/应用审计日志关联", "按 request_id/session/user/IP 关联 access.log 与 JSONL 审计事件，恢复下载完成链路和常见答案格式候选。", "high")
        add("fragment_scan", "part/fragment 分片重组", "识别 part1/part2、fragmentN 等跨文件分片并按序号拼接，恢复跨分区或跨目录拆分的 flag/密钥。", "high")
        add("plist_scan", "plist/配置文件结构化扫描", "递归解析 plist 键值和 FeatureFlags 统计。", "medium")
        add("git_scan", "Git 历史/删除内容恢复", "提取 commit、reflog、unreachable/dangling blob 内容，适合回滚、删除文件和工单号线索。", "high")
        add("sensitive_scan", "混合敏感数据批量提取", "从混合文本中提取邮箱、IP、手机号/证件号/长数字，并按比赛常见顺序计算批量 MD5。", "high")
        add("reverse_scan", "程序/APK/文档静态分析", "提取 PE imports/sections、APK manifest/权限/组件、可疑字符串、单字节 XOR 候选和 PDF/Office/邮件/日历文本。", "high")
        add("office_scan", "Office/WPS/VBA 文档分析", "递归解析 OOXML/OLE 隐藏内容、外部链接、嵌入对象和宏代码。", "high")
        add("pdf_scan", "PDF 结构/隐藏内容分析", "递归解析 PDF 对象、stream、增量更新、加密文本和嵌入 payload。", "high")
        add("tabular_scan", "CSV/TSV 表格语义分析", "递归分析金融表格、日志导出和账号/密钥/flag 关键词。", "medium")
        add("midi_scan", "MIDI 音频隐写分析", "递归解析 MIDI track/meta、音符力度和 byte-pair 隐蔽编码。", "medium")
        add("drone_scan", "无人机遥测/飞行日志扫描", "递归识别 ArduPilot DataFlash、MAVLink tlog、PX4 ULog 和明文坐标日志。", "medium")
        add("polyglot_scan", "附加压缩包/嵌入文件雕刻", "递归扫描 ZIP/7z/RAR/GZIP/SQLite/PDF/ELF/PE 等非零偏移魔数，验证并递归分流有效嵌入文件。", "high")
        add("windows_behavior", "Windows 行为摘要", "递归解析后汇总登录、进程、服务、持久化、网络和浏览器行为。", "high")
        add("security_detections", "安全检测规则", "结构化解析后自动检测日志清除、登录爆破、服务安装、可疑命令行、持久化和危险下载。", "high")
        add("ioc", "IOC/flag 自动提取", "对目录文件执行 URL、IP、邮箱、哈希、密钥和 flag 模式扫描。", "medium")
    elif evidence_type == "grafana_dataset":
        category = "grafana_dataset"
        add("grafana_scan", "Grafana CVE/日志/账号关联分析", "解析 grafana.db 用户表与 grafana.log 中 sqlExpressions、DuckDB read_blob/read_text/read_csv、token clientIP/userAgent，形成可审计攻击链。", "high")
    elif evidence_type == "helm_chart_dataset":
        category = "helm_chart_dataset"
        add("helm_scan", "Helm/K8s 云线索扫描", "识别 Chart.yaml/templates，提取 AWS key/snapshot/外部 IP/Values 依赖；密钥掩码并保留版本取证线索。", "high")
    elif evidence_type == "ad_graph_dataset":
        category = "ad_graph_dataset"
        add("adgraph_scan", "AD/BloodHound 攻击路径分析", "解析 BloodHound/SharpHound JSON，提取 ReadGMSAPassword、WriteDacl/GenericAll/DCSync 等控制关系和高价值目标。", "high")
    elif evidence_type == "etcd_snapshot":
        category = "etcd_snapshot"
        add("etcd_scan", "etcd/K8s 控制面快照分析", "恢复 bbolt snapshot，启动隔离本地 etcd，按 revision 恢复被覆盖/清空的历史键值并导出受控明文。", "high")
    elif evidence_type == "encrypted_container":
        category = "encrypted_container"
        add("encrypted_decrypt", "加密容器解密与明文镜像分流", "识别为 LUKS/BitLocker 或高熵 VeraCrypt/TrueCrypt 候选；提供口令后使用 cryptsetup 只读解密、导出明文镜像并递归磁盘解析。", "high")
        add("password_crack", "加密容器口令提取/破解", "LUKS/BitLocker 可提取哈希跑 John；VeraCrypt/TrueCrypt 需已知口令、内存残留或其他检材线索。", "medium")
        add("ioc", "容器外部元数据/残留线索扫描", "对容器外部可见字节、同目录文件和内存检材搜索密码提示、密钥文件和 flag。", "medium")
    elif evidence_type == "cellebrite_ufd_metadata":
        category = "mobile_acquisition_metadata"
        add("acquisition_metadata", "Cellebrite UFD 元数据解析", "解析 UFD INI 中的设备、案件、dump 文件、哈希和采集时间。", "high")
    elif evidence_type == "cellebrite_ufdr_archive":
        category = "mobile_acquisition_container"
        add("acquisition_metadata", "UFDR report.xml 元数据解析", "UFDR 本质是 ZIP；解析 report.xml 文件/artifact 元数据，并对分类文件执行 SQLite/plist 浅层扫描。", "high")
        add("archive_surface_scan", "UFDR 文件浅层扫描", "不完整解压大型 UFDR，直接建立文件清单并暂存高价值 SQLite/plist。", "high")
    elif evidence_type == "msab_xry_container":
        category = "mobile_acquisition_container"
        add("reverse_scan", "XRY 容器元数据/字符串分析", "XRY 为 MSAB 专有容器；当前提取可见元数据、字符串和相邻文件线索，完整文件系统优先使用随附 FFS ZIP。", "medium")
        add("carve", "XRY 嵌入式媒体/文件雕刻", "XRY 专有记录内常直接嵌有 JPEG/媒体 payload；按魔数导出可人工查看的 carved 文件并保留偏移/大小/哈希。", "high")
    elif evidence_type == "tabular_data":
        category = "tabular_data"
        add("tabular_scan", "CSV/TSV 表格语义分析", "识别分隔符、列名、行数、时间/IP/邮箱/电话/数字类型，并提取发票、离岸路由、账号、密钥和 flag 关键词命中。", "high")
        add("ioc", "表格 IOC/flag 提取", "对表格原文执行 URL、IP、邮箱、哈希、钱包和 flag 模式扫描。", "medium")
    elif evidence_type == "pdf_document":
        category = "pdf_document"
        add("pdf_scan", "PDF 结构与隐藏内容分析", "解析对象/stream/增量更新/加密元数据/页面文本，提取嵌入文件、JavaScript/OpenAction、不可见文本、hex payload 和 flag。", "high")
        add("polyglot_scan", "附加压缩包/嵌入文件雕刻", "扫描 PDF 尾部或非零偏移的 ZIP/7z/RAR/GZIP/SQLite/可执行文件并递归分流。", "high")
    elif evidence_type == "midi_file":
        category = "midi_file"
        add("midi_scan", "MIDI 音频隐写分析", "解析 track/meta/lyrics、音符与力度序列，尝试正反向 ASCII、printable-byte/zero-pair 等 CTF MIDI 隐蔽编码。", "high")
    elif evidence_type in {"email_evidence", "email_archive"}:
        category = "email"
    elif evidence_type == "media_file":
        category = "media"
        add("media_steg", "媒体隐写/频谱/关键帧分析", "识别为图片、音频或视频；执行 EXIF、LSB、音频频谱、视频关键帧和音视频指纹分析。", "high")
        add("media_ai_forensics", "AI 鉴伪/内容溯源元数据分析", "识别扩展名魔数冲突、ContentProducer/C2PA/JUMBF、PNG 文本块、ComfyUI/Stable Diffusion seed/workflow、EXIF 注入异常和厂商拍摄链。", "high")
        add("media_ocr", "图片 OCR 文字恢复", "识别删除恢复扫描件、截图、二维码旁文字和文档照片中的可见 flag/账号/线索。", "high")
        add("polyglot_scan", "附加压缩包/嵌入文件雕刻", "扫描 ZIP/7z/RAR/GZIP/SQLite/PDF/ELF/PE 等非零偏移魔数，验证并递归分流有效嵌入文件。", "high")
        add("ioc", "IOC/flag 自动提取", "对媒体原始字节和提取结果执行 flag、URL、邮箱、哈希模式扫描。", "medium")
    elif evidence_type in {"ransomware_incident", "ransomware_encrypted_file"}:
        category = "ransomware_incident"
        add("ransomware_analysis", "勒索加密密钥恢复", "关联 EVTX 主机名、PCAP 源 MAC 和 C2 JSON hash/nonce，恢复 sha256(hostname|mac) + AES-CTR 类勒索加密文件并扫描解密后的 SQLite/flag。", "high")
        add("binary_scan", "加密器静态分析", "对同目录 encryptor/ransomware 可执行程序执行 PE/ELF、Go buildinfo、字符串和内嵌魔数分析。", "high")
        add("network", "C2 流量解析", "解析 C2 HTTP payload、nonce、hash、域名和会话。", "high")
    elif evidence_type == "program_binary":
        category = "program_binary"
        add("binary_scan", "可执行程序静态分析", "解析 PE/ELF 头、section、编译时间、入口点、Go buildinfo、依赖、packer/构建器、敏感字符串和内嵌文件魔数。", "high")
        add("yara", "YARA 规则扫描", "对程序执行默认 YARA 规则匹配并保留命中证据。", "high")
    elif evidence_type == "firmware_image":
        category = "firmware_image"
        add("firmware_scan", "固件静态分析", "解析 UF2/Intel HEX/RAW 固件，恢复镜像、识别内嵌文件系统/压缩包/ELF/图片、加密常数、熵区域和敏感字符串。", "high")
        add("ioc", "固件字符串 IOC/flag 提取", "扫描固件字符串中的 URL、IP、token、密钥、flag、UART/JTAG/版本信息。", "high")
    elif evidence_type == "bitcoin_transaction_export":
        category = "blockchain_bitcoin"
        add("blockchain_scan", "Bitcoin 交易/ECDSA nonce 重用分析", "解析 legacy 交易输入输出、重建 SIGHASH_ALL preimage、检测相同 r 值并用公钥验证代数恢复的私钥；输出行级交接证据。", "high")
        add("ioc", "交易文本 IOC/flag 提取", "扫描交易导出中的哈希、地址、flag 与密钥模式。", "medium")
    elif evidence_type == "ethereum_forensic_dataset":
        category = "blockchain_ethereum"
        add("ethereum_scan", "Ethereum mempool/trace/ABI 中间证据分析", "解压 zst 数据，结构化 mempool 交易、trace/call 树、selector、32 字节 ABI word、CREATE2/地址频次；供人工推断 MEV/冷钱包，不冒充语义 ABI 解码。", "high")
    elif evidence_type == "cloud_object_dataset":
        category = "cloud_object_storage"
        add("cloud_scan", "云对象存储策略/匿名可读性分析", "精确应用 AWS wildcard 前缀语义，关联 bucket policy 与 object index，识别 public* 前缀碰撞、敏感 backup/internal/private 对象和真正匿名可读对象。", "high")
    elif evidence_type == "office_document":
        category = "office_document"
        add("office_scan", "Office/WPS 隐藏内容分析", "解析 OOXML/OLE 元数据、隐藏工作表/行列/文字、批注、修订、外部链接、嵌入对象和 WPS Shape 点阵编码。", "high")
        add("media_exif", "文档内嵌媒体 EXIF", "提取文档内嵌图片并检查 EXIF、生成式 AI 元数据和异常。", "medium")
    elif evidence_type == "vehicle_can_log":
        category = "vehicle_can"
        add("vehicle_scan", "车辆 CAN/UDS 日志解析", "解析 candump/ASC 帧、按 arbitration ID 聚合速率/熵/唯一 payload，识别 UDS 诊断扫描、安全访问、写入和高频异常。", "high")
        add("ioc", "日志文本 IOC/flag 提取", "对 CAN 文本和相邻说明文件执行 flag、密钥、VIN、IP 和标识符扫描。", "medium")
    elif evidence_type == "drone_log":
        category = "drone_uav"
        add("drone_scan", "无人机遥测/飞行日志解析", "解析 ArduPilot DataFlash 文本、MAVLink tlog GPS/姿态/电池/状态消息、PX4 ULog 元数据面和明文 DJI/CSV/JSON 坐标。", "high")
        add("ioc", "飞控日志 IOC/flag 提取", "对日志文本、坐标上下文和可见字符串执行 flag、密钥、URL、IP 和设备标识扫描。", "medium")
    elif evidence_type == "fitness_activity":
        category = "fitness_activity"
        add("fit_scan", "FIT 运动手表/健身轨迹解析", "动态解析 Garmin FIT 定义/数据消息、时间戳、心率、速度、海拔和 GPS record；导出 CSV 与 SVG 轨迹供人工地理研判。", "high")
        add("ioc", "FIT 原始字节 IOC/flag 提取", "扫描设备序列号、字符串、URL、密钥和 flag 线索。", "medium")
    elif evidence_type == "rdp_bitmap_cache":
        category = "rdp_bitmap_cache"
        add("rdp_cache_scan", "RDP bitmap cache 图像重建", "解析 Cache0000.bin/bcache*.bmc，还原 64x64 屏幕碎片、拼贴图、tile ZIP 和像素哈希；压缩 RLE 已离线解码。", "high")
    elif evidence_type == "harmonyos_backup":
        category = "mobile_harmonyos"
        add("harmonyos_scan", "HarmonyOS 备份/vault 解析", "解析 .info.json、kvdb/rdb 目录规模、vault_prefs password_hash，并按已知 .tb XOR 算法尝试恢复加密文件；SQLite 数据库继续由移动应用扫描递归处理。", "high")
        add("mobile_app_scan", "移动应用数据库深度扫描", "递归解析 kvdb/rdb/SQLite、WAL、protobuf/JSON blob 和应用业务记录。", "high")
    elif evidence_type == "harmonyos_app":
        category = "mobile_harmonyos_app"
        add("reverse_scan", "HarmonyOS APP/HAP 静态分析", "解析压缩包内 pack.info/module.json/hap 结构、字符串、权限和 Native 线索；复杂 ArkTS/Native 加密需结合逆向结果。", "high")
    elif evidence_type == "sqlite_database":
        category = "database"
        add("sqlite_extract", "SQLite 全表提取", "识别为 SQLite 数据库，自动枚举用户表并导出结构化 JSONL，便于搜索、时间线和报告。", "high")
        add("ioc", "IOC/flag 自动提取", "对数据库原始字节执行 URL、IP、邮箱、哈希、密钥和 flag 模式扫描。", "medium")
    elif evidence_type == "sqldump_database":
        category = "database"
        add("sqldump_parse", "SQL dump 全表重建", "解析 mysqldump/备份 SQL 的 CREATE/INSERT，重建结构化表，识别 maccms 等 CMS 并自动把整数 IP 转成点分 IPv4。", "high")
        add("ioc", "IOC/flag 自动提取", "对 SQL dump 原始文本执行域名、URL、IP、账号、密钥和 flag 模式扫描。", "medium")
    elif evidence_type == "log_file":
        category = "log_file"
        add("log_correlation", "Web/应用审计日志关联", "解析 common/combined access log 与 JSONL 审计事件，按 request_id、用户、IP 和时间关联请求链。", "high")
        add("linux_scan", "Linux/服务器 artifact 解析", "提取 auth.log/syslog/systemd/cron/nginx 等服务器痕迹。", "medium")
    elif evidence_type == "network_capture":
        category = "network"
        add("network", "PCAP 流量解析", "识别为网络抓包，提取数据包、会话、DNS、HTTP 元数据和 payload 预览。", "high")
        add("ioc", "IOC/flag 自动提取", "对抓包原始字节执行 URL、IP、域名、邮箱、哈希、密钥和 flag 模式扫描。", "high")
        add("ntlm_crack", "网络 NTLM 凭据哈希破解", "恢复 HTTP/WinRM NTLMv2 哈希后，用案件字典和内置字典尝试破解；明文密码不写入 artifact。", "medium")
    elif evidence_type == "macos_filesystem_archive":
        category = "macos_host_archive"
        add("archive_surface_scan", "macOS 压缩文件系统浅层扫描", "识别为大型 macOS 全文件系统 ZIP；不完整解压，直接建立文件清单并暂存高价值 SQLite/plist 解析。", "high")
    elif evidence_type == "macos_filesystem":
        category = "macos_host"
        add("macapt", "mac_apt 主机取证", "识别为 macOS 文件系统，提取系统、用户、浏览器、安装、持久化和使用痕迹。", "high")
        add("unifiedlogs", "Unified Logs", "如果目录包含 logarchive 或 Unified Log 文件，应单独导入该目录后解析。", "medium")
    elif evidence_type == "macos_logarchive":
        category = "macos_logs"
        add("unifiedlogs", "Unified Logs 全量解析", "识别为 macOS logarchive，直接提取系统/进程/子系统/事件时间线。", "high")
        add("ioc", "IOC/flag 自动提取", "日志入库后结合原始目录执行域名、URL、IP、邮箱和 flag 模式扫描。", "medium")
    elif evidence_type == "disk_image":
        category = "disk"
        add("disk_scan", "磁盘文件系统解析", "使用 Sleuth Kit 识别分区并递归提取 NTFS/ext/xfs/FAT 文件系统条目，支持后续按 inode 提取文件。", "high")
        add("linux_scan", "Linux/服务器 artifact 解析", "Linux 磁盘自动提取并解析 systemd、cron、fstab、auth.log、nginx、账号、Docker/k8s/MySQL 线索。", "high")
        add("xor_scan", "RAID/XOR 缺盘恢复", "同目录多个大小相近的磁盘碎片自动尝试 XOR 恢复缺失成员，识别 FAT/NTFS/ext/MBR/GPT 后递归解析。", "medium")
        add("macapt", "mac_apt 镜像解析", "macOS 镜像可尝试按 macOS 镜像解析；APFS 支持受上游工具限制。", "medium")
        add("carve", "文件雕刻", "镜像或未知二进制可按 magic header 雕刻常见文件。", "medium")
    elif evidence_type == "archive":
        category = "archive"
        add("archive_extract", "压缩包安全解包", "安全解压 zip/tar/gz，防止路径穿越和链接覆盖，并自动登记解包内容。", "high")
        add("recursive_triage", "解包内容递归分流", "解包后自动重新识别证据类型，并执行对应手机/macOS/网络/数据库/通用流程。", "high")
    else:
        category = "generic"
        add("sensitive_scan", "混合敏感数据批量提取", "提取邮箱、IP、手机号/证件号/长数字，并按原始顺序计算逗号连接批量 MD5。", "high")
        add("reverse_scan", "程序/文档静态分析", "未知二进制、PE/APK/Office/PDF/邮件/日历自动提取结构、imports、字符串、XOR 候选和文本。", "high")
        add("ioc", "IOC/flag 自动提取", "通用文件/目录先扫描 URL、IP、邮箱、哈希、密钥和 flag。", "high")
        add("yara", "内置 YARA 比赛规则", "使用内置 flag、私钥、PowerShell 和 webshell 指标扫描未知文件。", "high")
        add("strings", "字符串提取", "未知二进制或文本证据适合提取可读字符串并搜索关键词。", "medium")
    add("timeline", "统一时间线", "结构化 artifact 生成后合并跨工具时间线，寻找攻击链和活动时间窗。", "medium")
    add("report", "自动生成报告", "分析结束后生成包含证据哈希、artifact、任务审计和人工发现的报告。", "medium")
    return category, recommendations


def triage_evidence(case_path: str, evidence_id: int, execute: bool = False, memory_profile: str = "auto", depth: int = 0, container_password: str | None = None) -> dict[str, Any]:
    evidence = get_evidence(case_path, evidence_id)
    category, recommendations = recommendations_for(evidence)
    result: dict[str, Any] = {
        "evidence_id": evidence_id,
        "evidence_type": evidence.get("evidence_type"),
        "label": evidence.get("label"),
        "category": category,
        "recommendations": recommendations,
        "executed": execute,
        "results": [],
        "errors": [],
    }
    if not execute:
        return result
    evidence_type = str(evidence.get("evidence_type") or "")

    def attempt(name: str, func, *args, **kwargs) -> dict[str, Any]:
        try:
            output = func(*args, **kwargs)
            entry = {"action": name, "ok": True, "output": output}
        except Exception as exc:
            result["errors"].append({"action": name, "error": str(exc)[-1000:]})
            entry = {"action": name, "ok": False, "error": str(exc)[-1000:]}
        result["results"].append(entry)
        return entry

    def execute_polyglot(max_files: int = 120) -> dict[str, Any]:
        entry = attempt("polyglot_scan", run_polyglot_scan, case_path, evidence_id, max_files)
        output = entry.get("output") or {}
        child_ids = [int(item) for item in (output.get("child_evidence_ids") or [])[:8]]
        nested = []
        if depth < 3:
            for child_id in child_ids:
                try:
                    child_result = triage_evidence(case_path, child_id, execute=True, memory_profile=memory_profile, depth=depth + 1)
                    nested.append({"evidence_id": child_id, "category": child_result.get("category"), "artifact_count": child_result.get("artifact_count"), "errors": child_result.get("errors", [])})
                except Exception as exc:
                    nested.append({"evidence_id": child_id, "error": str(exc)[-500:]})
        if nested:
            result["results"].append({"action": "polyglot_embedded_triage", "ok": not any(item.get("errors") or item.get("error") for item in nested), "output": {"embedded_evidence": nested}})
        return output

    def execute_media_payload_triage(media_entry: dict[str, Any], max_payloads: int = 4) -> None:
        if depth >= 3 or not media_entry.get("ok"):
            return
        output = media_entry.get("output") or {}
        artifact_id = output.get("artifact_id")
        if not artifact_id:
            return
        try:
            row = connect(case_path).execute("SELECT storage_path FROM artifacts WHERE id=?", (int(artifact_id),)).fetchone()
            if not row:
                return
            rows_path = Path(str(row[0]))
            if not rows_path.exists():
                return
            payload_paths = []
            for line in rows_path.read_text(encoding="utf-8", errors="replace").splitlines()[:200]:
                try:
                    media_row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                for key in ("steghide_payload_path", "rgb_lsb_payload_path"):
                    value = str(media_row.get(key) or "")
                    if value and value not in payload_paths:
                        payload_paths.append(value)
            nested_results = []
            source_path = str(evidence.get("path") or "")
            for payload_path in payload_paths[:max_payloads]:
                candidate = Path(payload_path)
                if not candidate.is_file() or str(candidate) == source_path or candidate.stat().st_size < 16:
                    continue
                try:
                    nested_evidence = import_evidence(case_path, str(candidate), label=f"{evidence.get('label') or candidate.name} · hidden-payload")
                    nested_result = triage_evidence(case_path, int(nested_evidence["id"]), execute=True, memory_profile=memory_profile, depth=depth + 1)
                    nested_results.append({"evidence_id": int(nested_evidence["id"]), "path": str(candidate), "category": nested_result.get("category"), "errors": nested_result.get("errors", [])})
                except Exception as exc:
                    nested_results.append({"path": str(candidate), "error": str(exc)[-500:]})
            if nested_results:
                result["results"].append({"action": "media_hidden_payload_triage", "ok": not any(item.get("errors") or item.get("error") for item in nested_results), "output": {"nested_evidence": nested_results}})
        except Exception as exc:
            result["errors"].append({"action": "media_hidden_payload_triage", "error": str(exc)[-500:]})

    if category == "vmware":
        attempt("vmware_scan", run_vmware_scan, case_path, evidence_id)
    elif category == "memory":
        selected_profile = memory_profile or "auto"
        result["memory_profile"] = selected_profile
        attempt("memory_carve", run_memory_carve, case_path, evidence_id)
        attempt("memory_secret_leads", run_memory_secret_leads, case_path, evidence_id)
        attempt("volatility3_quick", run_profile, case_path, evidence_id, selected_profile, 120)
        quick = next((item for item in result["results"] if item["action"] == "volatility3_quick"), None)
        output = (quick or {}).get("output") or {}
        if output.get("profile"):
            result["memory_profile"] = output["profile"]
        if output.get("detected_banner"):
            result["memory_banner"] = output["detected_banner"]
        key_rows = 0
        plugin_failures = 0
        for item in (output.get("results") or []):
            if item.get("status") != "completed":
                plugin_failures += 1
            if str(item.get("plugin") or "") in {"windows.pslist.PsList", "windows.pstree.PsTree", "windows.cmdline.CmdLine"}:
                key_rows += int(item.get("row_count") or 0)
        if str(result.get("memory_profile") or "").startswith("windows") and (key_rows < 3 or plugin_failures >= 4):
            attempt("volatility2_fallback", run_vol2_quick, case_path, evidence_id, "", 420, ["pslist", "pstree", "cmdline", "netscan"])
        suffix = Path(str(evidence.get("path") or "")).suffix.lower()
        if str(result.get("memory_profile") or "").startswith("linux") or suffix in {".lime", ".avml"}:
            attempt("memnixfs_export", run_memnixfs_export, case_path, evidence_id)
    elif category == "mobile_ios":
        analysis_evidence_id = evidence_id
        if evidence.get("evidence_type") == "ios_backup_archive":
            attempt("archive_extract", extract_archive, case_path, evidence_id)
            extraction = next((item for item in result["results"] if item["action"] == "archive_extract" and item.get("ok")), None)
            child_id = ((extraction or {}).get("output") or {}).get("child_evidence_id")
            if child_id:
                analysis_evidence_id = int(child_id)
        metadata = evidence.get("metadata") if isinstance(evidence.get("metadata"), dict) else {}
        if not metadata and evidence.get("metadata_json"):
            try:
                metadata = json.loads(str(evidence.get("metadata_json") or "{}"))
            except (TypeError, ValueError):
                metadata = {}
        if evidence.get("evidence_type") == "ios_backup" and metadata.get("encrypted"):
            crack = attempt("ios_backup_password_crack", crack_password, case_path, evidence_id, timeout=45)
            cracked_password = (((crack or {}).get("output") or {}).get("password") or "")
            if cracked_password:
                decrypted = attempt("ios_backup_decrypt", run_mvt_decrypt_backup, case_path, evidence_id, cracked_password)
                decrypted_child = ((decrypted or {}).get("output") or {}).get("child_evidence_id")
                if decrypted_child:
                    analysis_evidence_id = int(decrypted_child)
        attempt("ileapp", run_leapp_parser, case_path, analysis_evidence_id, "ileapp")
        analysis_path = Path(str(get_evidence(case_path, analysis_evidence_id).get("path") or "")).expanduser().resolve()
        if analysis_path.is_dir():
            attempt("plist_scan", run_plist_scan, case_path, analysis_evidence_id)
            attempt("mobile_app_scan", run_mobile_app_scan, case_path, analysis_evidence_id)
            attempt("mvt_ios", run_mvt_scan, case_path, analysis_evidence_id, "ios")
        elif analysis_path.suffix.lower() == ".zip":
            attempt("mobile_zip_surface_scan", run_mobile_zip_scan, case_path, analysis_evidence_id)
    elif category == "ransomware_incident":
        attempt("ransomware_analysis", run_ransomware_analysis, case_path, evidence_id)
    elif category == "pdf_document":
        attempt("pdf_scan", run_pdf_scan, case_path, evidence_id)
        execute_polyglot(1)
    elif category == "midi_file":
        attempt("midi_scan", run_midi_scan, case_path, evidence_id)
    elif category == "tabular_data":
        attempt("tabular_scan", run_tabular_scan, case_path, evidence_id)
    elif category == "program_binary":
        attempt("binary_scan", run_binary_scan, case_path, evidence_id)
    elif category == "firmware_image":
        firmware_result = attempt("firmware_scan", run_firmware_scan, case_path, evidence_id)
        if firmware_result.get("ok") and depth < 3:
            nested_firmware = []
            output_dir = Path(str(((firmware_result.get("output") or {}).get("output_dir") or "")))
            structure_path = output_dir / "firmware_structure.jsonl"
            if structure_path.exists():
                try:
                    structure_rows = [json.loads(line) for line in structure_path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
                except Exception:
                    structure_rows = []
                for row in structure_rows:
                    if len(nested_firmware) >= 6:
                        break
                    if row.get("kind") != "firmware_embedded_object_export":
                        continue
                    file_type = str(row.get("file_type") or "")
                    candidates = []
                    if file_type in {"zip", "gzip", "tar", "png", "jpeg"}:
                        candidates.append((row.get("export_path"), "object"))
                    if row.get("squashfs_extract_dir"):
                        candidates.insert(0, (row.get("squashfs_extract_dir"), "squashfs-root"))
                    for candidate, label in candidates:
                        candidate_path = Path(str(candidate or ""))
                        if not candidate_path.exists() or len(nested_firmware) >= 6:
                            continue
                        try:
                            if candidate_path.is_file() and candidate_path.stat().st_size > 256 * 1024 * 1024:
                                continue
                            nested_evidence = import_evidence(case_path, str(candidate_path), label=f"{evidence.get('label') or 'firmware'} · {label}@{row.get('offset_hex')}")
                            nested_result = triage_evidence(case_path, int(nested_evidence["id"]), execute=True, memory_profile=memory_profile, depth=depth + 1)
                            nested_firmware.append({"path": str(candidate_path), "evidence_id": int(nested_evidence["id"]), "category": nested_result.get("category"), "errors": nested_result.get("errors", [])})
                            break
                        except Exception as exc:
                            nested_firmware.append({"path": str(candidate_path), "error": str(exc)[-500:]})
            if nested_firmware:
                result["results"].append({"action": "firmware_embedded_object_triage", "ok": not any(item.get("errors") or item.get("error") for item in nested_firmware), "output": {"nested_evidence": nested_firmware}})
    elif category == "blockchain_bitcoin":
        attempt("blockchain_scan", run_blockchain_scan, case_path, evidence_id)
    elif category == "blockchain_ethereum":
        attempt("ethereum_scan", run_ethereum_scan, case_path, evidence_id)
    elif category == "cloud_object_storage":
        attempt("cloud_scan", run_cloud_scan, case_path, evidence_id)
    elif category == "office_document":
        attempt("office_scan", run_office_scan, case_path, evidence_id)
    elif category == "vehicle_can":
        attempt("vehicle_scan", run_vehicle_scan, case_path, evidence_id)
    elif category == "drone_uav":
        attempt("drone_scan", run_drone_scan, case_path, evidence_id)
    elif category == "fitness_activity":
        attempt("fit_scan", run_fit_scan, case_path, evidence_id)
    elif category == "rdp_bitmap_cache":
        attempt("rdp_cache_scan", run_rdp_cache_scan, case_path, evidence_id)
    elif category == "mobile_harmonyos":
        attempt("harmonyos_scan", run_harmonyos_scan, case_path, evidence_id)
        attempt("mobile_app_scan", run_mobile_app_scan, case_path, evidence_id)
    elif category == "mobile_harmonyos_app":
        attempt("reverse_scan", run_reverse_analysis, case_path, evidence_id)
        attempt("yara_builtin", run_yara_scan, case_path, evidence_id)
    elif category == "mobile_apk":
        attempt("apk_static", run_apk_analysis, case_path, evidence_id)
        attempt("reverse_scan", run_reverse_analysis, case_path, evidence_id)
        attempt("yara_builtin", run_yara_scan, case_path, evidence_id)
    elif category == "mobile_android":
        analysis_evidence_id = evidence_id
        if evidence.get("evidence_type") == "android_backup":
            attempt("mvt_android", run_mvt_scan, case_path, evidence_id, "android")
            extraction = attempt("android_backup_extract", extract_android_backup, case_path, evidence_id)
            child_id = ((extraction or {}).get("output") or {}).get("child_evidence_id")
            if child_id:
                analysis_evidence_id = int(child_id)
        if evidence.get("evidence_type") in {"androidqf_acquisition", "android_archive"} and Path(str(evidence.get("path") or "")).is_file():
            archive_size = int(evidence.get("size_bytes") or 0)
            if archive_size <= 1024 * 1024 * 1024 or evidence.get("evidence_type") == "androidqf_acquisition":
                extraction = attempt("archive_extract", extract_archive, case_path, evidence_id)
                child_id = ((extraction or {}).get("output") or {}).get("child_evidence_id")
                if child_id:
                    analysis_evidence_id = int(child_id)
        if evidence.get("evidence_type") in {"android_extraction", "android_archive", "androidqf_acquisition"}:
            attempt("aleapp", run_leapp_parser, case_path, analysis_evidence_id, "aleapp")
        elif evidence.get("evidence_type") not in {"android_backup"}:
            attempt("mvt_android", run_mvt_scan, case_path, evidence_id, "android")
        if analysis_evidence_id != evidence_id or evidence.get("evidence_type") in {"android_extraction", "android_archive", "androidqf_acquisition"}:
            analysis_dir = Path(str(get_evidence(case_path, analysis_evidence_id).get("path") or "")).expanduser().resolve()
            if analysis_dir.is_dir():
                attempt("mobile_app_scan", run_mobile_app_scan, case_path, analysis_evidence_id)
                if (analysis_dir / "Live Data").is_dir():
                    attempt("android_live_scan", run_android_live_scan, case_path, analysis_evidence_id)
            elif analysis_dir.suffix.lower() == ".zip":
                attempt("mobile_zip_surface_scan", run_mobile_zip_scan, case_path, analysis_evidence_id)
        analysis_path = Path(str(get_evidence(case_path, analysis_evidence_id).get("path") or "")).expanduser().resolve()
        if depth < 3 and analysis_path.is_dir():
            nested_mobile = []
            for candidate in sorted(analysis_path.rglob("*")):
                if len(nested_mobile) >= 10:
                    break
                if not candidate.is_file() or candidate.stat().st_size < 64:
                    continue
                lowered_name = candidate.name.lower()
                if candidate.suffix.lower() in ARCHIVE_EXTENSIONS or lowered_name.endswith((".tar.gz", ".tgz", ".ab")):
                    nested_mobile.append(candidate)
            nested_results = []
            for nested in nested_mobile:
                try:
                    nested_evidence = import_evidence(case_path, str(nested), label=f"{evidence.get('label') or analysis_path.name} · {nested.name}")
                    nested_result = triage_evidence(case_path, int(nested_evidence["id"]), execute=True, memory_profile=memory_profile, depth=depth + 1)
                    nested_results.append({"evidence_id": int(nested_evidence["id"]), "path": str(nested), "category": nested_result.get("category"), "errors": nested_result.get("errors", [])})
                except Exception as exc:
                    nested_results.append({"path": str(nested), "error": str(exc)[-500:]})
            if nested_results:
                result["results"].append({"action": "mobile_nested_evidence_triage", "ok": not any(item.get("errors") or item.get("error") for item in nested_results), "output": {"nested_evidence": nested_results}})
    elif category == "windows_host_artifact" or category == "directory":
        source_dir = Path(str(evidence.get("path") or "")).expanduser().resolve()
        android_root = source_dir.is_dir() and ((source_dir / "data" / "data").is_dir() or ((source_dir / "data").is_dir() and ((source_dir / "system").is_dir() or (source_dir / "build.prop").exists())))
        if android_root:
            attempt("aleapp", run_leapp_parser, case_path, evidence_id, "aleapp")
            attempt("mobile_app_scan", run_mobile_app_scan, case_path, evidence_id)
        attempt("apk_static", run_apk_analysis, case_path, evidence_id)
        windows_result = attempt("windows_scan", run_windows_artifact_scan, case_path, evidence_id)
        attempt("linux_scan", run_linux_artifact_scan, case_path, evidence_id)
        attempt("log_correlation", run_log_correlation, case_path, evidence_id)
        attempt("fragment_scan", run_fragment_scan, case_path, evidence_id)
        attempt("zeek_scan", run_zeek_scan, case_path, evidence_id)
        attempt("mysql_forensics", run_mysql_forensics, case_path, evidence_id)
        attempt("covenant_scan", run_covenant_scan, case_path, evidence_id)
        attempt("plist_scan", run_plist_scan, case_path, evidence_id)
        attempt("git_scan", run_git_forensics, case_path, evidence_id)
        attempt("reverse_scan", run_reverse_analysis, case_path, evidence_id)
        attempt("sensitive_scan", run_sensitive_data_scan, case_path, evidence_id)
        attempt("text_transform_scan", run_text_transform_scan, case_path, evidence_id)
        attempt("binary_journal_scan", run_binary_journal_scan, case_path, evidence_id)
        attempt("xattr_scan", run_xattr_scan, case_path, evidence_id)
        attempt("media_steg", run_media_analysis, case_path, evidence_id, "steg", 1200, 80)
        attempt("media_ocr", run_media_analysis, case_path, evidence_id, "ocr", 900, 200)
        attempt("media_ai_forensics", run_media_analysis, case_path, evidence_id, "aiforensics", 900, 500)
        attempt("email_scan", run_email_forensics, case_path, evidence_id)
        attempt("office_scan", run_office_scan, case_path, evidence_id)
        attempt("tabular_scan", run_tabular_scan, case_path, evidence_id)
        attempt("midi_scan", run_midi_scan, case_path, evidence_id)
        attempt("drone_scan", run_drone_scan, case_path, evidence_id)
        attempt("pdf_scan", run_pdf_scan, case_path, evidence_id)
        execute_polyglot(120)
        if windows_result.get("ok"):
            attempt("sam_nt_crack", crack_sam_nt_hashes, case_path, evidence_id)
            attempt("windows_behavior", build_windows_behavior, case_path)
            attempt("security_detections", scan_detections, case_path)
        if category == "directory" and depth < 3:
            source_dir = Path(str(evidence.get("path") or "")).expanduser().resolve()
            nested_archives = []
            if source_dir.is_dir():
                for candidate in sorted(source_dir.rglob("*")):
                    if len(nested_archives) >= 20:
                        break
                    if not candidate.is_file():
                        continue
                    lowered_name = candidate.name.lower()
                    is_archive = candidate.suffix.lower() in ARCHIVE_EXTENSIONS or bool(re.search(r"\.(7z|zip)\.001$", lowered_name))
                    evidence_extensions = {".pcap", ".pcapng", ".cap", ".raw", ".mem", ".dmp", ".vmem", ".lime", ".avml", ".img", ".dd", ".iso", ".e01", ".ex01", ".vmdk", ".vhd", ".vhdx", ".qcow2", ".db", ".sqlite", ".sqlite3", ".ab", ".apk", ".hap", ".evtx", ".eml", ".mbox", ".msg", ".pst", ".ost", ".sql", ".csv", ".tsv", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".wps", ".et", ".dps", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp", ".log", ".asc", ".trc", ".tlog", ".ulg", ".uf2", ".hex", ".mid", ".midi", ".pdf", ".exe", ".dll", ".sys", ".so", ".elf", ".dylib", ".enc", ".encrypted"}
                    is_structured_evidence = candidate.suffix.lower() in evidence_extensions
                    size_limit = 100 * 1024 * 1024 * 1024 if is_archive else 24 * 1024 * 1024 * 1024
                    if candidate.stat().st_size > size_limit:
                        continue
                    if is_archive or is_structured_evidence:
                        nested_archives.append(candidate)
            nested_results = []
            for nested in nested_archives[:20]:
                try:
                    nested_evidence = import_evidence(case_path, str(nested), label=f"{evidence.get('label') or source_dir.name} · {nested.name}")
                    nested_result = triage_evidence(case_path, int(nested_evidence["id"]), execute=True, memory_profile=memory_profile, depth=depth + 1)
                    nested_results.append({"evidence_id": int(nested_evidence["id"]), "path": str(nested), "category": nested_result.get("category"), "errors": nested_result.get("errors", [])})
                except Exception as exc:
                    nested_results.append({"path": str(nested), "error": str(exc)[-500:]})
            if nested_results:
                result["results"].append({"action": "nested_evidence_triage", "ok": not any(item.get("errors") or item.get("error") for item in nested_results), "output": {"nested_evidence": nested_results}})
    elif category == "log_file":
        attempt("log_correlation", run_log_correlation, case_path, evidence_id)
        attempt("linux_scan", run_linux_artifact_scan, case_path, evidence_id)
    elif category == "grafana_dataset":
        attempt("grafana_scan", run_grafana_scan, case_path, evidence_id)
    elif category == "helm_chart_dataset":
        attempt("helm_scan", run_helm_scan, case_path, evidence_id)
    elif category == "ad_graph_dataset":
        attempt("adgraph_scan", run_ad_graph_scan, case_path, evidence_id)
    elif category == "etcd_snapshot":
        attempt("etcd_scan", run_etcd_scan, case_path, evidence_id)
    elif category == "encrypted_container":
        attempt("encrypted_container_metadata", run_container_metadata_scan, case_path, evidence_id)
        attempted_password = bool(container_password)
        decryption = None
        if container_password:
            decryption = attempt("encrypted_decrypt", decrypt_container, case_path, evidence_id, container_password, False, False, None, False)
        else:
            try:
                source_path = Path(str(evidence.get("path") or ""))
                if source_path.suffix.lower() in {".hc", ".tc", ".vc", ".crypt"}:
                    vc_hit = crack_veracrypt_candidates(source_path, artifact_password_candidates(case_path, limit=20), pim=1, max_candidates=20)
                    if vc_hit:
                        attempted_password = True
                        decryption = attempt("encrypted_decrypt", decrypt_container, case_path, evidence_id, str(vc_hit["password"]), vc_hit.get("volume_mode") == "hidden", vc_hit.get("volume_mode") == "backup-header", 1, False)
                if decryption:
                    pass
                elif looks_like_pgp_encrypted(source_path):
                    attempted_password = True
                    decryption = attempt("encrypted_decrypt", decrypt_container, case_path, evidence_id, "", False, False, None, False)
                elif is_age_file(source_path) or looks_like_openssl_encrypted(source_path):
                    for candidate in artifact_password_candidates(case_path, limit=20):
                        attempted_password = True
                        decryption = attempt("encrypted_decrypt", decrypt_container, case_path, evidence_id, candidate, False, False, None, False)
                        if decryption and decryption.get("ok") and ((decryption.get("output") or {}).get("status") == "completed"):
                            break
            except Exception:
                decryption = None
        if decryption:
            child_id = ((decryption or {}).get("output") or {}).get("child_evidence_id")
            if child_id and depth < 3:
                child_result = triage_evidence(case_path, int(child_id), execute=True, memory_profile=memory_profile, depth=depth + 1)
                result["results"].append({"action": "decrypted_container_triage", "ok": not child_result.get("errors"), "output": {"child_evidence_id": int(child_id), "child_category": child_result.get("category"), "child_artifact_count": child_result.get("artifact_count"), "child_errors": child_result.get("errors", [])}})
        else:
            result["results"].append({"action": "encrypted_decrypt", "ok": False, "error": "需要用户输入加密容器口令；为保护证据，不会自动尝试大字典暴力破解 VeraCrypt/TrueCrypt"})
            result["errors"].append({"action": "encrypted_decrypt", "error": "缺少加密容器口令"})
    elif category == "email":
        attempt("email_scan", run_email_forensics, case_path, evidence_id)
    elif category == "media":
        media_steg = attempt("media_steg", run_media_analysis, case_path, evidence_id, "steg")
        execute_media_payload_triage(media_steg)
        attempt("media_ocr", run_media_analysis, case_path, evidence_id, "ocr", 900, 500)
        attempt("media_ai_forensics", run_media_analysis, case_path, evidence_id, "aiforensics")
        execute_polyglot(1)
    elif category == "database":
        if evidence_type == "sqldump_database":
            attempt("sqldump_parse", run_sqldump_parse, case_path, evidence_id)
        else:
            attempt("sqlite_extract", extract_sqlite_database, case_path, evidence_id)
    elif category == "network":
        password_candidates_before = len(artifact_password_candidates(case_path, limit=120)) if depth == 0 else 0
        network_result = attempt("network", run_network_analysis, case_path, evidence_id)
        if network_result.get("ok"):
            attempt("ntlm_crack", crack_ntlm_network_hashes, case_path, evidence_id)
        attempt("covenant_scan", run_covenant_scan, case_path, evidence_id)
        network_output = (network_result or {}).get("output") or {}
        output_dir = Path(str(network_output.get("output_dir") or ""))
        nested_network_results = []
        if depth < 3 and output_dir.is_dir():
            for child_dir_name in ["decoded_objects", "http_objects"]:
                child_dir = output_dir / child_dir_name
                if not child_dir.is_dir() or not any(child_dir.iterdir()):
                    continue
                try:
                    nested_evidence = import_evidence(case_path, str(child_dir), label=f"{evidence.get('label') or 'pcap'} · {child_dir_name}")
                    nested_result = triage_evidence(case_path, int(nested_evidence["id"]), execute=True, memory_profile=memory_profile, depth=depth + 1)
                    nested_network_results.append({"evidence_id": int(nested_evidence["id"]), "path": str(child_dir), "category": nested_result.get("category"), "artifact_count": nested_result.get("artifact_count"), "errors": nested_result.get("errors", [])})
                except Exception as exc:
                    nested_network_results.append({"path": str(child_dir), "error": str(exc)[-500:]})
        if nested_network_results:
            result["results"].append({"action": "network_object_triage", "ok": not any(item.get("errors") or item.get("error") for item in nested_network_results), "output": {"nested_evidence": nested_network_results}})
        password_candidates_after = len(artifact_password_candidates(case_path, limit=120)) if depth == 0 else 0
        if depth == 0 and network_result.get("ok") and password_candidates_after > password_candidates_before:
            attempt("network_keyed_reanalysis", run_network_analysis, case_path, evidence_id)
    elif category == "disk":
        disk_result = attempt("disk_scan", scan_disk_image, case_path, evidence_id)
        extraction_child_triaged = False
        if disk_result.get("ok"):
            attempt("linux_scan", run_linux_artifact_scan, case_path, evidence_id)
            evidence_name = str(evidence.get("label") or evidence.get("path") or "").lower()
            disk_output = (disk_result or {}).get("output") or {}
            deleted_file_count = int(disk_output.get("deleted_file_count") or 0)
            file_count = int(disk_output.get("file_count") or 0)
            android_disk = any(token in evidence_name for token in ("android", "data.img", "userdata", "system.img"))
            small_disk = int(evidence.get("size_bytes") or 0) <= 100 * 1024 * 1024 and 0 < file_count <= 1200
            if (android_disk or small_disk or 0 < deleted_file_count <= 200) and depth < 3:
                extraction = attempt(
                    "disk_extract_tree",
                    extract_disk_tree,
                    case_path,
                    evidence_id,
                    800 if deleted_file_count else 1200,
                    20 * 1024 * 1024,
                    None,
                    True,
                )
                child_id = ((extraction or {}).get("output") or {}).get("child_evidence_id")
                if child_id:
                    child_result = triage_evidence(case_path, int(child_id), execute=True, memory_profile=memory_profile, depth=depth + 1)
                    extraction_child_triaged = True
                    result["results"].append({"action": "extracted_tree_triage", "ok": not child_result.get("errors"), "output": {"child_evidence_id": int(child_id), "child_category": child_result.get("category"), "child_artifact_count": child_result.get("artifact_count"), "child_errors": child_result.get("errors", [])}})
        qnxprobe_info = ((disk_result.get("output") or {}).get("qnxprobe") or {}) if isinstance(disk_result, dict) else {}
        qnx_zip = Path(str(qnxprobe_info.get("zip_path") or ""))
        # qnxprobe_extract.zip and the direct filesystem-tree extraction usually
        # contain the same logical files. Keep the zip as provenance, but do not
        # recursively analyze both copies or every downstream scanner runs twice.
        if qnx_zip.exists() and depth < 3 and not extraction_child_triaged:
            try:
                member_count = 0
                with zipfile.ZipFile(qnx_zip) as archive:
                    member_count = sum(1 for info in archive.infolist() if not info.is_dir() and info.filename != "volumes.json")
                if 0 < member_count <= 500 and qnx_zip.stat().st_size <= 100 * 1024 * 1024:
                    child = import_evidence(case_path, str(qnx_zip), f"qnxprobe logical extraction evidence-{evidence_id}", "archive")
                    child_result = triage_evidence(case_path, int(child["id"]), execute=True, memory_profile=memory_profile, depth=depth + 1)
                    result["results"].append({"action": "qnxprobe_logical_triage", "ok": not child_result.get("errors"), "output": {"child_evidence_id": int(child["id"]), "child_category": child_result.get("category"), "child_artifact_count": child_result.get("artifact_count"), "member_count": member_count, "child_errors": child_result.get("errors", [])}})
            except Exception as exc:
                result["errors"].append({"action": "qnxprobe_logical_triage", "error": str(exc)[-500:]})
        attempt("xor_scan", scan_xor_pairs, case_path, evidence_id)
        attempt("carve", carve_evidence, case_path, evidence_id)
    elif category == "macos_host":
        attempt("macapt", run_macapt, case_path, evidence_id)
    elif category == "macos_host_archive":
        attempt("macos_archive_surface_scan", run_mobile_zip_scan, case_path, evidence_id, 1800, "macOS")
    elif category == "mobile_acquisition_metadata":
        attempt("acquisition_metadata", run_mobile_acquisition_metadata, case_path, evidence_id)
    elif category == "mobile_acquisition_container":
        attempt("acquisition_metadata", run_mobile_acquisition_metadata, case_path, evidence_id)
        if Path(str(evidence.get("path") or "")).suffix.lower() == ".ufdr":
            attempt("archive_surface_scan", run_mobile_zip_scan, case_path, evidence_id, 1800, "UFDR")
        else:
            attempt("reverse_scan", run_reverse_analysis, case_path, evidence_id)
            if evidence.get("evidence_type") == "msab_xry_container":
                attempt("carve", carve_evidence, case_path, evidence_id)
    elif category == "macos_logs":
        attempt("unifiedlogs", run_unifiedlogs, case_path, evidence_id)
    elif category == "disk_image":
        attempt("macapt", run_macapt, case_path, evidence_id)
    elif category == "archive":
        attempt("archive_extract", extract_archive, case_path, evidence_id)
        extraction = next((item for item in result["results"] if item["action"] == "archive_extract" and item.get("ok")), None)
        child_id = ((extraction or {}).get("output") or {}).get("child_evidence_id")
        if child_id and depth < 3:
            try:
                child_result = triage_evidence(case_path, int(child_id), execute=True, memory_profile=memory_profile, depth=depth + 1)
                result["results"].append(
                    {
                        "action": "recursive_triage",
                        "ok": not child_result.get("errors"),
                        "output": {
                            "child_evidence_id": int(child_id),
                            "child_category": child_result.get("category"),
                            "child_artifact_count": child_result.get("artifact_count"),
                            "child_errors": child_result.get("errors", []),
                        },
                    }
                )
            except Exception as exc:
                result["errors"].append({"action": "recursive_triage", "error": str(exc)[-1000:]})
    elif category == "generic":
        attempt("sensitive_scan", run_sensitive_data_scan, case_path, evidence_id)
        attempt("text_transform_scan", run_text_transform_scan, case_path, evidence_id)
        attempt("binary_journal_scan", run_binary_journal_scan, case_path, evidence_id)
        attempt("xattr_scan", run_xattr_scan, case_path, evidence_id)
        attempt("xor_scan", scan_xor_pairs, case_path, evidence_id)
        attempt("reverse_scan", run_reverse_analysis, case_path, evidence_id)
        attempt("yara_builtin", run_yara_scan, case_path, evidence_id)

    if category != "archive":
        attempt("ioc", extract_iocs, case_path, evidence_id)

    conn = connect(case_path)
    artifact_count = conn.execute("SELECT COUNT(*) FROM artifacts WHERE evidence_id=?", (evidence_id,)).fetchone()[0]
    if artifact_count:
        attempt("timeline", build_timeline, case_path, evidence_id)
    artifact_count = conn.execute("SELECT COUNT(*) FROM artifacts WHERE evidence_id=?", (evidence_id,)).fetchone()[0]
    result["artifact_count"] = artifact_count
    result["summary"] = json.dumps(
        {
            "category": category,
            "completed_actions": sum(1 for item in result["results"] if item.get("ok")),
            "failed_actions": len(result["errors"]),
            "artifact_count": artifact_count,
        },
        ensure_ascii=False,
    )
    return result


def triage_and_report(case_path: str, evidence_id: int, memory_profile: str = "auto") -> dict[str, Any]:
    result = triage_evidence(case_path, evidence_id, execute=True, memory_profile=memory_profile)
    report = generate_report(case_path, title="比赛快速分流分析报告")
    result["report"] = report
    return result

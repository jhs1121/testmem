import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { open as openDialog } from "@tauri-apps/plugin-dialog";

type Json = Record<string, any>;

type Tool = {
  id: string;
  name: string;
  purpose: string;
  install_type: string;
  risk: string;
  installed?: boolean;
  status?: string;
};

type Plugin = {
  name: string;
  target?: string;
  description?: string;
};

type Job = {
  id: number;
  job_type: string;
  status: string;
  progress: number;
  message?: string;
  created_at: string;
};

type Evidence = {
  id: number;
  label: string;
  path?: string;
  evidence_type: string;
  sha256: string;
  size_bytes: number;
};

type Artifact = {
  id: number;
  evidence_id?: number;
  job_id?: number;
  artifact_type: string;
  parser: string;
  name: string;
  row_count: number;
  created_at: string;
  storage_path?: string;
};

const isTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function pickPath(directory = false): Promise<string | null> {
  const selected = await openDialog({ directory, multiple: false });
  return typeof selected === "string" ? selected : null;
}

async function rpc<T = any>(method: string, params: Json = {}): Promise<T> {
  if (!isTauri) {
    throw new Error("浏览器预览模式：需要通过 Tauri 桌面端运行才能调用分析后端");
  }
  const response = await invoke<{ ok: boolean; result?: T; error?: string }>("sidecar_request", {
    method,
    params,
  });
  if (!response.ok) throw new Error(response.error || "后端调用失败");
  return response.result as T;
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
    </label>
  );
}

const EN_TRANSLATIONS: Record<string, string> = {
  "macOS 综合电子数据取证工作台": "Integrated Digital Forensics Workbench",
  "内存、macOS 主机、手机、流量与数据库证据的一体化分析；一键工具链、插件自动发现、统一时间线、IOC 关联和报告导出。": "Unified memory, host, mobile, network and database analysis with one-click toolchains, plugin discovery, timelines, IOC correlation and reporting.",
  "后端已连接": "Backend connected",
  "浏览器预览": "Browser preview",
  "案件 / 环境": "Case / Environment",
  "内存取证": "Memory forensics",
  "主机 / 手机": "Host / Mobile",
  "分析 / 报告": "Analysis / Reports",
  "全部": "All",
  "证据": "Evidence",
  "任务": "Jobs",
  "失败任务": "Failed jobs",
  "行": "rows",
  "运行中": "running",
  "个 flag": "flags",
  "个发现": "findings",
  "1. 案件": "1. Case",
  "案件名称": "Case name",
  "案件目录": "Case directory",
  "选目录": "Choose directory",
  "创建 / 打开案件": "Create / open case",
  "导出案件包": "Export case package",
  "重置分析结果": "Reset analysis results",
  "打开中间产物": "Open intermediates",
  "移除": "Remove",
  "导入案件包": "Import case package",
  "2. 导入证据": "2. Import evidence",
  "证据路径": "Evidence path",
  "选文件": "Choose file",
  "标签": "Label",
  "计算哈希并登记": "Hash and register",
  "选包": "Choose package",
  "尚未导入证据": "No evidence imported",
  "暂无任务": "No jobs yet",
  "建议": "Recommend",
  "取消": "Cancel",
  "详情": "Details",
  "审计日志": "Audit log",
  "建全文索引": "Build full-text index",
  "建时间线": "Build timeline",
  "时间线摘要": "Timeline summary",
  "生成报告": "Generate report",
  "搜索": "Search",
  "收起": "Collapse",
  "标记发现": "Mark finding",
  "手机解析": "Mobile parse",
  "安全检测": "Security scan",
  "行为摘要": "Behavior summary",
  "上一页": "Previous",
  "下一页": "Next",
  "加载结果": "Load rows",
  "常用筛选": "Quick filters",
  "清除筛选": "Clear filter",
  "个核心插件": "core plugins",
  "未安装": "Not installed",
  "Win7SP1x64，可空": "Win7SP1x64; optional",
  "MemProcFS 附加参数，可空，如 -arch x64": "MemProcFS extra arguments, e.g. -arch x64; optional",
  "VFS 路径，如 / 或 /pid/4/files/handles/x": "VFS path, e.g. / or /pid/4/files/handles/x",
  "个进程": "processes",
  "参数": "parameters",
  "OpenAI 兼容模式会把案件摘要和样本行发送到所填 API；API Key 仅用于本次请求，不会写入案件或磁盘。": "OpenAI-compatible mode sends the case summary and sample rows to the configured API. The API key is used only for this request and is never written to the case or disk.",
  "HTML 报告": "HTML report",
  "PDF 报告": "PDF report",
  "个唯一值": "unique values",
  "次出现": "occurrences",
  "统一时间线": "Unified timeline",
  "条事件": "events",
  "个时间桶": "time buckets",
  "比赛高价值线索": "CTF high-value leads",
  "个密钥令牌": "secrets/tokens",
  "共": "total",
  "个实体": "entities",
  "跨 Artifact 实体关联": "Cross-artifact entity correlations",
  "类型": "Type",
  "大小": "Size",
  "分流": "Triage",
  "操作": "Actions",
  "状态": "Status",
  "进度": "Progress",
  "信息": "Message",
  "输入或选择插件，如 windows.pslist.PsList": "Enter or select a plugin, e.g. windows.pslist.PsList",
  "插件参数，如 --pid 1234，可空": "Plugin arguments, e.g. --pid 1234; optional",
  "选择内存证据": "Select memory evidence",
  "MemNixFS 导出路径，如 /sys,/forensic,/search": "MemNixFS export paths, e.g. /sys,/forensic,/search",
  "YARA 规则路径；留空使用内置比赛规则": "YARA rules path; leave empty for built-in CTF rules",
  "磁盘文件 inode，如 13": "Disk file inode, e.g. 13",
  "分区偏移扇区，通常 0": "Partition offset sector, usually 0",
  "选择手机备份 / 提取包 / 文件系统": "Select mobile backup / extraction / filesystem",
  "iOS 备份密码，可空": "iOS backup password; optional",
  "Android 拉取路径 /sdcard": "Android pull path /sdcard",
  "跨 artifact 全文搜索：IP、邮箱、flag、进程名…": "Cross-artifact full-text search: IP, email, flag, process…",
  "筛选当前结果，如进程名、IP、flag": "Filter current rows, e.g. process, IP, flag",
  "当前证据最近结果": "Recent rows for current evidence",
  "离线环境包用于无外网比赛机器；请在相同 macOS 架构上导出/导入，完整包可能达到数百 MB。": "Offline packs are for air-gapped machines; export/import on the same OS architecture. Full packs may be hundreds of MB.",
  "Volatility 2 legacy（Docker 隔离 Python 2，profile 可留空自动识别）": "Volatility 2 legacy (Docker-isolated Python 2; profile may be auto-detected)",
  "自动识别内存系统": "Auto-detect memory OS",
  "发现标题，如可疑进程连接C2": "Finding title, e.g. suspicious process connected to C2",
  "证据摘要 / 答案 / 推理过程": "Evidence summary / answer / reasoning",
  "选择/输入要查看的 SQLite、二进制或提取文件": "Choose or enter a SQLite, binary or extracted file",
  "向案件上下文提问": "Ask about the case context",
  "base URL，可空": "Base URL; optional",
  "API Key，仅本次请求不保存": "API key; used once and never saved",
  "模型，可空": "Model; optional",
  "离线规则摘要": "Offline rules summary",
  "本机 Ollama": "Local Ollama",
  "OpenAI 兼容 API": "OpenAI-compatible API",
  "低": "Low",
  "中": "Medium",
  "高": "High",
  "严重": "Critical",
  "主要来源": "Main source",
  "事件数": "Events",
  "最早": "Earliest",
  "最晚": "Latest",
  "唯一值": "Unique",
  "次数": "Count",
  "高频样本": "Top samples",
  "分数": "Score",
  "值": "Value",
  "来源": "Sources",
  "导入 .dfircase 路径，可空": "Import .dfircase path; optional",
  "/path/to/memory.raw 或备份目录": "/path/to/memory.raw or backup directory",
  "内存镜像 / 手机备份 / 磁盘镜像": "Memory image / mobile backup / disk image",
  "导出CSV": "Export CSV",
  "导出JSONL": "Export JSONL",
  "查询": "Query",
  "执行插件并点击“查看结果”后显示前 100 行。": "Run a plugin and choose View rows to display the first 100 rows.",
  "当前筛选没有命中行。": "No rows match the current filter.",
  "显示前": "Showing first",
  "行；完整数据已保存在案件 artifacts 中。": "rows; complete data is stored in case artifacts.",
  "熵分布": "Entropy profile",
  "个块": "chunks",
  "平均": "average",
  "蓝色为低熵/结构化区域，黄色为高熵区域，红色通常表示压缩、加密或随机数据；横向最多抽样显示 240 个块。": "Blue indicates low entropy/structured regions, yellow high entropy, and red usually compressed, encrypted or random data; at most 240 sampled chunks are shown.",
  "实体": "Entities",
  "Artifact 来源": "Artifact sources",
  "次": "occurrences",
  "个证据": "evidence items",
  "关联分": "correlation score",
  "出现": "Seen",
  "个 artifact": "artifacts",
  "跨检材实体关系图": "Cross-evidence entity graph",
  "环境中心": "Environment center",
  "环境检查": "Environment check",
  "成品分析流程": "Guided workflow",
  "创建或打开案件": "Create or open a case",
  "安装分析工具链": "Install the toolchain",
  "导入并校验证据": "Import and verify evidence",
  "后台一键分析": "Run one-click analysis",
  "生成报告并导出": "Generate and export the report",
  "下一步": "Next step",
  "刷新": "Refresh",
  "一键安装": "Install all",
  "3. 一键工具链": "3. One-click toolchain",
  "安装": "Install",
  "导出离线包": "Export offline pack",
  "导入离线包": "Import offline pack",
  "Volatility 3 插件": "Volatility 3 plugins",
  "自动发现": "Discover",
  "快速分析流水线": "Quick analysis pipeline",
  "执行插件": "Run plugin",
  "跑流水线": "Run pipeline",
  "参数帮助": "Parameter help",
  "进程树": "Process tree",
  "查看结果": "View rows",
  "完整性校验": "Verify integrity",
  "IOC提取": "Extract IOCs",
  "文件雕刻": "Carve files",
  "磁盘扫描": "Disk scan",
  "提取磁盘文件": "Extract disk file",
  "安全解包": "Safe extract",
  "隐写": "Steganalysis",
  "YARA扫描": "YARA scan",
  "Vol2发现": "Discover Vol2",
  "VFS列目录": "List VFS",
  "VFS提取": "Extract VFS file",
  "执行 Vol2 插件": "Run Vol2 plugin",
  "手机 / macOS 取证": "Mobile / macOS forensics",
  "解析器": "Parser",
  "手机检材": "Mobile evidence",
  "探测设备": "Detect devices",
  "iOS备份": "iOS backup",
  "Android拉取": "Android pull",
  "MVT检测": "MVT scan",
  "下载IOC": "Download IOCs",
  "解密备份": "Decrypt backup",
  "比赛工具：搜索 / 时间线 / 报告": "Competition tools: search / timeline / report",
  "IOC摘要": "IOC summary",
  "IOC关联": "IOC correlation",
  "比赛线索": "CTF leads",
  "后台一键分析并出报告": "Analyze and report in background",
  "通用分析工具": "General analysis tools",
  "文件路径": "File path",
  "Hex预览": "Hex preview",
  "字符串": "Strings",
  "熵分析": "Entropy analysis",
  "SQLite表": "SQLite tables",
  "AI 取证助手": "AI forensic assistant",
  "提问": "Ask",
  "结构化结果预览": "Structured result preview",
  "状态：": "Status: ",
};

function StatusBadge({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "good" | "warn" | "bad" }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

function displayValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value.length > 160 ? value.slice(0, 160) + "…" : value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  const text = JSON.stringify(value);
  return text.length > 160 ? text.slice(0, 160) + "…" : text;
}

function ResultPreview({ rows, filter = "", t = (text: string) => text }: { rows: any[]; filter?: string; t?: (text: string) => string }) {
  if (!rows.length) {
    return <pre className="results">{t("执行插件并点击“查看结果”后显示前 100 行。")}</pre>;
  }
  const normalizedFilter = filter.trim().toLowerCase();
  const visibleRows = normalizedFilter
    ? rows.filter((row) => JSON.stringify(row).toLowerCase().includes(normalizedFilter))
    : rows;
  if (!visibleRows.length) {
    return <pre className="results">{t("当前筛选没有命中行。")}</pre>;
  }
  const objectRows = visibleRows.filter((row) => row && typeof row === "object" && !Array.isArray(row));
  if (!objectRows.length) {
    return <pre className="results">{JSON.stringify(visibleRows.slice(0, 12), null, 2)}</pre>;
  }
  const keys = [...new Set(objectRows.slice(0, 30).flatMap((row) => Object.keys(row)))].slice(0, 8);
  if (!keys.length || keys.length > 7 && keys.includes("row")) {
    return <pre className="results">{JSON.stringify(visibleRows.slice(0, 12), null, 2)}</pre>;
  }
  return (
    <div className="result-table-wrap">
      <table className="result-table">
        <thead><tr>{keys.map((key) => <th key={key}>{key}</th>)}</tr></thead>
        <tbody>
          {objectRows.slice(0, 30).map((row, index) => (
            <tr key={index}>{keys.map((key) => <td key={key}>{displayValue(row[key])}</td>)}</tr>
          ))}
        </tbody>
      </table>
      <small>{t("显示前")} {Math.min(30, objectRows.length)} {t("行；完整数据已保存在案件 artifacts 中。")}</small>
    </div>
  );
}

function EntropyProfileView({ profile, onClose, t = (text: string) => text }: { profile: any; onClose: () => void; t?: (text: string) => string }) {
  const chunks = profile.chunks || [];
  const step = Math.max(1, Math.ceil(chunks.length / 240));
  const visible = chunks.filter((_: any, index: number) => index % step === 0);
  return (
    <div className="help-panel">
      <div className="panel-title">
        <strong>{t("熵分布")} · {chunks.length} {t("个块")} · {t("平均")} {profile.average_entropy}</strong>
        <button className="secondary small-button" onClick={onClose}>{t("收起")}</button>
      </div>
      <div className="entropy-strip">
        {visible.map((chunk: any) => (
          <span
            key={chunk.offset}
            className={chunk.entropy >= 7.2 ? "entropy-high" : chunk.entropy >= 5.5 ? "entropy-mid" : "entropy-low"}
            style={{ height: `${Math.max(5, Math.round((chunk.entropy / 8) * 72))}px` }}
            title={`offset ${chunk.offset} · entropy ${chunk.entropy}`}
          />
        ))}
      </div>
      <small>{t("蓝色为低熵/结构化区域，黄色为高熵区域，红色通常表示压缩、加密或随机数据；横向最多抽样显示 240 个块。")}</small>
    </div>
  );
}

function EntityRelationGraph({ data, t = (text: string) => text }: { data: any; t?: (text: string) => string }) {
  const [selectedValue, setSelectedValue] = useState("");
  const entities = (data?.entities || []).slice(0, 8);
  if (!entities.length) return null;
  const artifactNames: string[] = [...new Set<string>(entities.flatMap((entity: any) => (entity.sources || []).slice(0, 4).map((source: any) => `${source.parser}/${source.artifact}`)))].slice(0, 10);
  const rowHeight = 58;
  const height = Math.max(entities.length, artifactNames.length) * rowHeight + 72;
  const entityY = (index: number) => 42 + index * rowHeight;
  const artifactY = (index: number) => 42 + index * rowHeight;
  const short = (value: string, length = 30) => value.length > length ? value.slice(0, length) + "…" : value;
  const selected = entities.find((entity: any) => entity.value === selectedValue) || entities[0];
  return (
    <div className="entity-graph">
      <svg viewBox={`0 0 920 ${height}`} role="img" aria-label={t("跨检材实体关系图")}>
        <text x="30" y="24" className="graph-heading">{t("实体")}</text>
        <text x="590" y="24" className="graph-heading">{t("Artifact 来源")}</text>
        {entities.flatMap((entity: any, entityIndex: number) =>
          (entity.sources || []).slice(0, 4).map((source: any) => {
            const label = `${source.parser}/${source.artifact}`;
            const artifactIndex = artifactNames.indexOf(label);
            if (artifactIndex < 0) return null;
            const y1 = entityY(entityIndex);
            const y2 = artifactY(artifactIndex);
            return (
              <path
                key={`${entity.value}-${label}`}
                className="graph-edge"
                d={`M 286 ${y1 + 18} C 410 ${y1 + 18}, 455 ${y2 + 18}, 590 ${y2 + 18}`}
              />
            );
          })
        )}
        {entities.map((entity: any, index: number) => {
          const y = entityY(index);
          const active = selected.value === entity.value;
          return (
            <g key={`${entity.type}-${entity.value}`} className={`graph-node entity-node ${active ? "graph-active" : ""}`} onClick={() => setSelectedValue(entity.value)}>
              <rect x="30" y={y} rx="8" width="256" height="38" />
              <text x="42" y={y + 16} className="graph-type">{entity.type} · {entity.occurrences} 次</text>
              <text x="42" y={y + 31}>{short(entity.value, 30)}</text>
              <title>{entity.type}: {entity.value}
出现 {entity.occurrences} 次，关联 {entity.artifact_count} 个 artifact</title>
            </g>
          );
        })}
        {artifactNames.map((name, index) => {
          const y = artifactY(index);
          return (
            <g key={name} className="graph-node artifact-node">
              <rect x="590" y={y} rx="8" width="290" height="38" />
              <text x="602" y={y + 23}>{short(name, 38)}</text>
              <title>{name}</title>
            </g>
          );
        })}
      </svg>
      {selected && (
        <div className="graph-detail">
          <strong>{selected.type}: <span className="mono">{selected.value}</span></strong>
          <span>出现 {selected.occurrences} 次 · {selected.artifact_count} 个 artifact · {selected.evidence_count} 个证据 · 关联分 {selected.correlation_score}</span>
          <small>{(selected.sources || []).slice(0, 5).map((source: any) => `${source.parser}/${source.artifact}(${source.count})`).join("；")}</small>
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [caseName, setCaseName] = useState("数证杯测试案件");
  const [casePath, setCasePath] = useState("/tmp/macdfir-case");
  const [caseReady, setCaseReady] = useState(false);
  const [evidencePath, setEvidencePath] = useState("");
  const [evidenceLabel, setEvidenceLabel] = useState("");
  const [evidence, setEvidence] = useState<Evidence[]>([]);
  const [tools, setTools] = useState<Tool[]>([]);
  const [plugins, setPlugins] = useState<Plugin[]>([]);
  const [vol2Plugins, setVol2Plugins] = useState<Plugin[]>([]);
  const [vol2Profiles, setVol2Profiles] = useState<Plugin[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [selectedEvidence, setSelectedEvidence] = useState(() => window.localStorage.getItem("macdfir-selected-evidence") || "");
  const [mobileEvidence, setMobileEvidence] = useState("");
  const [parserName, setParserName] = useState("ileapp");
  const [pluginName, setPluginName] = useState("windows.pslist.PsList");
  const [pluginArgs, setPluginArgs] = useState("");
  const [pluginHelp, setPluginHelp] = useState("");
  const [pluginHelpOptions, setPluginHelpOptions] = useState<any[]>([]);
  const [processTree, setProcessTree] = useState<any | null>(null);
  const [vol2PluginName, setVol2PluginName] = useState("pslist");
  const [vol2Profile, setVol2Profile] = useState("");
  const [profileName, setProfileName] = useState("auto");
  const [results, setResults] = useState<any[]>([]);
  const [artifacts, setArtifacts] = useState<Artifact[]>([]);
  const [triagePreview, setTriagePreview] = useState<any | null>(null);
  const [selectedArtifact, setSelectedArtifact] = useState(() => window.localStorage.getItem("macdfir-selected-artifact") || "");
  const [resultFilter, setResultFilter] = useState(() => window.localStorage.getItem("macdfir-result-filter") || "");
  const [resultOffset, setResultOffset] = useState(() => Number(window.localStorage.getItem("macdfir-result-offset") || 0));
  const [iocSummary, setIocSummary] = useState<any | null>(null);
  const [iocCorrelations, setIocCorrelations] = useState<any | null>(null);
  const [ctfHighlights, setCtfHighlights] = useState<any | null>(null);
  const [timelineSummary, setTimelineSummary] = useState<any | null>(null);
  const [entropyProfile, setEntropyProfile] = useState<any | null>(null);
  const [caseStats, setCaseStats] = useState<any | null>(null);
  const [doctorInfo, setDoctorInfo] = useState<any | null>(null);
  const [jobDetail, setJobDetail] = useState<any | null>(null);
  const [auditEntries, setAuditEntries] = useState<any[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [findingTitle, setFindingTitle] = useState("");
  const [findingSummary, setFindingSummary] = useState("");
  const [findingSeverity, setFindingSeverity] = useState("medium");
  const [fileToolPath, setFileToolPath] = useState("");
  const [yaraRulesPath, setYaraRulesPath] = useState("");
  const [memprocfsVfsPath, setMemprocfsVfsPath] = useState("/");
  const [memprocfsExtraArgs, setMemprocfsExtraArgs] = useState("");
  const [memnixfsPaths, setMemnixfsPaths] = useState("/sys,/forensic");
  const [diskInode, setDiskInode] = useState("");
  const [diskPartitionOffset, setDiskPartitionOffset] = useState("0");
  const [androidRemotePath, setAndroidRemotePath] = useState("/sdcard");
  const [iosBackupPassword, setIosBackupPassword] = useState("");
  const [archivePassword, setArchivePassword] = useState("");
  const [containerPassword, setContainerPassword] = useState("");
  const [passwordMask, setPasswordMask] = useState("");
  const [containerHidden, setContainerHidden] = useState(false);
  const [sqliteQuery, setSqliteQuery] = useState("SELECT name, type FROM sqlite_master");
  const [reportPath, setReportPath] = useState("");
  const [reportPdfPath, setReportPdfPath] = useState("");
  const [importPackagePath, setImportPackagePath] = useState("");
  const [offlinePackPath, setOfflinePackPath] = useState("~/.macdfir/toolchain/macdfir-toolchain.dfirpack");
  const [aiProvider, setAiProvider] = useState("offline");
  const [aiModel, setAiModel] = useState("");
  const [aiBaseUrl, setAiBaseUrl] = useState("");
  const [aiApiKey, setAiApiKey] = useState("");
  const [aiQuestion, setAiQuestion] = useState("这批证据下一步应该怎么分析？");
  const [aiAnswer, setAiAnswer] = useState("");
  const [competitionManifestPath, setCompetitionManifestPath] = useState("");
  const [competitionQuestions, setCompetitionQuestions] = useState<any[]>([]);
  const [competitionGrade, setCompetitionGrade] = useState<any | null>(null);
  const [competitionExportPath, setCompetitionExportPath] = useState("");
  const [log, setLog] = useState("等待操作");
  const [busy, setBusy] = useState(false);
  const [activeTab, setActiveTab] = useState<"overview" | "memory" | "mobile" | "analysis" | "competition" | "all">(() => (window.localStorage.getItem("macdfir-active-tab") as any) || "overview");
  const [language, setLanguage] = useState<"zh" | "en">(() => window.localStorage.getItem("macdfir-language") === "en" ? "en" : "zh");
  const t = (text: string) => language === "en" ? EN_TRANSLATIONS[text] || text : text;

  const selectedArtifactRow = useMemo(() => artifacts.find((artifact) => String(artifact.id) === selectedArtifact), [artifacts, selectedArtifact]);
  const selectedArtifactOutputDir = useMemo(() => {
    const storagePath = selectedArtifactRow?.storage_path || "";
    return storagePath ? storagePath.replace(/[\\/][^\\/]+$/, "") : "";
  }, [selectedArtifactRow]);

  const refresh = useCallback(async () => {
    if (!caseReady) return;
    try {
      const [ev, jobList, artifactList, stats] = await Promise.all([
        rpc<Evidence[]>("evidence.list", { case_path: casePath }),
        rpc<Job[]>("jobs.list", { case_path: casePath }),
        rpc<Artifact[]>("artifacts.list", { case_path: casePath }),
        rpc<any>("case.stats", { case_path: casePath }),
      ]);
      setEvidence(ev);
      setJobs(jobList);
      setArtifacts(artifactList);
      setCaseStats(stats);
    } catch (error) {
      setLog(error instanceof Error ? error.message : String(error));
    }
  }, [casePath, caseReady]);

  useEffect(() => {
    window.localStorage.setItem("macdfir-language", language);
  }, [language]);

  useEffect(() => {
    if (artifacts.length > 0 && selectedArtifact && !artifacts.some((artifact) => String(artifact.id) === selectedArtifact)) {
      setSelectedArtifact("");
    }
    if (evidence.length > 0 && selectedEvidence && !evidence.some((item) => String(item.id) === selectedEvidence)) {
      setSelectedEvidence("");
    }
  }, [artifacts, evidence, selectedArtifact, selectedEvidence]);

  useEffect(() => {
    window.localStorage.setItem("macdfir-active-tab", activeTab);
    window.localStorage.setItem("macdfir-selected-evidence", selectedEvidence);
    window.localStorage.setItem("macdfir-selected-artifact", selectedArtifact);
    window.localStorage.setItem("macdfir-result-filter", resultFilter);
    window.localStorage.setItem("macdfir-result-offset", String(resultOffset));
  }, [activeTab, selectedEvidence, selectedArtifact, resultFilter, resultOffset]);

  useEffect(() => {
    Promise.all([rpc<Tool[]>("toolchain.list"), rpc<any>("toolchain.doctor")])
      .then(([toolList, doctor]) => {
        setTools(toolList);
        setDoctorInfo(doctor);
      })
      .catch((error) => setLog(error instanceof Error ? error.message : String(error)));
  }, []);

  useEffect(() => {
    if (!isTauri) return;
    let unlisten: (() => void) | undefined;
    getCurrentWindow().onDragDropEvent((event) => {
      if (event.payload.type === "drop" && event.payload.paths.length > 0) {
        const dropped = event.payload.paths[0];
        setEvidencePath(dropped);
        setEvidenceLabel((current) => current || dropped.split("/").pop() || dropped);
        setLog(`已接收拖拽路径：${dropped}；点击“计算哈希并登记”导入`);
      }
    }).then((dispose) => {
      unlisten = dispose;
    }).catch(() => undefined);
    return () => unlisten?.();
  }, []);

  useEffect(() => {
    const timer = window.setInterval(refresh, 2500);
    refresh();
    return () => window.clearInterval(timer);
  }, [refresh]);

  const caseMetrics = useMemo(() => {
    return {
      evidenceCount: caseStats?.evidence_count ?? evidence.length,
      evidenceBytes: caseStats?.evidence_bytes ?? evidence.reduce((sum, item) => sum + (item.size_bytes || 0), 0),
      artifactCount: caseStats?.artifact_count ?? artifacts.length,
      artifactRows: caseStats?.artifact_rows ?? artifacts.reduce((sum, item) => sum + (item.row_count || 0), 0),
      jobCount: caseStats?.job_count ?? jobs.length,
      runningJobs: caseStats?.running_jobs ?? jobs.filter((job) => job.status === "running" || job.status === "queued").length,
      failedJobs: caseStats?.failed_jobs ?? jobs.filter((job) => job.status === "failed").length,
      findingCount: caseStats?.finding_count ?? 0,
      flagCount: caseStats?.flag_count ?? 0,
    };
  }, [evidence, artifacts, jobs, caseStats]);

  const pluginGroups = useMemo(() => {
    const groups = new Map<string, number>();
    for (const plugin of plugins) {
      const key = plugin.name.split(".")[0] || "other";
      groups.set(key, (groups.get(key) || 0) + 1);
    }
    return [...groups.entries()].sort();
  }, [plugins]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    try {
      await action();
    } catch (error) {
      setLog(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  function startTask(method: string, params: Json, label: string) {
    return run(async () => {
      const result = await rpc<{ job_id: number; pid: number }>("tasks.start", {
        case_path: casePath,
        method,
        params,
      });
      setLog(`${label}已后台启动：任务 #${result.job_id}，pid ${result.pid}；界面会自动刷新进度`);
      refresh();
    });
  }

  async function loadArtifactRows(offset = 0) {
    const params: Json = { case_path: casePath, limit: 200, offset };
    if (selectedArtifact) params.artifact_id = Number(selectedArtifact);
    else if (selectedEvidence) params.evidence_id = Number(selectedEvidence);
    const rows = await rpc<any[]>("artifacts.rows", params);
    setResults(rows);
    setResultOffset(selectedArtifact ? offset : 0);
    setLog(`结果加载完成：${rows.length} 行${selectedArtifact ? `，偏移 ${offset}` : ""}`);
  }

  const toolchainReady = (doctorInfo?.installed ?? tools.filter((tool) => tool.installed).length) > 0;
  const workflowSteps = [
    { label: t("创建或打开案件"), done: caseReady },
    { label: t("安装分析工具链"), done: toolchainReady },
    { label: t("导入并校验证据"), done: evidence.length > 0 },
    { label: t("后台一键分析"), done: artifacts.length > 0 },
    { label: t("生成报告并导出"), done: Boolean(reportPath) },
  ];
  const nextStep = workflowSteps.find((step) => !step.done);

  return (
    <main data-view={activeTab}>
      <header className="hero">
        <div>
          <p className="eyebrow">MacDFIR</p>
          <h1>{t("macOS 综合电子数据取证工作台")}</h1>
          <p>{t("内存、macOS 主机、手机、流量与数据库证据的一体化分析；一键工具链、插件自动发现、统一时间线、IOC 关联和报告导出。")}</p>
        </div>
        <div className="hero-actions">
          <StatusBadge tone={isTauri ? "good" : "warn"}>{isTauri ? t("后端已连接") : t("浏览器预览")}</StatusBadge>
          <select className="language-select" value={language} onChange={(event) => setLanguage(event.target.value as "zh" | "en")} aria-label="Language">
            <option value="zh">中文</option>
            <option value="en">English</option>
          </select>
        </div>
      </header>

      <nav className="workspace-nav" aria-label="工作区">
        {([
          ["overview", "案件 / 环境"],
          ["memory", "内存取证"],
          ["mobile", "主机 / 手机"],
          ["analysis", "分析 / 报告"],
          ["competition", "比赛 / 答案"],
          ["all", "全部"],
        ] as const).map(([key, label]) => (
          <button key={key} className={activeTab === key ? "nav-active" : ""} onClick={() => setActiveTab(key)}>{t(label)}</button>
        ))}
      </nav>

      <section className="metrics-strip view-overview" aria-label="案件概览">
        <div><strong>{caseMetrics.evidenceCount}</strong><span>{t("证据")}</span><small>{(caseMetrics.evidenceBytes / 1024 / 1024).toFixed(1)} MB</small></div>
        <div><strong>{caseMetrics.artifactCount}</strong><span>Artifacts</span><small>{caseMetrics.artifactRows.toLocaleString()} {t("行")}</small></div>
        <div><strong>{caseMetrics.jobCount}</strong><span>{t("任务")}</span><small>{caseMetrics.runningJobs} {t("运行中")}</small></div>
        <div className={caseMetrics.failedJobs ? "metric-bad" : ""}><strong>{caseMetrics.failedJobs}</strong><span>{t("失败任务")}</span><small>{caseMetrics.flagCount} {t("个 flag")} · {caseMetrics.findingCount} {t("个发现")}</small></div>
      </section>

      <section className="workflow-guide view-overview" aria-label={t("成品分析流程")}>
        <strong>{t("成品分析流程")}</strong>
        {workflowSteps.map((step, index) => (
          <span key={step.label} className={step.done ? "workflow-done" : nextStep === step ? "workflow-next" : ""}>
            {step.done ? "✓" : index + 1}. {step.label}
          </span>
        ))}
        {nextStep && <small>{t("下一步")}：{nextStep.label}</small>}
      </section>

      <section className="grid two view-overview">
        <div className="panel">
          <h2>{t("1. 案件")}</h2>
          <Field label={t("案件名称")}>
            <input value={caseName} onChange={(e) => setCaseName(e.target.value)} />
          </Field>
          <Field label={t("案件目录")}>
            <div className="picker-row">
              <input value={casePath} onChange={(e) => setCasePath(e.target.value)} />
              <button type="button" className="secondary small-button" onClick={() => pickPath(true).then((path) => path && setCasePath(path)).catch(() => undefined)}>{t("选目录")}</button>
            </div>
          </Field>
          <div className="actions">
            <button disabled={busy} onClick={() => run(async () => {
              const result = await rpc("case.create", { name: caseName, case_path: casePath });
              setCaseReady(true);
              setLog(`案件已创建：${result.case_id}`);
            })}>{t("创建 / 打开案件")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<{ package_path: string; size_bytes: number }>("case.export", { case_path: casePath });
              setLog(`案件包已导出：${result.package_path}，${(result.size_bytes / 1024 / 1024).toFixed(1)} MB`);
            })}>{t("导出案件包")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              if (!window.confirm("确定清空 artifact、任务、发现和全文索引？证据登记、导出文件和审计日志会保留。")) return;
              const result = await rpc<any>("case.reset_analysis", { case_path: casePath });
              setResults([]);
              setSelectedArtifact("");
              setLog(`分析结果已重置：清理 ${result.artifacts} 个 artifact，证据和审计已保留`);
              refresh();
            })}>{t("重置分析结果")}</button>
          </div>
          <div className="inline-fields search-row">
            <input value={importPackagePath} onChange={(e) => setImportPackagePath(e.target.value)} placeholder={t("导入 .dfircase 路径，可空")} />
            <button type="button" className="secondary small-button" onClick={() => pickPath(false).then((path) => path && setImportPackagePath(path)).catch(() => undefined)}>{t("选包")}</button>
            <button className="secondary" disabled={busy || !importPackagePath} onClick={() => run(async () => {
              const result = await rpc<{ case_path: string }>("case.import", { package_path: importPackagePath, destination: casePath });
              setCaseReady(true);
              setLog(`案件包已导入：${result.case_path}`);
              refresh();
            })}>{t("导入案件包")}</button>
          </div>
        </div>

        <div className="panel">
          <h2>{t("2. 导入证据")}</h2>
          <Field label={t("证据路径")}>
            <div className="picker-row">
              <input placeholder={t("/path/to/memory.raw 或备份目录")} value={evidencePath} onChange={(e) => setEvidencePath(e.target.value)} />
              <button type="button" className="secondary small-button" onClick={() => pickPath(false).then((path) => path && setEvidencePath(path)).catch(() => undefined)}>{t("选文件")}</button>
              <button type="button" className="secondary small-button" onClick={() => pickPath(true).then((path) => path && setEvidencePath(path)).catch(() => undefined)}>{t("选目录")}</button>
            </div>
          </Field>
          <Field label={t("标签")}>
            <input placeholder={t("内存镜像 / 手机备份 / 磁盘镜像")} value={evidenceLabel} onChange={(e) => setEvidenceLabel(e.target.value)} />
          </Field>
          <button disabled={busy || !caseReady || !evidencePath} onClick={() => run(async () => {
            const result = await rpc("evidence.import", {
              case_path: casePath,
              source_path: evidencePath,
              label: evidenceLabel || evidencePath.split("/").pop(),
            });
            setLog(`证据已导入：${result.evidence_type}，SHA256 ${String(result.sha256).slice(0, 16)}…`);
            refresh();
          })}>{t("计算哈希并登记")}</button>
        </div>
      </section>

      <section className="grid three">
        <div className="panel view-overview">
          <div className="panel-title">
            <h2>{t("环境中心")}</h2>
            <div className="actions">
              <button className="secondary" disabled={busy} onClick={() => run(async () => {
                setTools(await rpc<Tool[]>("toolchain.list"));
                setLog("工具链状态已刷新");
              })}>{t("刷新")}</button>
              <button disabled={busy} onClick={() => run(async () => {
                setLog("正在一键安装全部可自动安装组件…");
                const result = await rpc<{ installed: number; failed: number; skipped?: number }>("toolchain.install_all");
                setLog(`一键环境完成：新装 ${result.installed} 个，跳过 ${result.skipped || 0} 个，失败 ${result.failed} 个`);
                setTools(await rpc<Tool[]>("toolchain.list"));
              })}>{t("一键安装")}</button>
            </div>
          </div>
          {doctorInfo && (
            <div className="doctor-strip">
              <span>{doctorInfo.system} {doctorInfo.machine}</span>
              <span>{t("环境检查")}: {doctorInfo.root_writable ? "writable" : "not writable"}</span>
              <span>Docker: {doctorInfo.docker ? "yes" : "no"}</span>
              <span>{doctorInfo.installed}/{doctorInfo.auto_installable} installed</span>
              <button type="button" className="secondary small-button" onClick={() => run(async () => setDoctorInfo(await rpc<any>("toolchain.doctor")))}>{t("环境检查")}</button>
            </div>
          )}
          <div className="tool-list">
            {tools.map((tool) => (
              <div className="tool-row" key={tool.id}>
                <div>
                  <strong>{tool.name}</strong>
                  <small>{tool.purpose}</small>
                </div>
                <StatusBadge tone={tool.installed ? "good" : tool.risk === "高" ? "warn" : "neutral"}>{tool.status || t("未安装")}</StatusBadge>
                <button disabled={busy || tool.installed} onClick={() => run(async () => {
                  setLog(`正在安装 ${tool.name}…`);
                  const result = await rpc("toolchain.install", { tool_id: tool.id });
                  setLog(result.message || `${tool.name} 安装完成`);
                  setTools(await rpc<Tool[]>("toolchain.list"));
                })}>{t("安装")}</button>
              </div>
            ))}
          </div>
          <div className="vol2-box">
            <small>{t("离线环境包用于无外网比赛机器；请在相同 macOS 架构上导出/导入，完整包可能达到数百 MB。")}</small>
            <input value={offlinePackPath} onChange={(e) => setOfflinePackPath(e.target.value)} placeholder=".dfirpack 路径" />
            <div className="actions">
              <button className="secondary" disabled={busy} onClick={() => run(async () => {
                setLog("正在导出离线环境包，完整工具链可能需要几分钟…");
                const result = await rpc<{ package_path: string; size_bytes: number; tool_count: number; errors: string[] }>("toolchain.export_offline", {
                  output_path: offlinePackPath,
                  include_docker: true,
                });
                setLog(`离线包已导出：${result.tool_count} 个组件，${(result.size_bytes / 1024 / 1024).toFixed(1)} MB${result.errors.length ? `，${result.errors.length} 个警告` : ""}`);
              })}>{t("导出离线包")}</button>
              <button className="secondary" disabled={busy} onClick={() => run(async () => {
                setLog("正在导入离线环境包…");
                const result = await rpc<{ tool_count: number; repaired_files: number; docker: { ok: boolean }[] }>("toolchain.import_offline", {
                  package_path: offlinePackPath,
                  force: true,
                  load_docker: true,
                });
                setLog(`离线包导入完成：${result.tool_count} 个组件，修复 ${result.repaired_files} 个路径`);
                setTools(await rpc<Tool[]>("toolchain.list"));
              })}>{t("导入离线包")}</button>
            </div>
          </div>
        </div>

        <div className="panel view-memory">
          <div className="panel-title">
            <h2>{t("Volatility 3 插件")}</h2>
            <button className="secondary" disabled={busy} onClick={() => run(async () => {
              const result = await rpc<{ plugins: Plugin[] }>("vol3.discover_plugins");
              setPlugins(result.plugins);
              setLog(`发现 ${result.plugins.length} 个插件`);
            })}>{t("自动发现")}</button>
          </div>
          <div className="plugin-summary">
            {pluginGroups.map(([group, count]) => <span key={group}>{group}: {count}</span>)}
          </div>
          <Field label={t("快速分析流水线")}>
            <select value={profileName} onChange={(e) => setProfileName(e.target.value)}>
              <option value="auto">{t("自动识别内存系统")}</option>
              <option value="windows_quick">Windows quick · 10 {t("个核心插件")}</option>
              <option value="linux_quick">Linux quick · 8 {t("个核心插件")}</option>
              <option value="mac_quick">macOS quick · 8 {t("个核心插件")}</option>
            </select>
          </Field>
          <input list="vol3-plugins" value={pluginName} onChange={(e) => { setPluginName(e.target.value); setPluginHelp(""); setPluginHelpOptions([]); }} placeholder={t("输入或选择插件，如 windows.pslist.PsList")} />
          <datalist id="vol3-plugins">
            {plugins.map((plugin) => <option key={plugin.name} value={plugin.name}>{plugin.description || plugin.name}</option>)}
          </datalist>
          <input value={pluginArgs} onChange={(e) => setPluginArgs(e.target.value)} placeholder={t("插件参数，如 --pid 1234，可空")} />
          {pluginHelp && (
            <div className="help-panel">
              <div className="panel-title">
                <strong>{pluginName} {t("参数")}</strong>
                <button className="secondary small-button" onClick={() => setPluginHelp("")}>{t("收起")}</button>
              </div>
              {pluginHelpOptions.length > 0 && (
                <div className="option-chips">
                  {pluginHelpOptions.map((item) => (
                    <button key={item.option} className="secondary small-button" title={item.description} onClick={() => setPluginArgs((current) => `${current}${current.endsWith(" ") || !current ? "" : " "}${item.option}${item.metavar ? " " : ""}`)}>
                      {item.option}{item.metavar ? ` ${item.metavar}` : ""}
                    </button>
                  ))}
                </div>
              )}
              <pre>{pluginHelp}</pre>
            </div>
          )}
          <select value={selectedEvidence} onChange={(e) => setSelectedEvidence(e.target.value)}>
            <option value="">{t("选择内存证据")}</option>
            {evidence.map((item) => <option key={item.id} value={item.id}>{item.label} · {item.evidence_type}</option>)}
          </select>
          <div className="actions">
            <button disabled={busy || !selectedEvidence || !pluginName} onClick={() => startTask("vol3.run_plugin", {
              evidence_id: Number(selectedEvidence),
              plugin: pluginName,
              extra_args: pluginArgs,
            }, "Volatility 3 插件")}>{t("执行插件")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("vol3.run_profile", {
              evidence_id: Number(selectedEvidence),
              profile: profileName,
            }, "内存快速流水线")}>{t("跑流水线")}</button>
            <input value={memnixfsPaths} onChange={(e) => setMemnixfsPaths(e.target.value)} placeholder={t("MemNixFS 导出路径，如 /sys,/forensic,/search")} />
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("memnixfs.export", {
              evidence_id: Number(selectedEvidence),
              vfs_paths: memnixfsPaths,
            }, "MemNixFS Linux 内存导出")}>MemNixFS</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => run(async () => {
              const item = evidence.find((entry) => entry.id === Number(selectedEvidence));
              if (!item?.path) throw new Error("证据路径不可用");
              const result = await rpc<any>("file.entropy", { path: item.path, chunk_size: 1024 * 1024 });
              setEntropyProfile(result);
              setLog(`内存熵分布完成：${result.chunks.length} 个块，平均 ${result.average_entropy}`);
            })}>{t("熵分布")}</button>
            <button className="secondary" disabled={busy || !pluginName} onClick={() => run(async () => {
              const result = await rpc<{ help: string; options?: any[] }>("vol3.plugin_help", { plugin: pluginName });
              setPluginHelp(result.help);
              setPluginHelpOptions(result.options || []);
              setLog(`已加载 ${pluginName} 参数帮助`);
            })}>{t("参数帮助")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => run(async () => {
              const result = await rpc<any>("analysis.process_tree", { case_path: casePath, evidence_id: Number(selectedEvidence) });
              setProcessTree(result);
              setLog(`进程树已生成：${result.process_count} 个进程，最大深度 ${result.max_depth}`);
            })}>{t("进程树")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => run(async () => {
              const rows = await rpc<any[]>("artifacts.rows", { case_path: casePath, evidence_id: Number(selectedEvidence), limit: 100 });
              setResults(rows);
              setLog(`已加载 ${rows.length} 行结果`);
            })}>{t("查看结果")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => run(async () => {
              const result = await rpc<any>("evidence.verify", {
                case_path: casePath,
                evidence_id: Number(selectedEvidence),
              });
              setLog(result.matches ? "证据完整性校验通过：SHA256 与大小均一致" : `证据完整性校验失败：${result.error || "哈希或大小不一致"}`);
            })}>{t("完整性校验")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("ioc.extract", {
              evidence_id: Number(selectedEvidence),
            }, "IOC 提取")}>{t("IOC提取")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("file.carve", {
              evidence_id: Number(selectedEvidence),
            }, "文件雕刻")}>{t("文件雕刻")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("disk.scan", {
              evidence_id: Number(selectedEvidence),
            }, "磁盘文件系统扫描")}>{t("磁盘扫描")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("disk.extract_tree", {
              evidence_id: Number(selectedEvidence),
              max_files: 1200,
            }, "磁盘文件树提取")}>提取文件树</button>
            <input value={archivePassword} onChange={(e) => setArchivePassword(e.target.value)} placeholder={t("压缩包密码；留空自动尝试题面候选")} />
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("archive.extract", {
              evidence_id: Number(selectedEvidence),
              password: archivePassword,
            }, "压缩包安全解包")}>{t("安全解包")}</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("password.crack", {
              evidence_id: Number(selectedEvidence),
              password: archivePassword,
              mask: passwordMask,
              timeout: 120,
            }, "John 口令破解")}>口令破解</button>
            <input value={passwordMask} onChange={(e) => setPasswordMask(e.target.value)} placeholder={t("John掩码；如 ?d?d?d?d?d?d")} />
            <input value={containerPassword} onChange={(e) => setContainerPassword(e.target.value)} placeholder={t("加密容器密码；仅内存传递不落盘")} type="password" />
            <label className="inline-check"><input type="checkbox" checked={containerHidden} onChange={(e) => setContainerHidden(e.target.checked)} />{t("隐藏卷")}</label>
            <button className="secondary" disabled={busy || !selectedEvidence || !containerPassword} onClick={() => startTask("encrypted.decrypt", {
              evidence_id: Number(selectedEvidence),
              password: containerPassword,
              hidden: containerHidden,
              recursive: true,
            }, "加密容器解密")}>容器解密</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("zeek.scan", {
              evidence_id: Number(selectedEvidence),
            }, "Zeek/Bro 日志扫描")}>Zeek日志</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("mysql.scan", {
              evidence_id: Number(selectedEvidence),
            }, "MySQL binlog 解析")}>MySQL日志</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("media.analyze", {
              evidence_id: Number(selectedEvidence),
              mode: "exif",
            }, "EXIF 分析")}>EXIF</button>
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("media.analyze", {
              evidence_id: Number(selectedEvidence),
              mode: "steg",
            }, "隐写分析")}>{t("隐写")}</button>
          </div>
          <div className="inline-fields search-row">
            <input value={yaraRulesPath} onChange={(e) => setYaraRulesPath(e.target.value)} placeholder={t("YARA 规则路径；留空使用内置比赛规则")} />
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("yara.scan", {
              evidence_id: Number(selectedEvidence),
              rules_path: yaraRulesPath,
            }, "YARA 扫描")}>{t("YARA扫描")}</button>
          </div>
          <div className="inline-fields search-row disk-extract-row">
            <input value={diskInode} onChange={(e) => setDiskInode(e.target.value)} placeholder={t("磁盘文件 inode，如 13")} />
            <input value={diskPartitionOffset} onChange={(e) => setDiskPartitionOffset(e.target.value)} placeholder={t("分区偏移扇区，通常 0")} />
            <button className="secondary small-button" disabled={busy || !selectedEvidence || !diskInode} onClick={() => run(async () => {
              const result = await rpc<{ output_path: string; size_bytes: number }>("disk.extract_file", {
                case_path: casePath,
                evidence_id: Number(selectedEvidence),
                inode: diskInode,
                partition_offset: Number(diskPartitionOffset || 0),
              });
              setLog(`磁盘文件已提取：${result.output_path}，${result.size_bytes} bytes`);
            })}>{t("提取磁盘文件")}</button>
          </div>
          {entropyProfile && <EntropyProfileView profile={entropyProfile} onClose={() => setEntropyProfile(null)} t={t} />}
          {processTree && (
            <div className="help-panel">
              <div className="panel-title">
                <strong>{t("进程树")} · {processTree.artifact_name} · {processTree.process_count} {t("个进程")}</strong>
                <button className="secondary small-button" onClick={() => setProcessTree(null)}>{t("收起")}</button>
              </div>
              <pre>{processTree.text}</pre>
            </div>
          )}
          <div className="vol2-box">
            <small>{t("Volatility 2 legacy（Docker 隔离 Python 2，profile 可留空自动识别）")}</small>
            <div className="inline-fields">
              <input list="vol2-plugins" value={vol2PluginName} onChange={(e) => setVol2PluginName(e.target.value)} placeholder="pslist" />
              <datalist id="vol2-plugins">
                {vol2Plugins.map((plugin) => <option key={plugin.name} value={plugin.name}>{plugin.description || plugin.name}</option>)}
              </datalist>
              <input list="vol2-profiles" value={vol2Profile} onChange={(e) => setVol2Profile(e.target.value)} placeholder={t("Win7SP1x64，可空")} />
              <datalist id="vol2-profiles">
                {vol2Profiles.map((profile) => <option key={profile.name} value={profile.name}>{profile.description || profile.name}</option>)}
              </datalist>
              <button className="secondary" disabled={busy} onClick={() => run(async () => {
                const result = await rpc<{ plugins: Plugin[]; profiles: Plugin[] }>("vol2.discover_plugins");
                setVol2Plugins(result.plugins);
                setVol2Profiles(result.profiles);
                setLog(`Vol2 自动发现：${result.plugins.length} 个插件，${result.profiles.length} 个 profile`);
              })}>{t("Vol2发现")}</button>
            </div>
            <input value={memprocfsExtraArgs} onChange={(e) => setMemprocfsExtraArgs(e.target.value)} placeholder={t("MemProcFS 附加参数，可空，如 -arch x64")} />
            <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("memprocfs.forensic", {
              evidence_id: Number(selectedEvidence),
              extra_args: memprocfsExtraArgs,
            }, "MemProcFS forensic")}>MemProcFS forensic</button>
            <div className="inline-fields">
              <input value={memprocfsVfsPath} onChange={(e) => setMemprocfsVfsPath(e.target.value)} placeholder={t("VFS 路径，如 / 或 /pid/4/files/handles/x")} />
              <button className="secondary" disabled={busy || !selectedEvidence || !memprocfsVfsPath} onClick={() => run(async () => {
                const result = await rpc<{ entries: any[] }>("memprocfs.vfs_list", {
                  case_path: casePath,
                  evidence_id: Number(selectedEvidence),
                  vfs_path: memprocfsVfsPath,
                  extra_args: memprocfsExtraArgs,
                });
                setResults(result.entries);
                setLog(`VFS 列目录完成：${result.entries.length} 项`);
              })}>{t("VFS列目录")}</button>
              <button className="secondary" disabled={busy || !selectedEvidence || !memprocfsVfsPath || memprocfsVfsPath.endsWith("/")} onClick={() => run(async () => {
                const result = await rpc<{ output_file: string; size: number }>("memprocfs.vfs_extract", {
                  case_path: casePath,
                  evidence_id: Number(selectedEvidence),
                  vfs_path: memprocfsVfsPath,
                  extra_args: memprocfsExtraArgs,
                });
                setLog(`VFS 文件已提取：${result.output_file}，${result.size} bytes`);
                refresh();
              })}>{t("VFS提取")}</button>
            </div>
            <div className="inline-fields">
              <button className="secondary" disabled={busy || !selectedEvidence || !vol2PluginName} onClick={() => startTask("vol2.run_plugin", {
                evidence_id: Number(selectedEvidence),
                plugin: vol2PluginName,
                profile: vol2Profile,
              }, "Volatility 2 插件")}>{t("执行 Vol2 插件")}</button>
              <button className="secondary" disabled={busy || !selectedEvidence} onClick={() => startTask("vol2.run_quick", {
                evidence_id: Number(selectedEvidence),
                profile: vol2Profile,
              }, "Volatility 2 快速画像")}>{t("Vol2快速画像")}</button>
            </div>
          </div>
        </div>
        <div className="panel view-mobile">
          <h2>{t("手机 / macOS 取证")}</h2>
          <Field label={t("解析器")}>
            <select value={parserName} onChange={(e) => setParserName(e.target.value)}>
              <option value="ileapp">iLEAPP · iOS / iPadOS</option>
              <option value="aleapp">ALEAPP · Android</option>
            </select>
          </Field>
          <Field label={t("手机检材")}>
            <select value={mobileEvidence} onChange={(e) => setMobileEvidence(e.target.value)}>
              <option value="">{t("选择手机备份 / 提取包 / 文件系统")}</option>
              {evidence.map((item) => <option key={item.id} value={item.id}>{item.label} · {item.evidence_type}</option>)}
            </select>
          </Field>
          <div className="actions">
            <button className="secondary" disabled={busy} onClick={() => run(async () => {
              const result = await rpc<{ count: number; android: unknown[]; ios: unknown[]; errors?: string[] }>("mobile.devices");
              setLog(`设备探测：Android ${result.android.length} 台，iOS ${result.ios.length} 台${result.errors?.length ? `；${result.errors[0]}` : ""}`);
            })}>{t("探测设备")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<{ evidence_id: number }>("mobile.ios_backup", {
                case_path: casePath,
                password: iosBackupPassword,
              });
              setLog(`iOS 逻辑备份完成，已登记证据 #${result.evidence_id}`);
              refresh();
            })}>{t("iOS备份")}</button>
          </div>
          <div className="inline-fields search-row">
            <input type="password" value={iosBackupPassword} onChange={(e) => setIosBackupPassword(e.target.value)} placeholder={t("iOS 备份密码，可空")} />
            <input value={androidRemotePath} onChange={(e) => setAndroidRemotePath(e.target.value)} placeholder={t("Android 拉取路径 /sdcard")} />
            <button className="secondary" disabled={busy || !caseReady || !androidRemotePath} onClick={() => run(async () => {
              const result = await rpc<{ evidence_id: number }>("mobile.android_pull", {
                case_path: casePath,
                remote_path: androidRemotePath,
              });
              setLog(`Android 逻辑提取完成，已登记证据 #${result.evidence_id}`);
              refresh();
            })}>{t("Android拉取")}</button>
          </div>
          <div className="actions">
            <button disabled={busy || !mobileEvidence} onClick={() => startTask("leapp.run", {
              evidence_id: Number(mobileEvidence),
              parser: parserName,
            }, "手机 LEAPP 解析")}>{t("手机解析")}</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("mvt.scan", {
              evidence_id: Number(mobileEvidence),
              platform_name: parserName === "ileapp" ? "ios" : "android",
            }, "MVT 检测")}>{t("MVT检测")}</button>
            <button className="secondary" disabled={busy} onClick={() => startTask("mvt.download_iocs", {}, "下载公开 IOC")}>{t("下载IOC")}</button>
            <button className="secondary" disabled={busy || !mobileEvidence || !iosBackupPassword} onClick={() => startTask("mvt.decrypt_backup", {
              evidence_id: Number(mobileEvidence),
              password: iosBackupPassword,
            }, "iOS 加密备份解密")}>{t("解密备份")}</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("macapt.run", {
              evidence_id: Number(mobileEvidence),
              plugins: "FAST",
            }, "macOS FAST 解析")}>macOS FAST</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("unifiedlogs.run", {
              evidence_id: Number(mobileEvidence),
            }, "Unified Logs 解析")}>Unified Logs</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("windows.scan_artifacts", {
              evidence_id: Number(mobileEvidence),
            }, "Windows artifact 扫描")}>Windows artifacts</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("linux.scan_artifacts", {
              evidence_id: Number(mobileEvidence),
            }, "Linux/服务器 artifact 扫描")}>Linux artifacts</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("reverse.scan", {
              evidence_id: Number(mobileEvidence),
            }, "程序/APK/文档静态分析")}>静态分析</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("plist.scan", {
              evidence_id: Number(mobileEvidence),
            }, "plist 结构化扫描")}>Plist扫描</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("mobile.scan_apps", {
              evidence_id: Number(mobileEvidence),
            }, "移动应用业务记录扫描")}>应用数据库</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("android.extract_backup", {
              evidence_id: Number(mobileEvidence),
            }, "Android backup 解包")}>AB解包</button>
            <button className="secondary" disabled={busy || !mobileEvidence} onClick={() => startTask("git.scan", {
              evidence_id: Number(mobileEvidence),
            }, "Git 历史恢复")}>Git恢复</button>
            <button className="secondary" disabled={busy} onClick={() => startTask("windows.behavior", {}, "Windows 行为摘要")}>{t("行为摘要")}</button>
            <button className="secondary" disabled={busy} onClick={() => startTask("detections.scan", {}, "安全检测扫描")}>{t("安全检测")}</button>
          </div>
        </div>
      </section>

      <section className="grid two">
        <div className="panel view-overview">
          <h2>{t("证据")}</h2>
          <table>
            <thead><tr><th>{t("标签")}</th><th>{t("类型")}</th><th>{t("大小")}</th><th>SHA256</th><th>{t("分流")}</th><th>{t("操作")}</th></tr></thead>
            <tbody>
              {evidence.map((item) => (
                <tr key={item.id}>
                  <td>{item.label}</td><td>{item.evidence_type}</td><td>{(item.size_bytes / 1024 / 1024).toFixed(1)} MB</td><td className="mono">{item.sha256.slice(0, 20)}…</td>
                  <td><button className="secondary small-button" disabled={busy} onClick={() => run(async () => {
                    const result = await rpc("triage.evidence", { case_path: casePath, evidence_id: item.id });
                    setTriagePreview(result);
                    setSelectedEvidence(String(item.id));
                    setLog(`已生成 ${item.label} 的分流建议`);
                  })}>{t("建议")}</button></td>
                  <td><button className="secondary small-button" disabled={busy} onClick={() => run(async () => {
                    if (!window.confirm(`移除证据 ${item.label} 的案件显示？原始登记、哈希和历史分析仍保留在审计链中。`)) return;
                    await rpc("evidence.remove", { case_path: casePath, evidence_id: item.id });
                    setLog(`证据已移除显示：${item.label}；审计链仍保留`);
                    refresh();
                  })}>{t("移除")}</button></td>
                </tr>
              ))}
              {evidence.length === 0 && <tr><td colSpan={6} className="empty">{t("尚未导入证据")}</td></tr>}
            </tbody>
          </table>
          {triagePreview && (
            <div className="triage-box">
              <div className="panel-title">
                <strong>{triagePreview.label} · {triagePreview.category}</strong>
                <button disabled={busy} onClick={() => run(async () => {
                  const result = await rpc<{ job_id: number; pid: number }>("tasks.start", {
                    case_path: casePath,
                    method: "triage.run_report",
                    params: {
                      evidence_id: Number(triagePreview.evidence_id),
                      memory_profile: profileName,
                    },
                  });
                  setLog(`一键分流已后台启动：任务 #${result.job_id}，pid ${result.pid}；界面会自动刷新进度`);
                  refresh();
                })}>{t("后台一键分析并出报告")}</button>
              </div>
              {(triagePreview.recommendations || []).map((item: any) => (
                <div className="triage-row" key={item.action}>
                  <StatusBadge tone={item.priority === "high" ? "good" : "neutral"}>{item.priority}</StatusBadge>
                  <div><strong>{item.title}</strong><small>{item.reason}</small></div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="panel view-shared">
          <h2>{t("任务")}</h2>
          <table>
            <thead><tr><th>ID</th><th>{t("类型")}</th><th>{t("状态")}</th><th>{t("进度")}</th><th>{t("信息")}</th><th>{t("操作")}</th></tr></thead>
            <tbody>
              {jobs.map((job) => (
                <tr key={job.id}>
                  <td>{job.id}</td><td>{job.job_type}</td><td>{job.status}</td><td>{Math.round(job.progress)}%</td><td>{job.message}</td>
                  <td>
                    <button className="secondary small-button" disabled={busy} onClick={() => run(async () => {
                      const result = await rpc<any>("jobs.detail", { case_path: casePath, job_id: job.id });
                      setJobDetail(result);
                      setLog(`任务 #${job.id} 详情已加载`);
                    })}>{t("详情")}</button>
                    {job.job_type.startsWith("background:") && job.status === "running" && <button className="secondary small-button" disabled={busy} onClick={() => run(async () => {
                      await rpc("tasks.cancel", { case_path: casePath, job_id: job.id });
                      setLog(`后台任务 #${job.id} 已取消`);
                      refresh();
                    })}>{t("取消")}</button>}
                  </td>
                </tr>
              ))}
              {jobs.length === 0 && <tr><td colSpan={6} className="empty">{t("暂无任务")}</td></tr>}
            </tbody>
          </table>
          {jobDetail && (
            <div className="help-panel">
              <div className="panel-title">
                <strong>#{jobDetail.id} {jobDetail.job_type} · {jobDetail.status}</strong>
                <button className="secondary small-button" onClick={() => setJobDetail(null)}>{t("收起")}</button>
              </div>
              <pre>{JSON.stringify({ message: jobDetail.message, error: jobDetail.error, result: jobDetail.result, created_at: jobDetail.created_at, started_at: jobDetail.started_at, finished_at: jobDetail.finished_at }, null, 2)}</pre>
            </div>
          )}
        </div>
      </section>

      <section className="panel view-analysis">
        <div className="panel-title">
          <h2>{t("比赛工具：搜索 / 时间线 / 报告")}</h2>
          <div className="actions">
            <button className="secondary" disabled={busy || !caseReady} onClick={() => startTask("search.rebuild", {}, "全文索引构建")}>{t("建全文索引")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => startTask("timeline.build", {}, "统一时间线构建")}>{t("建时间线")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<any>("timeline.summary", { case_path: casePath });
              setTimelineSummary(result);
              setLog(`时间线摘要完成：${result.count} 条事件，${(result.buckets || []).length} 个时间桶`);
            })}>{t("时间线摘要")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc("ioc.summary", { case_path: casePath });
              setIocSummary(result);
              setLog(`IOC 摘要完成：${result.total_unique} 个唯一值，${result.total_occurrences} 次出现`);
            })}>{t("IOC摘要")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<any>("ioc.correlations", { case_path: casePath, limit: 100 });
              setIocCorrelations(result);
              setLog(`IOC 关联完成：${result.count} 个实体，来源记录 ${result.source_rows} 条`);
            })}>{t("IOC关联")}</button>
            <button disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<any>("ioc.highlights", { case_path: casePath, limit: 200 });
              setCtfHighlights(result);
              setLog(`比赛线索汇总完成：${result.count} 个高价值实体，${result.flag_count} 个 flag，${result.secret_count} 个密钥/令牌`);
            })}>{t("比赛线索")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<any[]>("audit.list", { case_path: casePath, limit: 80 });
              setAuditEntries(result);
              setLog(`审计日志已加载：${result.length} 条`);
            })}>{t("审计日志")}</button>
            <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
              const result = await rpc<{ html_path: string; pdf_path?: string; pdf_error?: string }>("report.generate", { case_path: casePath, title: caseName });
              setReportPath(result.html_path);
              setReportPdfPath(result.pdf_path || "");
              setLog(result.pdf_path ? "HTML/PDF 报告已生成" : `HTML 报告已生成${result.pdf_error ? `；PDF 跳过：${result.pdf_error}` : ""}`);
            })}>{t("生成报告")}</button>
          </div>
        </div>
        <div className="inline-fields search-row">
          <input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder={t("跨 artifact 全文搜索：IP、邮箱、flag、进程名…")} />
          <button disabled={busy || !caseReady || !searchQuery} onClick={() => run(async () => {
            const result = await rpc<{ count: number; matches: any[]; engine?: string; index?: { indexed_rows: number } }>("search.case", { case_path: casePath, query: searchQuery });
            setResults(result.matches);
            setLog(`搜索完成：${result.count} 条命中，引擎 ${result.engine || "未知"}${result.index?.indexed_rows ? `，新索引 ${result.index.indexed_rows} 行` : ""}`);
          })}>{t("搜索")}</button>
        </div>
        {iocSummary && (
          <div className="ioc-summary">
            <div className="panel-title">
              <strong>IOC 实体：{iocSummary.total_unique} 个唯一值 / {iocSummary.total_occurrences} 次出现</strong>
            </div>
            <table>
              <thead><tr><th>{t("类型")}</th><th>{t("唯一值")}</th><th>{t("次数")}</th><th>{t("高频样本")}</th></tr></thead>
              <tbody>
                {(iocSummary.types || []).slice(0, 10).map((item: any) => (
                  <tr key={item.type}>
                    <td>{item.type}</td><td>{item.unique}</td><td>{item.occurrences}</td>
                    <td>{(item.examples || []).slice(0, 3).map((example: any) => `${example.value} (${example.count})`).join("；")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {timelineSummary && (
          <div className="ioc-summary">
            <div className="panel-title">
              <strong>统一时间线：{timelineSummary.count} 条事件 / {(timelineSummary.buckets || []).length} 个时间桶</strong>
              <button className="secondary small-button" onClick={() => setTimelineSummary(null)}>{t("收起")}</button>
            </div>
            <div className="timeline-bars">
              {(timelineSummary.buckets || []).map((bucket: any) => (
                <div key={bucket.time} className="timeline-bar" title={`${bucket.time} · ${bucket.count} 条`}>
                  <span style={{ height: `${Math.max(5, Math.round((bucket.count / Math.max(1, timelineSummary.max_bucket_count || 1)) * 72))}px` }} />
                  <small>{bucket.time.slice(5, 13)}</small>
                </div>
              ))}
            </div>
            <table>
              <thead><tr><th>{t("主要来源")}</th><th>{t("事件数")}</th><th>{t("最早")}</th><th>{t("最晚")}</th></tr></thead>
              <tbody>
                <tr>
                  <td>{(timelineSummary.top_artifacts || []).slice(0, 4).map((item: any) => `${item.name} (${item.count})`).join("；")}</td>
                  <td>{timelineSummary.count}</td>
                  <td className="mono">{(timelineSummary.first_events || [])[0]?.timestamp || ""}</td>
                  <td className="mono">{(timelineSummary.last_events || []).slice(-1)[0]?.timestamp || ""}</td>
                </tr>
              </tbody>
            </table>
          </div>
        )}
        {ctfHighlights && (
          <div className="ioc-summary">
            <div className="panel-title">
              <strong>比赛高价值线索：{ctfHighlights.flag_count} 个 flag / {ctfHighlights.secret_count} 个密钥令牌 / 共 {ctfHighlights.count} 个实体</strong>
              <button className="secondary small-button" onClick={() => setCtfHighlights(null)}>{t("收起")}</button>
            </div>
            <table>
              <thead><tr><th>{t("分数")}</th><th>{t("类型")}</th><th>{t("值")}</th><th>{t("次数")}</th><th>{t("证据")}</th></tr></thead>
              <tbody>
                {(ctfHighlights.items || []).slice(0, 40).map((item: any) => (
                  <tr key={`${item.type}-${item.value}`}>
                    <td>{item.score}</td>
                    <td>{item.type}</td>
                    <td className="mono">{item.value}</td>
                    <td>{item.occurrences}</td>
                    <td>{(item.evidence_ids || []).join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {iocCorrelations && (
          <div className="ioc-summary">
            <div className="panel-title">
              <strong>跨 Artifact 实体关联：{iocCorrelations.count} 个实体</strong>
              <button className="secondary small-button" onClick={() => setIocCorrelations(null)}>{t("收起")}</button>
            </div>
            <EntityRelationGraph data={iocCorrelations} t={t} />
            <table>
              <thead><tr><th>{t("类型")}</th><th>{t("值")}</th><th>{t("次数")}</th><th>Artifact</th><th>{t("来源")}</th></tr></thead>
              <tbody>
                {(iocCorrelations.entities || []).slice(0, 20).map((item: any) => (
                  <tr key={`${item.type}-${item.value}`}>
                    <td>{item.type}</td>
                    <td className="mono">{item.value}</td>
                    <td>{item.occurrences}</td>
                    <td>{item.artifact_count}</td>
                    <td>{(item.sources || []).slice(0, 4).map((source: any) => `${source.parser}/${source.artifact}`).join("；")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="inline-fields search-row">
          <input value={findingTitle} onChange={(e) => setFindingTitle(e.target.value)} placeholder={t("发现标题，如可疑进程连接C2")} />
          <input value={findingSummary} onChange={(e) => setFindingSummary(e.target.value)} placeholder={t("证据摘要 / 答案 / 推理过程")} />
          <select value={findingSeverity} onChange={(e) => setFindingSeverity(e.target.value)}>
            <option value="low">{t("低")}</option><option value="medium">{t("中")}</option><option value="high">{t("高")}</option><option value="critical">{t("严重")}</option>
          </select>
          <button className="secondary" disabled={busy || !caseReady || !findingTitle} onClick={() => run(async () => {
            await rpc("finding.add", { case_path: casePath, title: findingTitle, summary: findingSummary, severity: findingSeverity });
            setFindingTitle("");
            setFindingSummary("");
            setLog("已标记分析发现，生成报告时会包含");
          })}>{t("标记发现")}</button>
        </div>
        {reportPath && <p className="mono">{t("HTML 报告")}：{reportPath}</p>}
        {reportPdfPath && <p className="mono">{t("PDF 报告")}：{reportPdfPath}</p>}
        {auditEntries.length > 0 && (
          <div className="help-panel">
            <div className="panel-title">
              <strong>{t("审计日志")} · {auditEntries.length}</strong>
              <button className="secondary small-button" onClick={() => setAuditEntries([])}>{t("收起")}</button>
            </div>
            <pre>{auditEntries.map((entry) => `${entry.ts}  ${entry.action}  ${JSON.stringify(entry.details)}`).join("\n")}</pre>
          </div>
        )}
      </section>

      <section className="panel view-analysis">
        <h2>{t("通用分析工具")}</h2>
        <Field label={t("文件路径")}>
          <div className="picker-row">
            <input value={fileToolPath} onChange={(e) => setFileToolPath(e.target.value)} placeholder={t("选择/输入要查看的 SQLite、二进制或提取文件")} />
            <button type="button" className="secondary small-button" onClick={() => pickPath(false).then((path) => path && setFileToolPath(path)).catch(() => undefined)}>{t("选文件")}</button>
          </div>
        </Field>
        <div className="actions">
          <button className="secondary" disabled={busy || !fileToolPath} onClick={() => run(async () => {
            const result = await rpc<{ rows: any[] }>("file.hex", { path: fileToolPath, length: 2048 });
            setResults(result.rows);
            setLog(`Hex 预览完成：${result.rows.length} 行`);
          })}>Hex</button>
          <button className="secondary" disabled={busy || !fileToolPath} onClick={() => run(async () => {
            const result = await rpc<{ strings: any[]; count: number }>("file.strings", { path: fileToolPath });
            setResults(result.strings);
            setLog(`字符串提取完成：${result.count} 条`);
          })}>Strings</button>
          <button className="secondary" disabled={busy || !fileToolPath} onClick={() => run(async () => {
            const result = await rpc<{ chunks: any[]; average_entropy: number }>("file.entropy", { path: fileToolPath });
            setResults(result.chunks);
            setEntropyProfile(result);
            setLog(`熵分析完成：平均 ${result.average_entropy}`);
          })}>{t("熵分析")}</button>
          <button className="secondary" disabled={busy || !fileToolPath} onClick={() => run(async () => {
            const result = await rpc<{ tables: any[] }>("sqlite.tables", { path: fileToolPath });
            setResults(result.tables);
            setLog(`SQLite 结构加载完成：${result.tables.length} 个对象`);
          })}>{t("SQLite表")}</button>
        </div>
        <div className="inline-fields search-row">
          <input value={sqliteQuery} onChange={(e) => setSqliteQuery(e.target.value)} />
          <button className="secondary" disabled={busy || !fileToolPath} onClick={() => run(async () => {
            const result = await rpc<{ rows: any[]; count: number }>("sqlite.query", { path: fileToolPath, query: sqliteQuery });
            setResults(result.rows);
            setLog(`SQLite 查询完成：${result.count} 行`);
          })}>{t("查询")}</button>
        </div>
      </section>

      <section className="panel view-analysis">
        <h2>{t("AI 取证助手")}</h2>
        <div className="inline-fields search-row">
          <select value={aiProvider} onChange={(e) => setAiProvider(e.target.value)}>
            <option value="offline">{t("离线规则摘要")}</option>
            <option value="ollama">{t("本机 Ollama")}</option>
            <option value="openai">{t("OpenAI 兼容 API")}</option>
          </select>
          <input value={aiModel} onChange={(e) => setAiModel(e.target.value)} placeholder={aiProvider === "ollama" ? "qwen2.5:7b" : "模型，可空"} />
          <input value={aiBaseUrl} onChange={(e) => setAiBaseUrl(e.target.value)} placeholder={t("base URL，可空")} />
          <input type="password" value={aiApiKey} onChange={(e) => setAiApiKey(e.target.value)} placeholder={t("API Key，仅本次请求不保存")} />
        </div>
        <div className="inline-fields search-row">
          <input value={aiQuestion} onChange={(e) => setAiQuestion(e.target.value)} placeholder={t("向案件上下文提问")} />
          <button disabled={busy || !caseReady || !aiQuestion} onClick={() => run(async () => {
            const result = await rpc<{ answer: string; context_chars: number }>("ai.ask", {
              case_path: casePath,
              question: aiQuestion,
              provider: aiProvider,
              model: aiModel,
              base_url: aiBaseUrl,
              api_key: aiApiKey,
            });
            setAiAnswer(result.answer);
            setLog(`AI 分析完成，上下文 ${result.context_chars} 字符`);
          })}>{t("提问")}</button>
        </div>
        {aiAnswer && <pre className="results ai-answer">{aiAnswer}</pre>}
        <small className="security-note">{t("OpenAI 兼容模式会把案件摘要和样本行发送到所填 API；API Key 仅用于本次请求，不会写入案件或磁盘。")}</small>
      </section>

      <section className="panel view-analysis">
        <div className="panel-title">
          <h2>{t("结构化结果预览")}</h2>
          <span className="badge">{artifacts.length} 个 artifact</span>
        </div>
        <div className="inline-fields search-row artifact-controls">
          <select value={selectedArtifact} onChange={(e) => { setSelectedArtifact(e.target.value); setResultOffset(0); }}>
            <option value="">{t("当前证据最近结果")}</option>
            {artifacts.map((artifact) => (
              <option key={artifact.id} value={artifact.id}>
                #{artifact.id} {artifact.parser}/{artifact.name} · {artifact.row_count} 行
              </option>
            ))}
          </select>
          <input value={resultFilter} onChange={(e) => setResultFilter(e.target.value)} placeholder={t("筛选当前结果，如进程名、IP、flag")} />
          <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => loadArtifactRows(0))}>{t("加载结果")}</button>
          {(["csv", "jsonl"] as const).map((format) => (
            <button key={format} className="secondary small-button" disabled={busy || !caseReady || !selectedArtifact} onClick={() => run(async () => {
              const result = await rpc<{ output_path: string; rows_written: number; citation: string }>("artifacts.export", {
                case_path: casePath,
                artifact_id: Number(selectedArtifact),
                output_format: format,
              });
              try { await navigator.clipboard.writeText(result.citation); } catch { /* clipboard is optional */ }
              setLog(`已导出 ${result.rows_written} 行：${result.output_path}；引用已复制：${result.citation}`);
            })}>{format === "csv" ? t("导出CSV") : t("导出JSONL")}</button>
          ))}
          <button className="secondary small-button" disabled={busy || !caseReady || !selectedArtifactOutputDir} onClick={() => run(async () => {
            await invoke("open_path", { path: selectedArtifactOutputDir });
            setLog(`已打开中间产物目录：${selectedArtifactOutputDir}`);
          })}>{t("打开中间产物")}</button>
          <button className="secondary small-button" disabled={busy || !caseReady || !selectedArtifact || resultOffset === 0} onClick={() => run(async () => loadArtifactRows(Math.max(0, resultOffset - 200)))}>{t("上一页")}</button>
          <button className="secondary small-button" disabled={busy || !caseReady || !selectedArtifact || results.length < 200} onClick={() => run(async () => loadArtifactRows(resultOffset + 200))}>{t("下一页")}</button>
        </div>
        <div className="filter-chips">
          <small>{t("常用筛选")}</small>
          {["flag{", "http", ".exe", "powershell", "password", "token"].map((value) => (
            <button key={value} className="secondary small-button" onClick={() => setResultFilter(value)}>{value}</button>
          ))}
          <button className="secondary small-button" onClick={() => setResultFilter("")}>{t("清除筛选")}</button>
        </div>
        <ResultPreview rows={results} filter={resultFilter} t={t} />
      </section>

      <section className="panel view-competition">
        <div className="panel-title">
          <h2>{t("比赛题目 / 自动答案验证")}</h2>
          <span className="badge">{competitionQuestions.length} {t("题")}</span>
        </div>
        <div className="inline-fields search-row">
          <input value={competitionManifestPath} onChange={(e) => setCompetitionManifestPath(e.target.value)} placeholder={t("题目 manifest JSON 路径")} />
          <button type="button" className="secondary small-button" onClick={() => pickPath(false).then((path) => path && setCompetitionManifestPath(path)).catch(() => undefined)}>{t("选文件")}</button>
          <button disabled={busy || !caseReady || !competitionManifestPath} onClick={() => run(async () => {
            const result = await rpc<{ questions_imported: number }>("competition.import", { case_path: casePath, manifest_path: competitionManifestPath });
            const rows = await rpc<any[]>("competition.list", { case_path: casePath });
            setCompetitionQuestions(rows);
            setLog(`题目已导入：${result.questions_imported} 题`);
          })}>{t("导入题目")}</button>
          <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
            const rows = await rpc<any[]>("competition.list", { case_path: casePath });
            setCompetitionQuestions(rows);
            setLog(`题目列表已刷新：${rows.length} 题`);
          })}>{t("刷新题目")}</button>
          <button className="secondary" disabled={busy || !caseReady} onClick={() => startTask("competition.grade", { case_path: casePath }, "答案自动验证")}>{t("后台验证答案")}</button>
          <button className="secondary" disabled={busy || !caseReady} onClick={() => run(async () => {
            const result = await rpc<{ output_path: string; questions: number }>("competition.export_answers", { case_path: casePath });
            setCompetitionExportPath(result.output_path);
            setLog(`答案表已导出：${result.output_path}，${result.questions} 题`);
          })}>{t("导出答案表")}</button>
        </div>
        {competitionGrade && <p>{t("自动验证")}: {competitionGrade.questions_with_hits}/{competitionGrade.questions} · {competitionGrade.hit_count} hits</p>}
        {competitionExportPath && <p><small>{t("答案表")}: {competitionExportPath}</small></p>}
        <div className="results competition-table">
          <table>
            <thead><tr><th>#</th><th>{t("题目")}</th><th>{t("标准答案")}</th><th>{t("命中")}</th><th>{t("证据绑定")}</th></tr></thead>
            <tbody>
              {competitionQuestions.slice(0, 200).map((question) => (
                <tr key={question.id}>
                  <td>{question.number}</td>
                  <td><strong>{question.title}</strong><br /><small>{question.question}</small></td>
                  <td><code>{question.answer || "—"}</code></td>
                  <td>{question.hit_count || 0}</td>
                  <td>
                    <select value={question.evidence_id || ""} onChange={(event) => run(async () => {
                      const evidenceId = event.target.value ? Number(event.target.value) : null;
                      await rpc("competition.bind", { case_path: casePath, question_id: Number(question.id), evidence_id: evidenceId });
                      setCompetitionQuestions(await rpc<any[]>("competition.list", { case_path: casePath }));
                    })}>
                      <option value="">{t("全部证据")}</option>
                      {evidence.map((item) => <option key={item.id} value={item.id}>#{item.id} {item.label}</option>)}
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {competitionQuestions.length > 200 && <small>{t("仅显示前 200 题；完整数据已保存在案件数据库中。")}</small>}
        </div>
      </section>

      <footer>
        <span>{t("状态：")}{log}</span>
      </footer>
    </main>
  );
}

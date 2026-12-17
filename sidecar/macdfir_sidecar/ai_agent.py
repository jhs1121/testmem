from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .analysis import artifacts, iter_json_rows, search_case
from .db import audit, connect, row_to_dict
from .jobs import create_job, update_job
from .db import get_case_id

SYSTEM_PROMPT = """你是 MacDFIR 的电子数据取证分析助手。请基于给定案件上下文回答，区分事实、推断和建议；不要编造上下文里没有的证据。输出中文，优先给出下一步可操作的分析命令、插件或关键词。"""


def compact_json(value: Any, limit: int = 1200) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[:limit] + "…"


def build_case_context(case_path: str, question: str, max_rows: int = 30, max_chars: int = 18000) -> dict[str, Any]:
    conn = connect(case_path)
    evidence = [row_to_dict(row) for row in conn.execute("SELECT id,label,evidence_type,size_bytes,sha256,imported_at FROM evidence ORDER BY id").fetchall()]
    jobs = [row_to_dict(row) for row in conn.execute("SELECT id,job_type,status,progress,message,error,created_at FROM jobs ORDER BY id DESC LIMIT 30").fetchall()]
    findings = [row_to_dict(row) for row in conn.execute("SELECT id,title,summary,severity,tags,created_at FROM findings ORDER BY id DESC LIMIT 30").fetchall()]
    artifact_rows = artifacts(case_path)
    artifact_summary = [
        {
            "id": item["id"],
            "name": item["name"],
            "parser": item["parser"],
            "artifact_type": item["artifact_type"],
            "row_count": item["row_count"],
        }
        for item in artifact_rows[:80]
    ]
    samples = []
    for artifact in artifact_rows[:8]:
        rows = list(iter_json_rows(Path(artifact["storage_path"]), limit=min(3, max_rows)))
        if rows:
            samples.append({"artifact": artifact["name"], "parser": artifact["parser"], "rows": rows})
    search_matches = []
    ascii_terms = [term for term in re.findall(r"[A-Za-z0-9_.@:/-]{4,}", question) if len(term) >= 4]
    for term in ascii_terms[:3]:
        try:
            result = search_case(case_path, term, limit=5)
            if result["count"]:
                search_matches.append({"term": term, "matches": result["matches"][:5]})
        except Exception:
            pass
    context = {
        "evidence": evidence,
        "jobs": jobs,
        "findings": findings,
        "artifact_summary": artifact_summary,
        "sample_rows": samples,
        "search_matches": search_matches,
    }
    text = json.dumps(context, ensure_ascii=False, indent=2, default=str)
    if len(text) > max_chars:
        context["sample_rows"] = context["sample_rows"][:3]
        context["artifact_summary"] = context["artifact_summary"][:40]
        text = json.dumps(context, ensure_ascii=False, indent=2, default=str)
    return {"context": context, "text": text[:max_chars], "chars": len(text[:max_chars])}


def post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:1000]
        raise RuntimeError(f"AI 服务 HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接 AI 服务：{exc.reason}") from exc


def offline_answer(question: str, context: dict[str, Any]) -> str:
    evidence_types = sorted({item["evidence_type"] for item in context["evidence"]})
    artifact_names = [item["name"] for item in context["artifact_summary"][:20]]
    findings = context.get("findings", [])
    suggestions = []
    if any("memory" in item for item in evidence_types):
        suggestions.append("先跑对应系统的 Volatility quick 流水线，再用 MemProcFS forensic 补 Windows 文件、注册表和时间线。")
    if any("ios" in item or "android" in item for item in evidence_types):
        suggestions.append("手机检材建议依次跑 LEAPP 全量解析和 MVT 检测，再统一搜索账号、手机号、包名和 flag。")
    if any("macos" in item or "disk" in item for item in evidence_types):
        suggestions.append("macOS/磁盘检材建议跑 mac_apt FAST 和 Unified Logs，并构建统一时间线。")
    if not suggestions:
        suggestions.append("先导入证据并计算哈希，然后根据自动识别类型选择内存、手机或 macOS 分析流水线。")
    finding_text = "\n".join(f"- [{item['severity']}] {item['title']}：{item.get('summary','')}" for item in findings[:5]) or "- 暂无手动标记发现"
    return (
        "当前未连接 AI 模型，以下为规则引擎摘要。\n\n"
        f"问题：{question}\n\n"
        f"证据类型：{', '.join(evidence_types) or '暂无'}\n"
        f"已有 artifact：{', '.join(artifact_names) or '暂无'}\n\n"
        "已标记发现：\n" + finding_text + "\n\n建议：\n"
        + "\n".join(f"{index + 1}. {item}" for index, item in enumerate(suggestions))
        + "\n\n如需真正 AI 推理，请在本机启动 Ollama 或填写 OpenAI 兼容 API。"
    )


def ask_ai(
    case_path: str,
    question: str,
    provider: str = "offline",
    model: str = "",
    base_url: str = "",
    api_key: str = "",
    timeout: int = 120,
) -> dict[str, Any]:
    if not question.strip():
        raise ValueError("问题不能为空")
    if provider not in {"offline", "ollama", "openai"}:
        raise ValueError("provider 必须是 offline、ollama 或 openai")
    conn = connect(case_path)
    case_id = get_case_id(conn)
    job_id = create_job(conn, case_id, f"ai:{provider}", None)
    update_job(conn, job_id, status="running", progress=20, message="整理案件上下文")
    context_data = build_case_context(case_path, question)
    prompt = f"案件上下文 JSON：\n{context_data['text']}\n\n分析员问题：{question}\n\n请回答。"
    try:
        if provider == "offline":
            answer = offline_answer(question, context_data["context"])
        elif provider == "ollama":
            endpoint = (base_url or "http://127.0.0.1:11434").rstrip("/") + "/api/chat"
            payload = {
                "model": model or "qwen2.5:7b",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "stream": False,
            }
            response = post_json(endpoint, payload, {}, timeout)
            answer = response.get("message", {}).get("content") or response.get("response") or json.dumps(response, ensure_ascii=False)[:4000]
        else:
            endpoint = (base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
            if not api_key:
                raise ValueError("OpenAI 兼容模式需要 api_key；密钥只用于本次请求，不会保存")
            payload = {
                "model": model or "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.2,
            }
            response = post_json(endpoint, payload, {"Authorization": f"Bearer {api_key}"}, timeout)
            try:
                answer = response["choices"][0]["message"]["content"]
            except (KeyError, IndexError, TypeError):
                answer = json.dumps(response, ensure_ascii=False)[:4000]
    except Exception as exc:
        update_job(conn, job_id, status="failed", progress=100, message="AI 分析失败", error=str(exc)[-4000:])
        raise
    result = {"answer": answer, "provider": provider, "model": model or ("qwen2.5:7b" if provider == "ollama" else ""), "context_chars": context_data["chars"]}
    update_job(conn, job_id, status="completed", progress=100, message="AI 分析完成", result={"provider": provider, "context_chars": context_data["chars"]})
    audit(conn, "ai.ask", {"provider": provider, "model": result["model"], "context_chars": context_data["chars"]})
    return {"job_id": job_id, "status": "completed", **result}

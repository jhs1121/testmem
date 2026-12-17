#!/usr/bin/env python3
"""Index public Chinese DFIR competition writeups without mirroring full content."""
import argparse
import json
import re
import time
from collections import Counter
from pathlib import Path
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup

BASE = "https://forensics.xidian.edu.cn/writeups/"
HEADING_RE = re.compile(r"^\s*(?:第\s*)?(\d{1,3})\s*[、.．]?\s*\S+")
EVIDENCE_RE = re.compile(r"[\w\u4e00-\u9fff.-]+\.(?:e01|ex01|zip|7z|rar|raw|dd|img|bin|pcapng?|sql|db|sqlite|apk|exe|dll|ab|tar|gz|json|log)\b", re.I)
LINK_RE = re.compile(r"https?://[^\s)<>\]'\"]+")

MODALITY_KEYWORDS = {
    "server_linux": ["服务器", "docker", "k8s", "kubernetes", "overlayfs", "nginx", "redis", "bash", "systemd", "nfs"],
    "network": ["流量", "pcap", "wireshark", "网络", "telegram", "代理", "域名"],
    "mobile": ["手机", "移动", "android", "安卓", "ios", "苹果", "iphone", "备份", "通话"],
    "memory": ["内存", "volatility", "ram", "memdump"],
    "windows": ["windows", "计算机", "电脑", "u盘", "bitlocker", "注册表", "浏览器", "evtx"],
    "disk": ["磁盘", "镜像", "存储介质", "u盘", "raid", "分区", "删除恢复"],
    "database": ["数据库", "mysql", "redis", "sql", "binlog", "数据分析"],
    "program_reverse": ["apk", "程序", "二进制", "逆向", "软件", "算法"],
    "iot": ["物联网", "无人机", "飞行器", "遥控器"],
    "encrypted_archive": ["加密", "veracrypt", "bitlocker", "容器密码", "口令", "密码"],
    "stego_media": ["隐写", "图片", "照片", "音频", "视频", "exif"],
}


def norm(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def classify(text: str) -> list[str]:
    lowered = text.lower()
    rows = []
    for modality, keywords in MODALITY_KEYWORDS.items():
        if any(keyword.lower() in lowered for keyword in keywords):
            rows.append(modality)
    return rows or ["other"]


def writeup_links(session: requests.Session) -> list[str]:
    html = session.get(BASE, timeout=30).content.decode("utf-8", errors="replace")
    links = []
    for href in re.findall(r'href="([^"]+)"', html):
        if href.endswith("/") and not href.startswith(("./", "../", "/")) and re.match(r"[A-Za-z]", href):
            url = urljoin(BASE, href)
            if url not in links:
                links.append(url)
    return links


def parse_writeup(session: requests.Session, url: str) -> dict:
    response = session.get(url, timeout=60)
    html = response.content.decode("utf-8", errors="replace")
    soup = BeautifulSoup(html, "html.parser")
    article = soup.find("article") or soup
    title = norm((article.find("h1") or soup.title).get_text(" ", strip=True) if (article.find("h1") or soup.title) else url.rstrip("/").rsplit("/", 1)[-1])
    headings = []
    question_headings = []
    for tag in article.find_all(["h2", "h3", "h4"]):
        text = norm(tag.get_text(" ", strip=True)).removesuffix("¶").strip()
        if not text or text in headings:
            continue
        headings.append(text)
        if HEADING_RE.match(text):
            question_headings.append(text)
    text = norm(article.get_text(" ", strip=True))
    evidence_names = []
    for match in EVIDENCE_RE.findall(text):
        name = match.strip(".,;:，。；：")
        if len(name) >= 4 and name not in evidence_names:
            evidence_names.append(name)
    links = []
    for link in LINK_RE.findall(text):
        if any(host in link for host in ["pan.baidu", "sharepoint", "onedrive", "drive.google", "mega.nz", "aliyundrive", "123pan", "lanzou"]):
            if link not in links:
                links.append(link)
    year_match = re.search(r"(20\d{2})", title + " " + url)
    question_count = len(question_headings)
    return {
        "source": "xd-forensics-wiki",
        "event": title,
        "year": year_match.group(1) if year_match else "",
        "challenge": title,
        "url": url,
        "question_count": question_count,
        "section_count": len(headings),
        "question_examples": question_headings[:3],
        "sections": headings[:30],
        "modalities": classify(text),
        "evidence_names": evidence_names[:40],
        "evidence_name_count": len(evidence_names),
        "external_links": links[:20],
        "text_length": len(text),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default="corpus/domestic_writeups_index.json")
    parser.add_argument("--delay", type=float, default=0.25)
    args = parser.parse_args()
    session = requests.Session()
    session.headers["User-Agent"] = "MacDFIR research indexing (public writeup metadata)"
    links = writeup_links(session)
    rows = []
    for url in links:
        try:
            row = parse_writeup(session, url)
            rows.append(row)
            print(row["question_count"], row["challenge"], flush=True)
        except Exception as exc:
            rows.append({"source": "xd-forensics-wiki", "url": url, "error": str(exc)})
            print("error", url, exc, flush=True)
        time.sleep(args.delay)
    best = {}
    for row in rows:
        if not row.get("question_count"):
            continue
        key = row["url"]
        if key not in best or int(row.get("question_count") or 0) > int(best[key].get("question_count") or 0):
            best[key] = row
    rows = sorted(best.values(), key=lambda item: (item.get("year", ""), item.get("challenge", "")))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"writeups": len(rows), "questions": sum(int(row.get("question_count") or 0) for row in rows), "output": str(output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

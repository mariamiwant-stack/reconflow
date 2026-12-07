#!/usr/bin/env python3
"""scan.py — TXT со списком эндпоинтов -> единый endpoints.json -> nuclei -> ffuf -> отчёты.

Только для систем, на которые есть разрешение на тестирование.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}
SEV_RU = {
    "critical": "Критично",
    "high": "Высокий",
    "medium": "Средний",
    "low": "Низкий",
    "info": "Инфо",
    "unknown": "Не определено",
}
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE")
STATIC_EXT = {
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".mp4", ".zip", ".gz",
}
ADMIN_MARKERS = (
    "/admin", "/internal", "/manage", "/actuator", "/debug", "/console",
    "/system", "/private", "/backoffice", "/superuser", "/root",
)

BUILTIN_WORDLIST = """admin
administrator
api
api/v1
api/v2
api/v3
api-docs
apis
app
auth
authorize
backup
backups
backoffice
build
callback
config
config.json
config.yaml
config.yml
console
dashboard
db
debug
dev
docs
download
dump
env
export
files
graphql
graphiql
health
healthz
help
home
import
index
internal
invoke
login
logout
logs
manifest.json
metrics
monitor
oauth
openapi.json
openapi.yaml
password
phpinfo.php
ping
private
profile
public
register
reset
robots.txt
saml
sdk
search
server-status
settings
setup
signin
signup
sitemap.xml
sql
stage
staging
static
status
swagger
swagger-ui
swagger-ui.html
swagger.json
swagger.yaml
system
test
testing
token
tmp
upload
uploads
user
users
v1
v2
v3
version
webhook
webhooks
.git/config
.git/HEAD
.env
.env.local
.env.production
.svn/entries
.well-known/security.txt
actuator
actuator/env
actuator/health
actuator/info
actuator/mappings
actuator/metrics
graphql/v1
api/graphql
api/health
api/status
api/users
api/v1/users
api/v1/admin
api/v1/login
api/v1/config
v1/users
v1/login
v1/admin
v2/users
v2/login
admin/login
admin/api
wp-admin
wp-login.php
server-info
""".split()


def log(msg: str) -> None:
    print(msg, flush=True)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_text(path: Path) -> tuple[str, str]:
    data = path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace"), "utf-8-replace"


def infer_base_host(lines: list[str]) -> str | None:
    counter: Counter[str] = Counter()
    for raw in lines:
        m = re.search(r"https?://([^/\s?#]+)", raw, re.I)
        if m:
            counter[m.group(1).lower()] += 1
    if not counter:
        return None
    return counter.most_common(1)[0][0]


def concrete_url(url: str) -> str:
    url = re.sub(r"\{[^{}/]*\}", "1", url)
    url = re.sub(r"(?<=/):[A-Za-z_][A-Za-z0-9_]*", "1", url)
    return url


def classify(path: str, params: list[str]) -> str:
    low = path.lower()
    if any(marker in low for marker in ADMIN_MARKERS):
        return "admin"
    suffix = Path(low).suffix
    if suffix in STATIC_EXT:
        return "static"
    if re.search(r"/(api|rest|graphql|gql|v\d+)(/|$)", low) or params:
        return "api"
    return "page"


def parse_line(raw: str, default_scheme: str, base_host: str | None):
    s = raw.replace("\ufeff", "").strip()
    if not s:
        return None, "empty"
    if s.startswith("#") or s.startswith("//"):
        return None, "comment"
    if s.startswith("<!--") or s.startswith("```"):
        return None, "noise"

    s = re.sub(r"^[\-\*\u2022\u2013\u2014]+\s*", "", s)
    s = re.sub(r"^\d+[\.\)]\s+", "", s)
    s = s.strip().strip("\"'`")
    s = s.strip()
    if not s:
        return None, "empty"

    method = "GET"
    m = re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)[\s,|;]+(.+)$", s, re.I)
    if m:
        method = m.group(1).upper()
        s = m.group(2).strip()

    if "," in s and "://" in s:
        s = s.split(",")[0].strip()

    if not re.match(r"^[A-Za-z][A-Za-z0-9+.\-]*://", s):
        if s.startswith("?"):
            if not base_host:
                return None, "no-base-host"
            s = f"{default_scheme}://{base_host}/{s}"
        elif s.startswith("/"):
            if not base_host:
                return None, "no-base-host"
            s = f"{default_scheme}://{base_host}{s}"
        elif re.match(r"^[\w.\-]+(:\d+)?([/?#].*)?$", s):
            first = re.split(r"[/?#]", s, maxsplit=1)[0]
            if "." in first or first.lower() in ("localhost", "127.0.0.1") or re.match(r"^[\w.\-]+:\d+$", first):
                s = f"{default_scheme}://{s}"
            else:
                return None, "unrecognized"
        else:
            return None, "unrecognized"

    try:
        parts = urlsplit(s)
        port = parts.port
    except ValueError:
        return None, "bad-url"

    if not parts.hostname:
        return None, "no-host"

    scheme = (parts.scheme or default_scheme).lower()
    host = parts.hostname.lower()
    netloc = host if port is None else f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    query = parts.query
    params = [k for k, _ in parse_qsl(query, keep_blank_values=True)]

    url = urlunsplit((scheme, netloc, path, query, ""))
    if re.search(r"\$\{|===|=>|[\"'`<>]", url) or " " in path:
        return None, "js-artifact"
    kind = classify(path, params)

    if method in ("POST", "PUT", "PATCH", "DELETE") or kind == "admin":
        priority = 1
    elif params or kind == "api":
        priority = 2
    else:
        priority = 3

    directory = path.rsplit("/", 1)[0] + "/" if "/" in path[1:] else "/"

    return {
        "method": method,
        "scheme": scheme,
        "host": host,
        "netloc": netloc,
        "port": port or (443 if scheme == "https" else 80),
        "path": path,
        "dir": directory,
        "query": query,
        "params": params,
        "url": url,
        "kind": kind,
        "priority": priority,
        "has_template": bool(re.search(r"\{[^{}/]*\}|(?<=/):[A-Za-z_]", url)),
    }, ""


def build_dataset(args) -> dict:
    src = Path(args.input)
    text, encoding = load_text(src)
    lines = text.splitlines()

    base_host = args.base_host or infer_base_host(lines)
    allow = {h.strip().lower() for h in (args.allow_hosts or "").split(",") if h.strip()}

    endpoints: list[dict] = []
    skipped: list[dict] = []
    reasons: Counter[str] = Counter()
    out_of_scope: list[dict] = []
    seen: dict[tuple[str, str], dict] = {}
    duplicates = 0

    for idx, raw in enumerate(lines, 1):
        ep, reason = parse_line(raw, args.default_scheme, base_host)
        if ep is None:
            reasons[reason] += 1
            if reason not in ("empty", "comment") and raw.strip():
                skipped.append({"line": idx, "text": raw.strip()[:300], "reason": reason})
            continue
        if allow and ep["host"] not in allow:
            out_of_scope.append({"line": idx, "url": ep["url"]})
            continue
        key = (ep["method"], ep["url"])
        if key in seen:
            duplicates += 1
            seen[key]["occurrences"] += 1
            continue
        ep["source_line"] = idx
        ep["raw"] = raw.strip()[:300]
        ep["occurrences"] = 1
        ep["id"] = ""
        seen[key] = ep
        endpoints.append(ep)

    endpoints.sort(key=lambda e: (e["priority"], e["host"], e["path"], e["method"]))
    for i, ep in enumerate(endpoints, 1):
        ep["id"] = f"ep{i:04d}"

    hosts = Counter(ep["netloc"] for ep in endpoints)
    kinds = Counter(ep["kind"] for ep in endpoints)
    methods = Counter(ep["method"] for ep in endpoints)
    dirs = Counter(f"{ep['scheme']}://{ep['netloc']}{ep['dir']}" for ep in endpoints)

    return {
        "schema": "endpoint-scan/1",
        "generated_at": now_iso(),
        "source_file": str(src.resolve()),
        "source_encoding": encoding,
        "base_host": base_host,
        "allow_hosts": sorted(allow),
        "totals": {
            "lines": len(lines),
            "endpoints": len(endpoints),
            "unique_hosts": len(hosts),
            "unique_dirs": len(dirs),
            "duplicates_removed": duplicates,
            "out_of_scope": len(out_of_scope),
            "skipped": sum(reasons.values()),
            "with_templates": sum(1 for e in endpoints if e["has_template"]),
        },
        "by_host": dict(hosts.most_common()),
        "by_kind": dict(kinds.most_common()),
        "by_method": dict(methods.most_common()),
        "skip_reasons": dict(reasons.most_common()),
        "skipped_lines": skipped[:500],
        "out_of_scope": out_of_scope[:200],
        "endpoints": endpoints,
    }


def write_parse_outputs(dataset: dict, out: Path, wordlist: Path, kinds: set[str] | None = None) -> dict:
    (out / "ffuf").mkdir(parents=True, exist_ok=True)

    kinds = kinds or set()
    dataset["kinds_filter"] = sorted(kinds)
    active = [ep for ep in dataset["endpoints"] if not kinds or ep["kind"] in kinds]
    excluded = Counter(ep["kind"] for ep in dataset["endpoints"] if kinds and ep["kind"] not in kinds)
    dataset["totals"]["in_scope_endpoints"] = len(active)
    dataset["totals"]["excluded_by_kind"] = len(dataset["endpoints"]) - len(active)

    (out / "endpoints.json").write_text(
        json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    targets = []
    seen = set()
    for ep in sorted(active, key=lambda e: (e["priority"], e["url"])):
        u = concrete_url(ep["url"])
        if u not in seen:
            seen.add(u)
            targets.append(u)
    active_hosts = Counter(ep["netloc"] for ep in active)
    for host in active_hosts:
        scheme = "https"
        for ep in active:
            if ep["netloc"] == host:
                scheme = ep["scheme"]
                break
        root = f"{scheme}://{host}"
        if root not in seen:
            seen.add(root)
            targets.append(root)
    (out / "nuclei_targets.txt").write_text("\n".join(targets) + "\n", encoding="utf-8")

    jobs = []
    grouped: dict[str, list[dict]] = defaultdict(list)
    for ep in active:
        if ep["kind"] == "static":
            continue
        base = f"{ep['scheme']}://{ep['netloc']}{ep['dir']}"
        grouped[base].append(ep)
    for i, (base, eps) in enumerate(
        sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0])), 1
    ):
        jobs.append(
            {
                "id": f"job{i:03d}",
                "base": base,
                "target": base + "FUZZ",
                "host": eps[0]["netloc"],
                "dir": eps[0]["dir"],
                "endpoint_count": len(eps),
                "endpoint_ids": [e["id"] for e in eps],
            }
        )
    (out / "ffuf_jobs.json").write_text(
        json.dumps(
            {
                "generated_at": dataset["generated_at"],
                "kinds_filter": sorted(kinds),
                "endpoints_in_scope": len(active),
                "jobs": jobs,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    with (out / "parsed_endpoints.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh, delimiter=";")
        w.writerow(["id", "method", "url", "host", "dir", "kind", "priority", "params", "template", "line"])
        for ep in dataset["endpoints"]:
            w.writerow(
                [
                    ep["id"], ep["method"], ep["url"], ep["netloc"], ep["dir"],
                    ep["kind"], ep["priority"], " ".join(ep["params"]),
                    "yes" if ep["has_template"] else "no", ep["source_line"],
                ]
            )

    if not wordlist.exists():
        wordlist.parent.mkdir(parents=True, exist_ok=True)
        wordlist.write_text("\n".join(BUILTIN_WORDLIST) + "\n", encoding="utf-8")

    t = dataset["totals"]
    lines = [
        "# Промежуточный отчёт: разбор файла",
        "",
        f"- Сгенерировано: {dataset['generated_at']}",
        f"- Исходный файл: `{dataset['source_file']}` (кодировка: {dataset['source_encoding']})",
        f"- Базовый хост для относительных путей: `{dataset['base_host'] or 'не определён'}`",
        f"- Строк в файле: **{t['lines']}**",
        f"- Уникальных эндпоинтов: **{t['endpoints']}**",
        f"- Хостов: {t['unique_hosts']} · уникальных каталогов: {t['unique_dirs']}",
        f"- Дублей удалено: {t['duplicates_removed']}",
        f"- Эндпоинтов с шаблонами ({{id}}): {t['with_templates']}",
        f"- Вне области (allow-hosts): {t['out_of_scope']}",
        f"- Пропущено строк: {t['skipped']}",
        (
            f"- Фильтр по типам: **{', '.join(sorted(kinds))}** — в сканирование пойдёт "
            f"**{t['in_scope_endpoints']}** из {t['endpoints']}, "
            f"исключено по типу: {t['excluded_by_kind']}"
            if kinds
            else "- Фильтр по типам: не задан (сканируются все типы)"
        ),
        "",
    ]
    if excluded:
        lines += ["## Исключено фильтром `--kinds`", "", "| Тип | Кол-во |", "| --- | ---: |"]
        for k, v in excluded.most_common():
            lines.append(f"| {k} | {v} |")
        lines.append("")
    for k, v in dataset["by_kind"].items():
        lines.append(f"| {k} | {v} |")
    lines += ["", "## По методам", "", "| Метод | Кол-во |", "| --- | ---: |"]
    for k, v in dataset["by_method"].items():
        lines.append(f"| {k} | {v} |")
    lines += ["", "## Хосты", "", "| Хост | Эндпоинтов |", "| --- | ---: |"]
    for k, v in list(dataset["by_host"].items())[:40]:
        lines.append(f"| `{k}` | {v} |")
    if dataset["skip_reasons"]:
        lines += ["", "## Причины пропуска строк", "", "| Причина | Кол-во |", "| --- | ---: |"]
        for k, v in dataset["skip_reasons"].items():
            lines.append(f"| {k} | {v} |")
    if dataset["skipped_lines"]:
        lines += ["", "## Примеры пропущенных строк", "", "| Строка | Текст | Причина |", "| ---: | --- | --- |"]
        for item in dataset["skipped_lines"][:40]:
            text = item["text"].replace("|", "\\|")
            lines.append(f"| {item['line']} | `{text}` | {item['reason']} |")
    if dataset["out_of_scope"]:
        lines += ["", "## Вне области сканирования", ""]
        for item in dataset["out_of_scope"][:40]:
            lines.append(f"- строка {item['line']}: `{item['url']}`")
    lines += [
        "",
        "## Первые 30 нормализованных записей",
        "",
        "| ID | Метод | URL | Тип | Приоритет |",
        "| --- | --- | --- | --- | ---: |",
    ]
    for ep in dataset["endpoints"][:30]:
        lines.append(f"| {ep['id']} | {ep['method']} | `{ep['url']}` | {ep['kind']} | {ep['priority']} |")
    (out / "00_parse_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {"targets": targets, "jobs": jobs}


def find_exe(name: str, override: str | None) -> str | None:
    if override:
        return override if Path(override).exists() else None
    return shutil.which(name)


def stream_run(cmd: list[str], log_path: Path, quiet: bool) -> tuple[int, float]:
    started = time.time()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8", errors="replace") as fh:
        fh.write("$ " + " ".join(cmd) + "\n\n")
        fh.flush()
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert proc.stdout is not None
        for line in proc.stdout:
            fh.write(line)
            fh.flush()
            if not quiet:
                print(line.rstrip(), flush=True)
        proc.wait()
    return proc.returncode, round(time.time() - started, 1)


def run_nuclei(args, out: Path, exe: str | None, runlog: list[dict]) -> Path:
    result = out / "nuclei.jsonl"
    if not exe:
        runlog.append({"step": "nuclei", "status": "skipped", "detail": "nuclei не найден в PATH"})
        return result
    targets = out / "nuclei_targets.txt"
    cmd = [
        exe, "-l", str(targets), "-jsonl", "-o", str(result),
        "-severity", args.severity,
        "-rate-limit", str(args.rate_limit),
        "-c", str(args.concurrency),
        "-timeout", str(args.timeout),
        "-retries", "1",
        "-silent", "-no-color", "-disable-update-check",
    ]
    for h in args.header or []:
        cmd += ["-H", h]
    if args.proxy:
        cmd += ["-proxy", args.proxy]
    log(f"[nuclei] запуск по {sum(1 for _ in targets.open(encoding='utf-8'))} целям")
    code, dur = stream_run(cmd, out / "nuclei.log", args.quiet)
    if code != 0:
        txt = (out / "nuclei.log").read_text(encoding="utf-8", errors="replace")
        if "flag provided but not defined" in txt and "-jsonl" in cmd:
            log("[nuclei] переключаюсь на устаревший флаг -json")
            cmd = [("-json" if x == "-jsonl" else x) for x in cmd]
            code, dur = stream_run(cmd, out / "nuclei.log", args.quiet)
    runlog.append({"step": "nuclei", "status": "ok" if code == 0 else "error", "code": code, "seconds": dur})
    return result


def run_ffuf(args, out: Path, exe: str | None, jobs: list[dict], runlog: list[dict]) -> Path:
    ffuf_dir = out / "ffuf"
    ffuf_dir.mkdir(parents=True, exist_ok=True)
    if not exe:
        runlog.append({"step": "ffuf", "status": "skipped", "detail": "ffuf не найден в PATH"})
        return ffuf_dir
    selected = jobs[: args.ffuf_max_jobs] if args.ffuf_max_jobs > 0 else jobs
    wordlist = Path(args.wordlist)
    log(f"[ffuf] задач: {len(selected)} из {len(jobs)}, словарь: {wordlist}")
    total = 0
    for job in selected:
        target = job["target"]
        outfile = ffuf_dir / f"{job['id']}.json"
        cmd = [
            exe, "-u", target, "-w", str(wordlist),
            "-of", "json", "-o", str(outfile),
            "-mc", "200,201,202,204,301,302,307,308,401,403,405,500",
            "-t", str(args.threads), "-rate", str(args.rate_limit),
            "-timeout", str(args.timeout), "-ac", "-s", "-noninteractive",
        ]
        for h in args.header or []:
            cmd += ["-H", h]
        if args.proxy:
            cmd += ["-x", args.proxy]
        if args.insecure:
            cmd += ["-k"]
        log(f"[ffuf] {job['id']} -> {target}")
        code, dur = stream_run(cmd, ffuf_dir / f"{job['id']}.log", args.quiet)
        count = 0
        if outfile.exists():
            try:
                count = len(json.loads(outfile.read_text(encoding="utf-8")).get("results", []))
            except (json.JSONDecodeError, OSError):
                count = 0
        total += count
        runlog.append(
            {"step": "ffuf", "job": job["id"], "target": target,
             "status": "ok" if code == 0 else "error", "code": code,
             "seconds": dur, "results": count}
        )
    runlog.append({"step": "ffuf", "status": "done", "jobs": len(selected), "results": total})
    return ffuf_dir


def read_jsonl(path: Path) -> list[dict]:
    items = []
    if not path.exists():
        return items
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or not line.startswith("{"):
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return items


def report_nuclei(out: Path, dataset: dict, runlog: list[dict]) -> None:
    findings = read_jsonl(out / "nuclei.jsonl")
    unique: dict[tuple, dict] = {}
    for f in findings:
        info = f.get("info") or {}
        key = (
            f.get("template-id"),
            f.get("matcher-name"),
            f.get("matched-at") or f.get("matched") or f.get("host"),
            info.get("severity"),
        )
        if key not in unique:
            unique[key] = f
    items = list(unique.values())
    items.sort(key=lambda f: (
        SEV_ORDER.get(((f.get("info") or {}).get("severity") or "unknown").lower(), 9),
        f.get("template-id") or "",
    ))

    by_sev: Counter[str] = Counter(
        ((f.get("info") or {}).get("severity") or "unknown").lower() for f in items
    )
    hosts = Counter(f.get("host") or "" for f in items)

    lines = [
        "# Отчёт nuclei",
        "",
        f"- Сформирован: {now_iso()}",
        f"- Целей в прогоне: {len(dataset['endpoints'])} эндпоинтов "
        f"({dataset['totals']['unique_hosts']} хостов)",
        f"- Сырых срабатываний: {len(findings)} · после дедупликации: **{len(items)}**",
        "",
    ]
    step = next((r for r in runlog if r.get("step") == "nuclei"), None)
    if step and step.get("status") == "skipped":
        lines += [
            "> nuclei не запускался: бинарник не найден.",
            "> Установка: `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`",
            "> либо скачать релиз с github.com/projectdiscovery/nuclei/releases и положить в PATH.",
            "",
        ]
    elif step and step.get("status") == "error":
        lines += [f"> Прогон завершился с кодом {step.get('code')}, смотрите `nuclei.log`.", ""]

    if items:
        lines += ["## Сводка по критичности", "", "| Критичность | Кол-во |", "| --- | ---: |"]
        for sev in ("critical", "high", "medium", "low", "info", "unknown"):
            if by_sev.get(sev):
                lines.append(f"| {SEV_RU[sev]} | {by_sev[sev]} |")
        lines += ["", "## Затронутые хосты", "", "| Хост | Находок |", "| --- | ---: |"]
        for h, c in hosts.most_common(30):
            lines.append(f"| `{h}` | {c} |")

        for sev in ("critical", "high", "medium", "low", "info", "unknown"):
            group = [f for f in items if ((f.get("info") or {}).get("severity") or "unknown").lower() == sev]
            if not group:
                continue
            lines += ["", f"## {SEV_RU[sev]} ({len(group)})", "",
                      "| # | Шаблон | Название | URL | Matcher |",
                      "| ---: | --- | --- | --- | --- |"]
            for i, f in enumerate(group, 1):
                info = f.get("info") or {}
                url = f.get("matched-at") or f.get("host") or ""
                lines.append(
                    f"| {i} | `{f.get('template-id','')}` | {info.get('name','')} "
                    f"| `{url}` | {f.get('matcher-name') or '-'} |"
                )

        lines += ["", "## Детали", ""]
        for f in items:
            info = f.get("info") or {}
            url = f.get("matched-at") or f.get("host") or ""
            sev = (info.get("severity") or "unknown").lower()
            lines += [f"### [{SEV_RU.get(sev, sev)}] {info.get('name') or f.get('template-id')}", ""]
            lines.append(f"- Шаблон: `{f.get('template-id','')}`"
                         + (f" / `{f.get('matcher-name')}`" if f.get("matcher-name") else ""))
            lines.append(f"- URL: `{url}`")
            if f.get("ip"):
                lines.append(f"- IP: `{f['ip']}`")
            if info.get("tags"):
                tags = info["tags"]
                lines.append(f"- Теги: {', '.join(tags) if isinstance(tags, list) else tags}")
            desc = (info.get("description") or "").strip().replace("\n", " ")
            if desc:
                lines.append(f"- Описание: {desc[:600]}")
            refs = info.get("reference") or []
            if isinstance(refs, str):
                refs = [refs]
            for ref in refs[:3]:
                lines.append(f"- Ссылка: {ref}")
            if f.get("curl-command"):
                lines += ["", "```bash", f["curl-command"], "```"]
            lines.append("")
    else:
        lines += ["Срабатываний нет.", ""]

    (out / "01_report_nuclei.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_ffuf(ffuf_dir: Path, jobs: list[dict]) -> list[dict]:
    by_id = {j["id"]: j for j in jobs}
    collected = []
    for path in sorted(ffuf_dir.glob("job*.json")):
        job_id = path.stem
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        except (json.JSONDecodeError, OSError):
            continue
        results = data.get("results") or []
        if not results:
            continue
        sig = Counter((r.get("status"), r.get("length")) for r in results)
        modal, modal_count = (sig.most_common(1)[0] if sig else (None, 0))
        wildcard = modal_count >= 8 and modal_count >= 0.5 * len(results)
        kept = []
        for r in results:
            status = r.get("status")
            if status == 404:
                continue
            if wildcard and (status, r.get("length")) == modal:
                continue
            kept.append(r)
        collected.append(
            {
                "job": job_id,
                "base": (by_id.get(job_id) or {}).get("base", ""),
                "target": (by_id.get(job_id) or {}).get("target", ""),
                "raw_count": len(results),
                "wildcard": wildcard,
                "wildcard_sig": modal if wildcard else None,
                "results": kept,
            }
        )
    return collected


def report_ffuf(out: Path, dataset: dict, jobs: list[dict], runlog: list[dict]) -> None:
    blocks = load_ffuf(out / "ffuf", jobs)
    total = sum(len(b["results"]) for b in blocks)
    step = next((r for r in runlog if r.get("step") == "ffuf" and "job" not in r), None)

    lines = [
        "# Отчёт ffuf",
        "",
        f"- Сформирован: {now_iso()}",
        f"- Обработано каталогов: {len(blocks)}",
        f"- Найдено путей: **{total}**",
        f"- Словарь: `{dataset.get('wordlist', 'wordlist_common.txt')}`",
        "",
    ]
    if step and step.get("status") == "skipped":
        lines += [
            "> ffuf не запускался: бинарник не найден.",
            "> Установка: `go install github.com/ffuf/ffuf/v2@latest` "
            "или скачать релиз с github.com/ffuf/ffuf/releases и положить в PATH.",
            "",
        ]

    if not blocks:
        lines += ["Находок нет.", ""]
    else:
        status_count: Counter[int] = Counter()
        for b in blocks:
            for r in b["results"]:
                status_count[r.get("status")] += 1
        lines += ["## Сводка по кодам ответа", "", "| Код | Кол-во |", "| --- | ---: |"]
        for code, c in sorted(status_count.items(), key=lambda kv: -kv[1]):
            lines.append(f"| {code} | {c} |")

        interesting = []
        for b in blocks:
            for r in b["results"]:
                if r.get("status") in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500):
                    interesting.append((b, r))
        lines += ["", "## Наиболее интересное", "",
                  "Пути, которые обычно требуют ручной проверки: 401/403 (есть, но закрыто), "
                  "500 (возможна ошибка обработки), 200/201 (доступно), 301/302 (редиректы).", "",
                  "| Код | URL | Длина | Слов | Каталог |",
                  "| ---: | --- | ---: | ---: | --- |"]
        for b, r in sorted(interesting, key=lambda x: (SEV_ORDER.get("info", 4), x[1].get("status") or 0))[:200]:
            lines.append(
                f"| {r.get('status')} | `{r.get('url','')}` | {r.get('length')} "
                f"| {r.get('words')} | `{b['base']}` |"
            )

        lines += ["", "## По каталогам", ""]
        for b in blocks:
            if not b["results"]:
                continue
            lines += [f"### {b['job']} — `{b['base']}`", ""]
            if b["wildcard"]:
                lines.append(
                    f"> Отфильтрован wildcard-ответ (код {b['wildcard_sig'][0]}, длина "
                    f"{b['wildcard_sig'][1]}): каталог отдаёт одинаковый ответ на любой путь."
                )
                lines.append("")
            lines += ["| Код | Путь | Длина | Слов | Строк | Content-Type |",
                      "| ---: | --- | ---: | ---: | ---: | --- |"]
            for r in sorted(b["results"], key=lambda x: (x.get("status") or 0, x.get("url") or "")):
                lines.append(
                    f"| {r.get('status')} | `{r.get('url','')}` | {r.get('length')} | "
                    f"{r.get('words')} | {r.get('lines')} | {r.get('content-type') or ''} |"
                )
            lines.append("")

    (out / "02_report_ffuf.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def report_runlog(out: Path, dataset: dict, runlog: list[dict], extra: dict) -> None:
    lines = [
        "# Промежуточный отчёт: журнал прогона",
        "",
        f"- Дата: {now_iso()}",
        f"- Входной файл: `{dataset['source_file']}`",
        f"- Эндпоинтов: {dataset['totals']['endpoints']}",
        "",
        "## Команды и результаты",
        "",
        "| Этап | Цель | Статус | Код | Секунд | Находок |",
        "| --- | --- | --- | ---: | ---: | ---: |",
    ]
    for r in runlog:
        lines.append(
            f"| {r.get('step')} | `{r.get('job') or r.get('target') or r.get('detail') or '-'}` "
            f"| {r.get('status')} | {r.get('code', '-')} | {r.get('seconds', '-')} | {r.get('results', '-')} |"
        )
    lines += ["", "## Файлы", ""]
    for name in (
        "endpoints.json", "nuclei_targets.txt", "ffuf_jobs.json", "parsed_endpoints.csv",
        "00_parse_report.md", "01_report_nuclei.md", "02_report_ffuf.md",
        "nuclei.jsonl", "nuclei.log", "ffuf/",
    ):
        p = out / name
        if p.exists():
            size = p.stat().st_size if p.is_file() else sum(f.stat().st_size for f in p.glob('*'))
            lines.append(f"- `{name}` — {'каталог' if p.is_dir() else str(size) + ' байт'}")
    lines += ["", "## Параметры запуска", "", "```json",
              json.dumps(extra, ensure_ascii=False, indent=2), "```", ""]
    (out / "03_run_log.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(
        description="TXT -> единый endpoints.json -> nuclei -> ffuf -> отчёты",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Примеры:\n"
            "  python scan.py -i endpoints.txt --parse-only\n"
            "  python scan.py -i endpoints.txt --kinds api,admin --parse-only\n"
            "  python scan.py -i endpoints.txt --allow-hosts api.example.com --yes\n"
            "  python scan.py -i endpoints.txt --yes --severity critical,high --ffuf-max-jobs 20\n"
            "  python scan.py -i endpoints.txt --report-only\n"
        ),
    )
    ap.add_argument("-i", "--input", required=False, help="TXT/CSV со списком эндпоинтов")
    ap.add_argument("-o", "--out", default="out", help="каталог результатов (по умолчанию out)")
    ap.add_argument("--base-host", help="хост для относительных путей, если не определяется автоматически")
    ap.add_argument("--default-scheme", default="https", choices=["http", "https"])
    ap.add_argument("--allow-hosts", default="", help="через запятую: сканировать только эти хосты")
    ap.add_argument(
        "--kinds", default="",
        help="через запятую: какие типы эндпоинтов сканировать (api, admin, page, static); пусто — все",
    )
    ap.add_argument("--parse-only", action="store_true", help="только разобрать файл, сканеры не запускать")
    ap.add_argument("--report-only", action="store_true", help="пересобрать отчёты из готовых артефактов")
    ap.add_argument("--skip-nuclei", action="store_true")
    ap.add_argument("--skip-ffuf", action="store_true")
    ap.add_argument("--nuclei", help="путь к nuclei, если его нет в PATH")
    ap.add_argument("--ffuf", help="путь к ffuf, если его нет в PATH")
    ap.add_argument("--severity", default="critical,high,medium,low")
    ap.add_argument("--rate-limit", type=int, default=50, help="запросов в секунду на инструмент")
    ap.add_argument("--concurrency", type=int, default=25, help="параллельных шаблонов nuclei")
    ap.add_argument("--threads", type=int, default=20, help="потоков ffuf")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--header", action="append", help="заголовок, можно повторять")
    ap.add_argument("--proxy", help="http://127.0.0.1:8080")
    ap.add_argument("--insecure", action="store_true", help="игнорировать ошибки TLS в ffuf")
    ap.add_argument("--wordlist", default="wordlist_common.txt")
    ap.add_argument("--ffuf-max-jobs", type=int, default=40, help="0 — все каталоги")
    ap.add_argument("--yes", action="store_true", help="подтвердить активное сканирование")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    kinds = {k.strip().lower() for k in (args.kinds or "").split(",") if k.strip()}
    unknown = kinds - {"api", "admin", "page", "static"}
    if unknown:
        ap.error(
            f"неизвестные типы: {', '.join(sorted(unknown))} "
            "(допустимо: api, admin, page, static)"
        )

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.report_only:
        dataset_path = out / "endpoints.json"
        if not dataset_path.exists():
            log(f"нет {dataset_path}: сначала нужен разбор файла")
            return 2
        dataset = json.loads(dataset_path.read_text(encoding="utf-8"))
        jobs = json.loads((out / "ffuf_jobs.json").read_text(encoding="utf-8"))["jobs"] \
            if (out / "ffuf_jobs.json").exists() else []
        runlog = []
        report_nuclei(out, dataset, runlog)
        report_ffuf(out, dataset, jobs, runlog)
        report_runlog(out, dataset, runlog, vars(args))
        log(f"отчёты пересобраны в {out.resolve()}")
        return 0

    if not args.input:
        ap.error("нужен --input с файлом эндпоинтов")
    src = Path(args.input)
    if not src.exists():
        log(f"файл не найден: {src}")
        return 2

    dataset = build_dataset(args)
    if not dataset["endpoints"]:
        log("в файле не найдено ни одного эндпоинта — проверьте формат и --base-host")
        write_parse_outputs(dataset, out, Path(args.wordlist), kinds)
        return 3

    write_parse_outputs(dataset, out, Path(args.wordlist), kinds)
    dataset["wordlist"] = args.wordlist
    jobs = json.loads((out / "ffuf_jobs.json").read_text(encoding="utf-8"))["jobs"]

    t = dataset["totals"]
    log("")
    log(f"Разобрано: {t['lines']} строк -> {t['endpoints']} уникальных эндпоинтов, "
        f"{t['unique_hosts']} хостов, {t['unique_dirs']} каталогов")
    if kinds:
        log(f"Фильтр типов: {', '.join(sorted(kinds))} -> в сканирование "
            f"{t['in_scope_endpoints']} эндпоинтов (исключено {t['excluded_by_kind']})")
    log(f"JSON: {out / 'endpoints.json'}")
    log(f"Цели nuclei: {out / 'nuclei_targets.txt'}")
    log(f"Задачи ffuf: {len(jobs)}")
    log("")

    if args.parse_only:
        log(f"готово (только разбор). Отчёт: {out / '00_parse_report.md'}")
        return 0

    if not args.yes:
        log("Сканеры не запускались: нужен флаг --yes (активное сканирование).")
        log("Проверьте endpoints.json и nuclei_targets.txt, затем повторите с --yes.")
        return 0

    nuclei_exe = None if args.skip_nuclei else find_exe("nuclei", args.nuclei)
    ffuf_exe = None if args.skip_ffuf else find_exe("ffuf", args.ffuf)
    runlog: list[dict] = []

    if not args.skip_nuclei:
        run_nuclei(args, out, nuclei_exe, runlog)
    else:
        runlog.append({"step": "nuclei", "status": "skipped", "detail": "--skip-nuclei"})

    if not args.skip_ffuf:
        run_ffuf(args, out, ffuf_exe, jobs, runlog)
    else:
        runlog.append({"step": "ffuf", "status": "skipped", "detail": "--skip-ffuf"})

    report_nuclei(out, dataset, runlog)
    report_ffuf(out, dataset, jobs, runlog)
    report_runlog(out, dataset, runlog, vars(args))

    log("")
    log("Готово:")
    for name in ("00_parse_report.md", "01_report_nuclei.md", "02_report_ffuf.md", "03_run_log.md"):
        log(f"  {out / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""OpenSplit Issue & Pull Request automation bot.

Designed for fork-safe GitHub Actions execution (pull_request_target / issues / issue_comment / workflow_run):
- Reads untrusted event data exclusively from GITHUB_EVENT_PATH JSON (never shell interpolation).
- Never checks out or executes untrusted PR code.
- Uses only Python standard library + GitHub REST API via GITHUB_TOKEN.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

API_BASE = "https://api.github.com"
MAINTAINER_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})

ISSUE_TRIAGE_MARKER = "<!-- opensplit-bot:issue-triage -->"
PR_SUMMARY_MARKER = "<!-- opensplit-bot:pr-summary -->"
CI_STATUS_START = "<!-- opensplit-bot:ci-status:start -->"
CI_STATUS_END = "<!-- opensplit-bot:ci-status:end -->"

TYPE_LABELS = frozenset({"bug", "enhancement", "compat", "documentation", "question"})
SIZE_LABELS = ("size/XS", "size/S", "size/M", "size/L", "size/XL")

CONVENTIONAL_TITLE_RE = re.compile(
    r"^(?P<type>feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)"
    r"(?:\((?P<scope>[a-z0-9][a-z0-9._/-]*)\))?"
    r"(?P<breaking>!)?: (?P<subject>.+)$"
)

CLOSING_ISSUE_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(?P<num>\d+)\b",
    re.IGNORECASE,
)
ANY_ISSUE_REF_RE = re.compile(r"(?<![A-Za-z0-9_])#(?P<num>\d+)\b")

EMPTY_FORM_VALUES = frozenset(
    {
        "",
        "_no response_",
        "no response",
        "none",
        "n/a",
        "na",
        "null",
        "-",
        "无",
        "暂无",
        "没有",
    }
)

# Dropdown value substrings from .github/ISSUE_TEMPLATE/*.yml -> area/* label
DROPDOWN_AREA_MAP: tuple[tuple[str, str], ...] = (
    ("nft & Routing", "area/nft-routing"),
    ("Offload & NSS", "area/offload-nss"),
    ("Watchdog & Failover", "area/watchdog"),
    ("Geo & DNS", "area/geo-dns"),
    ("rpcd & UCI", "area/rpcd-uci"),
    ("LuCI UI", "area/luci-ui"),
    ("Build & Install", "area/ci-build"),
)

# Dropdown value substrings from 01-bug-report.yml offload_platform -> platform/* label
DROPDOWN_PLATFORM_MAP: tuple[tuple[str, str], ...] = (
    ("PPE + NSS", "platform/ppe-nss"),
    ("NSS-ECM", "platform/nss-ecm"),
    ("HWNAT", "platform/mtk-hwnat"),
    ("Generic", "platform/generic"),
)

# Keyword rules for issue text -> area/* label
AREA_KEYWORD_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "area/nft-routing",
        (
            r"分流规则",
            r"策略路由",
            r"旁路网关",
            r"直连设备",
            r"单臂",
            r"\bnftables?\b",
            r"\bfwmark\b",
            r"\bpbr\b",
            r"\bip\s+rule\b",
            r"\bip\s+route\b",
            r"\bipv6\b",
            r"\bpd\s*prefix",
            r"\bsingle-arm\b",
        ),
    ),
    (
        "area/offload-nss",
        (
            r"硬件卸载",
            r"流表卸载",
            r"高通\s*nss",
            r"\bppe\b",
            r"\bnss-?ecm\b",
            r"\bnss-check\b",
            r"\bflowtable\b",
            r"\bflow_offloading\b",
            r"\boffload\b",
            r"\bath1[12]k\b",
            r"\bbr_netfilter\b",
            r"\bhwnat\b",
        ),
    ),
    (
        "area/watchdog",
        (
            r"故障切换",
            r"健康探测",
            r"心跳",
            r"守护进程",
            r"延迟曲线",
            r"\bwatchdog\b",
            r"\bfailover\b",
            r"\bconntrack\b",
            r"\bprobe\b",
            r"\brtt\b",
            r"\bsparkline\b",
        ),
    ),
    (
        "area/geo-dns",
        (
            r"规则集",
            r"远程规则",
            r"域名分流",
            r"\bgeoip\b",
            r"\bgeosite\b",
            r"\bupdate-geo\b",
            r"\bdnsmasq\b",
            r"\bnftset\b",
            r"\brule-?set\b",
        ),
    ),
    (
        "area/rpcd-uci",
        (
            r"后端接口",
            r"权限拒绝",
            r"\brpcd\b",
            r"\bubus\b",
            r"\buci\b",
            r"\bacl\.d\b",
            r"\btest_route\b",
            r"\blist_neighbors\b",
        ),
    ),
    (
        "area/luci-ui",
        (
            r"界面",
            r"弹窗",
            r"按钮",
            r"深色模式",
            r"主题",
            r"翻译",
            r"\bluci\b",
            r"\bheroui\b",
            r"\bargon\b",
            r"\bkucat\b",
            r"\bbootstrap\b",
            r"\bmodal\b",
            r"\bfrontend\b",
        ),
    ),
    (
        "area/ci-build",
        (
            r"打包失败",
            r"编译失败",
            r"安装脚本",
            r"\bgithub\s*actions\b",
            r"\bworkflow\b",
            r"\bopenwrt\s*sdk\b",
            r"\binstall\.sh\b",
            r"\bmakefile\b",
            r"\.ipk\b",
            r"\.apk\b",
        ),
    ),
)

# File path rules for PR diff -> label (checked in order; multiple labels allowed)
PR_PATH_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"^opensplit/files/usr/lib/opensplit/(?:nft|route)\.sh$|"
            r"^opensplit/files/etc/hotplug\.d/"
        ),
        "area/nft-routing",
    ),
    (
        re.compile(
            r"^opensplit/files/usr/lib/opensplit/(?:core|common|nss)\.sh$|"
            r"^docs/NSS_GUIDE\.md$"
        ),
        "area/offload-nss",
    ),
    (
        re.compile(r"^opensplit/files/usr/lib/opensplit/watchdog\.sh$"),
        "area/watchdog",
    ),
    (
        re.compile(r"^opensplit/files/usr/lib/opensplit/geo\.sh$"),
        "area/geo-dns",
    ),
    (
        re.compile(
            r"^opensplit/files/usr/libexec/rpcd/|"
            r"^opensplit/files/usr/bin/|"
            r"^opensplit/files/etc/config/|"
            r"^opensplit/files/etc/init\.d/|"
            r"^luci-app-opensplit/root/"
        ),
        "area/rpcd-uci",
    ),
    (
        re.compile(
            r"^frontend/|"
            r"^luci-app-opensplit/htdocs/|"
            r"^luci-app-opensplit/po/"
        ),
        "area/luci-ui",
    ),
    (
        re.compile(
            r"^\.github/|"
            r"(?:^|/)Makefile$|"
            r"^scripts/"
        ),
        "area/ci-build",
    ),
    (
        re.compile(
            r"(?:^|/)README(?:[._-][A-Za-z-]+)?\.md$|"
            r"^docs/|"
            r"\.md$"
        ),
        "documentation",
    ),
)

SCOPE_TO_LABELS: dict[str, tuple[str, ...]] = {
    "nft": ("area/nft-routing",),
    "route": ("area/nft-routing",),
    "routing": ("area/nft-routing",),
    "pbr": ("area/nft-routing",),
    "ipv6": ("area/nft-routing",),
    "nss": ("area/offload-nss", "platform/ppe-nss"),
    "ppe": ("area/offload-nss", "platform/ppe-nss"),
    "ecm": ("area/offload-nss", "platform/nss-ecm"),
    "mtk": ("area/offload-nss", "platform/mtk-hwnat"),
    "hwnat": ("area/offload-nss", "platform/mtk-hwnat"),
    "offload": ("area/offload-nss",),
    "watchdog": ("area/watchdog",),
    "failover": ("area/watchdog",),
    "conntrack": ("area/watchdog",),
    "geo": ("area/geo-dns",),
    "dns": ("area/geo-dns",),
    "dnsmasq": ("area/geo-dns",),
    "rpcd": ("area/rpcd-uci",),
    "ubus": ("area/rpcd-uci",),
    "uci": ("area/rpcd-uci",),
    "cli": ("area/rpcd-uci",),
    "luci": ("area/luci-ui",),
    "ui": ("area/luci-ui",),
    "frontend": ("area/luci-ui",),
    "i18n": ("area/luci-ui",),
    "compat": ("compat",),
    "ci": ("area/ci-build",),
    "bot": ("area/ci-build",),
    "build": ("area/ci-build",),
    "release": ("area/ci-build",),
    "install": ("area/ci-build",),
    "docs": ("documentation",),
}

PLATFORM_PPE_NSS_RE = re.compile(
    r"(?:ppe[\s+_-]*nss|qualcommax|\bipq(?:807x|60xx|53xx|50xx|95xx)\b|"
    r"\bax9000\b|\bax3600\b|\bax6\b|\bqca-nss-ppe\b|\bath1[12]k\b)",
    re.IGNORECASE,
)
PLATFORM_NSS_ECM_RE = re.compile(
    r"(?:\bnss-?ecm\b|\bqca-nss-ecm\b|\becm_classifier_mark\b|\bipq806x\b)",
    re.IGNORECASE,
)
PLATFORM_MTK_RE = re.compile(
    r"(?:\bmediatek\b|\bfilogic\b|\bmt798[168]\b|\bmt7622\b|\bhwnat\b|\bwed\b|\bgl-mt6000\b)",
    re.IGNORECASE,
)
PLATFORM_GENERIC_RE = re.compile(
    r"(?:\bx86(?:_64)?\b|\brockchip\b|\barmvirt\b|\braspberry\s*pi\b|\bbcm27\d+\b|\bgeneric\b|软路由)",
    re.IGNORECASE,
)

# Generated bundles, lockfiles, and binary assets excluded from PR size line counting
NON_COUNTED_SIZE_SUFFIXES = (
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".ico",
    ".svg",
    ".ipk",
    ".apk",
    ".lmo",
    ".gz",
    ".zip",
    ".pdf",
    ".lock",
)
NON_COUNTED_SIZE_PATHS = (
    "frontend/package-lock.json",
    "luci-app-opensplit/htdocs/luci-static/resources/opensplit/opensplit-ui.js",
    "luci-app-opensplit/htdocs/luci-static/resources/opensplit/opensplit-ui.css",
)


class BotApiError(RuntimeError):
    pass


class GitHubClient:
    def __init__(self, repo: str, token: str, api_base: str = API_BASE) -> None:
        self.repo = repo
        self.token = token
        self.api_base = api_base.rstrip("/")
        self._repo_labels_cache: dict[str, str] | None = None

    def request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | list[Any] | None = None,
        *,
        allow_statuses: tuple[int, ...] = (),
    ) -> tuple[int, Any]:
        url = f"{self.api_base}{path}" if path.startswith("/") else path
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "OpenSplit-Repo-Bot",
        }
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8").strip()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            if exc.code in allow_statuses:
                try:
                    parsed = json.loads(err_body) if err_body else None
                except json.JSONDecodeError:
                    parsed = err_body
                return exc.code, parsed
            raise BotApiError(f"GitHub API {method} {path} failed ({exc.code}): {err_body}") from exc

    def get_repo_labels_map(self) -> dict[str, str]:
        if self._repo_labels_cache is not None:
            return self._repo_labels_cache
        mapping: dict[str, str] = {}
        page = 1
        while True:
            _, batch = self.request("GET", f"/repos/{self.repo}/labels?per_page=100&page={page}")
            if not batch:
                break
            for item in batch:
                name = str(item["name"])
                mapping[name.casefold()] = name
            if len(batch) < 100:
                break
            page += 1
        self._repo_labels_cache = mapping
        return mapping

    def get_issue(self, number: int) -> dict[str, Any]:
        _, data = self.request("GET", f"/repos/{self.repo}/issues/{number}")
        return data

    def get_pull(self, number: int) -> dict[str, Any]:
        _, data = self.request("GET", f"/repos/{self.repo}/pulls/{number}")
        return data

    def list_open_pulls(self, *, head: str | None = None) -> list[dict[str, Any]]:
        query = "state=open&per_page=100"
        if head:
            query += f"&head={urllib.parse.quote(head, safe=':')}"
        _, data = self.request("GET", f"/repos/{self.repo}/pulls?{query}")
        return list(data or [])

    def list_workflow_run_artifacts(self, run_id: int) -> list[dict[str, Any]]:
        _, data = self.request("GET", f"/repos/{self.repo}/actions/runs/{run_id}/artifacts?per_page=100")
        if isinstance(data, dict):
            return list(data.get("artifacts") or [])
        return []

    def list_commit_check_runs(self, sha: str) -> list[dict[str, Any]]:
        _, data = self.request("GET", f"/repos/{self.repo}/commits/{sha}/check-runs?per_page=100")
        if isinstance(data, dict):
            return list(data.get("check_runs") or [])
        return []

    def merge_pull_request(
        self,
        pr_number: int,
        *,
        head_sha: str,
        merge_method: str = "squash",
    ) -> tuple[bool, str]:
        status, data = self.request(
            "PUT",
            f"/repos/{self.repo}/pulls/{pr_number}/merge",
            {
                "sha": head_sha,
                "merge_method": merge_method,
            },
            allow_statuses=(405, 409, 422),
        )
        if status == 200 and isinstance(data, dict) and data.get("merged"):
            return True, str(data.get("sha") or "")
        msg = data.get("message") if isinstance(data, dict) else str(data)
        return False, str(msg or f"HTTP {status}")

    def list_pr_files(self, pr_number: int) -> list[dict[str, Any]]:
        files: list[dict[str, Any]] = []
        page = 1
        while True:
            _, batch = self.request(
                "GET",
                f"/repos/{self.repo}/pulls/{pr_number}/files?per_page=100&page={page}",
            )
            if not batch:
                break
            files.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return files

    def add_labels(self, number: int, labels: list[str]) -> list[str]:
        unique = [lbl for lbl in dict.fromkeys(labels) if lbl]
        if not unique:
            return []
        self.request("POST", f"/repos/{self.repo}/issues/{number}/labels", {"labels": unique})
        return unique

    def remove_label(self, number: int, label: str) -> None:
        encoded = urllib.parse.quote(label, safe="")
        self.request(
            "DELETE",
            f"/repos/{self.repo}/issues/{number}/labels/{encoded}",
            allow_statuses=(404,),
        )

    def list_comments(self, number: int) -> list[dict[str, Any]]:
        comments: list[dict[str, Any]] = []
        page = 1
        while True:
            _, batch = self.request(
                "GET",
                f"/repos/{self.repo}/issues/{number}/comments?per_page=100&page={page}",
            )
            if not batch:
                break
            comments.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return comments

    def create_comment(self, number: int, body: str) -> dict[str, Any]:
        _, data = self.request("POST", f"/repos/{self.repo}/issues/{number}/comments", {"body": body})
        return data

    def update_comment(self, comment_id: int, body: str) -> dict[str, Any]:
        _, data = self.request("PATCH", f"/repos/{self.repo}/issues/comments/{comment_id}", {"body": body})
        return data

    def upsert_marked_comment(self, number: int, marker: str, body: str) -> str:
        full_body = body if body.startswith(marker) else f"{marker}\n{body}"
        for comment in self.list_comments(number):
            existing_body = str(comment.get("body") or "")
            if marker in existing_body:
                if existing_body.strip() == full_body.strip():
                    return "unchanged"
                self.update_comment(int(comment["id"]), full_body)
                return "updated"
        self.create_comment(number, full_body)
        return "created"

    def add_comment_reaction(self, comment_id: int, reaction: str) -> None:
        self.request(
            "POST",
            f"/repos/{self.repo}/issues/comments/{comment_id}/reactions",
            {"content": reaction},
            allow_statuses=(404, 422),
        )

    def update_issue_state(
        self,
        number: int,
        state: str,
        state_reason: str | None = None,
    ) -> None:
        payload: dict[str, Any] = {"state": state}
        if state_reason:
            payload["state_reason"] = state_reason
        status, _ = self.request(
            "PATCH",
            f"/repos/{self.repo}/issues/{number}",
            payload,
            allow_statuses=(422,) if state_reason == "duplicate" else (),
        )
        if status == 422 and state_reason == "duplicate":
            self.request(
                "PATCH",
                f"/repos/{self.repo}/issues/{number}",
                {"state": state, "state_reason": "not_planned"},
            )

    def request_reviewers(self, pr_number: int, reviewers: list[str]) -> None:
        if not reviewers:
            return
        self.request(
            "POST",
            f"/repos/{self.repo}/pulls/{pr_number}/requested_reviewers",
            {"reviewers": reviewers},
            allow_statuses=(422,),
        )


def is_bot_user(user: dict[str, Any] | None) -> bool:
    if not user:
        return True
    login = str(user.get("login") or "")
    user_type = str(user.get("type") or "")
    return user_type == "Bot" or login.endswith("[bot]")


def is_maintainer(author_association: str | None) -> bool:
    return str(author_association or "").upper() in MAINTAINER_ASSOCIATIONS


FORM_TEMPLATE_CONTROL_HEADINGS = (
    "硬件加速与卸载平台",
    "Hardware Offload Platform",
    "涉及功能模块",
    "Affected Feature Area",
    "所属功能模块",
    "Related Area",
    "适配类型",
    "Adaptation Type",
    "提交前确认",
    "Pre-submission Checklist",
    "确认项",
    "Checklist",
)


def _is_template_control_heading(heading: str) -> bool:
    low = heading.casefold()
    return any(needle.casefold() in low for needle in FORM_TEMPLATE_CONTROL_HEADINGS)


def _extract_user_prose(body: str) -> str:
    """Return user-written text from either an Issue Form or free-form markdown."""
    sections = parse_issue_form(body or "")
    if sections:
        parts = [
            value
            for heading, value in sections.items()
            if value and not _is_template_control_heading(heading)
        ]
        return "\n".join(parts)
    return _strip_empty_sections_text(body or "")


def strip_boilerplate_for_lang(text: str) -> str:
    prose = _extract_user_prose(text or "")
    cleaned = re.sub(r"<!--.*?-->", " ", prose, flags=re.DOTALL)
    cleaned = re.sub(r"```.*?```", " ", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"https?://\S+", " ", cleaned)
    lines: list[str] = []
    for line in cleaned.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            continue
        if re.match(r"^- \[[ xX]\] .*/.+", stripped):
            continue
        if stripped.casefold() in EMPTY_FORM_VALUES:
            continue
        lines.append(stripped)
    return "\n".join(lines)


def detect_language(title: str, body: str) -> str:
    sample = f"{title or ''}\n{strip_boilerplate_for_lang(body or '')}"
    cjk_count = len(re.findall(r"[\u4e00-\u9fff]", sample))
    if cjk_count >= 2:
        return "zh"
    return "en"


def parse_issue_form(body: str) -> dict[str, str]:
    """Parse GitHub Issue Form markdown (`### Heading\\n\\nValue`) into a dict."""
    sections: dict[str, str] = {}
    if not body:
        return sections

    current_heading: str | None = None
    buf: list[str] = []

    def flush() -> None:
        if current_heading is not None:
            value = "\n".join(buf).strip()
            sections[current_heading] = "" if value.casefold() in EMPTY_FORM_VALUES else value

    for line in body.splitlines():
        m = re.match(r"^###\s+(.+?)\s*$", line)
        if m:
            flush()
            current_heading = m.group(1)
            buf = []
        elif current_heading is not None:
            buf.append(line)
    flush()
    return sections


def _find_section(sections: dict[str, str], *needles: str) -> str | None:
    for heading, value in sections.items():
        low = heading.casefold()
        if any(needle.casefold() in low for needle in needles):
            return value
    return None


def _strip_empty_sections_text(body: str) -> str:
    """Extract user-authored text without form headings or boilerplate checkboxes."""
    cleaned = re.sub(r"<!--.*?-->", " ", body or "", flags=re.DOTALL)
    lines: list[str] = []
    for line in cleaned.splitlines():
        stripped = line.strip()
        if stripped.startswith("### "):
            continue
        if stripped.casefold() in EMPTY_FORM_VALUES:
            continue
        if re.match(r"^- \[[ xX]\] ", stripped):
            continue
        lines.append(line)
    return "\n".join(lines).strip()


def infer_issue_type(title: str, body: str, existing_labels: set[str]) -> str | None:
    if existing_labels & TYPE_LABELS:
        return None

    low_title = (title or "").strip().lower()
    if re.match(r"^(?:fix|bug)(?:\([^)]+\))?!?:", low_title) or low_title.startswith("[bug]"):
        return "bug"
    if re.match(r"^(?:feat|feature)(?:\([^)]+\))?!?:", low_title) or low_title.startswith(
        ("[feat]", "[feature]")
    ):
        return "enhancement"
    if re.match(r"^docs?(?:\([^)]+\))?!?:", low_title) or low_title.startswith("[doc"):
        return "documentation"
    if re.match(r"^compat(?:\([^)]+\))?!?:", low_title) or low_title.startswith("[compat]"):
        return "compat"

    combined = f"{title or ''}\n{_strip_empty_sections_text(body or '')}"
    if re.search(
        r"(?:适配|主题兼容|immortalwrt|filogic|argon|kucat|compat)",
        combined,
        re.IGNORECASE,
    ) and not re.search(r"(?:报错|失效|失败|崩溃|异常|无反应|crash|fail|broken|error)", combined, re.IGNORECASE):
        return "compat"
    if re.search(
        r"(?:报错|失效|失败|异常|无法|无反应|断网|不通|bug|crash|not\s+working|broken|exception|error)",
        combined,
        re.IGNORECASE,
    ):
        return "bug"
    if re.search(
        r"(?:功能建议|建议|希望增加|希望添加|新增|支持.*功能|feature\s*request|enhancement|proposal)",
        combined,
        re.IGNORECASE,
    ):
        return "enhancement"
    if re.search(r"(?:请问|如何|怎么配置|怎么用|使用咨询|组网|how\s+to|question)", combined, re.IGNORECASE):
        return "question"
    return None


def infer_issue_areas(title: str, body: str) -> list[str]:
    sections = parse_issue_form(body)
    found: list[str] = []

    area_field = _find_section(sections, "涉及功能模块", "所属功能模块", "Affected Feature Area", "Related Area")
    if area_field:
        for token, label in DROPDOWN_AREA_MAP:
            if token.casefold() in area_field.casefold() and label not in found:
                found.append(label)

    target_type = _find_section(sections, "适配类型", "Adaptation Type")
    if target_type:
        low_tt = target_type.casefold()
        if any(k in low_tt for k in ("qualcomm offload", "mtk", "hwnat", "ppe", "nss")):
            if "area/offload-nss" not in found:
                found.append("area/offload-nss")
        if any(k in low_tt for k in ("luci", "主题", "argon", "kucat", "material")):
            if "area/luci-ui" not in found:
                found.append("area/luci-ui")

    title_match = CONVENTIONAL_TITLE_RE.match((title or "").strip())
    if title_match and title_match.group("scope"):
        for lbl in SCOPE_TO_LABELS.get(title_match.group("scope").lower(), ()):
            if lbl.startswith("area/") and lbl not in found:
                found.append(lbl)

    user_text = f"{title or ''}\n{_extract_user_prose(body or '')}"
    for label, patterns in AREA_KEYWORD_RULES:
        if label in found:
            continue
        if any(re.search(pat, user_text, re.IGNORECASE) for pat in patterns):
            found.append(label)

    return found[:3]


def infer_issue_platforms(title: str, body: str) -> list[str]:
    sections = parse_issue_form(body)
    platforms: list[str] = []

    def add(lbl: str) -> None:
        if lbl not in platforms:
            platforms.append(lbl)

    # 1. Explicit structured dropdown from Bug Report form
    platform_field = _find_section(sections, "硬件加速与卸载平台", "Hardware Offload Platform")
    if platform_field:
        for token, label in DROPDOWN_PLATFORM_MAP:
            if token.casefold() in platform_field.casefold():
                add(label)

    # 2. Conventional title scope
    title_match = CONVENTIONAL_TITLE_RE.match((title or "").strip())
    if title_match and title_match.group("scope"):
        for lbl in SCOPE_TO_LABELS.get(title_match.group("scope").lower(), ()):
            if lbl.startswith("platform/"):
                add(lbl)

    # 3. Structured router/device field (or full user prose when free-form)
    device_field = _find_section(
        sections,
        "路由器型号",
        "Router Model",
        "路由器硬件",
        "Router Hardware",
        "路由器与环境信息",
        "Environment",
    )
    primary_text = f"{title or ''}\n{device_field}" if device_field else f"{title or ''}\n{_extract_user_prose(body or '')}"

    if PLATFORM_PPE_NSS_RE.search(primary_text):
        add("platform/ppe-nss")
    if PLATFORM_NSS_ECM_RE.search(primary_text):
        add("platform/nss-ecm")
    if PLATFORM_MTK_RE.search(primary_text):
        add("platform/mtk-hwnat")
    if PLATFORM_GENERIC_RE.search(primary_text):
        add("platform/generic")

    return platforms


@dataclass
class BugCompletenessResult:
    applicable: bool
    missing: list[str] = field(default_factory=list)


def evaluate_bug_completeness(
    title: str,
    body: str,
    effective_labels: set[str],
    author_association: str | None,
) -> BugCompletenessResult:
    if "bug" not in effective_labels or is_maintainer(author_association):
        return BugCompletenessResult(applicable=False)

    sections = parse_issue_form(body or "")
    missing: list[str] = []

    if sections:
        os_ver = _find_section(sections, "OpenSplit 版本", "OpenSplit Version")
        router_env = _find_section(sections, "路由器型号", "Router Model")
        desc = _find_section(sections, "问题描述", "Description")
        logs = _find_section(sections, "诊断输出与日志", "Diagnostics & Logs")

        if not os_ver or not router_env:
            missing.append("env")
        if not desc or len(re.sub(r"\s+", "", desc)) < 12:
            missing.append("description")
        has_logs = bool(logs and len(re.sub(r"\s+", "", logs)) >= 12)
        if not has_logs and not _body_has_diagnostic_evidence(body or ""):
            missing.append("logs")
    else:
        raw_text = _strip_empty_sections_text(body or "")
        compact_len = len(re.sub(r"\s+", "", raw_text))
        if compact_len < 15:
            missing.append("description")
        has_version = bool(
            re.search(
                r"(?:\bv?\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?\b|\bsnapshot\b|\b[0-9a-f]{7,40}\b)",
                f"{title}\n{raw_text}",
                re.IGNORECASE,
            )
        )
        has_device = bool(
            re.search(
                r"(?:openwrt|immortalwrt|qualcommax|ipq\d+|mediatek|filogic|x86_64|arm64|"
                r"ax9000|ax3600|ax6|mt6000|fw4|apk|opkg|luci)",
                f"{title}\n{raw_text}",
                re.IGNORECASE,
            )
        )
        if not (has_version and has_device):
            missing.append("env")
        if not _body_has_diagnostic_evidence(body or ""):
            missing.append("logs")

    return BugCompletenessResult(applicable=True, missing=missing)


def _body_has_diagnostic_evidence(body: str) -> bool:
    code_blocks = re.findall(r"```[^\n]*\n(.*?)```", body, flags=re.DOTALL)
    if any(len(block.strip()) >= 20 for block in code_blocks):
        return True
    if re.search(
        r"(?:Detected Stack|HW Offload Flows|opensplit\s+(?:nss-check|status)|"
        r"table\s+inet\s+opensplit|logread|ubus\s+call|conntrack|TypeError:|ReferenceError:|"
        r"github\.com/user-attachments|!\[[^\]]*\]\([^)]+\)|"
        r"\[OK\s*\]|\[WARN\s*\]|\[ERROR\s*\])",
        body,
        re.IGNORECASE,
    ):
        return True
    return False


def render_issue_triage_comment(
    *,
    lang: str,
    author: str,
    added_labels: list[str],
    completeness: BugCompletenessResult,
) -> str:
    label_badges = ", ".join(f"`{lbl}`" for lbl in added_labels) if added_labels else None
    if lang == "zh":
        lines = [
            f"👋 你好 @{author}，感谢提交反馈！OpenSplit 自动分诊机器人已完成初步检查：",
            "",
        ]
        if label_badges:
            lines.append(f"- **已自动添加标签**：{label_badges}")
        if completeness.applicable:
            if completeness.missing:
                lines.append("- **信息完整性**：⚠️ 缺少以下关键排查信息，已暂时标记 `needs-more-info`：")
                if "env" in completeness.missing:
                    lines.append("  - **环境信息**：OpenSplit 版本、路由器型号与 OpenWrt 版本 / Target（`apk` 或 `opkg`）")
                if "description" in completeness.missing:
                    lines.append("  - **复现说明**：更详细的异常现象、拓扑方式与复现步骤")
                if "logs" in completeness.missing:
                    lines.append(
                        "  - **诊断日志**：请贴出 `opensplit nss-check`、`opensplit status`、`logread -e opensplit` "
                        "输出或浏览器 Console 报错（注意脱敏公网 IP 与隐私信息）"
                    )
                lines.append("")
                lines.append(
                    "> 编辑主楼或直接回复补充信息后，机器人会自动移除 `needs-more-info` 标签并通知维护者。"
                )
            else:
                lines.append("- **信息完整性**：✅ 环境信息与诊断日志已提供，等待维护者排查。")
        else:
            lines.append("- **下一步**：维护者会尽快查看；如有补充诊断输出或截图，欢迎直接回复本 Issue。")
        return "\n".join(lines)

    lines = [
        f"👋 Hi @{author}, thanks for opening this issue! The OpenSplit triage bot ran an initial check:",
        "",
    ]
    if label_badges:
        lines.append(f"- **Auto-applied labels**: {label_badges}")
    if completeness.applicable:
        if completeness.missing:
            lines.append(
                "- **Report completeness**: ⚠️ Missing key details below — temporarily labeled `needs-more-info`:"
            )
            if "env" in completeness.missing:
                lines.append("  - **Environment**: OpenSplit version, router model & OpenWrt version / target (`apk` or `opkg`)")
            if "description" in completeness.missing:
                lines.append("  - **Reproduction details**: clearer description, topology, and steps to reproduce")
            if "logs" in completeness.missing:
                lines.append(
                    "  - **Logs / diagnostics**: attach `opensplit nss-check`, `opensplit status`, `logread -e opensplit`, "
                    "or browser Console errors (redact public IPs and private info)"
                )
            lines.append("")
            lines.append(
                "> Edit the issue or reply with the missing details and the bot will automatically remove `needs-more-info`."
            )
        else:
            lines.append("- **Report completeness**: ✅ Environment details and diagnostic logs look present.")
    else:
        lines.append("- **Next steps**: A maintainer will review this soon. Feel free to reply with any extra context or logs.")
    return "\n".join(lines)


def check_conventional_title(title: str) -> tuple[bool, str | None, str | None]:
    stripped = (title or "").strip()
    m = CONVENTIONAL_TITLE_RE.match(stripped)
    if not m:
        return False, None, None
    subject = m.group("subject").strip()
    if len(subject) < 3:
        return False, None, None
    return True, m.group("type"), m.group("scope")


def compute_pr_size_label(files: list[dict[str, Any]]) -> tuple[str, int]:
    total = 0
    for f in files:
        filename = str(f.get("filename") or "")
        low = filename.lower()
        if low in NON_COUNTED_SIZE_PATHS or low.endswith(NON_COUNTED_SIZE_SUFFIXES):
            continue
        additions = int(f.get("additions") or 0)
        deletions = int(f.get("deletions") or 0)
        total += additions + deletions

    if total < 20:
        return "size/XS", total
    if total < 100:
        return "size/S", total
    if total < 400:
        return "size/M", total
    if total < 1000:
        return "size/L", total
    return "size/XL", total


def infer_pr_labels(
    title: str,
    files: list[dict[str, Any]],
) -> tuple[list[str], str, int]:
    labels: list[str] = []

    def add(lbl: str) -> None:
        if lbl not in labels:
            labels.append(lbl)

    valid_title, cc_type, cc_scope = check_conventional_title(title)
    if valid_title:
        if cc_type == "feat":
            add("enhancement")
        elif cc_type == "fix":
            add("bug")
        elif cc_type == "docs":
            add("documentation")
        elif cc_type in {"ci", "build"}:
            add("area/ci-build")
        if cc_scope:
            for lbl in SCOPE_TO_LABELS.get(cc_scope.lower(), ()):
                add(lbl)

    for f in files:
        filename = str(f.get("filename") or "")
        for pattern, label in PR_PATH_RULES:
            if pattern.search(filename):
                add(label)

    size_label, changed_lines = compute_pr_size_label(files)
    add(size_label)
    return labels, size_label, changed_lines


def extract_linked_issues(pr_number: int, title: str, body: str) -> tuple[list[int], list[int]]:
    combined = f"{title or ''}\n{body or ''}"
    closing = sorted({int(m.group("num")) for m in CLOSING_ISSUE_RE.finditer(combined) if int(m.group("num")) != pr_number})
    mentioned = sorted({int(m.group("num")) for m in ANY_ISSUE_REF_RE.finditer(combined) if int(m.group("num")) != pr_number})
    return closing, mentioned


def render_pr_summary_comment(
    *,
    lang: str,
    author: str,
    pr_number: int,
    title: str,
    draft: bool,
    title_valid: bool,
    size_label: str,
    changed_lines: int,
    file_count: int,
    area_labels: list[str],
    closing_issues: list[int],
    mentioned_issues: list[int],
    files: list[dict[str, Any]],
) -> str:
    filenames = [str(f.get("filename") or "") for f in files]
    touched_shell = any(
        f.startswith("opensplit/files/usr/") or f.startswith("opensplit/files/etc/init.d/") or f.startswith("scripts/")
        for f in filenames
    )
    touched_tests = any(f.startswith("tests/") or ".test." in f for f in filenames)
    touched_frontend_src = any(f.startswith("frontend/src/") for f in filenames)
    touched_frontend_bundle = any(
        f.startswith("luci-app-opensplit/htdocs/luci-static/resources/opensplit/")
        for f in filenames
    )
    touched_rpcd_acl = any(
        f.startswith("opensplit/files/usr/libexec/rpcd/") or f.startswith("luci-app-opensplit/root/usr/share/rpcd/acl.d/")
        for f in filenames
    )
    touched_ci_or_make = any(
        f.startswith(".github/workflows/") or f.endswith("Makefile")
        for f in filenames
    )

    issue_refs = closing_issues or mentioned_issues
    issue_str = ", ".join(f"#{n}" for n in issue_refs) if issue_refs else None
    areas_str = ", ".join(f"`{a}`" for a in area_labels) if area_labels else None

    if lang == "zh":
        title_cell = (
            "✅ 符合 Conventional Commits"
            if title_valid
            else "⚠️ 建议修改为 `type(scope): summary`（如 `fix(nft): ...` / `feat(luci): ...`）"
        )
        linked_cell = (
            f"✅ {issue_str}"
            if closing_issues
            else (f"ℹ️ 提及 {issue_str}（如需合并后自动关闭可使用 `Fixes #N`）" if mentioned_issues else "ℹ️ 未关联 Issue")
        )
        draft_note = "（当前为 **Draft** 草稿状态）" if draft else ""
        lines = [
            f"👋 感谢 @{author} 提交 PR #{pr_number}！{draft_note}",
            "",
            "| 检查项 | 结果 |",
            "|---|---|",
            f"| **标题规范** | {title_cell} |",
            f"| **变更规模** | `{size_label}`（{file_count} 个文件，约 {changed_lines} 行源码变更） |",
            f"| **涉及模块** | {areas_str or '—'} |",
            f"| **关联 Issue** | {linked_cell} |",
        ]
        hints: list[str] = []
        if touched_shell and not touched_tests:
            hints.append("本次修改了核心 Shell 脚本但未包含 `tests/` 变更，请确认 `python3 tests/run_all.py` 通过并保持纯 POSIX `ash` + LF 换行符。")
        if touched_frontend_src and not touched_frontend_bundle:
            hints.append("检测到 `frontend/src/` 变更但未更新 `luci-app-opensplit/htdocs/luci-static/resources/opensplit/` 构建产物，请运行 `cd frontend && npm run build` 并一并提交（CI 会检查产物漂移）。")
        if touched_rpcd_acl:
            hints.append("检测到 `rpcd` 或 ACL 权限文件变更，请确认所有入参经过严格校验且最小化授权。")
        if touched_ci_or_make:
            hints.append("本次涉及 CI 工作流或 OpenWrt `Makefile` 打包配置，合并前请维护者重点审查。")
        if size_label == "size/XL":
            hints.append("本次 PR 改动较大（1000+ 行源码），建议在描述中拆分关键改动点方便 Review。")
        if hints:
            lines.append("")
            lines.append("**提示**：")
            for h in hints:
                lines.append(f"- {h}")
        lines.extend(
            [
                "",
                "<details>",
                "<summary>维护者快捷指令 / Maintainer Commands</summary>",
                "",
                "`/merge [squash|merge|rebase]` · `/triage` · `/label <name>` · `/unlabel <name>` · `/needs-info [reason]` · `/close [reason]` · `/reopen` · `/pin` · `/help`",
                "</details>",
            ]
        )
        return "\n".join(lines)

    title_cell = (
        "✅ Matches Conventional Commits"
        if title_valid
        else "⚠️ Please use `type(scope): summary` (e.g. `fix(nft): ...` / `feat(luci): ...`)"
    )
    linked_cell = (
        f"✅ {issue_str}"
        if closing_issues
        else (f"ℹ️ Mentions {issue_str} (use `Fixes #N` to auto-close on merge)" if mentioned_issues else "ℹ️ No linked issue")
    )
    draft_note = " (currently **Draft**)" if draft else ""
    lines = [
        f"👋 Thanks @{author} for opening PR #{pr_number}!{draft_note}",
        "",
        "| Check | Status |",
        "|---|---|",
        f"| **Title format** | {title_cell} |",
        f"| **Change size** | `{size_label}` ({file_count} files, ~{changed_lines} source lines changed) |",
        f"| **Areas** | {areas_str or '—'} |",
        f"| **Linked issue** | {linked_cell} |",
    ]
    hints = []
    if touched_shell and not touched_tests:
        hints.append("Core shell scripts changed without `tests/` updates — please verify `python3 tests/run_all.py` passes (pure POSIX `ash` + LF).")
    if touched_frontend_src and not touched_frontend_bundle:
        hints.append("`frontend/src/` changed without rebuilding `luci-app-opensplit/htdocs/luci-static/resources/opensplit/` — run `cd frontend && npm run build` and commit the bundle (CI enforces drift check).")
    if touched_rpcd_acl:
        hints.append("`rpcd` or ACL files changed — please verify strict input validation and least-privilege ubus grants.")
    if touched_ci_or_make:
        hints.append("CI workflow or OpenWrt `Makefile` changed — maintainer review required.")
    if size_label == "size/XL":
        hints.append("Large PR (1000+ source lines) — a concise walkthrough in the PR description helps reviewers.")
    if hints:
        lines.append("")
        lines.append("**Notes**:")
        for h in hints:
            lines.append(f"- {h}")
    lines.extend(
        [
            "",
            "<details>",
            "<summary>Maintainer Commands</summary>",
            "",
            "`/merge [squash|merge|rebase]` · `/triage` · `/label <name>` · `/unlabel <name>` · `/needs-info [reason]` · `/close [reason]` · `/reopen` · `/pin` · `/help`",
            "</details>",
        ]
    )
    return "\n".join(lines)


@dataclass(frozen=True)
class SlashCommand:
    name: str
    args: str


SUPPORTED_COMMANDS = frozenset(
    {
        "needs-info",
        "need-info",
        "more-info",
        "duplicate",
        "dup",
        "wontfix",
        "invalid",
        "close",
        "reopen",
        "label",
        "unlabel",
        "remove-label",
        "pin",
        "unpin",
        "triage",
        "merge",
        "help",
        "bot-help",
    }
)

BOT_SELF_CHECK_NAMES = frozenset(
    {
        "Issue & PR Triage Bot",
        "Maintainer Commands",
    }
)
ALLOWED_MERGE_METHODS = frozenset({"squash", "merge", "rebase"})


def parse_slash_commands(body: str) -> list[SlashCommand]:
    """Extract top-level slash commands from a comment, ignoring code blocks and quotes."""
    if not body:
        return []
    commands: list[SlashCommand] = []
    in_fence = False
    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not stripped or stripped.startswith(">"):
            continue
        m = re.match(r"^/([a-zA-Z][a-zA-Z0-9_-]*)(?:\s+(.*))?$", stripped)
        if not m:
            continue
        cmd = m.group(1).lower()
        if cmd in SUPPORTED_COMMANDS:
            commands.append(SlashCommand(name=cmd, args=(m.group(2) or "").strip()))
    return commands


def parse_label_args(raw_args: str) -> list[str]:
    if not raw_args:
        return []
    try:
        tokens = shlex.split(raw_args)
    except ValueError:
        tokens = raw_args.split()
    labels: list[str] = []
    for tok in tokens:
        for part in tok.split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in labels:
                labels.append(cleaned)
    return labels


def handle_issue_triage(
    client: GitHubClient,
    issue: dict[str, Any],
    *,
    action: str,
    force_comment: bool = False,
) -> None:
    if is_bot_user(issue.get("user")):
        return

    number = int(issue["number"])
    title = str(issue.get("title") or "")
    body = str(issue.get("body") or "")
    author = str(issue["user"]["login"])
    author_assoc = str(issue.get("author_association") or "")
    existing_labels = {str(lbl["name"]) for lbl in (issue.get("labels") or [])}

    labels_to_add: list[str] = []
    inferred_type = infer_issue_type(title, body, existing_labels)
    if inferred_type and inferred_type not in existing_labels:
        labels_to_add.append(inferred_type)

    for area in infer_issue_areas(title, body):
        if area not in existing_labels and area not in labels_to_add:
            labels_to_add.append(area)

    for platform in infer_issue_platforms(title, body):
        if platform not in existing_labels and platform not in labels_to_add:
            labels_to_add.append(platform)

    if action == "opened" and not is_maintainer(author_assoc) and "needs-triage" not in existing_labels:
        labels_to_add.append("needs-triage")

    effective_labels = existing_labels | set(labels_to_add)
    completeness = evaluate_bug_completeness(title, body, effective_labels, author_assoc)

    if completeness.applicable and completeness.missing:
        if "needs-more-info" not in existing_labels and "needs-more-info" not in labels_to_add:
            labels_to_add.append("needs-more-info")
    elif completeness.applicable and not completeness.missing and "needs-more-info" in existing_labels:
        client.remove_label(number, "needs-more-info")

    if labels_to_add:
        client.add_labels(number, labels_to_add)

    if action in {"opened", "reopened"} or force_comment or (action == "edited" and completeness.applicable):
        lang = detect_language(title, body)
        comment_body = render_issue_triage_comment(
            lang=lang,
            author=author,
            added_labels=[lbl for lbl in labels_to_add if lbl != "needs-triage"],
            completeness=completeness,
        )
        client.upsert_marked_comment(number, ISSUE_TRIAGE_MARKER, comment_body)


def format_bytes(num_bytes: int) -> str:
    size = max(0, int(num_bytes))
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    if size >= 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size} B"


def render_ci_status_block(
    *,
    lang: str,
    repo: str,
    head_sha: str,
    conclusion: str,
    run_id: int,
    run_url: str,
    artifacts: list[dict[str, Any]],
) -> str:
    short_sha = (head_sha or "")[:7]
    active = [a for a in artifacts if not a.get("expired")]
    pkg_artifacts = sorted(
        (a for a in active if str(a.get("name") or "").startswith("opensplit-")),
        key=lambda a: str(a.get("name") or ""),
    )

    def artifact_url(artifact: dict[str, Any]) -> str:
        return f"https://github.com/{repo}/actions/runs/{run_id}/artifacts/{artifact['id']}"

    if conclusion == "success":
        if pkg_artifacts:
            links = []
            for art in pkg_artifacts:
                name = str(art["name"])
                size = format_bytes(int(art.get("size_in_bytes") or 0))
                links.append(f"[`{name}` ({size})]({artifact_url(art)})")
            joined_links = " · ".join(links)
            line = (
                f"**CI 构建与测试包**（`{short_sha}`）：✅ 通过 · "
                f"📦 {joined_links} · "
                f"[查看构建日志]({run_url}) *(需登录 GitHub 下载)*"
                if lang == "zh"
                else f"**CI & Test Packages** (`{short_sha}`): ✅ Passed · "
                f"📦 {joined_links} · "
                f"[View run]({run_url}) *(GitHub login required)*"
            )
        else:
            line = (
                f"**CI 构建与测试包**（`{short_sha}`）：✅ 通过（本次无需构建 OpenWrt 软件包）· [查看构建日志]({run_url})"
                if lang == "zh"
                else f"**CI & Test Packages** (`{short_sha}`): ✅ Passed (SDK package build skipped for docs/bot changes) · [View run]({run_url})"
            )
    elif conclusion in {"failure", "timed_out", "action_required"}:
        line = (
            f"**CI 构建与测试包**（`{short_sha}`）：❌ 失败（`{conclusion}`）· [查看失败日志]({run_url})"
            if lang == "zh"
            else f"**CI & Test Packages** (`{short_sha}`): ❌ Failed (`{conclusion}`) · [View failure logs]({run_url})"
        )
    else:
        line = (
            f"**CI 构建与测试包**（`{short_sha}`）：ℹ️ 状态 `{conclusion}` · [查看构建日志]({run_url})"
            if lang == "zh"
            else f"**CI & Test Packages** (`{short_sha}`): ℹ️ Status `{conclusion}` · [View run]({run_url})"
        )

    return "\n".join(
        [
            CI_STATUS_START,
            f"<!-- opensplit-bot:ci-sha:{head_sha} -->",
            line,
            CI_STATUS_END,
        ]
    )


def extract_matching_ci_status_block(comment_body: str, expected_head_sha: str) -> str | None:
    if not expected_head_sha:
        return None
    m = re.search(
        rf"{re.escape(CI_STATUS_START)}.*?{re.escape(CI_STATUS_END)}",
        comment_body or "",
        flags=re.DOTALL,
    )
    if not m:
        return None
    block = m.group(0)
    if f"<!-- opensplit-bot:ci-sha:{expected_head_sha} -->" not in block:
        return None
    return block


def inject_ci_status_block(summary_body: str, ci_block: str) -> str:
    pattern = re.compile(
        rf"{re.escape(CI_STATUS_START)}.*?{re.escape(CI_STATUS_END)}",
        flags=re.DOTALL,
    )
    if pattern.search(summary_body):
        return pattern.sub(lambda _: ci_block, summary_body, count=1)
    if "\n<details>" in summary_body:
        return summary_body.replace("\n<details>", f"\n\n{ci_block}\n\n<details>", 1)
    return f"{summary_body.rstrip()}\n\n{ci_block}"


def resolve_prs_for_workflow_run(client: GitHubClient, workflow_run: dict[str, Any]) -> list[dict[str, Any]]:
    head_sha = str(workflow_run.get("head_sha") or "")
    direct_prs = workflow_run.get("pull_requests") or []
    resolved: list[dict[str, Any]] = []
    seen_numbers: set[int] = set()

    for ref in direct_prs:
        num = int(ref["number"])
        if num in seen_numbers:
            continue
        pr_obj = client.get_pull(num)
        if str(pr_obj.get("state") or "") == "open" and (
            not head_sha or str((pr_obj.get("head") or {}).get("sha") or "") == head_sha
        ):
            resolved.append(pr_obj)
            seen_numbers.add(num)

    if resolved or not head_sha:
        return resolved

    # Fork PRs leave workflow_run.pull_requests empty on GitHub; resolve via head owner:branch + SHA
    head_branch = str(workflow_run.get("head_branch") or "")
    head_owner = str(((workflow_run.get("head_repository") or {}).get("owner") or {}).get("login") or "")
    candidates: list[dict[str, Any]] = []
    if head_owner and head_branch:
        candidates = client.list_open_pulls(head=f"{head_owner}:{head_branch}")
    if not candidates:
        candidates = client.list_open_pulls()

    for pr_obj in candidates:
        num = int(pr_obj["number"])
        if num in seen_numbers:
            continue
        if str((pr_obj.get("head") or {}).get("sha") or "") == head_sha:
            resolved.append(pr_obj)
            seen_numbers.add(num)

    return resolved


def handle_pr_triage(
    client: GitHubClient,
    pr: dict[str, Any],
    *,
    action: str,
    ci_status_block: str | None = None,
) -> None:
    if is_bot_user(pr.get("user")):
        return

    number = int(pr["number"])
    title = str(pr.get("title") or "")
    body = str(pr.get("body") or "")
    author = str(pr["user"]["login"])
    draft = bool(pr.get("draft"))
    head_sha = str((pr.get("head") or {}).get("sha") or "")
    existing_labels = {str(lbl["name"]) for lbl in (pr.get("labels") or [])}

    files = client.list_pr_files(number)
    inferred_labels, size_label, changed_lines = infer_pr_labels(title, files)

    # Ensure size/* label is mutually exclusive
    for stale_size in SIZE_LABELS:
        if stale_size != size_label and stale_size in existing_labels:
            client.remove_label(number, stale_size)

    to_add = [lbl for lbl in inferred_labels if lbl not in existing_labels]
    if to_add:
        client.add_labels(number, to_add)

    # Auto-request review from repo owner on external non-draft PRs
    repo_owner = client.repo.split("/", 1)[0]
    requested = {str(u.get("login") or "").casefold() for u in (pr.get("requested_reviewers") or [])}
    if (
        action in {"opened", "ready_for_review"}
        and not draft
        and author.casefold() != repo_owner.casefold()
        and repo_owner.casefold() not in requested
    ):
        client.request_reviewers(number, [repo_owner])

    title_valid, _, _ = check_conventional_title(title)
    closing_issues, mentioned_issues = extract_linked_issues(number, title, body)
    area_labels = sorted(
        lbl for lbl in (existing_labels | set(inferred_labels))
        if lbl.startswith("area/") or lbl.startswith("platform/")
    )
    lang = detect_language(title, body)
    summary_body = render_pr_summary_comment(
        lang=lang,
        author=author,
        pr_number=number,
        title=title,
        draft=draft,
        title_valid=title_valid,
        size_label=size_label,
        changed_lines=changed_lines,
        file_count=len(files),
        area_labels=area_labels,
        closing_issues=closing_issues,
        mentioned_issues=mentioned_issues,
        files=files,
    )

    # Preserve same-SHA CI status block on non-synchronize edits, or inject freshly supplied block
    effective_ci_block = ci_status_block
    if effective_ci_block is None and head_sha:
        for comment in client.list_comments(number):
            existing_body = str(comment.get("body") or "")
            if PR_SUMMARY_MARKER in existing_body:
                effective_ci_block = extract_matching_ci_status_block(existing_body, head_sha)
                break
    if effective_ci_block:
        summary_body = inject_ci_status_block(summary_body, effective_ci_block)

    client.upsert_marked_comment(number, PR_SUMMARY_MARKER, summary_body)


def handle_workflow_run(client: GitHubClient, event: dict[str, Any]) -> None:
    if str(event.get("action") or "") != "completed":
        return
    workflow_run = event.get("workflow_run") or {}
    if str(workflow_run.get("event") or "") != "pull_request":
        return

    conclusion = str(workflow_run.get("conclusion") or "")
    if conclusion in {"", "cancelled", "skipped", "neutral"}:
        return

    run_id = int(workflow_run["id"])
    run_url = str(workflow_run.get("html_url") or f"https://github.com/{client.repo}/actions/runs/{run_id}")
    head_sha = str(workflow_run.get("head_sha") or "")

    prs = resolve_prs_for_workflow_run(client, workflow_run)
    if not prs:
        return

    artifacts = client.list_workflow_run_artifacts(run_id)
    for pr_obj in prs:
        if is_bot_user(pr_obj.get("user")):
            continue
        number = int(pr_obj["number"])
        lang = detect_language(str(pr_obj.get("title") or ""), str(pr_obj.get("body") or ""))
        ci_block = render_ci_status_block(
            lang=lang,
            repo=client.repo,
            head_sha=head_sha,
            conclusion=conclusion,
            run_id=run_id,
            run_url=run_url,
            artifacts=artifacts,
        )

        existing_comment = next(
            (c for c in client.list_comments(number) if PR_SUMMARY_MARKER in str(c.get("body") or "")),
            None,
        )
        if existing_comment is not None:
            updated = inject_ci_status_block(str(existing_comment.get("body") or ""), ci_block)
            if updated.strip() != str(existing_comment.get("body") or "").strip():
                client.update_comment(int(existing_comment["id"]), updated)
        else:
            handle_pr_triage(client, pr_obj, action="synchronize", ci_status_block=ci_block)


def handle_issue_comment(client: GitHubClient, event: dict[str, Any]) -> None:
    comment = event.get("comment") or {}
    issue = event.get("issue") or {}
    if is_bot_user(comment.get("user")):
        return

    number = int(issue["number"])
    comment_id = int(comment["id"])
    comment_body = str(comment.get("body") or "")
    comment_author = str(comment["user"]["login"])
    comment_assoc = str(comment.get("author_association") or "")
    issue_author = str((issue.get("user") or {}).get("login") or "")
    existing_labels = {str(lbl["name"]) for lbl in (issue.get("labels") or [])}
    is_pr = "pull_request" in issue
    lang = detect_language(str(issue.get("title") or ""), f"{issue.get('body') or ''}\n{comment_body}")

    # 1. If issue author replies while labeled needs-more-info, clear needs-more-info automatically
    if (
        not is_pr
        and "needs-more-info" in existing_labels
        and comment_author.casefold() == issue_author.casefold()
        and not parse_slash_commands(comment_body)
    ):
        meaningful = re.sub(r"\s+", "", comment_body)
        if len(meaningful) >= 12 or _body_has_diagnostic_evidence(comment_body):
            client.remove_label(number, "needs-more-info")
            if "needs-triage" not in existing_labels:
                client.add_labels(number, ["needs-triage"])
            client.add_comment_reaction(comment_id, "eyes")

    # 2. Maintainer slash commands
    commands = parse_slash_commands(comment_body)
    if not commands or not is_maintainer(comment_assoc):
        return

    any_ok = False
    any_err = False
    for cmd in commands:
        ok = _execute_slash_command(
            client=client,
            cmd=cmd,
            number=number,
            issue=issue,
            is_pr=is_pr,
            lang=lang,
        )
        if ok:
            any_ok = True
        else:
            any_err = True

    if any_err and not any_ok:
        client.add_comment_reaction(comment_id, "confused")
    elif any_ok:
        client.add_comment_reaction(comment_id, "rocket")


def _execute_slash_command(
    *,
    client: GitHubClient,
    cmd: SlashCommand,
    number: int,
    issue: dict[str, Any],
    is_pr: bool,
    lang: str,
) -> bool:
    name = cmd.name
    args = cmd.args

    if name in {"needs-info", "need-info", "more-info"}:
        client.add_labels(number, ["needs-more-info"])
        client.remove_label(number, "needs-triage")
        if lang == "zh":
            msg = (
                f"需要补充更多信息以便继续排查：{args}\n\n"
                if args
                else "请补充完整路由器型号、OpenWrt 版本以及 `opensplit nss-check` / `opensplit status` / `logread -e opensplit` 诊断输出以便继续排查。\n\n"
            )
            msg += "> 回复补充信息后，机器人会自动移除 `needs-more-info` 标签。"
        else:
            msg = (
                f"Additional information is needed to continue investigating: {args}\n\n"
                if args
                else "Please provide your router model, OpenWrt version, and `opensplit nss-check` / `opensplit status` / `logread -e opensplit` outputs so we can investigate.\n\n"
            )
            msg += "> Once you reply with the requested details, the bot will automatically remove `needs-more-info`."
        client.create_comment(number, msg)
        return True

    if name in {"duplicate", "dup"}:
        m = re.search(r"#?(\d+)", args)
        if not m:
            hint = "用法：`/duplicate #123`" if lang == "zh" else "Usage: `/duplicate #123`"
            client.create_comment(number, hint)
            return False
        target = int(m.group(1))
        client.add_labels(number, ["duplicate"])
        client.remove_label(number, "needs-triage")
        msg = (
            f"此问题与 #{target} 重复，后续进展请移步 #{target} 跟进。"
            if lang == "zh"
            else f"Closing as a duplicate of #{target}. Please follow further updates there."
        )
        client.create_comment(number, msg)
        client.update_issue_state(number, "closed", None if is_pr else "duplicate")
        return True

    if name == "wontfix":
        client.add_labels(number, ["wontfix"])
        client.remove_label(number, "needs-triage")
        if args:
            msg = (
                f"标记为 `wontfix` 并关闭：{args}"
                if lang == "zh"
                else f"Closing as `wontfix`: {args}"
            )
            client.create_comment(number, msg)
        client.update_issue_state(number, "closed", None if is_pr else "not_planned")
        return True

    if name == "invalid":
        client.add_labels(number, ["invalid"])
        client.remove_label(number, "needs-triage")
        if args:
            msg = (
                f"标记为 `invalid` 并关闭：{args}"
                if lang == "zh"
                else f"Closing as `invalid`: {args}"
            )
            client.create_comment(number, msg)
        client.update_issue_state(number, "closed", None if is_pr else "not_planned")
        return True

    if name == "close":
        reason: str | None = None if is_pr else "completed"
        note = args
        if not is_pr and args:
            first, _, rest = args.partition(" ")
            if first.lower() in {"completed", "not_planned", "not-planned"}:
                reason = "not_planned" if first.lower().startswith("not") else "completed"
                note = rest.strip()
        if note:
            client.create_comment(number, note)
        client.remove_label(number, "needs-triage")
        client.update_issue_state(number, "closed", reason)
        return True

    if name == "reopen":
        client.update_issue_state(number, "open")
        client.remove_label(number, "stale")
        return True

    if name == "label":
        requested = parse_label_args(args)
        if not requested:
            hint = "用法：`/label bug area/luci-ui`" if lang == "zh" else "Usage: `/label bug area/luci-ui`"
            client.create_comment(number, hint)
            return False
        repo_labels = client.get_repo_labels_map()
        valid: list[str] = []
        unknown: list[str] = []
        for item in requested:
            canonical = repo_labels.get(item.casefold())
            if canonical:
                valid.append(canonical)
            else:
                unknown.append(item)
        if valid:
            client.add_labels(number, valid)
            if any(lbl in TYPE_LABELS for lbl in valid):
                client.remove_label(number, "needs-triage")
        if unknown:
            bad_str = ", ".join(f"`{u}`" for u in unknown)
            msg = (
                f"⚠️ 未找到仓库标签：{bad_str}（请先确认 `.github/labels.json` 中是否存在）。"
                if lang == "zh"
                else f"⚠️ Unknown repository label(s): {bad_str} (check `.github/labels.json`)."
            )
            client.create_comment(number, msg)
        return bool(valid)

    if name in {"unlabel", "remove-label"}:
        requested = parse_label_args(args)
        if not requested:
            hint = "用法：`/unlabel needs-more-info`" if lang == "zh" else "Usage: `/unlabel needs-more-info`"
            client.create_comment(number, hint)
            return False
        repo_labels = client.get_repo_labels_map()
        for item in requested:
            canonical = repo_labels.get(item.casefold(), item)
            client.remove_label(number, canonical)
        return True

    if name == "pin":
        client.add_labels(number, ["pinned"])
        client.remove_label(number, "stale")
        return True

    if name == "unpin":
        client.remove_label(number, "pinned")
        return True

    if name == "triage":
        if is_pr:
            pr_obj = client.get_pull(number)
            handle_pr_triage(client, pr_obj, action="synchronize")
        else:
            issue_obj = client.get_issue(number)
            handle_issue_triage(client, issue_obj, action="edited", force_comment=True)
        return True

    if name == "merge":
        if not is_pr:
            msg = "⚠️ `/merge` 仅支持在 Pull Request 中使用。" if lang == "zh" else "⚠️ `/merge` can only be used on a Pull Request."
            client.create_comment(number, msg)
            return False

        method = (args.split()[0].lower() if args else "squash")
        if method not in ALLOWED_MERGE_METHODS:
            msg = (
                f"⚠️ 不支持的合并方式 `{method}`，可选：`squash`（默认）、`merge`、`rebase`。"
                if lang == "zh"
                else f"⚠️ Unsupported merge method `{method}`. Allowed: `squash` (default), `merge`, `rebase`."
            )
            client.create_comment(number, msg)
            return False

        pr_obj = client.get_pull(number)
        if str(pr_obj.get("state") or "") != "open" or pr_obj.get("merged"):
            msg = "⚠️ 该 PR 已关闭或已合并，无需重复操作。" if lang == "zh" else "⚠️ This PR is already closed or merged."
            client.create_comment(number, msg)
            return False
        if pr_obj.get("draft"):
            msg = "⚠️ 该 PR 仍为 Draft 状态，请先标记为 Ready for review 后再 `/merge`。" if lang == "zh" else "⚠️ This PR is still a Draft. Mark it Ready for review before running `/merge`."
            client.create_comment(number, msg)
            return False

        title = str(pr_obj.get("title") or "")
        title_valid, _, _ = check_conventional_title(title)
        if not title_valid:
            msg = (
                "⚠️ PR 标题不符合 Conventional Commits 规范，请修正标题后再执行 `/merge`。"
                if lang == "zh"
                else "⚠️ PR title does not follow Conventional Commits. Fix the title before running `/merge`."
            )
            client.create_comment(number, msg)
            return False

        if pr_obj.get("mergeable") is False or str(pr_obj.get("mergeable_state") or "") == "dirty":
            msg = "⚠️ 该 PR 存在合并冲突，请解决冲突后再执行 `/merge`。" if lang == "zh" else "⚠️ This PR has merge conflicts. Resolve conflicts before running `/merge`."
            client.create_comment(number, msg)
            return False

        head_sha = str((pr_obj.get("head") or {}).get("sha") or "")
        check_runs = [
            r for r in client.list_commit_check_runs(head_sha)
            if str(r.get("name") or "") not in BOT_SELF_CHECK_NAMES
        ]
        pending_or_failed = [
            f"`{r.get('name')}` ({r.get('status')}/{r.get('conclusion') or 'pending'})"
            for r in check_runs
            if str(r.get("status") or "") != "completed"
            or str(r.get("conclusion") or "") not in {"success", "neutral", "skipped"}
        ]
        if not check_runs:
            msg = (
                f"⚠️ 提交 `{head_sha[:7]}` 尚未产生 CI 检查结果，为安全起见暂不合并。"
                if lang == "zh"
                else f"⚠️ No CI check runs found for `{head_sha[:7]}`; refusing to merge."
            )
            client.create_comment(number, msg)
            return False
        if pending_or_failed:
            joined = ", ".join(pending_or_failed)
            msg = (
                f"⚠️ 存在未通过或进行中的检查项：{joined}，请等待全部绿灯后再执行 `/merge`。"
                if lang == "zh"
                else f"⚠️ Refusing to merge while checks are failing or in progress: {joined}."
            )
            client.create_comment(number, msg)
            return False

        ok, detail = client.merge_pull_request(number, head_sha=head_sha, merge_method=method)
        if not ok:
            msg = (
                f"⚠️ 合并失败：{detail}"
                if lang == "zh"
                else f"⚠️ Merge failed: {detail}"
            )
            client.create_comment(number, msg)
            return False

        short_merged = detail[:7] if detail else ""
        msg = (
            f"🎉 已通过机器人以 `{method}` 方式合并 PR #{number}" + (f"（`{short_merged}`）。" if short_merged else "。")
            if lang == "zh"
            else f"🎉 Merged PR #{number} via `{method}`" + (f" (`{short_merged}`)." if short_merged else ".")
        )
        client.create_comment(number, msg)
        return True

    if name in {"help", "bot-help"}:
        help_text = (
            "### 🤖 OpenSplit 维护者机器人指令\n\n"
            "| 指令 | 作用 |\n"
            "|---|---|\n"
            "| `/needs-info [说明]` | 标记 `needs-more-info` 并提醒作者补充诊断日志/环境信息 |\n"
            "| `/duplicate #N` | 标记 `duplicate`、关联原 Issue 并关闭 |\n"
            "| `/wontfix [原因]` | 标记 `wontfix` 并以 `not_planned` 关闭 |\n"
            "| `/invalid [原因]` | 标记 `invalid` 并以 `not_planned` 关闭 |\n"
            "| `/close [completed\\|not_planned] [说明]` | 关闭当前 Issue / PR |\n"
            "| `/reopen` | 重新打开并移除 `stale` 标签 |\n"
            "| `/label <标签...>` / `/unlabel <标签...>` | 添加或移除已有仓库标签（含空格请加引号） |\n"
            "| `/pin` / `/unpin` | 添加或移除 `pinned`（免于 Stale 自动关闭） |\n"
            "| `/triage` | 重新执行自动打标与机器人摘要刷新 |\n"
            "| `/merge [squash\\|merge\\|rebase]` | 校验标题与全部 CI 绿灯后自动合并 PR（默认 `squash`） |"
            if lang == "zh"
            else "### 🤖 OpenSplit Maintainer Bot Commands\n\n"
            "| Command | Action |\n"
            "|---|---|\n"
            "| `/needs-info [reason]` | Add `needs-more-info` and ask author for diagnostics/environment |\n"
            "| `/duplicate #N` | Mark as duplicate of `#N` and close |\n"
            "| `/wontfix [reason]` | Label `wontfix` and close as `not_planned` |\n"
            "| `/invalid [reason]` | Label `invalid` and close as `not_planned` |\n"
            "| `/close [completed\\|not_planned] [reason]` | Close the issue or PR |\n"
            "| `/reopen` | Reopen and remove `stale` |\n"
            "| `/label <labels...>` / `/unlabel <labels...>` | Add or remove repository labels |\n"
            "| `/pin` / `/unpin` | Toggle `pinned` (exempt from stale auto-close) |\n"
            "| `/triage` | Re-run auto-labeling and refresh the bot summary comment |\n"
            "| `/merge [squash\\|merge\\|rebase]` | Merge PR after verifying title & green CI checks (default `squash`) |"
        )
        client.create_comment(number, help_text)
        return True

    return False


def run_pr_title_check(event: dict[str, Any]) -> int:
    pr = event.get("pull_request") or {}
    title = str(pr.get("title") or "")
    draft = bool(pr.get("draft"))
    valid, cc_type, cc_scope = check_conventional_title(title)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if valid:
        scope_part = f"({cc_scope})" if cc_scope else ""
        msg = f"PR title matches Conventional Commits: `{cc_type}{scope_part}` — `{title}`"
        print(msg)
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(f"### PR Title Check\n- ✅ {msg}\n")
        return 0

    guidance = (
        f"PR title '{title}' does not follow Conventional Commits "
        "(expected: `feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert(optional-scope): description`, "
        "e.g. `fix(nft): preserve fwmark across IPv6 failover`)."
    )
    if draft:
        print(f"::warning::{guidance} (allowed while PR is Draft)")
        if summary_path:
            with open(summary_path, "a", encoding="utf-8") as fh:
                fh.write(f"### PR Title Check\n- ⚠️ {guidance}\n- Allowed while PR is in **Draft** status.\n")
        return 0

    print(f"::error::{guidance}")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(f"### PR Title Check\n- ❌ {guidance}\n")
    return 1


def dispatch_event(client: GitHubClient, event_name: str, event: dict[str, Any]) -> None:
    action = str(event.get("action") or "")
    if event_name == "issues":
        if action in {"opened", "edited", "reopened"}:
            handle_issue_triage(client, event["issue"], action=action)
    elif event_name in {"pull_request_target", "pull_request"}:
        if action in {"opened", "edited", "reopened", "synchronize", "ready_for_review"}:
            handle_pr_triage(client, event["pull_request"], action=action)
    elif event_name == "issue_comment":
        if action == "created":
            handle_issue_comment(client, event)
    elif event_name == "workflow_run":
        handle_workflow_run(client, event)
    else:
        print(f"Ignoring unsupported event: {event_name} ({action})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenSplit Issue/PR automation bot")
    parser.add_argument(
        "--check-pr-title",
        action="store_true",
        help="Validate pull_request.title against Conventional Commits and exit non-zero on non-draft violation",
    )
    parser.add_argument(
        "--event-name",
        default=os.environ.get("GITHUB_EVENT_NAME", ""),
        help="GitHub Actions event name",
    )
    parser.add_argument(
        "--event-path",
        default=os.environ.get("GITHUB_EVENT_PATH", ""),
        help="Path to GitHub Actions event JSON payload",
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="owner/repo",
    )
    args = parser.parse_args(argv)

    if not args.event_path:
        raise BotApiError("Missing --event-path or GITHUB_EVENT_PATH.")
    event = json.loads(Path(args.event_path).read_text(encoding="utf-8"))

    if args.check_pr_title:
        return run_pr_title_check(event)

    if not args.repo:
        raise BotApiError("Missing --repo or GITHUB_REPOSITORY.")
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token:
        raise BotApiError("Missing GITHUB_TOKEN or GH_TOKEN environment variable.")

    client = GitHubClient(repo=args.repo, token=token)
    dispatch_event(client, args.event_name, event)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BotApiError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        raise SystemExit(1)

#!/usr/bin/env python3
"""Unit tests for .github/scripts/repo_bot.py and .github/scripts/sync_labels.py."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import repo_bot  # noqa: E402
import sync_labels  # noqa: E402


class FakeGitHubClient(repo_bot.GitHubClient):
    """In-memory stand-in for GitHubClient that records all API writes."""

    def __init__(
        self,
        *,
        repo: str = "799953468/luci-app-opensplit",
        repo_labels: list[str] | None = None,
        pr_files: dict[int, list[dict[str, Any]]] | None = None,
        issues: dict[int, dict[str, Any]] | None = None,
        pulls: dict[int, dict[str, Any]] | None = None,
        run_artifacts: dict[int, list[dict[str, Any]]] | None = None,
        commit_check_runs: dict[str, list[dict[str, Any]]] | None = None,
        reject_duplicate_reason: bool = False,
    ) -> None:
        super().__init__(repo=repo, token="fake-token")
        specs = sync_labels.load_label_specs(REPO_ROOT / ".github/labels.json")
        self.repo_labels = repo_labels if repo_labels is not None else [s.name for s in specs]
        self.pr_files = pr_files or {}
        self.issues = issues or {}
        self.pulls = pulls or {}
        self.run_artifacts = run_artifacts or {}
        self.commit_check_runs = commit_check_runs or {}
        self.reject_duplicate_reason = reject_duplicate_reason

        self.added_labels: list[tuple[int, list[str]]] = []
        self.removed_labels: list[tuple[int, str]] = []
        self.comments: dict[int, list[dict[str, Any]]] = {}
        self.reactions: list[tuple[int, str]] = []
        self.state_updates: list[tuple[int, str, str | None]] = []
        self.requested_reviewers: list[tuple[int, list[str]]] = []
        self.merged_prs: list[tuple[int, str, str]] = []
        self._next_comment_id = 100

    def get_repo_labels_map(self) -> dict[str, str]:
        return {name.casefold(): name for name in self.repo_labels}

    def get_issue(self, number: int) -> dict[str, Any]:
        return self.issues[number]

    def get_pull(self, number: int) -> dict[str, Any]:
        return self.pulls[number]

    def list_open_pulls(self, *, head: str | None = None) -> list[dict[str, Any]]:
        open_prs = [pr for pr in self.pulls.values() if pr.get("state", "open") == "open"]
        if not head:
            return open_prs
        owner, _, branch = head.partition(":")
        return [
            pr
            for pr in open_prs
            if str((pr.get("head") or {}).get("ref") or "") == branch
            and str((((pr.get("head") or {}).get("repo") or {}).get("owner") or {}).get("login") or "").casefold()
            == owner.casefold()
        ]

    def list_workflow_run_artifacts(self, run_id: int) -> list[dict[str, Any]]:
        return list(self.run_artifacts.get(run_id, []))

    def list_commit_check_runs(self, sha: str) -> list[dict[str, Any]]:
        return list(self.commit_check_runs.get(sha, []))

    def merge_pull_request(
        self,
        pr_number: int,
        *,
        head_sha: str,
        merge_method: str = "squash",
    ) -> tuple[bool, str]:
        self.merged_prs.append((pr_number, head_sha, merge_method))
        return True, "deadbeef1234567890"

    def list_pr_files(self, pr_number: int) -> list[dict[str, Any]]:
        return list(self.pr_files.get(pr_number, []))

    def add_labels(self, number: int, labels: list[str]) -> list[str]:
        unique = [lbl for lbl in dict.fromkeys(labels) if lbl]
        if unique:
            self.added_labels.append((number, unique))
        return unique

    def remove_label(self, number: int, label: str) -> None:
        self.removed_labels.append((number, label))

    def list_comments(self, number: int) -> list[dict[str, Any]]:
        return list(self.comments.get(number, []))

    def create_comment(self, number: int, body: str) -> dict[str, Any]:
        self._next_comment_id += 1
        comment = {"id": self._next_comment_id, "body": body}
        self.comments.setdefault(number, []).append(comment)
        return comment

    def update_comment(self, comment_id: int, body: str) -> dict[str, Any]:
        for items in self.comments.values():
            for item in items:
                if item["id"] == comment_id:
                    item["body"] = body
                    return item
        raise AssertionError(f"Comment {comment_id} not found")

    def add_comment_reaction(self, comment_id: int, reaction: str) -> None:
        self.reactions.append((comment_id, reaction))

    def update_issue_state(
        self,
        number: int,
        state: str,
        state_reason: str | None = None,
    ) -> None:
        if self.reject_duplicate_reason and state_reason == "duplicate":
            self.state_updates.append((number, state, "not_planned"))
            return
        self.state_updates.append((number, state, state_reason))

    def request_reviewers(self, pr_number: int, reviewers: list[str]) -> None:
        self.requested_reviewers.append((pr_number, list(reviewers)))


class LabelSyncTests(unittest.TestCase):
    def test_labels_json_valid_and_sync_plan(self) -> None:
        specs = sync_labels.load_label_specs(REPO_ROOT / ".github/labels.json")
        self.assertGreaterEqual(len(specs), 25)
        names = {s.name for s in specs}
        for required in (
            "bug",
            "enhancement",
            "compat",
            "needs-triage",
            "needs-more-info",
            "stale",
            "pinned",
            "area/nft-routing",
            "area/offload-nss",
            "area/watchdog",
            "area/geo-dns",
            "area/rpcd-uci",
            "area/luci-ui",
            "area/ci-build",
            "platform/ppe-nss",
            "platform/nss-ecm",
            "platform/mtk-hwnat",
            "platform/generic",
            "size/XS",
            "size/XL",
        ):
            self.assertIn(required, names)

        existing = [
            {"name": "Bug", "color": "D73A4A", "description": "Old description"},
            {"name": "stale", "color": "cccccc", "description": "No recent activity / 长期无响应"},
            {"name": "custom-manual", "color": "112233", "description": "Keep by default"},
        ]
        plan = sync_labels.compute_sync_plan(specs, existing, prune=False)
        self.assertEqual(plan.to_delete, [])
        self.assertIn("stale", plan.unchanged)
        self.assertTrue(any(cur == "Bug" and sp.name == "bug" for cur, sp in plan.to_update))

        pruned_plan = sync_labels.compute_sync_plan(specs, existing, prune=True)
        self.assertEqual(pruned_plan.to_delete, ["custom-manual"])


class LanguageAndLabelInferenceTests(unittest.TestCase):
    def test_english_bug_in_bilingual_form_detected_as_en(self) -> None:
        body = """### OpenSplit 版本 / OpenSplit Version

v1.2.0

### 路由器型号与 OpenWrt 版本 / Router Model & OpenWrt Version

Xiaomi AX9000 / OpenWrt SNAPSHOT (qualcommax/ipq807x)

### 问题描述与复现步骤 / Description & Steps to Reproduce

Flow inspector modal shows empty rows when conntrack is not installed.

### 提交前确认 / Pre-submission Checklist

- [x] 已运行 `opensplit nss-check` 检查硬件卸载与依赖 / Ran `opensplit nss-check` to verify dependencies and offload state
"""
        self.assertEqual(
            repo_bot.detect_language("Flow inspector empty without conntrack", body),
            "en",
        )

    def test_chinese_bug_and_short_title_detected_as_zh(self) -> None:
        self.assertEqual(repo_bot.detect_language("LuCI 弹窗无反应", ""), "zh")
        self.assertEqual(
            repo_bot.detect_language("fix(nft): IPv6 旁路网关切换后路由丢失", "AX9000"),
            "zh",
        )

    def test_platform_inference_distinguishes_ppe_mtk_and_generic(self) -> None:
        mtk_body = """### 适配类型 / Adaptation Type

联发科 HWNAT / WED / 其他硬件加速适配 (MTK / Other Offload)

### 路由器硬件与 OpenWrt Target / Router Hardware & Target

GL-MT6000 (mediatek/filogic)

### 现状、期望行为与诊断输出 / Current Behavior, Expected Behavior & Diagnostics

希望在 MediaTek Filogic WED 环境下支持硬件卸载检测。
"""
        self.assertEqual(
            repo_bot.infer_issue_platforms("Filogic HWNAT 适配", mtk_body),
            ["platform/mtk-hwnat"],
        )
        self.assertEqual(
            repo_bot.infer_issue_areas("Filogic HWNAT 适配", mtk_body),
            ["area/offload-nss"],
        )

        x86_platforms = repo_bot.infer_issue_platforms(
            "x86_64 OpenWrt 24.10 single-arm question",
            "Running OpenWrt 24.10.8 on x86_64 soft router with software flowtable.",
        )
        self.assertEqual(x86_platforms, ["platform/generic"])

    def test_short_keyword_boundaries_prevent_false_positives(self) -> None:
        areas = repo_bot.infer_issue_areas(
            "GitHub Actions workflow fails on OpenWrt SDK 25.12",
            "Packaging .apk fails during feed install in workflow.",
        )
        self.assertIn("area/ci-build", areas)
        self.assertNotIn("area/luci-ui", areas)


class IssueTriageWorkflowTests(unittest.TestCase):
    def test_bug_missing_logs_gets_needs_more_info_then_clears_on_edit(self) -> None:
        client = FakeGitHubClient()
        issue_missing_logs = {
            "number": 21,
            "title": "Add Gateway modal button not responding on Bootstrap theme",
            "body": """### OpenSplit 版本 / OpenSplit Version

v1.1.0

### 路由器型号与 OpenWrt 版本 / Router Model & OpenWrt Version

Xiaomi AX9000 / OpenWrt SNAPSHOT (qualcommax/ipq807x)

### 硬件加速与卸载平台 / Hardware Offload Platform

高通 PPE + NSS (qualcommax / fw4 HW offload + Wi-Fi NSS)

### 涉及功能模块 / Affected Feature Area

LuCI 网页界面 / 弹窗交互 / 主题兼容 (LuCI UI)

### 问题描述与复现步骤 / Description & Steps to Reproduce

Clicking Add Gateway button in LuCI Bootstrap theme does not open the dialog.

### 诊断输出与日志 / Diagnostics & Logs

_No response_
""",
            "user": {"login": "tester01", "type": "User"},
            "author_association": "NONE",
            "labels": [{"name": "bug"}, {"name": "needs-triage"}],
        }

        repo_bot.handle_issue_triage(client, issue_missing_logs, action="opened")
        all_added = [lbl for _, batch in client.added_labels for lbl in batch]
        self.assertIn("area/luci-ui", all_added)
        self.assertIn("platform/ppe-nss", all_added)
        self.assertIn("needs-more-info", all_added)
        self.assertEqual(len(client.comments[21]), 1)
        self.assertIn("Missing key details", client.comments[21][0]["body"])

        issue_with_logs = dict(issue_missing_logs)
        issue_with_logs["labels"] = [
            {"name": "bug"},
            {"name": "needs-triage"},
            {"name": "area/luci-ui"},
            {"name": "platform/ppe-nss"},
            {"name": "needs-more-info"},
        ]
        issue_with_logs["body"] = issue_missing_logs["body"].replace(
            "_No response_",
            "```\nDetected Stack  : ppe-nss\nHW Offload Flows: 247\n```",
        )
        repo_bot.handle_issue_triage(client, issue_with_logs, action="edited")
        self.assertIn((21, "needs-more-info"), client.removed_labels)
        self.assertEqual(len(client.comments[21]), 1)
        self.assertIn("look present", client.comments[21][0]["body"])

    def test_author_reply_clears_needs_more_info(self) -> None:
        client = FakeGitHubClient()
        event = {
            "action": "created",
            "issue": {
                "number": 22,
                "title": "故障切换未清理旧连接",
                "body": "没有贴日志",
                "user": {"login": "alice", "type": "User"},
                "labels": [{"name": "bug"}, {"name": "needs-more-info"}],
            },
            "comment": {
                "id": 501,
                "body": "补充诊断：[WARN] conntrack_cli not installed; Detected Stack : ppe-nss",
                "user": {"login": "alice", "type": "User"},
                "author_association": "NONE",
            },
        }
        repo_bot.handle_issue_comment(client, event)
        self.assertIn((22, "needs-more-info"), client.removed_labels)
        self.assertIn((22, ["needs-triage"]), client.added_labels)
        self.assertIn((501, "eyes"), client.reactions)

    def test_maintainer_bug_skips_needs_more_info(self) -> None:
        client = FakeGitHubClient()
        issue = {
            "number": 23,
            "title": "fix(watchdog): guard empty RTT sample on tmpfs restart",
            "body": "Internal tracking note.",
            "user": {"login": "799953468", "type": "User"},
            "author_association": "OWNER",
            "labels": [],
        }
        repo_bot.handle_issue_triage(client, issue, action="opened")
        all_added = [lbl for _, batch in client.added_labels for lbl in batch]
        self.assertIn("bug", all_added)
        self.assertIn("area/watchdog", all_added)
        self.assertNotIn("needs-more-info", all_added)
        self.assertNotIn("needs-triage", all_added)


class PullRequestBotTests(unittest.TestCase):
    def test_pr_triage_labels_size_bundle_exclusion_and_drift_hint(self) -> None:
        files_no_bundle = [
            {
                "filename": "frontend/src/components/FlowsModal.tsx",
                "additions": 45,
                "deletions": 10,
            },
            {
                "filename": "opensplit/files/usr/libexec/rpcd/opensplit",
                "additions": 20,
                "deletions": 5,
            },
            {
                "filename": "frontend/package-lock.json",
                "additions": 4000,
                "deletions": 0,
            },
        ]
        client = FakeGitHubClient(pr_files={16: files_no_bundle})
        pr = {
            "number": 16,
            "title": "feat(luci): add hardware offload flow inspector (#15)",
            "body": "Closes #15\n\nAdds live conntrack flow inspector modal.",
            "draft": False,
            "user": {"login": "contributor", "type": "User"},
            "labels": [],
            "requested_reviewers": [],
        }
        repo_bot.handle_pr_triage(client, pr, action="opened")

        added = [lbl for _, batch in client.added_labels for lbl in batch]
        self.assertIn("enhancement", added)
        self.assertIn("area/luci-ui", added)
        self.assertIn("area/rpcd-uci", added)
        self.assertIn("size/S", added)  # package-lock.json ignored -> 80 lines => size/S
        self.assertEqual(client.requested_reviewers, [(16, ["799953468"])])
        self.assertEqual(len(client.comments[16]), 1)
        self.assertIn("npm run build", client.comments[16][0]["body"])
        self.assertIn("rpcd", client.comments[16][0]["body"])
        self.assertIn("#15", client.comments[16][0]["body"])

        # Push built bundle + larger code diff -> bundle ignored for size, size updated in-place
        client.pr_files[16] = [
            {
                "filename": "frontend/src/components/FlowsModal.tsx",
                "additions": 420,
                "deletions": 30,
            },
            {
                "filename": "luci-app-opensplit/htdocs/luci-static/resources/opensplit/opensplit-ui.js",
                "additions": 9000,
                "deletions": 8500,
            },
            {
                "filename": "tests/test_rpcd_luci.py",
                "additions": 80,
                "deletions": 0,
            },
        ]
        pr["labels"] = [{"name": lbl} for lbl in added]
        repo_bot.handle_pr_triage(client, pr, action="synchronize")
        self.assertIn((16, "size/S"), client.removed_labels)
        latest_added = client.added_labels[-1][1]
        self.assertIn("size/L", latest_added)  # opensplit-ui.js excluded -> 530 lines => size/L
        self.assertEqual(len(client.comments[16]), 1)
        self.assertNotIn("npm run build", client.comments[16][0]["body"])

    def test_pr_title_check_modes(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(
                repo_bot.run_pr_title_check(
                    {"pull_request": {"title": "fix(nft): keep fwmark on IPv6 failover", "draft": False}}
                ),
                0,
            )
            self.assertEqual(
                repo_bot.run_pr_title_check({"pull_request": {"title": "Update stuff", "draft": False}}),
                1,
            )
            self.assertEqual(
                repo_bot.run_pr_title_check({"pull_request": {"title": "WIP: hacky draft", "draft": True}}),
                0,
            )
        output = buf.getvalue()
        self.assertIn("::error::", output)
        self.assertIn("::warning::", output)

    def test_workflow_run_fork_pr_ipk_apk_links_preservation_and_invalidation(self) -> None:
        head_sha = "a0f2daac3863d4d28b1519b30c048dbc4d7f6750"
        pr = {
            "number": 16,
            "state": "open",
            "title": "feat(nft): support per-device policy action (#15)",
            "body": "Closes #15\n\n支持按设备选择直连或指定旁路网关",
            "draft": False,
            "user": {"login": "contributor", "type": "User"},
            "labels": [],
            "requested_reviewers": [],
            "head": {
                "ref": "feat/device-policy",
                "sha": head_sha,
                "repo": {"owner": {"login": "contributor"}},
            },
        }
        files = [
            {
                "filename": "opensplit/files/usr/lib/opensplit/nft.sh",
                "additions": 80,
                "deletions": 5,
            }
        ]
        client = FakeGitHubClient(
            pr_files={16: files},
            pulls={16: pr},
            run_artifacts={
                9001: [
                    {
                        "id": 777111,
                        "name": "opensplit-ipk-openwrt-24.10",
                        "size_in_bytes": 327680,
                        "expired": False,
                    },
                    {
                        "id": 777112,
                        "name": "opensplit-apk-openwrt-25.12",
                        "size_in_bytes": 319488,
                        "expired": False,
                    },
                ],
                9002: [],
            },
        )

        # 1. Fork PR workflow_run arrives with empty pull_requests[]
        wf_success = {
            "action": "completed",
            "workflow_run": {
                "id": 9001,
                "event": "pull_request",
                "conclusion": "success",
                "head_sha": head_sha,
                "head_branch": "feat/device-policy",
                "head_repository": {"owner": {"login": "contributor"}},
                "html_url": "https://github.com/799953468/luci-app-opensplit/actions/runs/9001",
                "pull_requests": [],
            },
        }
        repo_bot.dispatch_event(client, "workflow_run", wf_success)
        self.assertEqual(len(client.comments[16]), 1)
        body_after_ci = client.comments[16][0]["body"]
        self.assertIn(repo_bot.PR_SUMMARY_MARKER, body_after_ci)
        self.assertIn("opensplit-ipk-openwrt-24.10", body_after_ci)
        self.assertIn("opensplit-apk-openwrt-25.12", body_after_ci)
        self.assertIn("artifacts/777111", body_after_ci)
        self.assertIn("artifacts/777112", body_after_ci)

        # 2. PR title edit on SAME SHA preserves existing CI artifact block
        pr["title"] = "feat(nft): add per-device direct/gateway routing policy (#15)"
        repo_bot.handle_pr_triage(client, pr, action="edited")
        self.assertEqual(len(client.comments[16]), 1)
        self.assertIn("artifacts/777111", client.comments[16][0]["body"])

        # 3. Failure run on SAME SHA replaces CI block in-place
        wf_fail = {
            "action": "completed",
            "workflow_run": {
                "id": 9002,
                "event": "pull_request",
                "conclusion": "failure",
                "head_sha": head_sha,
                "head_branch": "feat/device-policy",
                "head_repository": {"owner": {"login": "contributor"}},
                "html_url": "https://github.com/799953468/luci-app-opensplit/actions/runs/9002",
                "pull_requests": [],
            },
        }
        repo_bot.dispatch_event(client, "workflow_run", wf_fail)
        self.assertEqual(len(client.comments[16]), 1)
        self.assertIn("runs/9002", client.comments[16][0]["body"])
        self.assertNotIn("artifacts/777111", client.comments[16][0]["body"])

        # 4. New commit pushed clears stale CI block
        pr["head"]["sha"] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        repo_bot.handle_pr_triage(client, pr, action="synchronize")
        self.assertEqual(len(client.comments[16]), 1)
        self.assertNotIn(repo_bot.CI_STATUS_START, client.comments[16][0]["body"])

    def test_workflow_run_ignores_push_and_cancelled_and_handles_docs_skip(self) -> None:
        sha = "1111222233334444555566667777888899990000"
        pr = {
            "number": 17,
            "state": "open",
            "title": "docs: update contributing guide",
            "body": "Docs only change",
            "draft": False,
            "user": {"login": "alice", "type": "User"},
            "labels": [],
            "requested_reviewers": [],
            "head": {"ref": "docs-update", "sha": sha, "repo": {"owner": {"login": "alice"}}},
        }
        client = FakeGitHubClient(
            pr_files={17: [{"filename": "CONTRIBUTING.md", "additions": 10, "deletions": 2}]},
            pulls={17: pr},
            run_artifacts={9100: []},
        )

        repo_bot.dispatch_event(
            client,
            "workflow_run",
            {"action": "completed", "workflow_run": {"id": 9100, "event": "push", "conclusion": "success", "head_sha": sha}},
        )
        self.assertEqual(client.comments, {})

        repo_bot.dispatch_event(
            client,
            "workflow_run",
            {"action": "completed", "workflow_run": {"id": 9100, "event": "pull_request", "conclusion": "cancelled", "head_sha": sha}},
        )
        self.assertEqual(client.comments, {})

        repo_bot.dispatch_event(
            client,
            "workflow_run",
            {
                "action": "completed",
                "workflow_run": {
                    "id": 9100,
                    "event": "pull_request",
                    "conclusion": "success",
                    "head_sha": sha,
                    "head_branch": "docs-update",
                    "head_repository": {"owner": {"login": "alice"}},
                    "html_url": "https://github.com/799953468/luci-app-opensplit/actions/runs/9100",
                    "pull_requests": [{"number": 17}],
                },
            },
        )
        self.assertEqual(len(client.comments[17]), 1)
        self.assertIn("SDK package build skipped", client.comments[17][0]["body"])


class SlashCommandTests(unittest.TestCase):
    def test_parse_ignores_code_blocks_and_quotes(self) -> None:
        body = """
> /close
```
/wontfix fake
```
/needs-info 请贴出 opensplit nss-check 输出
/label "good first issue" area/offload-nss
"""
        cmds = repo_bot.parse_slash_commands(body)
        self.assertEqual(
            cmds,
            [
                repo_bot.SlashCommand("needs-info", "请贴出 opensplit nss-check 输出"),
                repo_bot.SlashCommand("label", '"good first issue" area/offload-nss'),
            ],
        )

    def test_non_maintainer_slash_command_ignored(self) -> None:
        client = FakeGitHubClient()
        event = {
            "action": "created",
            "issue": {
                "number": 30,
                "title": "Some issue",
                "body": "body",
                "user": {"login": "outsider", "type": "User"},
                "labels": [],
            },
            "comment": {
                "id": 700,
                "body": "/wontfix nope",
                "user": {"login": "outsider", "type": "User"},
                "author_association": "NONE",
            },
        }
        repo_bot.handle_issue_comment(client, event)
        self.assertEqual(client.added_labels, [])
        self.assertEqual(client.state_updates, [])
        self.assertEqual(client.reactions, [])

    def test_maintainer_duplicate_and_label_validation(self) -> None:
        client = FakeGitHubClient(reject_duplicate_reason=True)
        dup_event = {
            "action": "created",
            "issue": {
                "number": 31,
                "title": "重复的适配请求",
                "body": "想要支持 MT6000",
                "user": {"login": "user1", "type": "User"},
                "labels": [{"name": "needs-triage"}],
            },
            "comment": {
                "id": 701,
                "body": "/duplicate #11",
                "user": {"login": "799953468", "type": "User"},
                "author_association": "OWNER",
            },
        }
        repo_bot.handle_issue_comment(client, dup_event)
        self.assertIn((31, ["duplicate"]), client.added_labels)
        self.assertIn((31, "needs-triage"), client.removed_labels)
        self.assertIn((31, "closed", "not_planned"), client.state_updates)
        self.assertIn("#11", client.comments[31][0]["body"])
        self.assertIn((701, "rocket"), client.reactions)

        label_event = {
            "action": "created",
            "issue": {
                "number": 32,
                "title": "Add test",
                "body": "English issue",
                "user": {"login": "user2", "type": "User"},
                "labels": [{"name": "needs-triage"}],
            },
            "comment": {
                "id": 702,
                "body": '/label "Good First Issue", bug, typo-label',
                "user": {"login": "799953468", "type": "User"},
                "author_association": "OWNER",
            },
        }
        repo_bot.handle_issue_comment(client, label_event)
        self.assertIn((32, ["good first issue", "bug"]), client.added_labels)
        self.assertIn((32, "needs-triage"), client.removed_labels)
        self.assertIn("typo-label", client.comments[32][0]["body"])
        self.assertIn((702, "rocket"), client.reactions)

    def test_maintainer_lifecycle_and_triage_commands(self) -> None:
        issue_obj = {
            "number": 35,
            "title": "feat(geo): support bare https remote ruleset URLs",
            "body": "Please add direct https URL support",
            "user": {"login": "contrib", "type": "User"},
            "author_association": "NONE",
            "labels": [],
        }
        client = FakeGitHubClient(issues={35: issue_obj})

        def send_cmd(cid: int, text: str) -> None:
            repo_bot.handle_issue_comment(
                client,
                {
                    "action": "created",
                    "issue": issue_obj,
                    "comment": {
                        "id": cid,
                        "body": text,
                        "user": {"login": "799953468", "type": "User"},
                        "author_association": "OWNER",
                    },
                },
            )

        send_cmd(801, "/pin\n/unlabel stale\n/triage\n/help")
        self.assertIn((35, ["pinned"]), client.added_labels)
        self.assertIn((35, "stale"), client.removed_labels)
        self.assertTrue(any("OpenSplit Maintainer Bot Commands" in c["body"] for c in client.comments[35]))
        self.assertTrue(any(repo_bot.ISSUE_TRIAGE_MARKER in c["body"] for c in client.comments[35]))

        send_cmd(802, "/unpin\n/wontfix Out of scope\n/reopen\n/close completed Fixed in v1.2")
        self.assertIn((35, "pinned"), client.removed_labels)
        self.assertIn((35, ["wontfix"]), client.added_labels)
        self.assertIn((35, "closed", "not_planned"), client.state_updates)
        self.assertIn((35, "open", None), client.state_updates)
        self.assertIn((35, "closed", "completed"), client.state_updates)

    def test_maintainer_merge_command_gates_and_executes(self) -> None:
        sha = "a0f2daac3863d4d28b1519b30c048dbc4d7f6750"
        pr_obj = {
            "number": 16,
            "state": "open",
            "merged": False,
            "draft": False,
            "mergeable": True,
            "mergeable_state": "clean",
            "title": "feat(luci): scope styles under .opensplit-ui-scope (#15)",
            "body": "Closes #15",
            "user": {"login": "contributor", "type": "User"},
            "head": {"sha": sha},
        }
        client = FakeGitHubClient(
            pulls={16: pr_obj},
            commit_check_runs={
                sha: [
                    {"name": "Automated Tests", "status": "completed", "conclusion": "failure"},
                    {"name": "Maintainer Commands", "status": "in_progress", "conclusion": None},
                ]
            },
        )
        issue_payload = {
            "number": 16,
            "title": pr_obj["title"],
            "body": pr_obj["body"],
            "user": pr_obj["user"],
            "labels": [],
            "pull_request": {"url": "https://api.github.com/repos/799953468/luci-app-opensplit/pulls/16"},
        }

        def send_merge(cid: int, body: str, assoc: str = "OWNER") -> None:
            repo_bot.handle_issue_comment(
                client,
                {
                    "action": "created",
                    "issue": issue_payload,
                    "comment": {
                        "id": cid,
                        "body": body,
                        "user": {"login": "799953468", "type": "User"},
                        "author_association": assoc,
                    },
                },
            )

        # Non-maintainer ignored
        send_merge(900, "/merge", assoc="NONE")
        self.assertEqual(client.merged_prs, [])
        self.assertEqual(client.reactions, [])

        # Failing CI blocks merge
        send_merge(901, "/merge")
        self.assertEqual(client.merged_prs, [])
        self.assertIn((901, "confused"), client.reactions)
        self.assertIn("Automated Tests", client.comments[16][-1]["body"])

        # Passing CI allows merge (and ignores self-check Maintainer Commands in_progress)
        client.commit_check_runs[sha] = [
            {"name": "Automated Tests", "status": "completed", "conclusion": "success"},
            {"name": "Bot & Config Tests", "status": "completed", "conclusion": "success"},
            {"name": "Build ipk (OpenWrt 24.10)", "status": "completed", "conclusion": "skipped"},
            {"name": "Maintainer Commands", "status": "in_progress", "conclusion": None},
        ]
        send_merge(902, "/merge squash")
        self.assertEqual(client.merged_prs, [(16, sha, "squash")])
        self.assertIn((902, "rocket"), client.reactions)
        self.assertIn("deadbee", client.comments[16][-1]["body"])

    def test_bot_comment_never_triggers_loop(self) -> None:
        client = FakeGitHubClient()
        event = {
            "action": "created",
            "issue": {
                "number": 33,
                "title": "Test",
                "body": "Body",
                "user": {"login": "user1", "type": "User"},
                "labels": [{"name": "needs-more-info"}],
            },
            "comment": {
                "id": 703,
                "body": "/close\nSome automated bot message with enough text",
                "user": {"login": "github-actions[bot]", "type": "Bot"},
                "author_association": "OWNER",
            },
        }
        repo_bot.handle_issue_comment(client, event)
        self.assertEqual(client.state_updates, [])
        self.assertEqual(client.removed_labels, [])


class WorkflowSecurityAndFormatTests(unittest.TestCase):
    def test_issue_pr_bot_workflow_fork_safety(self) -> None:
        wf = (REPO_ROOT / ".github/workflows/issue-pr-bot.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request_target:", wf)
        # Must checkout default_branch, never PR head
        self.assertNotIn("pull_request.head", wf)
        # Only the issue_comment commands job may hold contents: write (never triage on pull_request_target)
        triage_part, commands_part = wf.split("  commands:", 1)
        self.assertNotIn("contents: write", triage_part)
        self.assertIn("contents: write", commands_part)
        # Must match build.yml workflow name for workflow_run trigger
        self.assertIn("Build OpenWrt Packages (IPK & APK)", wf)
        # Must never shell-interpolate untrusted user strings
        for forbidden in (
            "github.event.issue.title",
            "github.event.issue.body",
            "github.event.pull_request.title",
            "github.event.pull_request.body",
            "github.event.comment.body",
        ):
            self.assertNotIn(forbidden, wf)

    def test_yaml_files_parse_cleanly_if_pyyaml_available(self) -> None:
        try:
            import yaml  # type: ignore
        except ImportError:
            self.skipTest("PyYAML not installed in local Python")

        yaml_paths = [
            *sorted((REPO_ROOT / ".github").glob("*.yml")),
            *sorted((REPO_ROOT / ".github/ISSUE_TEMPLATE").glob("*.yml")),
            *sorted((REPO_ROOT / ".github/workflows").glob("*.yml")),
        ]
        for path in yaml_paths:
            with self.subTest(path=path.name):
                parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIsInstance(parsed, dict)

    def test_governance_and_release_files_exist(self) -> None:
        for rel in (
            ".github/release.yml",
            ".github/dependabot.yml",
            ".github/CODEOWNERS",
            "SECURITY.md",
            "CONTRIBUTING.md",
        ):
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing {rel}")
            self.assertGreater(path.stat().st_size, 10, f"Empty {rel}")
        build_text = (REPO_ROOT / ".github/workflows/build.yml").read_text(encoding="utf-8")
        self.assertIn("bot-tests:", build_text)
        self.assertIn("Detect OpenWrt build scope", build_text)

    def test_cli_check_pr_title_entrypoint(self) -> None:
        payload = {"pull_request": {"title": "docs(bot): add automation guide", "draft": False}}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            json.dump(payload, tmp)
            tmp_path = Path(tmp.name)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc = repo_bot.main(["--check-pr-title", "--event-path", str(tmp_path)])
            self.assertEqual(rc, 0)
        finally:
            tmp_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()

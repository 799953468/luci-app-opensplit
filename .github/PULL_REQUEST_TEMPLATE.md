> 提交前请阅读 [贡献指南 / Contributing Guide](CONTRIBUTING.md)。

## 变更摘要 / Summary

<!-- 请简明说明本次 PR 解决了什么问题或新增了什么能力 / Briefly explain what this PR changes and why. -->

## 关联 Issue / Linked Issue

<!-- 例如: Fixes #123 或 Refs #123 / e.g. Fixes #123 or Refs #123 -->

## 变更类型 / Change Type

- [ ] `fix` — 问题修复 / Bug fix
- [ ] `feat` — 新功能 / New feature
- [ ] `compat` — 硬件平台 / OpenWrt 版本 / LuCI 主题适配 / Compatibility
- [ ] `refactor` / `perf` — 重构或性能优化 / Refactor or performance
- [ ] `docs` / `ci` / `chore` — 文档、CI 或工程维护 / Docs, CI, or maintenance

## 测试与验证 / Testing & Verification

- [ ] `python3 tests/run_all.py`
- [ ] `cd frontend && npm test && npm run build`（如修改前端源码）
- [ ] `git diff --exit-code -- luci-app-opensplit/htdocs/luci-static/resources/opensplit/`（确认已提交最新构建产物）
- [ ] 实机路由器验证 / On-router verification（请注明设备型号、OpenWrt 版本、卸载模式与 LuCI 主题）：
  - Device / Target:
  - OpenWrt / Offload Mode:
  - LuCI Theme:

## 提交清单 / Checklist

- [ ] PR 标题符合 Conventional Commits 规范（例如 `feat(luci): ...` / `fix(nft): ...`）
- [ ] Shell 脚本严格遵守 POSIX `ash` 规范并使用 LF 换行符（无 Bash 扩展语法）
- [ ] 未在代码或日志中硬编码私有 IP、密码、Token 或个人网络信息
- [ ] 若修改了 UCI 配置项、`rpcd` 方法、ACL 权限或前端交互，已同步更新测试与文档

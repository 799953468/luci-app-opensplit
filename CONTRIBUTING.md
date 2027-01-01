# Contributing to OpenSplit / 贡献指南

感谢关注并参与 **OpenSplit (`luci-app-opensplit`)** 开发！以下指南帮助你快速完成本地开发、测试与 Pull Request 提交。

Thanks for contributing to **OpenSplit**! This guide summarizes local setup, architecture boundaries, testing, and PR conventions.

---

## 开发环境 / Development Setup

| 组件 | 要求 |
|---|---|
| Node.js (前端 LuCI UI) | Node.js 22+ (`frontend/` — Vite 7 + React 19 + TypeScript + HeroUI v3 + Tailwind v4) |
| Python (测试与机器人脚本) | Python 3.10+（仅使用标准库，无额外依赖） |
| Shell (路由器运行时脚本) | 纯 POSIX `ash`（兼容 BusyBox `ash`，无 Bash 扩展语法，严格 LF 换行符） |

```bash
git clone https://github.com/799953468/luci-app-opensplit.git
cd luci-app-opensplit

# 运行后端静态检查、POSIX ash 便携性检查与单元测试
python3 tests/run_all.py

# 安装并测试/构建前端 LuCI 界面
cd frontend
npm ci
npm test
npm run build
```

---

## 代码结构约定 / Architecture Overview

- `opensplit/` — OpenWrt 核心包打包目录（`opensplit/Makefile` 与 `opensplit/files/`）。
- `opensplit/files/usr/lib/opensplit/` — 核心策略路由、nftables 集合管理、高通 PPE+NSS / NSS-ECM 硬件卸载兼容逻辑、GeoIP/GeoSite 规则更新与双栈健康守护（纯 POSIX `ash`）。
- `opensplit/files/usr/libexec/rpcd/opensplit` — `rpcd` ubus 后端接口（`status` / `nss_check` / `test_route` / `logs` / `telemetry` / `flows` / `update_geo` / `reload` 等）。
- `frontend/` — LuCI 现代前端源码，编译产物提交至 `luci-app-opensplit/htdocs/luci-static/resources/opensplit/`（零外部 CDN/字体依赖，适配离线路由器局域网与 Light DOM `.opensplit-ui-scope` 作用域隔离）。
- `luci-app-opensplit/` — OpenWrt LuCI 打包目录（菜单 `menu.d`、权限 `acl.d`、视图入口与编译产物）。
- `scripts/` — 本地与远程 SSH 部署/卸载脚本（`install.sh` / `uninstall.sh`）。
- `tests/` — 静态便携性检查（LF、无 bashism、`bash -n`）、`rpcd`/LuCI 契约测试、nft/路由/Geo/Watchdog 单元测试。
- `.github/scripts/` — Issue/PR 自动化分诊与标签同步机器人。

---

## 提交前检查 / Pre-PR Checks

1. **后端与静态检查**：
   ```bash
   python3 tests/run_all.py
   ```
2. **如修改了 `frontend/` 前端源码**：
   ```bash
   cd frontend && npm test && npm run build
   cd .. && git diff --exit-code -- luci-app-opensplit/htdocs/luci-static/resources/opensplit/
   ```
   > 若前端源码有改动，请务必将重新构建生成的 `luci-app-opensplit/htdocs/luci-static/resources/opensplit/` 产物一并提交，CI 会执行漂移校验。
3. **如修改了 `.github/` 机器人脚本或标签配置**：
   ```bash
   PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s .github/scripts -p "test_*.py" -v
   ```
4. **安全与可维护性底线**：
   - 所有路由器侧 Shell 脚本严禁使用 Bash 特性（`[[ ]]`、数组、`local -a`、`<<<`、`source` 等）和 CRLF 换行符。
   - 所有 `rpcd` 入参必须做严格白名单/正则校验，防止命令注入或路径穿越。
   - 严禁在前端引入任何外网 CDN/字体请求。

---

## PR 标题与自动化机器人 / PR Conventions & Bot

- **PR 标题需符合 Conventional Commits**（由 `PR Title Check` 自动校验；Draft 阶段仅警告，转为 Ready 后强校验）：
  - 格式：`type(scope): concise summary`
  - 常用 `type`：`feat` / `fix` / `docs` / `refactor` / `perf` / `test` / `style` / `build` / `ci` / `chore`
  - 示例：`fix(nft): preserve fwmark across IPv6 failover`、`feat(luci): add flow inspector modal`
- **关联 Issue**：在 PR 正文使用 `Closes #N` 或 `Fixes #N` 以便合并时自动关闭对应 Issue。
- **自动测试包**：PR 触发构建通过后，机器人会自动将 CI 状态与 OpenWrt `.ipk` / `.apk` 测试包下载链接回写到 PR 摘要评论，方便直接安装到路由器验证。

---

## 许可协议 / License

提交至本仓库的代码与文档将遵循本项目的 **[MIT License](LICENSE)** 许可协议。

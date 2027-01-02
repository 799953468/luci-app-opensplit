#!/usr/bin/env python3
"""Tests for rpcd/opensplit backend, LuCI manifests/views, and OpenWrt packaging alignment."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_helpers import REPO_ROOT, SandboxEnv, to_posix_path


class TestRpcdLuciAndPackaging(unittest.TestCase):
    """Tests rpcd methods, input-injection defense, LuCI contracts, and Makefile/install alignment."""

    def _call_rpcd(self, sb: SandboxEnv, action: str, method: str = "", payload: dict | None = None) -> tuple[int, str, str]:
        rpcd_bin = to_posix_path(REPO_ROOT / "opensplit" / "files" / "usr" / "libexec" / "rpcd" / "opensplit")
        if action == "list":
            return sb.run_bash(f'sh "{rpcd_bin}" list')
        stdin_text = json.dumps(payload or {})
        return sb.run_bash(f'sh "{rpcd_bin}" call "{method}"', stdin_text=stdin_text)

    # ------------------------------------------------------------------
    # 1. rpcd list & call contracts
    # ------------------------------------------------------------------
    def test_rpcd_list_schema(self) -> None:
        with SandboxEnv() as sb:
            rc, out, err = self._call_rpcd(sb, "list")
            self.assertEqual(rc, 0, f"rpcd list failed:\n{out}\n{err}")
            data = json.loads(out)
            expected_methods = {"status", "nss_check", "update_geo", "test_route", "resolve_gateway_v6", "list_neighbors", "logs", "telemetry", "flows", "reload"}
            self.assertEqual(set(data.keys()), expected_methods)

    def test_rpcd_status_and_nss_check(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            # status
            rc, out, err = self._call_rpcd(sb, "call", "status", {})
            self.assertEqual(rc, 0, f"rpcd status failed:\n{out}\n{err}")
            st = json.loads(out)
            self.assertIn("running", st)
            self.assertIn("gateways", st)
            self.assertIn("nss", st)

            # nss_check
            rc, out, err = self._call_rpcd(sb, "call", "nss_check", {})
            self.assertEqual(rc, 0, f"rpcd nss_check failed:\n{out}\n{err}")
            nss = json.loads(out)
            self.assertEqual(nss["detected_stack"], "ppe-nss")
            self.assertEqual(nss["status"], "ok")
            self.assertIn("checks", nss)

    def test_rpcd_test_route_valid_and_injection_rejection(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            # Valid request
            rc, out, err = self._call_rpcd(
                sb,
                "call",
                "test_route",
                {"target": "8.8.8.8", "src_ip": "192.168.1.50", "src_mac": "11:22:33:44:55:66", "port": 443, "proto": "tcp"},
            )
            self.assertEqual(rc, 0, f"rpcd test_route failed:\n{out}\n{err}")
            res = json.loads(out)
            self.assertEqual(res.get("target"), "8.8.8.8")
            self.assertIn("effective_action", res)

            # Even when gw_main has ipv6='auto' with no neighbor (causing log_warn on stderr),
            # rpcd test_route must return pure JSON without stderr contamination.
            uci_path = sb.uci_dir / "opensplit"
            uci_orig = uci_path.read_text(encoding="utf-8")
            uci_path.write_text(
                re.sub(r"option ipv6 '[^']+'", "option ipv6 'auto'", uci_orig),
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = self._call_rpcd(sb, "call", "test_route", {"target": "8.8.8.8"})
            self.assertEqual(rc, 0, f"rpcd test_route with warn failed:\n{out}\n{err}")
            res_warn = json.loads(out)
            self.assertEqual(res_warn.get("target"), "8.8.8.8")
            self.assertNotIn("[opensplit][warn]", out)
            uci_path.write_text(uci_orig, encoding="utf-8", newline="\n")

            # Malicious injection payloads MUST be rejected (not executed!)
            marker_file = sb.root / "pwned_marker"
            marker_posix = to_posix_path(marker_file)
            bad_payloads = [
                {"target": f"8.8.8.8; touch {marker_posix}"},
                {"target": f"$(touch {marker_posix})"},
                {"target": "8.8.8.8", "src_ip": f"1.1.1.1; touch {marker_posix}"},
                {"target": "8.8.8.8", "src_mac": f"aa:bb:cc:dd:ee:01`touch {marker_posix}`"},
                {"target": "8.8.8.8", "proto": f"tcp; touch {marker_posix}"},
                {"target": "8.8.8.8", "port": f"443; touch {marker_posix}"},
                {"target": ""},
            ]
            for payload in bad_payloads:
                with self.subTest(payload=payload):
                    rc, out, err = self._call_rpcd(sb, "call", "test_route", payload)
                    self.assertFalse(
                        marker_file.exists(),
                        f"COMMAND INJECTION EXECUTED for payload {payload}!",
                    )
                    # Response must still be valid JSON reporting error/ok=false
                    if out.strip():
                        resp = json.loads(out)
                        self.assertTrue(
                            ("error" in resp) or (resp.get("ok") is False),
                            f"Expected error JSON for invalid input {payload}, got: {resp}",
                        )
                    else:
                        self.assertNotEqual(rc, 0, f"Expected non-zero rc or error JSON for {payload}")

    def test_rpcd_list_neighbors(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            rc, out, err = self._call_rpcd(sb, "call", "list_neighbors", {})
            self.assertEqual(rc, 0, f"rpcd list_neighbors failed:\n{out}\n{err}")
            data = json.loads(out)
            self.assertIn("devices", data)
            self.assertIsInstance(data["devices"], list)

            by_mac = {d["mac"].lower(): d for d in data["devices"]}
            # From dhcp.leases + ip -4/-6 neigh
            self.assertIn("aa:bb:cc:dd:ee:01", by_mac)
            nas = by_mac["aa:bb:cc:dd:ee:01"]
            self.assertEqual(nas["hostname"], "Home-NAS")
            self.assertIn("192.168.1.100", nas["ipv4"])
            self.assertTrue(
                any(ip6.startswith("240e:3b4:1234:5600::100") for ip6 in nas["ipv6"]),
                f"Expected IPv6 GUA merged for NAS: {nas}",
            )
            self.assertGreaterEqual(len(nas.get("ipv6_suffixes", [])), 1)

            # From dhcp.leases + ip -6 neigh privacy address
            self.assertIn("11:22:33:44:55:66", by_mac)
            iphone = by_mac["11:22:33:44:55:66"]
            self.assertEqual(iphone["hostname"], "iPhone-16")
            self.assertIn("192.168.1.50", iphone["ipv4"])

    def test_rpcd_resolve_gateway_v6_valid_and_injection_rejection(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            # Valid lookup from default mock neighbor table (10.10.10.2 -> fe80::2e0:4cff:fe68:1234 on lan4)
            rc, out, err = self._call_rpcd(
                sb,
                "call",
                "resolve_gateway_v6",
                {"ipv4": "10.10.10.2", "iface": "lan4", "mac": ""},
            )
            self.assertEqual(rc, 0, f"rpcd resolve_gateway_v6 failed:\n{out}\n{err}")
            res = json.loads(out)
            self.assertTrue(res.get("ok"), f"Expected ok=true: {res}")
            self.assertEqual(res.get("ipv6"), "fe80::2e0:4cff:fe68:1234")
            self.assertEqual(res.get("scope"), "link-local")
            self.assertEqual(res.get("iface"), "lan4")
            self.assertEqual(res.get("mac"), "00:e0:4c:68:12:34")

            # Injection payloads MUST be rejected
            marker_file = sb.root / "pwned_v6_marker"
            marker_posix = to_posix_path(marker_file)
            bad_payloads = [
                {"ipv4": f"10.10.10.2; touch {marker_posix}"},
                {"ipv4": f"$(touch {marker_posix})"},
                {"ipv4": "10.10.10.2", "iface": f"lan4; touch {marker_posix}"},
                {"ipv4": "10.10.10.2", "iface": "-rf"},
                {"ipv4": "10.10.10.2", "mac": f"00:e0:4c:68:12:34`touch {marker_posix}`"},
                {"ipv4": ""},
            ]
            for payload in bad_payloads:
                with self.subTest(payload=payload):
                    rc, out, err = self._call_rpcd(sb, "call", "resolve_gateway_v6", payload)
                    self.assertFalse(marker_file.exists(), f"COMMAND INJECTION EXECUTED for {payload}!")
                    resp = json.loads(out)
                    self.assertFalse(resp.get("ok"))
                    self.assertIn("error", resp)

    def test_rpcd_logs_and_injection_rejection(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            # Populate a sample geo_update.log in state dir
            (sb.state_dir / "geo_update.log").write_text(
                "Updating geoip_cn...\nGeoIP/GeoSite lists updated successfully\n",
                encoding="utf-8",
            )
            rc, out, err = self._call_rpcd(sb, "call", "logs", {"lines": 50, "source": "all"})
            self.assertEqual(rc, 0, f"rpcd logs failed:\n{out}\n{err}")
            res = json.loads(out)
            self.assertTrue(res.get("ok"), f"Expected ok=true from logs: {res}")
            self.assertIsInstance(res.get("lines"), list)
            self.assertIn("geo_update", res)
            self.assertTrue(
                any("Updating geoip_cn" in line for line in res["lines"]),
                f"Expected geo_update.log content in logs output: {res}",
            )

            # Injection / out-of-range payloads MUST be rejected cleanly
            marker_file = sb.root / "pwned_logs_marker"
            marker_posix = to_posix_path(marker_file)
            bad_payloads = [
                {"lines": f"10; touch {marker_posix}"},
                {"lines": 0},
                {"lines": 9999},
                {"source": f"all; touch {marker_posix}"},
                {"source": "invalid"},
            ]
            for payload in bad_payloads:
                with self.subTest(payload=payload):
                    rc, out, err = self._call_rpcd(sb, "call", "logs", payload)
                    self.assertFalse(marker_file.exists(), f"COMMAND INJECTION EXECUTED for {payload}!")
                    resp = json.loads(out)
                    self.assertFalse(resp.get("ok"))
                    self.assertIn("error", resp)

    def test_rpcd_telemetry_and_flows_with_injection_rejection(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            (sb.state_dir / "rtt_history.tsv").write_text(
                "1700000010\tgw_main\tv4\t1\t0.8\n"
                "1700000020\tgw_main\tv4\t1\t1.1\n"
                "1700000020\tgw_main\tv6\t0\tnull\n",
                encoding="utf-8",
            )
            (sb.state_dir / "failover_events.tsv").write_text(
                "1700000020\tgw_main\tv6\tup\tdown\tdirect\n",
                encoding="utf-8",
            )
            rc, out, err = self._call_rpcd(sb, "call", "telemetry", {})
            self.assertEqual(rc, 0, f"rpcd telemetry failed:\n{out}\n{err}")
            tel = json.loads(out)
            self.assertTrue(tel.get("ok"))
            self.assertEqual(len(tel["rtt_history"]["gw_main"]["v4"]), 2)
            self.assertEqual(tel["events"][0]["effective"], "direct")

            # Prepare mock /proc/net/nf_conntrack with [HW_OFFLOAD] direct & gw_main flows
            proc_net = sb.sys_root / "proc" / "net"
            proc_net.mkdir(parents=True, exist_ok=True)
            (proc_net / "nf_conntrack").write_text(
                "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.50 dst=223.5.5.5 sport=51234 dport=443 packets=120 bytes=98000 src=223.5.5.5 dst=1.2.3.4 sport=443 dport=51234 packets=140 bytes=420000 [OFFLOAD] mark=16646144 use=2\n"
                "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.60 dst=8.8.8.8 sport=51235 dport=443 packets=30 bytes=12000 src=8.8.8.8 dst=10.10.10.1 sport=443 dport=51235 packets=40 bytes=85000 mark=65536 use=2\n",
                encoding="utf-8",
            )

            rc, out, err = self._call_rpcd(sb, "call", "flows", {"bucket": "all", "offload": "all", "limit": 20})
            self.assertEqual(rc, 0, f"rpcd flows failed:\n{out}\n{err}")
            fl = json.loads(out)
            self.assertTrue(fl.get("ok"), f"flows failed: {fl}")
            self.assertEqual(fl["summary"]["total_flows"], 2)
            self.assertEqual(fl["summary"]["direct_offloaded"], 1)
            self.assertEqual(fl["summary"]["gateway_flows"], 1)
            self.assertEqual(fl["flows"][0]["bucket"], "direct")
            self.assertTrue(fl["flows"][0]["offloaded"])

            # Filter by bucket=gateway
            rc, out, err = self._call_rpcd(sb, "call", "flows", {"bucket": "gateway"})
            self.assertEqual(rc, 0)
            fl_gw = json.loads(out)
            self.assertEqual(len(fl_gw["flows"]), 1)
            self.assertEqual(fl_gw["flows"][0]["bucket"], "gw_main")

            # Injection rejection
            marker_file = sb.root / "pwned_flows_marker"
            marker_posix = to_posix_path(marker_file)
            for payload in (
                {"src_ip": f"192.168.1.1; touch {marker_posix}"},
                {"bucket": f"all; touch {marker_posix}"},
                {"offload": "bad"},
                {"limit": 999},
            ):
                with self.subTest(payload=payload):
                    rc, out, err = self._call_rpcd(sb, "call", "flows", payload)
                    self.assertFalse(marker_file.exists())
                    resp = json.loads(out)
                    self.assertFalse(resp.get("ok"))
                    self.assertIn("error", resp)

    def test_rpcd_reload_and_update_geo(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            rc, out, err = self._call_rpcd(sb, "call", "reload", {})
            self.assertEqual(rc, 0, f"rpcd reload failed:\n{out}\n{err}")
            r = json.loads(out)
            self.assertTrue(r.get("ok"), f"Expected ok=true from reload: {r}")

            rc, out, err = self._call_rpcd(sb, "call", "update_geo", {"force": True, "async": False})
            self.assertEqual(rc, 0, f"rpcd update_geo failed:\n{out}\n{err}")
            u = json.loads(out)
            self.assertTrue(u.get("ok"), f"Expected ok=true from update_geo: {u}")

    def test_rpcd_reload_prefers_init_script_and_syncs_autostart(self) -> None:
        """rpcd reload must invoke /etc/init.d/opensplit (enabling autostart when enabled='1') so procd starts watchdog."""
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            init_d = sb.sys_root / "etc" / "init.d"
            init_d.mkdir(parents=True, exist_ok=True)
            init_log = sb.root / "opensplit_init.log"
            enabled_marker = sb.root / "opensplit_enabled"
            init_script = init_d / "opensplit"
            init_script.write_text(
                f"""#!/bin/sh
echo "init $*" >> "{to_posix_path(init_log)}"
case "$1" in
    enabled)
        [ -f "{to_posix_path(enabled_marker)}" ] && exit 0
        exit 1
        ;;
    enable)
        : > "{to_posix_path(enabled_marker)}"
        exit 0
        ;;
    reload)
        exit 0
        ;;
esac
exit 0
""",
                encoding="utf-8",
                newline="\n",
            )
            init_script.chmod(0o755)

            # With opensplit.main.enabled='1' and service not yet enabled -> must enable then reload
            rc, out, err = self._call_rpcd(sb, "call", "reload", {})
            self.assertEqual(rc, 0, f"rpcd reload via init.d failed:\n{out}\n{err}")
            self.assertTrue(json.loads(out).get("ok"))
            actions = init_log.read_text(encoding="utf-8").splitlines()
            self.assertEqual(actions, ["init enabled", "init enable", "init reload"])

            # Second reload when already enabled -> checks enabled then reloads without duplicate enable
            init_log.unlink()
            rc, out, err = self._call_rpcd(sb, "call", "reload", {})
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out).get("ok"))
            self.assertEqual(init_log.read_text(encoding="utf-8").splitlines(), ["init enabled", "init reload"])

            # With opensplit.main.enabled='0' -> reloads (which stops service) without calling enable
            enabled_marker.unlink()
            init_log.unlink()
            uci_path = sb.uci_dir / "opensplit"
            uci_path.write_text(
                uci_path.read_text(encoding="utf-8").replace("\toption enabled '1'\n", "\toption enabled '0'\n", 1),
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = self._call_rpcd(sb, "call", "reload", {})
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(out).get("ok"))
            self.assertEqual(init_log.read_text(encoding="utf-8").splitlines(), ["init reload"])

    # ------------------------------------------------------------------
    # 2. LuCI menu.d & acl.d contract alignment
    # ------------------------------------------------------------------
    def test_luci_menu_and_acl_contracts(self) -> None:
        menu_path = REPO_ROOT / "luci-app-opensplit" / "root" / "usr" / "share" / "luci" / "menu.d" / "luci-app-opensplit.json"
        acl_path = REPO_ROOT / "luci-app-opensplit" / "root" / "usr" / "share" / "rpcd" / "acl.d" / "luci-app-opensplit.json"
        self.assertTrue(menu_path.is_file())
        self.assertTrue(acl_path.is_file())

        menu = json.loads(menu_path.read_text(encoding="utf-8"))
        views_dir = REPO_ROOT / "luci-app-opensplit" / "htdocs" / "luci-static" / "resources" / "view"
        # Single view menu entry only — no child entries so LuCI does not render duplicate built-in tabs
        self.assertEqual(list(menu.keys()), ["admin/services/opensplit"])
        action = menu["admin/services/opensplit"].get("action", {})
        self.assertEqual(action.get("type"), "view")
        view_file = views_dir / (action["path"] + ".js")
        self.assertTrue(view_file.is_file(), f"Menu references missing view JS: {view_file}")

        # Verify bridge.js uses hash routing under admin/services/opensplit (no 404 on reload) and matches frontend/public/bridge.js
        bridge_src = (REPO_ROOT / "frontend" / "public" / "bridge.js").read_text(encoding="utf-8")
        bridge_out = (REPO_ROOT / "luci-app-opensplit" / "htdocs" / "luci-static" / "resources" / "opensplit" / "bridge.js").read_text(encoding="utf-8")
        self.assertNotIn("admin/services/opensplit/", bridge_src)
        self.assertNotIn("admin/services/opensplit/", bridge_out)
        self.assertIn("L.url('admin/services/opensplit')", bridge_out)

        acl = json.loads(acl_path.read_text(encoding="utf-8"))
        self.assertIn("luci-app-opensplit", acl)
        entry = acl["luci-app-opensplit"]
        read_ubus = set(entry.get("read", {}).get("ubus", {}).get("opensplit", []))
        write_ubus = set(entry.get("write", {}).get("ubus", {}).get("opensplit", []))
        self.assertEqual(read_ubus, {"status", "nss_check", "test_route", "resolve_gateway_v6", "list_neighbors", "logs", "telemetry", "flows"})
        self.assertEqual(write_ubus, {"update_geo", "reload"})
        self.assertIn("opensplit", entry.get("read", {}).get("uci", []))
        self.assertIn("opensplit", entry.get("write", {}).get("uci", []))

    # ------------------------------------------------------------------
    # 3. Packaging alignment: opensplit/Makefile, luci-app-opensplit/Makefile, install.sh, uninstall.sh
    # ------------------------------------------------------------------
    def test_openwrt_package_scan_layout(self) -> None:
        """Verify repo layout avoids OpenWrt include/scan.awk $NF collisions in package/ and feeds/."""
        self.assertFalse(
            (REPO_ROOT / "Makefile").exists(),
            "Repo root must not contain an OpenWrt package Makefile (collides with luci-app-opensplit in scan.awk)",
        )

        sig_re = re.compile(r"call (?:Build/DefaultTargets|BuildPackage|BuildContainer|BuildCompose|KernelPackage)")
        pkg_makefiles = sorted(
            p.relative_to(REPO_ROOT).as_posix()
            for p in REPO_ROOT.rglob("Makefile")
            if ".git" not in p.parts
            and "node_modules" not in p.parts
            and sig_re.search(p.read_text(encoding="utf-8", errors="replace"))
        )
        self.assertEqual(pkg_makefiles, ["luci-app-opensplit/Makefile", "opensplit/Makefile"])

        # Simulate OpenWrt include/scan.mk + include/scan.awk when cloned to package/luci-app-opensplit
        for clone_dir in ("luci-app-opensplit", "opensplit", "custom/luci-app-opensplit"):
            pkgs: dict[str, str] = {}
            for mk_rel in pkg_makefiles:
                scanned = f"{clone_dir}/{mk_rel}"
                self.assertTrue(scanned.endswith("/Makefile"))
                pkg_dir = scanned[: -len("/Makefile")]
                leaf = pkg_dir.split("/")[-1]
                self.assertNotIn(leaf, pkgs, f"scan.awk $NF collision under package/{clone_dir}: {leaf}")
                pkgs[leaf] = pkg_dir
            self.assertEqual(set(pkgs.keys()), {"opensplit", "luci-app-opensplit"})

        # Simulate OpenWrt scripts/feeds update scan (SCAN_DIR=feeds/opensplit)
        feed_pkgs: dict[str, str] = {}
        for mk_rel in pkg_makefiles:
            # Mirrors: sed -e 's#^feeds/opensplit/##' -e 's#/Makefile:.*##'
            self.assertIn("/", mk_rel, f"Feed package Makefile cannot sit at feed root: {mk_rel}")
            pkg_dir = mk_rel[: -len("/Makefile")]
            leaf = pkg_dir.split("/")[-1]
            self.assertNotIn(leaf, feed_pkgs, f"scan.awk feed $NF collision: {leaf}")
            feed_pkgs[leaf] = pkg_dir
        self.assertEqual(set(feed_pkgs.keys()), {"opensplit", "luci-app-opensplit"})

    def test_makefile_and_scripts_file_alignment(self) -> None:
        core_mk = REPO_ROOT / "opensplit" / "Makefile"
        core_files_dir = REPO_ROOT / "opensplit" / "files"
        luci_mk = REPO_ROOT / "luci-app-opensplit" / "Makefile"
        install_sh = REPO_ROOT / "scripts" / "install.sh"
        uninstall_sh = REPO_ROOT / "scripts" / "uninstall.sh"

        for f in (core_mk, luci_mk, install_sh, uninstall_sh):
            self.assertTrue(f.is_file(), f"Missing packaging file: {f}")

        core_mk_text = core_mk.read_text(encoding="utf-8")
        luci_mk_text = luci_mk.read_text(encoding="utf-8")
        install_text = install_sh.read_text(encoding="utf-8")
        uninstall_text = uninstall_sh.read_text(encoding="utf-8")

        # Every static file under opensplit/files/ MUST be referenced in opensplit/Makefile, install.sh, and uninstall.sh
        actual_core_files = sorted(
            p.relative_to(core_files_dir).as_posix()
            for p in core_files_dir.rglob("*")
            if p.is_file()
        )
        self.assertEqual(
            actual_core_files,
            [
                "etc/config/opensplit",
                "etc/hotplug.d/firewall/95-opensplit",
                "etc/hotplug.d/iface/95-opensplit",
                "etc/init.d/opensplit",
                "usr/libexec/rpcd/opensplit",
            ],
            "Expected thin shell glue & UCI config under opensplit/files/",
        )

        for rel in actual_core_files:
            with self.subTest(core_file=rel):
                self.assertIn(rel, core_mk_text, f"opensplit/Makefile missing file: opensplit/files/{rel}")
                base = Path(rel).name
                self.assertIn(base, install_text, f"scripts/install.sh missing file: {rel}")
                self.assertIn(base, uninstall_text, f"scripts/uninstall.sh missing cleanup for: {rel}")

        # Verify opensplit/Makefile reflects compiled Rust binary packaging
        self.assertNotIn("PKGARCH:=all", core_mk_text)
        self.assertNotIn("+jshn", core_mk_text)
        self.assertNotIn("+jsonfilter", core_mk_text)
        self.assertNotIn("usr/lib/opensplit", core_mk_text)
        self.assertIn("x86_64-unknown-linux-musl", core_mk_text)
        self.assertIn("aarch64-unknown-linux-musl", core_mk_text)
        self.assertIn("OPENSPLIT_PREBUILT_BIN", core_mk_text)
        self.assertIn("$(INSTALL_BIN) $(PKG_BUILD_DIR)/opensplit $(1)/usr/bin/opensplit", core_mk_text)

        # Ensure opensplit/Makefile does not reference non-existent files under ./files/
        for m in re.finditer(r"\./files/([A-Za-z0-9_./-]+)", core_mk_text):
            ref = m.group(1)
            self.assertTrue(
                (core_files_dir / ref).exists(),
                f"opensplit/Makefile references non-existent path: ./files/{ref}",
            )

        # Verify LuCI Makefile essentials
        self.assertIn("LUCI_NAME:=luci-app-opensplit", luci_mk_text)
        self.assertIn("PKG_NAME:=luci-app-opensplit", luci_mk_text)
        self.assertIn("LUCI_MINIFY_CSS:=0", luci_mk_text)
        self.assertIn("LUCI_MINIFY_JS:=0", luci_mk_text)
        self.assertIn("luci.mk", luci_mk_text)
        self.assertIn("LUCI_PKGARCH:=all", luci_mk_text)
        self.assertIn("+opensplit", luci_mk_text)

        # Verify staging install.sh --root <dir> --bin <rust_bin> --with-luci --skip-check and uninstall.sh --root <dir> --purge
        with SandboxEnv() as sb, tempfile.TemporaryDirectory(prefix="opensplit_stage_") as stage_dir:
            stage_posix = to_posix_path(stage_dir)
            inst_posix = to_posix_path(install_sh)
            uninst_posix = to_posix_path(uninstall_sh)
            bin_posix = to_posix_path(sb.opensplit_bin)

            stage_path = Path(stage_dir)
            # Pre-seed legacy shell library to confirm install.sh cleans it up
            legacy_dir = stage_path / "usr" / "lib" / "opensplit"
            legacy_dir.mkdir(parents=True, exist_ok=True)
            (legacy_dir / "common.sh").write_text("# legacy\n", encoding="utf-8", newline="\n")

            rc, out, err = sb.run_bash(
                f'sh "{inst_posix}" --root "{stage_posix}" --bin "{bin_posix}" --with-luci --skip-check'
            )
            self.assertEqual(rc, 0, f"install.sh --root failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            # Check every static core file and compiled /usr/bin/opensplit binary were installed into staging root
            for rel in actual_core_files + ["usr/bin/opensplit"]:
                self.assertTrue(
                    (stage_path / rel).is_file(),
                    f"install.sh did not install core file: {rel}",
                )
            self.assertFalse(
                (legacy_dir / "common.sh").exists(),
                "install.sh did not clean up legacy /usr/lib/opensplit/*.sh",
            )

            # Check every LuCI root/ and htdocs/ file was installed
            luci_root_files = [
                p.relative_to(REPO_ROOT / "luci-app-opensplit" / "root").as_posix()
                for p in (REPO_ROOT / "luci-app-opensplit" / "root").rglob("*")
                if p.is_file()
            ]
            for rel in luci_root_files:
                self.assertTrue(
                    (stage_path / rel).is_file(),
                    f"install.sh --with-luci did not install LuCI root file: {rel}",
                )

            luci_htdocs_files = [
                p.relative_to(REPO_ROOT / "luci-app-opensplit" / "htdocs").as_posix()
                for p in (REPO_ROOT / "luci-app-opensplit" / "htdocs").rglob("*")
                if p.is_file()
            ]
            for rel in luci_htdocs_files:
                self.assertTrue(
                    (stage_path / "www" / rel).is_file(),
                    f"install.sh --with-luci did not install LuCI htdocs file: www/{rel}",
                )

            # Now run uninstall.sh --root <stage> --purge and verify clean removal!
            rc, out, err = sb.run_bash(f'sh "{uninst_posix}" --root "{stage_posix}" --purge')
            self.assertEqual(rc, 0, f"uninstall.sh --root --purge failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            for rel in actual_core_files + ["usr/bin/opensplit"]:
                self.assertFalse(
                    (stage_path / rel).exists(),
                    f"uninstall.sh --purge left behind core file: {rel}",
                )
            for rel in luci_root_files:
                self.assertFalse(
                    (stage_path / rel).exists(),
                    f"uninstall.sh --purge left behind LuCI root file: {rel}",
                )
            for rel in luci_htdocs_files:
                self.assertFalse(
                    (stage_path / "www" / rel).exists(),
                    f"uninstall.sh --purge left behind LuCI htdocs file: www/{rel}",
                )

    def test_ci_workflow_multiarch_and_release_dedup(self) -> None:
        workflow_path = REPO_ROOT / ".github" / "workflows" / "build.yml"
        self.assertTrue(workflow_path.is_file(), f"Missing CI workflow: {workflow_path}")
        raw = workflow_path.read_bytes()
        self.assertNotIn(b"\r\n", raw, ".github/workflows/build.yml must use LF line endings")

        wf_text = raw.decode("utf-8")
        self.assertIn("x86_64-unknown-linux-musl", wf_text)
        self.assertIn("aarch64-unknown-linux-musl", wf_text)
        self.assertIn("opensplit-${arch}-${suffix}", wf_text)
        self.assertIn("opensplit-<arch>-*.apk", wf_text)
        self.assertIn("luci-app-opensplit luci-i18n-opensplit-zh-cn", wf_text)

        # Ensure release job does not flat-copy un-qualified opensplit-[0-9]*.apk across architectures
        m_rel = re.search(r"\n  release:\n(.*)", wf_text, re.S)
        self.assertIsNotNone(m_rel, "Missing release job in .github/workflows/build.yml")
        rel_section = m_rel.group(1)
        m_find = re.search(r"find release-artifacts .*?-exec cp[^\n]+", rel_section, re.S)
        self.assertIsNotNone(m_find, "Expected find release-artifacts copy block in release job")
        self.assertNotIn(
            "opensplit-[0-9]*.apk",
            m_find.group(0),
            "release job must not flat-copy opensplit-[0-9]*.apk across architectures (collision)",
        )


if __name__ == "__main__":
    unittest.main()

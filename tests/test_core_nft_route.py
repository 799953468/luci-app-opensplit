#!/usr/bin/env python3
"""Unit & integration tests for core OpenSplit shell modules:
common.sh, nss.sh, route.sh, nft.sh, core.sh, opensplit CLI, and hotplugs.
"""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_helpers import REPO_ROOT, SandboxEnv, to_posix_path


class TestCoreNftRouteNss(unittest.TestCase):
    """Tests NSS detection/doctor, nftables golden invariants, routing, and failover teardown."""

    def _run_check_nss(self, sb: SandboxEnv, env_overrides=None) -> dict:
        rc, out, err = sb.run_opensplit("check-nss --json", env_overrides=env_overrides)
        # Note: check-nss may exit 0 (ok/warn) or non-zero (error), but must always emit valid JSON!
        try:
            data = json.loads(out)
        except json.JSONDecodeError as exc:
            self.fail(f"check-nss --json did not return valid JSON (rc={rc}): {exc}\nSTDOUT:\n{out}\nSTDERR:\n{err}")
        for key in ("detected_stack", "status", "checks", "summary"):
            self.assertIn(key, data, f"Missing key {key!r} in check-nss JSON: {data}")
        return data

    def _find_check(self, data: dict, check_id: str) -> dict | None:
        for c in data.get("checks", []):
            if c.get("id") == check_id:
                return c
        return None

    # ------------------------------------------------------------------
    # 1. PPE-NSS detection & doctor tests
    # ------------------------------------------------------------------
    def test_ppe_nss_healthy(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            sb.write_sysctl(
                {
                    "net.bridge.bridge-nf-call-iptables": "0",
                    "net.bridge.bridge-nf-call-ip6tables": "0",
                    "net.ipv4.ip_forward": "1",
                    "net.ipv6.conf.all.forwarding": "1",
                }
            )
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "ppe-nss")
            self.assertEqual(data["status"], "ok", f"Expected ok on healthy ppe-nss, got: {data}")
            self.assertTrue(data.get("wifi_nss_active"), f"Expected wifi_nss_active=True: {data}")
            self.assertGreaterEqual(int(data.get("hw_offload_flows", 0)), 3)

            fw4_chk = self._find_check(data, "fw4_flow_offloading")
            self.assertIsNotNone(fw4_chk)
            self.assertEqual(fw4_chk["level"], "ok")

    def test_ppe_nss_ath11k_kernel_bool_Y_healthy(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            # Linux kernel module_param(nss_offload, bool, ...) exposes "Y" in sysfs on openwrt-ppe-nss
            ath_param = sb.sys_root / "sys" / "module" / "ath11k" / "parameters" / "nss_offload"
            ath_param.write_text("Y\n", encoding="utf-8", newline="\n")
            sb.write_sysctl(
                {
                    "net.bridge.bridge-nf-call-iptables": "0",
                    "net.bridge.bridge-nf-call-ip6tables": "0",
                }
            )
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "ppe-nss")
            self.assertEqual(data["status"], "ok", f"Expected ok when ath11k nss_offload=Y, got: {data}")
            self.assertTrue(data.get("wifi_nss_active"), f"Expected wifi_nss_active=True for 'Y': {data}")
            wifi_chk = self._find_check(data, "wifi_nss_ppe")
            self.assertIsNotNone(wifi_chk)
            self.assertEqual(wifi_chk["level"], "ok")
            self.assertIn("nss_offload=Y", wifi_chk["message"])

    def test_ppe_nss_hw_offload_disabled_errors(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_bad") as sb:
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "ppe-nss")
            self.assertEqual(data["status"], "error")
            fw4_chk = self._find_check(data, "fw4_flow_offloading")
            self.assertIsNotNone(fw4_chk)
            self.assertEqual(fw4_chk["level"], "error")

    def test_ppe_nss_bridge_nf_call_enabled_errors(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            sb.write_sysctl(
                {
                    "net.bridge.bridge-nf-call-iptables": "1",
                    "net.bridge.bridge-nf-call-ip6tables": "0",
                }
            )
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "ppe-nss")
            self.assertEqual(data["status"], "error")
            br_chk = self._find_check(data, "bridge_nf_call")
            self.assertIsNotNone(br_chk)
            self.assertEqual(br_chk["level"], "error")

    def test_ppe_nss_wifi_pending_hang_guard_warns(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            pending = sb.sys_root / "etc" / "nss-wifi.pending"
            pending.parent.mkdir(parents=True, exist_ok=True)
            pending.write_text("pending\n", encoding="utf-8", newline="\n")
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "ppe-nss")
            self.assertIn(data["status"], ("warn", "error"))
            wifi_chk = self._find_check(data, "wifi_nss_ppe")
            self.assertIsNotNone(wifi_chk)
            self.assertIn(wifi_chk["level"], ("warn", "error"))

    def test_ppe_nss_nat66_warns(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            data = self._run_check_nss(sb, env_overrides={"MOCK_FW4_NAT66": "1"})
            nat66_chk = self._find_check(data, "nat66_conflict")
            self.assertIsNotNone(nat66_chk)
            self.assertEqual(nat66_chk["level"], "warn")

    # ------------------------------------------------------------------
    # 2. NSS-ECM detection & doctor tests
    # ------------------------------------------------------------------
    def test_nss_ecm_healthy(self) -> None:
        with SandboxEnv(sys_fixture="sys_nss_ecm_ok", firewall_uci="firewall_ecm_ok") as sb:
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "nss-ecm")
            self.assertEqual(data["status"], "ok", f"Expected ok on healthy nss-ecm, got: {data}")
            chk = self._find_check(data, "fw4_flow_offloading_conflict")
            self.assertIsNotNone(chk)
            self.assertEqual(chk["level"], "ok")

    def test_nss_ecm_flow_offloading_conflict_errors(self) -> None:
        with SandboxEnv(sys_fixture="sys_nss_ecm_ok", firewall_uci="firewall_ecm_bad") as sb:
            data = self._run_check_nss(sb)
            self.assertEqual(data["detected_stack"], "nss-ecm")
            self.assertEqual(data["status"], "error")
            chk = self._find_check(data, "fw4_flow_offloading_conflict")
            self.assertIsNotNone(chk)
            self.assertEqual(chk["level"], "error")

    # ------------------------------------------------------------------
    # 3. NSS Golden Invariants: nftables, routing, IPv6 PD, bypass, single-arm
    # ------------------------------------------------------------------
    def test_start_dedicated_nft_and_route_invariants(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Pre-populate normalized GeoIP files so nft includes them cleanly
            (sb.geo_dir / "geoip_cn.v4").write_text("1.0.1.0/24\n114.114.114.0/24\n", encoding="utf-8", newline="\n")
            (sb.geo_dir / "geoip_cn.v6").write_text("2400:3200::/32\n", encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"opensplit start failed (rc={rc})\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            applies = sb.read_nft_applies()
            self.assertGreater(len(applies), 0, "Expected at least one nft -f invocation")
            full_nft = "\n".join(applies)

            # Golden Invariant 1: ONLY table inet opensplit; NEVER fw4 / flowtable ft / flush ruleset
            self.assertIn("table inet opensplit", full_nft)
            self.assertNotIn("table inet fw4", full_nft)
            self.assertNotIn("flowtable ft", full_nft)
            self.assertNotIn("flush ruleset", full_nft)
            self.assertNotIn("flush flowtable", full_nft)

            # Golden Invariant 2: Restore meta mark from ct mark on established proxy flows (constant RHS)
            self.assertIn("chain restore_marks", full_nft)
            self.assertRegex(
                full_nft,
                r"ct mark & 0x00ff0000 == 0x00010000\s+meta mark set \(meta mark & 0xff00ffff\) \| 0x00010000",
            )
            # Ensure no non-constant compound OR with ct mark (breaks Kernel 5.15/6.6)
            self.assertNotRegex(full_nft, r"\|\s*\(?ct mark")

            # Golden Invariant 3: Output chain drops icmpv6 nd-redirect on @single_arm_ifaces
            self.assertIn("chain output", full_nft)
            self.assertRegex(full_nft, r"oifname @single_arm_ifaces\s+icmpv6 type nd-redirect.*drop")

            # Golden Invariant 4: Per-device direct bypass: MAC, IPv4, IPv6, and 64-bit ipv6_suffix
            self.assertIn("ether saddr @direct_macs", full_nft)
            self.assertIn("aa:bb:cc:dd:ee:01", full_nft.lower())
            self.assertIn("ip saddr @direct_src_v4", full_nft)
            self.assertIn("192.168.1.100", full_nft)
            self.assertIn("ip6 saddr @direct_src_v6", full_nft)
            self.assertIn("fd00:1::200", full_nft)
            self.assertRegex(
                full_nft,
                r"ip6 saddr & ::ffff:ffff:ffff:ffff == ::1234:5678:9abc:def0",
            )

            # Golden Invariant 5: LAN IPv6 PD prefix in @local_v6
            self.assertIn("240e:3b4:1234:5600::/64", full_nft)

            # Golden Invariant 6: GeoSite sets use flags timeout and NOT flags interval
            m_geosite = re.search(r"set\s+geosite_cn_v4\s*\{([^}]*)\}", full_nft, re.S)
            self.assertIsNotNone(m_geosite, "Expected geosite_cn_v4 set in nft ruleset")
            self.assertIn("flags timeout", m_geosite.group(1))
            self.assertNotIn("flags interval", m_geosite.group(1))

            # Golden Invariant 7: Anti-loop gateway sets exist and are evaluated in prerouting
            self.assertIn("ether saddr @bypass_gw_mac accept", full_nft)
            self.assertIn("ip saddr @bypass_gw_v4 accept", full_nft)
            self.assertIn("ip6 saddr @bypass_gw_v6 accept", full_nft)

            # Verify ip -4/-6 rule and route commands
            log_lines = sb.read_mock_log()
            log_text = "\n".join(log_lines)
            self.assertRegex(log_text, r"ip -4 route replace default via 10\.10\.10\.2 dev lan4 table 201")
            self.assertRegex(log_text, r"ip -6 route replace default via fe80::2e0:4cff:fe68:1234 dev lan4 table 201")
            self.assertRegex(log_text, r"ip -4 rule add .*fwmark 0x00010000/0x00ff0000 .*lookup 201")
            self.assertRegex(log_text, r"ip -6 rule add .*fwmark 0x00010000/0x00ff0000 .*lookup 201")

            # Dedicated topology should NOT write /etc/sysctl.d/90-opensplit.conf
            sysctl_dropin = sb.sys_root / "etc" / "sysctl.d" / "90-opensplit.conf"
            self.assertFalse(sysctl_dropin.exists(), "Dedicated topology should not create single-arm sysctl drop-in")

            # Verify valid state.json was written
            state = sb.read_state_json()
            self.assertTrue(state.get("running"))
            self.assertIn("gw_main", state.get("gateways", {}))

    def test_single_arm_sysctl_probe_rules_and_stop_cleanup(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_single_arm",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"single-arm start failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            applies = sb.read_nft_applies()
            full_nft = "\n".join(applies)
            # Single-arm interface should be added to @single_arm_ifaces
            self.assertRegex(full_nft, r"set\s+single_arm_ifaces\s*\{[^}]*br-lan")

            # External probe targets (1.1.1.1 and 2606:4700:4700::1111) MUST install iif lo rules in pref 800..849
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(
                log_text,
                r"ip -4 rule add .*iif lo .*to 1\.1\.1\.1.*lookup 201.*pref 8[0-4][0-9]|ip -4 rule add .*pref 8[0-4][0-9].*iif lo .*to 1\.1\.1\.1.*lookup 201",
            )
            self.assertRegex(
                log_text,
                r"ip -6 rule add .*iif lo .*to 2606:4700:4700::1111.*lookup 201.*pref 8[0-4][0-9]|ip -6 rule add .*pref 8[0-4][0-9].*iif lo .*to 2606:4700:4700::1111.*lookup 201",
            )

            # Single-arm sysctl drop-in MUST be created and NEVER touch bridge-nf-call
            sysctl_dropin = sb.sys_root / "etc" / "sysctl.d" / "90-opensplit.conf"
            self.assertTrue(sysctl_dropin.is_file(), "Expected /etc/sysctl.d/90-opensplit.conf for single-arm gateway")
            sysctl_txt = sysctl_dropin.read_text(encoding="utf-8")
            non_comment_sysctl = "\n".join(
                l for l in sysctl_txt.splitlines() if l.strip() and not l.lstrip().startswith("#")
            )
            self.assertIn("send_redirects = 0", non_comment_sysctl.replace("=", " = ").replace("  ", " "))
            self.assertIn("accept_redirects = 0", non_comment_sysctl.replace("=", " = ").replace("  ", " "))
            self.assertIn("rp_filter = 2", non_comment_sysctl.replace("=", " = ").replace("  ", " "))
            self.assertIn("src_valid_mark = 1", non_comment_sysctl.replace("=", " = ").replace("  ", " "))
            self.assertNotIn("bridge-nf-call", non_comment_sysctl)

            # Stop must remove sysctl drop-in and ONLY delete table inet opensplit
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("stop")
            self.assertEqual(rc, 0, f"stop failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            self.assertFalse(sysctl_dropin.exists(), "stop must remove /etc/sysctl.d/90-opensplit.conf")
            stop_log = "\n".join(sb.read_mock_log())
            self.assertIn("nft delete table inet opensplit", stop_log)
            self.assertNotIn("flush ruleset", stop_log)
            self.assertNotRegex(stop_log, r"nft\s+(add|insert|replace|delete|flush)\b.*fw4")

    # ------------------------------------------------------------------
    # 4. Safe Failover Teardown (conntrack -D & ECM fallback, NEVER ath11k/ECM stop)
    # ------------------------------------------------------------------
    def test_failover_defunct_with_conntrack(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            cmd = (
                '. "${OPENSPLIT_LIB_DIR}/common.sh"\n'
                '. "${OPENSPLIT_LIB_DIR}/nss.sh"\n'
                'nss_defunct_gateway v4 0x00010000 0x00ff0000\n'
                'nss_defunct_gateway v6 0x00010000 0x00ff0000\n'
            )
            rc, out, err = sb.run_bash(cmd)
            self.assertEqual(rc, 0, f"nss_defunct_gateway failed:\n{out}\n{err}")
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(log_text, r"conntrack -f ipv4 -D --mark 0x00010000/0x00ff0000")
            self.assertRegex(log_text, r"conntrack -f ipv6 -D --mark 0x00010000/0x00ff0000")
            self.assertNotIn("ath11k", log_text)
            self.assertNotIn("nss-wifi", log_text)
            self.assertNotIn("qca-nss-ecm", log_text)

    def test_failover_defunct_fallback_ecm_without_conntrack(self) -> None:
        with SandboxEnv(sys_fixture="sys_nss_ecm_ok", firewall_uci="firewall_ecm_ok") as sb:
            sb.remove_mock_bin("conntrack")
            defunct_file = sb.sys_root / "sys" / "kernel" / "debug" / "ecm" / "ecm_db" / "defunct_all"
            self.assertEqual(defunct_file.read_text(encoding="utf-8").strip(), "0")

            # Use a PATH that excludes any host conntrack
            cmd = (
                'export PATH="${OPENSPLIT_BIN_PATH}:/usr/bin:/bin"\n'
                '. "${OPENSPLIT_LIB_DIR}/common.sh"\n'
                '. "${OPENSPLIT_LIB_DIR}/nss.sh"\n'
                'nss_defunct_gateway v4 0x00010000 0x00ff0000\n'
            )
            rc, out, err = sb.run_bash(cmd)
            self.assertEqual(rc, 0, f"nss_defunct_gateway ECM fallback failed:\n{out}\n{err}")
            self.assertEqual(
                defunct_file.read_text(encoding="utf-8").strip(),
                "1",
                "Expected ECM defunct_all to be written with '1' when conntrack is absent in nss-ecm mode",
            )

    def test_failover_defunct_ppe_without_conntrack_is_safe(self) -> None:
        with SandboxEnv(sys_fixture="sys_ppe_nss_ok", firewall_uci="firewall_ppe_ok") as sb:
            sb.remove_mock_bin("conntrack")
            cmd = (
                'export PATH="${OPENSPLIT_BIN_PATH}:/usr/bin:/bin"\n'
                '. "${OPENSPLIT_LIB_DIR}/common.sh"\n'
                '. "${OPENSPLIT_LIB_DIR}/nss.sh"\n'
                'nss_defunct_gateway v4 0x00010000 0x00ff0000\n'
            )
            rc, out, err = sb.run_bash(cmd)
            self.assertEqual(rc, 0, f"nss_defunct_gateway ppe-nss without conntrack should not crash:\n{out}\n{err}")
            log_text = "\n".join(sb.read_mock_log())
            self.assertNotIn("flush flowtable", log_text)
            self.assertNotIn("flush ruleset", log_text)
            self.assertNotIn("ath11k", log_text)
            self.assertNotIn("nss-wifi", log_text)

    # ------------------------------------------------------------------
    # 5. CLI test-route --json verification
    # ------------------------------------------------------------------
    def test_cli_test_route_stages(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            (sb.geo_dir / "geoip_cn.v4").write_text("114.114.114.0/24\n", encoding="utf-8", newline="\n")
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            # 1) Bypass device by MAC -> direct
            rc, out, err = sb.run_opensplit("test-route 8.8.8.8 --src-mac aa:bb:cc:dd:ee:01 --json")
            self.assertEqual(rc, 0, f"test-route bypass_device failed:\n{out}\n{err}")
            r1 = json.loads(out)
            self.assertEqual(r1["matched_stage"], "bypass_device")
            self.assertEqual(r1["effective_action"], "direct")

            # 2) Local/RFC1918 IP -> local_reserved
            rc, out, err = sb.run_opensplit("test-route 192.168.1.50 --json")
            self.assertEqual(rc, 0, f"test-route local failed:\n{out}\n{err}")
            r2 = json.loads(out)
            self.assertEqual(r2["matched_stage"], "local_reserved")
            self.assertEqual(r2["effective_action"], "direct")

            # 3) Foreign IP -> default_policy -> gw_main
            rc, out, err = sb.run_opensplit("test-route 8.8.8.8 --src-ip 192.168.1.50 --proto tcp --port 443 --json")
            self.assertEqual(rc, 0, f"test-route default failed:\n{out}\n{err}")
            r3 = json.loads(out)
            self.assertEqual(r3["matched_stage"], "default_policy")
            self.assertEqual(r3["effective_action"], "gateway")
            self.assertEqual(r3["effective_gateway"], "gw_main")
            self.assertEqual(r3["rt_table"], 201)

    # ------------------------------------------------------------------
    # 6. Auto IPv6 Lookup from Gateway IPv4 (ipv6='auto' & resolve-gw-v6)
    # ------------------------------------------------------------------
    def test_gateway_ipv6_auto_discovery_and_scope_priority(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Configure gw_main with ipv6='auto', no static mac, no static iface -> must resolve from ipv4!
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption ipv6 'fe80::2e0:4cff:fe68:1234'\n", "\toption ipv6 'auto'\n")
            uci_txt = uci_txt.replace("\toption mac '00:e0:4c:68:12:34'\n", "")
            uci_txt = uci_txt.replace("\toption iface 'lan4'\n", "")
            uci_txt = uci_txt.replace("\toption check_target_v6 '[fe80::2e0:4cff:fe68:1234]:7890'\n", "")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"opensplit start with ipv6='auto' failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            # Must install IPv6 default route with auto-discovered link-local & dev lan4
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(log_text, r"ip -6 route replace default via fe80::2e0:4cff:fe68:1234 dev lan4 table 201")
            self.assertRegex(log_text, r"ip -6 rule add .*fwmark 0x00010000/0x00ff0000 .*lookup 201")

            # Must populate anti-loop sets with discovered IPv6 and MAC
            full_nft = "\n".join(sb.read_nft_applies())
            self.assertIn("fe80::2e0:4cff:fe68:1234", full_nft)
            self.assertIn("00:e0:4c:68:12:34", full_nft)

            # Must expose ipv6_auto=true and resolved ipv6 in state.json
            st = sb.read_state_json()
            gw_main = st["gateways"]["gw_main"]
            self.assertTrue(gw_main.get("ipv6_auto"))
            self.assertEqual(gw_main.get("ipv6"), "fe80::2e0:4cff:fe68:1234")
            self.assertEqual(gw_main.get("iface"), "lan4")
            self.assertEqual(gw_main.get("mac"), "00:e0:4c:68:12:34")
            self.assertTrue(gw_main["v6"]["configured"])

            # Verify scope preference: link-local (even STALE) > ULA (REACHABLE) > GUA (REACHABLE)
            neigh_file = sb.root / "neigh_priority.txt"
            neigh_file.write_text(
                "\n".join(
                    [
                        "v4:10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v6:240e:3b4:1234::2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v6:fd00:10:10::2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v6:fe80::2e0:4cff:fe68:1234 dev lan4 lladdr 00:e0:4c:68:12:34 STALE",
                    ]
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            env_ov = {"OPENSPLIT_MOCK_IP_NEIGH": to_posix_path(neigh_file)}
            rc, out, err = sb.run_opensplit("resolve-gw-v6 10.10.10.2 --json", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"resolve-gw-v6 failed:\n{out}\n{err}")
            r_ll = json.loads(out)
            self.assertTrue(r_ll["ok"])
            self.assertEqual(r_ll["ipv6"], "fe80::2e0:4cff:fe68:1234")
            self.assertEqual(r_ll["scope"], "link-local")
            self.assertEqual(r_ll["iface"], "lan4")
            self.assertEqual(r_ll["mac"], "00:e0:4c:68:12:34")
            self.assertEqual(
                r_ll["candidates"],
                ["fe80::2e0:4cff:fe68:1234", "fd00:10:10::2", "240e:3b4:1234::2"],
            )

            # Without link-local, ULA must beat GUA
            neigh_file.write_text(
                "\n".join(
                    [
                        "v4:10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v6:240e:3b4:1234::2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v6:fd00:10:10::2 dev lan4 lladdr 00:e0:4c:68:12:34 STALE",
                    ]
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit("resolve-gw-v6 10.10.10.2 --json", env_overrides=env_ov)
            self.assertEqual(rc, 0)
            r_ula = json.loads(out)
            self.assertTrue(r_ula["ok"])
            self.assertEqual(r_ula["ipv6"], "fd00:10:10::2")
            self.assertEqual(r_ula["scope"], "ula")

            # Unknown IPv4 must fail gracefully without crashing
            rc, out, err = sb.run_opensplit("resolve-gw-v6 10.99.99.99 --json", env_overrides=env_ov)
            self.assertEqual(rc, 0)
            r_miss = json.loads(out)
            self.assertFalse(r_miss["ok"])
            self.assertEqual(r_miss["ipv6"], "")
            self.assertIn("error", r_miss)

    def test_gateway_ipv6_auto_unresolved_graceful_and_cache_invalidation(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption ipv4 '10.10.10.2'\n", "\toption ipv4 '10.10.99.2'\n")
            uci_txt = uci_txt.replace("\toption ipv6 'fe80::2e0:4cff:fe68:1234'\n", "\toption ipv6 'auto'\n")
            uci_txt = uci_txt.replace("\toption mac '00:e0:4c:68:12:34'\n", "")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            # Empty neighbor table -> start must still succeed with IPv4 active and IPv6 unresolved
            empty_neigh = sb.root / "empty_neigh.txt"
            empty_neigh.write_text("", encoding="utf-8", newline="\n")
            env_empty = {"OPENSPLIT_MOCK_IP_NEIGH": to_posix_path(empty_neigh)}

            rc, out, err = sb.run_opensplit("start", env_overrides=env_empty)
            self.assertEqual(rc, 0, f"start should succeed even if ipv6='auto' unresolved:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertTrue(st["gateways"]["gw_main"]["ipv6_auto"])
            self.assertEqual(st["gateways"]["gw_main"]["ipv6"], "")
            self.assertFalse(st["gateways"]["gw_main"]["v6"]["configured"])
            self.assertTrue(st["gateways"]["gw_main"]["v4"]["configured"])

            # Now populate neighbor for 10.10.99.2 -> resolves and caches IPv6
            neigh_file = sb.root / "neigh_cache.txt"
            neigh_file.write_text(
                "v4:10.10.99.2 dev lan4 lladdr 00:e0:4c:68:99:99 REACHABLE\n"
                "v6:fe80::9999 dev lan4 lladdr 00:e0:4c:68:99:99 REACHABLE\n",
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit("reload", env_overrides={"OPENSPLIT_MOCK_IP_NEIGH": to_posix_path(neigh_file)})
            self.assertEqual(rc, 0, f"reload with neighbor failed:\n{out}\n{err}")
            self.assertEqual(sb.read_state_json()["gateways"]["gw_main"]["ipv6"], "fe80::9999")

            # Transient empty neighbor table for SAME ipv4 -> reuses cached IPv6
            rc, out, err = sb.run_opensplit("status --json", env_overrides=env_empty)
            self.assertEqual(rc, 0, f"status --json failed:\n{out}\n{err}")
            self.assertEqual(json.loads(out)["gateways"]["gw_main"]["ipv6"], "fe80::9999")

            # Changing ipv4 in UCI MUST invalidate stale cache
            uci_path.write_text(
                uci_path.read_text(encoding="utf-8").replace("\toption ipv4 '10.10.99.2'\n", "\toption ipv4 '10.10.88.2'\n"),
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit("status --json", env_overrides=env_empty)
            self.assertEqual(rc, 0, f"status --json after ipv4 change failed:\n{out}\n{err}")
            self.assertEqual(json.loads(out)["gateways"]["gw_main"]["ipv6"], "")


if __name__ == "__main__":
    unittest.main()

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
            self.assertIn("nf_conntrack_tcp_be_liberal = 1", non_comment_sysctl.replace("=", " = ").replace("  ", " "))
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

    # ------------------------------------------------------------------
    # 7. Bidirectional Traffic Accounting (Named NFT Counters + Conntrack Offload)
    # ------------------------------------------------------------------
    def test_traffic_accounting_named_counters_and_reply_chain(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            full_nft = "\n".join(sb.read_nft_applies())
            # Persistent named counters declared at table level
            self.assertIn("counter cnt_direct { }", full_nft)
            self.assertIn("counter cnt_gw_main { }", full_nft)
            self.assertIn("counter cnt_gw_backup { }", full_nft)

            # Reply-direction download accounting chain invoked before LAN ingress filter
            self.assertIn("chain count_reply", full_nft)
            self.assertIn("ct direction reply jump count_reply", full_nft)
            self.assertIn('ct mark & 0x00ff0000 == 0x00fe0000 counter name "cnt_direct" accept', full_nft)
            self.assertIn('ct mark & 0x00ff0000 == 0x00010000 counter name "cnt_gw_main" accept', full_nft)

            # Legacy inline table format fallback must also sum established prerouting & restore_marks counters
            legacy_tbl = sb.root / "legacy_nft.txt"
            legacy_tbl.write_text(
                "\n".join(
                    [
                        "table inet opensplit {",
                        "    chain action_direct {",
                        "        ct mark set (ct mark & 0xff00ffff) | 0x00fe0000 counter packets 10 bytes 600 accept",
                        "    }",
                        "    chain mark_gw_main {",
                        "        meta nfproto ipv4 meta mark set (meta mark & 0xff00ffff) | 0x00010000 ct mark set (ct mark & 0xff00ffff) | 0x00010000 counter packets 5 bytes 300 accept",
                        "    }",
                        "    chain restore_marks {",
                        "        meta nfproto ipv4 ct mark & 0x00ff0000 == 0x00010000 meta mark set (meta mark & 0xff00ffff) | 0x00010000 counter packets 95 bytes 99700 accept",
                        "    }",
                        "    chain prerouting {",
                        "        fib daddr type { local, broadcast, multicast, anycast } accept",
                        "        ct mark & 0x00ff0000 == 0x00fe0000 counter packets 190 bytes 199400 accept",
                        "    }",
                        "}",
                    ]
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit(
                "status --json",
                env_overrides={"OPENSPLIT_MOCK_NFT_TABLE": to_posix_path(legacy_tbl)},
            )
            self.assertEqual(rc, 0, f"status --json legacy fallback failed:\n{out}\n{err}")
            stats = json.loads(out)["stats"]
            self.assertEqual(stats["direct_packets"], 200)
            self.assertEqual(stats["direct_bytes"], 200000)
            self.assertEqual(stats["gateway_packets"]["gw_main"], 100)
            self.assertEqual(stats["gateway_bytes"]["gw_main"], 100000)

    def test_traffic_accounting_conntrack_hw_offload_deltas_and_64bit(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            ct_path = sb.sys_root / "proc" / "net" / "nf_conntrack"

            # Pre-existing flow before start MUST be seeded as baseline (not counted as new traffic)
            ct_path.write_text(
                "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.99 dst=1.2.3.4 sport=40000 dport=443 "
                "packets=500 bytes=500000 src=1.2.3.4 dst=198.51.100.10 sport=443 dport=40000 "
                "packets=5000 bytes=7000000 [HW_OFFLOAD] mark=16646144 zone=0 use=2\n",
                encoding="utf-8",
                newline="\n",
            )
            zero_nft = sb.root / "zero_nft.txt"
            zero_nft.write_text(
                "table inet opensplit {\n"
                "    counter cnt_direct {\n"
                "        packets 3 bytes 180\n"
                "    }\n"
                "    counter cnt_gw_main {\n"
                "        packets 2 bytes 120\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
                newline="\n",
            )
            env_ov = {"OPENSPLIT_MOCK_NFT_TABLE": to_posix_path(zero_nft)}

            rc, out, err = sb.run_opensplit("start", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            # Right after start: pre-existing 7.5MB flow was baselined, so only tiny nft counter shows
            st0 = sb.read_state_json()["stats"]
            self.assertEqual(st0["direct_bytes"], 180)
            self.assertEqual(st0["gateway_bytes"]["gw_main"], 120)

            # Poll 1: New large >4GiB [HW_OFFLOAD] direct download + gateway flow + unmarked Leg 2 (must be ignored!)
            ct_path.write_text(
                "\n".join(
                    [
                        # Pre-existing flow transferred +1000 bytes more since start
                        "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.99 dst=1.2.3.4 sport=40000 dport=443 "
                        "packets=501 bytes=500100 src=1.2.3.4 dst=198.51.100.10 sport=443 dport=40000 "
                        "packets=5002 bytes=7000900 [HW_OFFLOAD] mark=16646144 zone=0 use=2",
                        # New direct WAN flow (>4 GiB to verify 64-bit safe arithmetic; also has mwan3 bit 0x0100)
                        "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.50 dst=114.114.114.114 sport=54321 dport=443 "
                        "packets=100000 bytes=6000000 src=114.114.114.114 dst=198.51.100.10 sport=443 dport=54321 "
                        "packets=3500000 bytes=5000000000 [HW_OFFLOAD] mark=16646400 zone=0 use=2",
                        # New gateway flow (mark 0x00010000 = 65536)
                        "ipv4     2 tcp      6 431990 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=55000 dport=443 "
                        "packets=1000 bytes=100000 src=8.8.8.8 dst=192.168.1.50 sport=443 dport=55000 "
                        "packets=20000 bytes=29900000 [HW_OFFLOAD] mark=65536 zone=0 use=2",
                        # Unmarked bypass gateway Leg 2 flow (mark=0 -> MUST NOT be counted!)
                        "ipv4     2 tcp      6 431990 ESTABLISHED src=10.10.10.2 dst=203.0.113.5 sport=41234 dport=443 "
                        "packets=20000 bytes=30000000 src=203.0.113.5 dst=198.51.100.10 sport=443 dport=41234 "
                        "packets=20000 bytes=30000000 [HW_OFFLOAD] mark=0 zone=0 use=2",
                    ]
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit("status --json", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"poll 1 failed:\n{out}\n{err}")
            st1 = json.loads(out)["stats"]
            # direct: 1000 (delta from pre-existing) + 5006000000 = 5006001000 bytes; 3 + 3600000 = 3600003 pkts
            self.assertEqual(st1["direct_bytes"], 5006001000)
            self.assertEqual(st1["direct_packets"], 3600003)
            # gw_main: 100000 + 29900000 = 30000000 bytes; 21000 pkts
            self.assertEqual(st1["gateway_bytes"]["gw_main"], 30000000)
            self.assertEqual(st1["gateway_packets"]["gw_main"], 21000)

            # Poll 2: Flows grow further, AND the large direct flow closes/expires -> totals must NOT drop!
            ct_path.write_text(
                # Gateway flow grows by +1000 pkts and +1000000 bytes; direct flows expired
                "ipv4     2 tcp      6 431990 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=55000 dport=443 "
                "packets=1200 bytes=200000 src=8.8.8.8 dst=192.168.1.50 sport=443 dport=55000 "
                "packets=20800 bytes=30800000 [HW_OFFLOAD] mark=65536 zone=0 use=2\n",
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit("status --json", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"poll 2 failed:\n{out}\n{err}")
            st2 = json.loads(out)["stats"]
            self.assertEqual(st2["direct_bytes"], 5006001000)
            self.assertEqual(st2["direct_packets"], 3600003)
            self.assertEqual(st2["gateway_bytes"]["gw_main"], 31000000)
            self.assertEqual(st2["gateway_packets"]["gw_main"], 22000)

            # Poll 3: Same 5-tuple reused by a brand-new connection with lower counters -> full new counters added
            ct_path.write_text(
                "ipv4     2 tcp      6 431990 ESTABLISHED src=192.168.1.50 dst=8.8.8.8 sport=55000 dport=443 "
                "packets=10 bytes=1000 src=8.8.8.8 dst=192.168.1.50 sport=443 dport=55000 "
                "packets=20 bytes=4000 [HW_OFFLOAD] mark=65536 zone=0 use=2\n",
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_opensplit("status --json", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"poll 3 failed:\n{out}\n{err}")
            st3 = json.loads(out)["stats"]
            self.assertEqual(st3["gateway_bytes"]["gw_main"], 31005000)
            self.assertEqual(st3["gateway_packets"]["gw_main"], 22030)

            # Stop clears conntrack accounting state file
            rc, out, err = sb.run_opensplit("stop", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"stop failed:\n{out}\n{err}")
            self.assertFalse((sb.state_dir / "conntrack_acct.state").exists())

    def test_bypass_devices_precedes_restore_marks_and_flushes_stale_flows(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            neigh_file = sb.root / "neigh_bypass.txt"
            neigh_file.write_text(
                "\n".join(
                    [
                        "v4:10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v6:fe80::2e0:4cff:fe68:1234 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE",
                        "v4:192.168.1.201 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE",
                        "v6:240e:3b4:1234:5600::201 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE",
                    ]
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )
            env_ov = {"OPENSPLIT_MOCK_IP_NEIGH": to_posix_path(neigh_file)}

            rc, out, err = sb.run_opensplit("start", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"start failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            full_nft = "\n".join(sb.read_nft_applies())
            m_pre = re.search(r"chain\s+prerouting\s*\{(.*?)\n\s*\}", full_nft, re.S)
            self.assertIsNotNone(m_pre, "Expected chain prerouting in nft ruleset")
            pre_body = m_pre.group(1)
            pos_bypass = pre_body.find("jump bypass_devices")
            pos_restore = pre_body.find("jump restore_marks")
            self.assertNotEqual(pos_bypass, -1)
            self.assertNotEqual(pos_restore, -1)
            self.assertLess(
                pos_bypass,
                pos_restore,
                "jump bypass_devices must precede jump restore_marks to override stale proxy ct mark",
            )

            m_act = re.search(r"chain\s+action_direct\s*\{(.*?)\n\s*\}", full_nft, re.S)
            self.assertIsNotNone(m_act)
            self.assertIn("ct state != invalid ct mark set (ct mark & 0xff00ffff)", m_act.group(1))
            self.assertIn("meta mark set (meta mark & 0xff00ffff)", m_act.group(1))
            # Guard against NFT_BREAK when ct == NULL (single-arm ct state invalid):
            # ct mark update and meta mark + accept MUST be separate rules
            m_gw = re.search(r"chain\s+mark_gw_main\s*\{(.*?)\n\s*\}", full_nft, re.S)
            self.assertIsNotNone(m_gw)
            for line in m_gw.group(1).splitlines():
                if "accept" in line:
                    self.assertNotIn("ct mark", line, f"accept rule must not read ct mark directly: {line}")

            # Reload must flush stale proxy-marked conntrack flows for bypass devices (both static IP and MAC-resolved IPv4/IPv6)
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("reload", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"reload failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(log_text, r"conntrack -f ipv4 -D -s 192\.168\.1\.100 --mark 0x00010000/0x00ff0000")
            self.assertRegex(log_text, r"conntrack -f ipv4 -D -s 192\.168\.1\.201 --mark 0x00010000/0x00ff0000")
            self.assertRegex(log_text, r"conntrack -f ipv6 -D -s fd00:1::200 --mark 0x00010000/0x00ff0000")
            self.assertRegex(log_text, r"conntrack -f ipv6 -D -s 240e:3b4:1234:5600::201 --mark 0x00010000/0x00ff0000")

    def test_bridge_slave_gateway_iface_resolves_to_master_bridge(self) -> None:
        """Gateway iface enslaved to br-lan (e.g. lan4) must auto-resolve to br-lan and single-arm."""
        import os

        if os.name != "posix":
            self.skipTest("Symlinked sysfs bridge master fixture requires POSIX")

        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Make lan4 a bridge slave of br-lan inside mock sysfs
            net_dir = sb.sys_root / "sys" / "class" / "net"
            (net_dir / "br-lan" / "bridge").mkdir(parents=True, exist_ok=True)
            (net_dir / "lan4" / "brport").mkdir(parents=True, exist_ok=True)
            (net_dir / "lan4" / "master").symlink_to("../br-lan")

            # Change gw_main to use lan4 (a bridge port of br-lan) with topology=auto
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption topology 'dedicated'\n", "\toption topology 'auto'\n", 1)
            uci_txt = uci_txt.replace("\toption ipv4 '10.10.10.2'\n", "\toption ipv4 '192.168.31.202'\n")
            uci_txt = uci_txt.replace("\toption ipv6 'fe80::2e0:4cff:fe68:1234'\n", "\toption ipv6 ''\n")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            self.assertIn("bridge port of 'br-lan'", err)

            # Route table 201 must target dev br-lan (not dead/enslaved dev lan4)
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(log_text, r"ip -4 route replace default via 192\.168\.31\.202 dev br-lan")
            self.assertNotRegex(log_text, r"ip -4 route replace default via 192\.168\.31\.202 dev lan4")

            # Single-arm topology must be activated (sysctl guard + single_arm_ifaces)
            sysctl_conf = sb.sys_root / "etc" / "sysctl.d" / "90-opensplit.conf"
            self.assertTrue(sysctl_conf.is_file(), "Expected single-arm sysctl guard for br-lan")
            self.assertIn("send_redirects = 0", sysctl_conf.read_text(encoding="utf-8"))
            nft_script = sb.read_nft_applies()[-1]
            self.assertIn('"br-lan"', nft_script)

    def test_fakeip_router_output_rule_and_lan_fallback_with_failover(self) -> None:
        """RFC 2544 198.18.0.0/15 Fake-IP traffic must route via primary IPv4 gateway for both router OUTPUT (pref 899) and LAN prerouting fallback, tracking failover."""
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8").replace(
                "\toption default_policy 'gw_main'\n",
                "\toption default_policy 'direct'\n",
            )
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            # 1) Router-local OUTPUT policy rule (pref 899) points 198.18.0.0/15 -> table 201 (gw_main)
            start_log = "\n".join(sb.read_mock_log())
            self.assertRegex(
                start_log,
                r"ip -4 rule add iif lo to 198\.18\.0\.0/15 lookup 201 pref 899",
            )

            # 2) LAN prerouting chain includes Fake-IP fallback before default action_direct
            nft_txt = sb.read_nft_applies()[-1]
            self.assertIn("ip daddr 198.18.0.0/15 jump mark_gw_main", nft_txt)
            self.assertLess(
                nft_txt.find("ip daddr 198.18.0.0/15 jump mark_gw_main"),
                nft_txt.find("# 8. Default policy (direct)"),
            )

            # 3) test-route 198.18.1.40 simulates Fake-IP fallback to gw_main
            rc, out, err = sb.run_opensplit("test-route 198.18.1.40 --json")
            self.assertEqual(rc, 0, f"test-route Fake-IP failed:\n{out}\n{err}")
            tr = json.loads(out)
            self.assertEqual(tr["matched_rule"], "fakeip_fallback")
            self.assertEqual(tr["effective_action"], "gateway")
            self.assertEqual(tr["effective_gateway"], "gw_main")
            self.assertEqual(tr["rt_table"], 201)

            # 4) Failover gw_main v4 -> down: pref 899 switches to gw_backup (table 202)
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("apply-failover gw_main v4 down")
            self.assertEqual(rc, 0, f"failover gw_main v4 down failed:\n{out}\n{err}")
            fo1_log = "\n".join(sb.read_mock_log())
            self.assertRegex(fo1_log, r"ip -4 rule del pref 899")
            self.assertRegex(fo1_log, r"ip -4 rule add iif lo to 198\.18\.0\.0/15 lookup 202 pref 899")

            # 5) Failover gw_backup v4 -> down: pref 899 deleted (no gateway available)
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("apply-failover gw_backup v4 down")
            self.assertEqual(rc, 0, f"failover gw_backup v4 down failed:\n{out}\n{err}")
            fo2_log = "\n".join(sb.read_mock_log())
            self.assertRegex(fo2_log, r"ip -4 rule del pref 899")
            self.assertNotRegex(fo2_log, r"ip -4 rule add iif lo to 198\.18\.0\.0/15")

            # 6) Recover gw_main v4 -> up: pref 899 restored to table 201
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("apply-failover gw_main v4 up")
            self.assertEqual(rc, 0, f"failback gw_main v4 up failed:\n{out}\n{err}")
            rec_log = "\n".join(sb.read_mock_log())
            self.assertRegex(rec_log, r"ip -4 rule add iif lo to 198\.18\.0\.0/15 lookup 201 pref 899")


if __name__ == "__main__":
    unittest.main()

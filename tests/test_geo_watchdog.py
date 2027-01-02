#!/usr/bin/env python3
"""Tests for geo.sh (download/normalization/dnsmasq-nftset) and
watchdog.sh (hysteresis, dual-stack independent failover, chained fallback, recovery).
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_helpers import FIXTURES_DIR, REPO_ROOT, SandboxEnv, to_posix_path


class TestGeoAndWatchdog(unittest.TestCase):
    """End-to-end tests for GeoIP/GeoSite pipeline and Watchdog state machine."""

    # ------------------------------------------------------------------
    # 1. GeoIP / GeoSite download, file:/ lists, normalization & dnsmasq
    # ------------------------------------------------------------------
    def test_geo_update_http_and_file_and_dnsmasq_conf(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Append a rule using file:/ custom IP & domain lists
            custom_ips = to_posix_path(FIXTURES_DIR / "geo" / "custom_ips.txt")
            custom_doms = to_posix_path(FIXTURES_DIR / "geo" / "custom_domains.txt")
            extra_uci = (
                "\nconfig rule 'custom_file_rule'\n"
                "\toption name 'Custom File Rule'\n"
                "\toption enabled '1'\n"
                "\toption action 'direct'\n"
                "\toption proto 'all'\n"
                f"\tlist geoip 'file:{custom_ips}'\n"
                f"\tlist geosite 'file:{custom_doms}'\n"
                "\toption priority '15'\n"
            )
            with (sb.uci_dir / "opensplit").open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(extra_uci)

            rc, out, err = sb.run_opensplit("update-geo --force")
            self.assertEqual(rc, 0, f"update-geo failed (rc={rc}):\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            # Verify GeoIP CN normalization (v4 & v6 split, comments/Clash stripped, deduped, invalids dropped)
            v4_file = sb.geo_dir / "geoip_cn.v4"
            v6_file = sb.geo_dir / "geoip_cn.v6"
            self.assertTrue(v4_file.is_file(), f"Missing {v4_file}")
            self.assertTrue(v6_file.is_file(), f"Missing {v6_file}")

            v4_lines = [l.strip() for l in v4_file.read_text(encoding="utf-8").splitlines() if l.strip()]
            v6_lines = [l.strip() for l in v6_file.read_text(encoding="utf-8").splitlines() if l.strip()]

            self.assertIn("1.0.1.0/24", v4_lines)
            self.assertIn("114.114.114.0/24", v4_lines)
            self.assertIn("223.5.5.0/24", v4_lines)
            self.assertIn("180.76.76.76/32", v4_lines)
            self.assertEqual(len(v4_lines), len(set(v4_lines)), "Duplicate IPv4 CIDRs not deduplicated")
            self.assertNotIn("not-an-ip", v4_lines)
            self.assertNotIn("999.999.999.999/24", v4_lines)

            self.assertIn("2400:3200::/32", v6_lines)
            self.assertIn("240e::/20", v6_lines)
            self.assertEqual(len(v6_lines), len(set(v6_lines)), "Duplicate IPv6 CIDRs not deduplicated")

            # Verify GeoSite CN normalization
            dom_file = sb.geo_dir / "geosite_cn.domains"
            self.assertTrue(dom_file.is_file(), f"Missing {dom_file}")
            doms = [l.strip() for l in dom_file.read_text(encoding="utf-8").splitlines() if l.strip()]
            for expected in ("baidu.com", "qq.com", "taobao.com", "jd.com", "www.163.com", "wechat.com", "bilibili.com"):
                self.assertIn(expected, doms, f"Expected normalized domain {expected!r} in {doms}")
            self.assertEqual(len(doms), len(set(doms)), "Duplicate domains not deduplicated")
            for rejected in ("regexp:^ad\\..*\\.com$", "keyword:tracker", "DOMAIN-KEYWORD,analytics", "-invalid.com"):
                self.assertNotIn(rejected, doms)

            # Verify geolocation-!cn sanitized to geolocation_not_cn
            overseas_dom_file = sb.geo_dir / "geosite_geolocation_not_cn.domains"
            self.assertTrue(overseas_dom_file.is_file(), f"Missing {overseas_dom_file}")
            overseas_doms = overseas_dom_file.read_text(encoding="utf-8").splitlines()
            self.assertIn("google.com", overseas_doms)
            self.assertIn("github.com", overseas_doms)

            # Verify file:/ custom lists were normalized into geoip_custom_*.v4 / geosite_custom_*.domains
            custom_v4_files = list(sb.geo_dir.glob("geoip_custom_*.v4"))
            custom_dom_files = list(sb.geo_dir.glob("geosite_custom_*.domains"))
            self.assertGreaterEqual(len(custom_v4_files), 1, "Expected normalized file:/ GeoIP cache")
            self.assertGreaterEqual(len(custom_dom_files), 1, "Expected normalized file:/ GeoSite cache")
            self.assertIn("198.51.100.0/24", custom_v4_files[0].read_text(encoding="utf-8"))
            self.assertIn("example.org", custom_dom_files[0].read_text(encoding="utf-8"))

            # Verify meta.json is valid JSON with expected structure
            meta_path = sb.geo_dir / "meta.json"
            self.assertTrue(meta_path.is_file(), "Expected meta.json in OPENSPLIT_GEO_DIR")
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            self.assertIn("sets", meta)
            self.assertIn("geoip_cn", meta["sets"])
            self.assertIn("geosite_cn", meta["sets"])

            # Verify dnsmasq-full 90-opensplit-geosite.conf output
            dnsmasq_conf = sb.dnsmasq_dir / "90-opensplit-geosite.conf"
            self.assertTrue(dnsmasq_conf.is_file(), f"Expected {dnsmasq_conf}")
            conf_text = dnsmasq_conf.read_text(encoding="utf-8")
            self.assertIn(
                "4#inet#opensplit#geosite_cn_v4,6#inet#opensplit#geosite_cn_v6",
                conf_text,
            )
            self.assertIn("baidu.com", conf_text)
            self.assertIn(
                "4#inet#opensplit#geosite_geolocation_not_cn_v4,6#inet#opensplit#geosite_geolocation_not_cn_v6",
                conf_text,
            )
            # Inline custom domain from rule overseas_proxy (openai.com / claude.ai)
            self.assertIn("openai.com", conf_text)
            self.assertIn("rule_overseas_proxy_dom_v4", conf_text)

    def test_geo_dnsmasq_without_nftset_graceful(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            rc, out, err = sb.run_opensplit(
                "update-geo --force",
                env_overrides={"MOCK_DNSMASQ_NO_NFTSET": "1"},
            )
            self.assertEqual(rc, 0, f"update-geo should succeed gracefully without dnsmasq nftset:\n{out}\n{err}")
            dnsmasq_conf = sb.dnsmasq_dir / "90-opensplit-geosite.conf"
            self.assertFalse(dnsmasq_conf.exists(), "Should not write nftset conf when dnsmasq lacks nftset")

    # ------------------------------------------------------------------
    # 2. Watchdog Hysteresis, Independent IPv4/IPv6 Failover, Chained Fallback & Recovery
    # ------------------------------------------------------------------
    def _run_watchdog_once(self, sb: SandboxEnv) -> tuple[int, str, str]:
        return sb.run_opensplit("watchdog --once")

    def test_watchdog_hysteresis_independent_v6_chained_fallback_and_recovery(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # All probes healthy initially
            sb.write_probe_state({"default": "up"})
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            # Cycle 0: healthy baseline
            rc, out, err = self._run_watchdog_once(sb)
            self.assertEqual(rc, 0, f"watchdog --once cycle 0 failed:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_main"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_main"]["v4"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_backup"]["status"], "up")

            # --- Phase A: Independent IPv6 failure with hysteresis (fail_threshold=3) ---
            # Fail ONLY gw_main IPv6 while gw_main IPv4 and gw_backup stay UP
            sb.write_probe_state(
                {
                    "v4:10.10.10.2:7890": "up",
                    "v4:10.10.10.2": "up",
                    "v6:fe80::2e0:4cff:fe68:1234:7890": "down",
                    "v6:fe80::2e0:4cff:fe68:1234": "down",
                    "v4:10.10.20.2": "up",
                    "v6:fd00:10:20::2": "up",
                }
            )
            sb.clear_mock_log()

            # Failure #1: must NOT trip
            rc, out, err = self._run_watchdog_once(sb)
            self.assertEqual(rc, 0, f"cycle 1 failed:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["consecutive_fails"], 1)

            # Failure #2: must NOT trip
            rc, out, err = self._run_watchdog_once(sb)
            self.assertEqual(rc, 0, f"cycle 2 failed:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["consecutive_fails"], 2)

            # Failure #3: MUST trip gw_main v6 -> down (gw_main v4 stays UP => degraded!)
            rc, out, err = self._run_watchdog_once(sb)
            self.assertEqual(rc, 0, f"cycle 3 failed:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_main"]["v4"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["status"], "down")
            self.assertEqual(st["gateways"]["gw_main"]["status"], "degraded")
            self.assertGreaterEqual(st["gateways"]["gw_main"]["v6"]["failover_count"], 1)

            # Verify IPv6 rule deleted & conntrack -f ipv6 -D invoked, while IPv4 rule was NOT deleted
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(log_text, r"ip -6 rule del .*fwmark 0x00010000")
            self.assertRegex(log_text, r"conntrack -f ipv6 -D --mark 0x00010000/0x00ff0000")
            self.assertNotRegex(log_text, r"ip -4 rule del .*fwmark 0x00010000")

            # Verify latest nft failover swap chains gw_main v6 -> gw_backup (mark_gw_backup or 0x00020000)
            latest_nft = sb.read_nft_applies()[-1]
            self.assertIn("flush chain inet opensplit mark_gw_main", latest_nft)
            self.assertTrue(
                ("0x00020000" in latest_nft) or ("jump mark_gw_backup" in latest_nft),
                f"Expected gw_main v6 to fail over to gw_backup:\n{latest_nft}",
            )

            # --- Phase B: Chained fallback (gw_backup v6 ALSO fails -> must fall back to direct!) ---
            sb.write_probe_state(
                {
                    "v4:10.10.10.2:7890": "up",
                    "v4:10.10.10.2": "up",
                    "v6:fe80::2e0:4cff:fe68:1234:7890": "down",
                    "v6:fe80::2e0:4cff:fe68:1234": "down",
                    "v4:10.10.20.2": "up",
                    "v6:fd00:10:20::2": "down",
                }
            )
            for _ in range(3):
                rc, out, err = self._run_watchdog_once(sb)
                self.assertEqual(rc, 0, f"chained fallback cycle failed:\n{out}\n{err}")

            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_backup"]["v6"]["status"], "down")
            latest_nft = sb.read_nft_applies()[-1]
            self.assertIn("jump action_direct", latest_nft)

            # --- Phase C: Recovery hysteresis (recover_threshold=2) ---
            sb.write_probe_state({"default": "up"})
            sb.clear_mock_log()

            # Success #1: must NOT recover yet
            rc, out, err = self._run_watchdog_once(sb)
            self.assertEqual(rc, 0, f"recovery cycle 1 failed:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["status"], "down")
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["consecutive_ok"], 1)

            # Success #2: MUST recover both gw_main and gw_backup cleanly!
            rc, out, err = self._run_watchdog_once(sb)
            self.assertEqual(rc, 0, f"recovery cycle 2 failed:\n{out}\n{err}")
            st = sb.read_state_json()
            self.assertEqual(st["gateways"]["gw_main"]["v6"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_main"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_backup"]["v6"]["status"], "up")
            self.assertEqual(st["gateways"]["gw_backup"]["status"], "up")

            rec_log = "\n".join(sb.read_mock_log())
            self.assertRegex(rec_log, r"ip -6 rule add .*fwmark 0x00010000")

    def test_watchdog_discovers_auto_ipv6_when_gateway_comes_online(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption ipv6 'fe80::2e0:4cff:fe68:1234'\n", "\toption ipv6 'auto'\n")
            uci_txt = uci_txt.replace("\toption mac '00:e0:4c:68:12:34'\n", "")
            uci_txt = uci_txt.replace("\toption check_target_v6 '[fe80::2e0:4cff:fe68:1234]:7890'\n", "")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            neigh_file = sb.root / "neigh_dynamic.txt"
            neigh_file.write_text("v4:10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE\n", encoding="utf-8", newline="\n")
            env_ov = {"OPENSPLIT_MOCK_IP_NEIGH": to_posix_path(neigh_file)}
            sb.write_probe_state({"default": "up"})

            # Start while IPv6 neighbor does not exist yet
            rc, out, err = sb.run_opensplit("start", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")
            st0 = sb.read_state_json()
            self.assertTrue(st0["gateways"]["gw_main"]["ipv6_auto"])
            self.assertEqual(st0["gateways"]["gw_main"]["ipv6"], "")

            # Now IPv6 neighbor appears on lan4
            neigh_file.write_text(
                "v4:10.10.10.2 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE\n"
                "v6:fe80::2e0:4cff:fe68:1234 dev lan4 lladdr 00:e0:4c:68:12:34 REACHABLE\n",
                encoding="utf-8",
                newline="\n",
            )
            sb.clear_mock_log()

            rc, out, err = sb.run_opensplit("watchdog --once", env_overrides=env_ov)
            self.assertEqual(rc, 0, f"watchdog --once failed:\n{out}\n{err}")

            st1 = sb.read_state_json()
            self.assertTrue(st1["gateways"]["gw_main"]["ipv6_auto"])
            self.assertEqual(st1["gateways"]["gw_main"]["ipv6"], "fe80::2e0:4cff:fe68:1234")
            self.assertTrue(st1["gateways"]["gw_main"]["v6"]["configured"])
            self.assertEqual(st1["gateways"]["gw_main"]["v6"]["status"], "up")

            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(log_text, r"ip -6 route replace default via fe80::2e0:4cff:fe68:1234 dev lan4 table 201")
            self.assertRegex(log_text, r"ip -6 rule add .*fwmark 0x00010000/0x00ff0000 .*lookup 201")

    # ------------------------------------------------------------------
    # 3. DNS Gateway Split-Routing (91-opensplit-dns.conf, pref 850..899, failover)
    # ------------------------------------------------------------------
    def test_dns_split_default_gateway_auto_direct_and_test_route(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Simulate OpenWrt WAN resolv.conf.auto (including loopback & gw IP that must be filtered)
            resolv_auto = sb.sys_root / "tmp" / "resolv.conf.d" / "resolv.conf.auto"
            resolv_auto.parent.mkdir(parents=True, exist_ok=True)
            resolv_auto.write_text(
                "# Interface wan\n"
                "nameserver 127.0.0.1\n"
                "nameserver 10.10.10.2\n"
                "nameserver 202.96.128.86\n"
                "nameserver 202.96.134.133\n",
                encoding="utf-8",
                newline="\n",
            )

            rc, out, err = sb.run_opensplit("update-geo --force")
            self.assertEqual(rc, 0, f"update-geo failed:\n{out}\n{err}")

            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            dns_conf = sb.dnsmasq_dir / "91-opensplit-dns.conf"
            self.assertTrue(dns_conf.is_file(), f"Expected {dns_conf}")
            conf_text = dns_conf.read_text(encoding="utf-8")

            # Default policy is gw_main -> no-resolv + server=10.10.10.2#53
            self.assertIn("no-resolv", conf_text)
            self.assertIn("server=10.10.10.2#53", conf_text)
            # CN direct domains route to auto-detected WAN ISP DNS (not 127.0.0.1 or 10.10.10.2)
            self.assertIn("baidu.com", conf_text)
            self.assertIn("/202.96.128.86#53", conf_text)
            self.assertIn("/202.96.134.133#53", conf_text)
            self.assertNotIn("/127.0.0.1#", conf_text)
            # Overseas rule domains route to gw_main
            self.assertRegex(conf_text, r"server=/[^\n]*openai\.com[^\n]*/10\.10\.10\.2#53")

            # Verify state.json includes DNS summary
            st = sb.read_state_json()
            self.assertIn("dns", st)
            self.assertTrue(st["dns"]["enabled"])
            self.assertEqual(st["dns"]["default_mode"], "gateway")
            self.assertEqual(st["dns"]["default_gateway"], "gw_main")
            self.assertEqual(st["dns"]["default_server"], "10.10.10.2#53")
            self.assertIn("202.96.128.86#53", st["dns"]["direct_servers"])

            # Verify test-route reports dns_upstream for domains
            rc, out, err = sb.run_opensplit("test-route baidu.com --json")
            self.assertEqual(rc, 0, f"test-route baidu.com failed:\n{out}\n{err}")
            tr_cn = json.loads(out)
            self.assertIn("202.96.128.86#53", tr_cn.get("dns_upstream", ""))
            self.assertTrue(tr_cn.get("dns_upstream", "").startswith("direct"))

            rc, out, err = sb.run_opensplit("test-route openai.com --json")
            self.assertEqual(rc, 0, f"test-route openai.com failed:\n{out}\n{err}")
            tr_over = json.loads(out)
            self.assertEqual(tr_over.get("dns_upstream"), "10.10.10.2#53 (gw_main)")

            # Stop cleans up both drop-ins
            rc, out, err = sb.run_opensplit("stop")
            self.assertEqual(rc, 0, f"stop failed:\n{out}\n{err}")
            self.assertFalse(dns_conf.exists(), "stop should remove 91-opensplit-dns.conf")

    def test_dns_split_default_direct_and_priority_dedup(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption default_policy 'gw_main'\n", "\toption default_policy 'direct'\n")
            uci_txt = uci_txt.replace(
                "\tlist geosite 'cn'\n",
                "\tlist geosite 'cn'\n\tlist domain 'shared.example.com'\n",
            )
            uci_txt = uci_txt.replace(
                "\tlist domain 'claude.ai'\n",
                "\tlist domain 'claude.ai'\n\tlist domain 'shared.example.com'\n",
            )
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("update-geo --force")
            self.assertEqual(rc, 0, f"update-geo failed:\n{out}\n{err}")

            dns_conf = sb.dnsmasq_dir / "91-opensplit-dns.conf"
            self.assertTrue(dns_conf.is_file())
            conf_text = dns_conf.read_text(encoding="utf-8")

            # Whitelist mode (default_policy=direct): MUST NOT emit no-resolv
            self.assertNotIn("no-resolv", conf_text)
            # Overseas rule still routes to gw_main
            self.assertRegex(conf_text, r"server=/[^\n]*openai\.com[^\n]*/10\.10\.10\.2#53")
            # Priority 10 (cn_direct) owns shared.example.com -> routed to direct (#), NOT gw_main!
            self.assertRegex(conf_text, r"server=/[^\n]*shared\.example\.com[^\n]*/#")
            self.assertNotRegex(conf_text, r"server=/[^\n]*shared\.example\.com[^\n]*/10\.10\.10\.2#53")
            # Non-overlapping direct-only domains (e.g. baidu.com) are omitted when default_policy=direct
            # to keep dnsmasq RAM and startup time lean.
            self.assertNotRegex(conf_text, r"server=/[^\n]*baidu\.com[^\n]*/")

    def test_dns_split_external_server_ip_rule_and_failover(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace(
                "\toption dnsmasq_conf_dir 'auto'\n",
                "\toption dnsmasq_conf_dir 'auto'\n\toption dns_split '1'\n\tlist direct_dns '223.5.5.5'\n",
            )
            uci_txt = uci_txt.replace(
                "\toption ipv4 '10.10.10.2'\n",
                "\toption ipv4 '10.10.10.2'\n\toption dns_server '8.8.8.8#53'\n",
            )
            uci_txt = uci_txt.replace(
                "\toption ipv4 '10.10.20.2'\n",
                "\toption ipv4 '10.10.20.2'\n\toption dns_server '10.10.20.2#1053'\n",
            )
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("update-geo --force")
            self.assertEqual(rc, 0, f"update-geo failed:\n{out}\n{err}")

            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("start")
            self.assertEqual(rc, 0, f"start failed:\n{out}\n{err}")

            # External DNS 8.8.8.8 on gw_main MUST install iif lo rule in pref 850..899
            log_text = "\n".join(sb.read_mock_log())
            self.assertRegex(
                log_text,
                r"ip -4 rule add .*iif lo .*to 8\.8\.8\.8.*lookup 201.*pref 8[5-9][0-9]",
            )

            dns_conf = sb.dnsmasq_dir / "91-opensplit-dns.conf"
            conf_text = dns_conf.read_text(encoding="utf-8")
            self.assertIn("no-resolv", conf_text)
            self.assertIn("server=8.8.8.8#53", conf_text)
            self.assertIn("/223.5.5.5#53", conf_text)

            # Failover gw_main v4 -> down: deletes 8.8.8.8 rule and switches DNS to gw_backup (10.10.20.2#1053)
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("apply-failover gw_main v4 down")
            self.assertEqual(rc, 0, f"failover gw_main v4 down failed:\n{out}\n{err}")
            fo_log = "\n".join(sb.read_mock_log())
            self.assertRegex(fo_log, r"ip -4 rule del .*iif lo .*to 8\.8\.8\.8.*lookup 201")

            conf_fo1 = dns_conf.read_text(encoding="utf-8")
            self.assertIn("no-resolv", conf_fo1)
            self.assertIn("server=10.10.20.2#1053", conf_fo1)
            self.assertNotIn("server=8.8.8.8#53", conf_fo1)

            # Failover all remaining gateway stacks -> down: falls back to configured direct_dns (keeps no-resolv)
            for cmd in (
                "apply-failover gw_main v6 down",
                "apply-failover gw_backup v4 down",
                "apply-failover gw_backup v6 down",
            ):
                rc, out, err = sb.run_opensplit(cmd)
                self.assertEqual(rc, 0, f"{cmd} failed:\n{out}\n{err}")

            conf_fo2 = dns_conf.read_text(encoding="utf-8")
            self.assertIn("no-resolv", conf_fo2)
            self.assertIn("server=223.5.5.5#53", conf_fo2)
            self.assertNotIn("server=8.8.8.8#53", conf_fo2)
            self.assertNotIn("server=10.10.20.2#1053", conf_fo2)

            # Recover gw_main v4 -> up: restores pref 850 rule and server=8.8.8.8#53
            sb.clear_mock_log()
            rc, out, err = sb.run_opensplit("apply-failover gw_main v4 up")
            self.assertEqual(rc, 0, f"failback gw_main v4 up failed:\n{out}\n{err}")
            rec_log = "\n".join(sb.read_mock_log())
            self.assertRegex(rec_log, r"ip -4 rule add .*iif lo .*to 8\.8\.8\.8.*lookup 201.*pref 8[5-9][0-9]")

            conf_rec = dns_conf.read_text(encoding="utf-8")
            self.assertIn("no-resolv", conf_rec)
            self.assertIn("server=8.8.8.8#53", conf_rec)

    def test_dns_split_disabled_and_works_without_nftset(self) -> None:
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Even when dnsmasq lacks nftset, 91-opensplit-dns.conf MUST still work!
            rc, out, err = sb.run_opensplit(
                "update-geo --force",
                env_overrides={"MOCK_DNSMASQ_NO_NFTSET": "1"},
            )
            self.assertEqual(rc, 0, f"update-geo without nftset failed:\n{out}\n{err}")
            self.assertFalse((sb.dnsmasq_dir / "90-opensplit-geosite.conf").exists())
            dns_conf = sb.dnsmasq_dir / "91-opensplit-dns.conf"
            self.assertTrue(dns_conf.is_file(), "91-opensplit-dns.conf should work even without dnsmasq nftset")

            # Disable dns_split -> 91-opensplit-dns.conf must be removed
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption dnsmasq_conf_dir 'auto'\n", "\toption dnsmasq_conf_dir 'auto'\n\toption dns_split '0'\n")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            rc, out, err = sb.run_opensplit("reload")
            self.assertEqual(rc, 0, f"reload with dns_split=0 failed:\n{out}\n{err}")
            self.assertFalse(dns_conf.exists(), "91-opensplit-dns.conf should be removed when dns_split=0")

    def test_dnsmasq_conf_permissions_and_restart_under_strict_umask(self) -> None:
        """90/91 dnsmasq drop-ins must be 0644 (even under umask 0077) and trigger dnsmasq restart."""
        import os
        import stat

        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            # Create a mock /etc/init.d/dnsmasq inside sys_root to capture restart vs reload
            init_d = sb.sys_root / "etc" / "init.d"
            init_d.mkdir(parents=True, exist_ok=True)
            dnsmasq_init = init_d / "dnsmasq"
            init_log = sb.root / "dnsmasq_init.log"
            dnsmasq_init.write_text(
                f'#!/bin/sh\necho "dnsmasq-init $*" >> "{to_posix_path(init_log)}"\n',
                encoding="utf-8",
                newline="\n",
            )
            dnsmasq_init.chmod(0o755)

            cli = to_posix_path(sb.opensplit_bin)
            rc, out, err = sb.run_bash(f'umask 0077 && "{cli}" update-geo --force')
            self.assertEqual(rc, 0, f"update-geo under umask 0077 failed:\n{out}\n{err}")

            nft_conf = sb.dnsmasq_dir / "90-opensplit-geosite.conf"
            dns_conf = sb.dnsmasq_dir / "91-opensplit-dns.conf"
            self.assertTrue(nft_conf.is_file())
            self.assertTrue(dns_conf.is_file())

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(nft_conf.stat().st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(dns_conf.stat().st_mode), 0o644)

            actions = init_log.read_text(encoding="utf-8").splitlines() if init_log.exists() else []
            self.assertIn("dnsmasq-init restart", actions)
            self.assertNotIn("dnsmasq-init reload", actions)

            # Simulate upgrading from broken 0600 drop-ins with identical content -> must self-heal to 0644 and restart
            if os.name == "posix":
                nft_conf.chmod(0o600)
                dns_conf.chmod(0o600)
                init_log.unlink()
                rc, out, err = sb.run_bash(f'umask 0077 && "{cli}" reload')
                self.assertEqual(rc, 0, f"reload self-heal failed:\n{out}\n{err}")
                self.assertEqual(stat.S_IMODE(nft_conf.stat().st_mode), 0o644)
                self.assertEqual(stat.S_IMODE(dns_conf.stat().st_mode), 0o644)
                actions2 = init_log.read_text(encoding="utf-8").splitlines() if init_log.exists() else []
                self.assertIn("dnsmasq-init restart", actions2)

            # Reload with unchanged 90/91 after nft table flush -> must flush dnsmasq cache via reload
            if init_log.exists():
                init_log.unlink()
            rc, out, err = sb.run_bash(f'"{cli}" reload')
            self.assertEqual(rc, 0, f"unchanged reload failed:\n{out}\n{err}")
            actions3 = init_log.read_text(encoding="utf-8").splitlines() if init_log.exists() else []
            self.assertIn("dnsmasq-init reload", actions3)
            self.assertNotIn("dnsmasq-init restart", actions3)


    # ------------------------------------------------------------------
    # 4. Persistent Geo Storage Across Router Reboots, UCI geo_dir & Migration
    # ------------------------------------------------------------------
    def test_geo_dir_default_precedence_and_validation(self) -> None:
        """Default OPENSPLIT_GEO_DIR is persistent /etc/opensplit/geo; precedence is env > UCI > default."""
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            cli = to_posix_path(sb.opensplit_bin)

            # 1. Default without env override and without UCI geo_dir -> /etc/opensplit/geo
            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" status --json')
            self.assertEqual(rc, 0, f"status --json failed: {err}")
            self.assertEqual(json.loads(out)["geo"]["geo_dir"], "/etc/opensplit/geo")

            # 2. UCI geo_dir overrides default (trailing slashes stripped)
            uci_path = sb.uci_dir / "opensplit"
            uci_orig = uci_path.read_text(encoding="utf-8")
            self.assertIn("\toption geo_mirror 'custom'\n", uci_orig)
            uci_path.write_text(
                uci_orig.replace(
                    "\toption geo_mirror 'custom'\n",
                    "\toption geo_dir '/mnt/usb/opensplit/geo/'\n\toption geo_mirror 'custom'\n",
                ),
                encoding="utf-8",
                newline="\n",
            )
            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" status --json')
            self.assertEqual(rc, 0, f"status --json with UCI geo_dir failed: {err}")
            self.assertEqual(json.loads(out)["geo"]["geo_dir"], "/mnt/usb/opensplit/geo")

            # 3. Explicit OPENSPLIT_GEO_DIR env override beats UCI geo_dir
            rc, out, err = sb.run_bash(f'OPENSPLIT_GEO_DIR="/tmp/env_override" "{cli}" status --json')
            self.assertEqual(rc, 0, f"status --json with env override failed: {err}")
            self.assertEqual(json.loads(out)["geo"]["geo_dir"], "/tmp/env_override")

            # 4. Invalid / traversal UCI geo_dir safely falls back to /etc/opensplit/geo
            for bad_dir in ("relative/path", "/etc/../tmp", "/etc/opensplit/..", "/", "/tmp/bad;rm", "/tmp/with space"):
                with self.subTest(bad_dir=bad_dir):
                    uci_path.write_text(
                        uci_orig.replace(
                            "\toption geo_mirror 'custom'\n",
                            f"\toption geo_dir '{bad_dir}'\n\toption geo_mirror 'custom'\n",
                        ),
                        encoding="utf-8",
                        newline="\n",
                    )
                    rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" status --json')
                    self.assertEqual(rc, 0)
                    self.assertEqual(json.loads(out)["geo"]["geo_dir"], "/etc/opensplit/geo")

    def test_geo_persistent_storage_survives_reboot_without_refetch(self) -> None:
        """Geo downloaded to persistent geo_dir loads cleanly after simulated router reboot with zero network access."""
        import os
        import shutil

        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            persistent_geo = sb.root / "overlay_etc_opensplit_geo"
            persistent_geo_posix = to_posix_path(persistent_geo)

            resolv_auto = sb.sys_root / "tmp" / "resolv.conf.d" / "resolv.conf.auto"
            resolv_auto.parent.mkdir(parents=True, exist_ok=True)
            resolv_auto.write_text("nameserver 223.5.5.5\n", encoding="utf-8", newline="\n")

            uci_path = sb.uci_dir / "opensplit"
            uci_orig = uci_path.read_text(encoding="utf-8")
            self.assertIn("\toption geo_mirror 'custom'\n", uci_orig)
            uci_txt = uci_orig.replace(
                "\toption geo_mirror 'custom'\n",
                f"\toption geo_dir '{persistent_geo_posix}'\n\toption geo_mirror 'custom'\n",
            ).replace(
                "\toption auto_update '0'\n",
                "\toption auto_update '1'\n",
            )
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            cli = to_posix_path(sb.opensplit_bin)
            rpcd_bin = to_posix_path(REPO_ROOT / "opensplit" / "files" / "usr" / "libexec" / "rpcd" / "opensplit")

            # Step 1: Initial download into persistent geo_dir (with OPENSPLIT_GEO_DIR unset -> resolved from UCI)
            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" update-geo --force')
            self.assertEqual(rc, 0, f"Initial update-geo failed:\n{out}\n{err}")

            v4_file = persistent_geo / "geoip_cn.v4"
            v6_file = persistent_geo / "geoip_cn.v6"
            dom_file = persistent_geo / "geosite_cn.domains"
            meta_file = persistent_geo / "meta.json"
            for f in (v4_file, v6_file, dom_file, meta_file):
                self.assertTrue(f.is_file() and f.stat().st_size > 0, f"Expected non-empty persisted file {f}")

            # Ensure no download/staging temp files were left behind on flash
            leftover = [p.name for p in persistent_geo.iterdir() if p.name.startswith(".")]
            self.assertEqual(leftover, [], f"Unexpected temp files in persistent geo_dir: {leftover}")

            meta_before = json.loads(meta_file.read_text(encoding="utf-8"))
            self.assertEqual(to_posix_path(meta_before.get("geo_dir", "")), persistent_geo_posix)
            self.assertGreater(meta_before.get("last_updated", 0), 0)

            # Verify flash-friendly no-op write when upstream content is unchanged
            old_ts = v4_file.stat().st_mtime - 3600
            os.utime(v4_file, (old_ts, old_ts))
            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" update-geo --force')
            self.assertEqual(rc, 0, f"Second unchanged update-geo failed:\n{out}\n{err}")
            self.assertAlmostEqual(
                v4_file.stat().st_mtime,
                old_ts,
                delta=1.0,
                msg="Unchanged Geo file should not be rewritten on flash",
            )

            # Step 2: Simulate router reboot -> wipe tmpfs (/var/run/opensplit, /tmp/dnsmasq.d) and disable network fetchers
            shutil.rmtree(sb.state_dir)
            shutil.rmtree(sb.dnsmasq_dir)
            shutil.rmtree(sb.nft_dir)
            sb.state_dir.mkdir(parents=True, exist_ok=True)
            sb.dnsmasq_dir.mkdir(parents=True, exist_ok=True)
            sb.nft_dir.mkdir(parents=True, exist_ok=True)
            sb.clear_mock_log()
            sb.remove_mock_bin("curl")
            sb.remove_mock_bin("uclient-fetch")
            shutil.rmtree(sb.http_dir)
            sb.http_dir.mkdir(parents=True, exist_ok=True)

            # Step 3: Boot start with zero network access -> must load persisted Geo directly!
            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" start')
            self.assertEqual(rc, 0, f"Post-reboot start failed:\n{out}\n{err}")

            mock_log = "\n".join(sb.read_mock_log())
            self.assertNotIn("curl ", mock_log)
            self.assertNotIn("uclient-fetch ", mock_log)

            # nftables MUST contain persisted GeoIP v4 & v6 CIDRs
            full_nft = "\n".join(sb.read_nft_applies())
            self.assertIn("1.0.1.0/24", full_nft)
            self.assertIn("114.114.114.0/24", full_nft)
            self.assertIn("2400:3200::/32", full_nft)

            # dnsmasq drop-ins MUST be regenerated from persisted GeoSite domains
            nftset_conf = (sb.dnsmasq_dir / "90-opensplit-geosite.conf").read_text(encoding="utf-8")
            dns_conf = (sb.dnsmasq_dir / "91-opensplit-dns.conf").read_text(encoding="utf-8")
            self.assertIn("baidu.com", nftset_conf)
            self.assertIn("google.com", nftset_conf)
            self.assertIn("baidu.com", dns_conf)

            # state.json & rpcd status MUST report persisted geo_dir, last_updated, and set counts
            st = sb.read_state_json()
            self.assertEqual(to_posix_path(st["geo"]["geo_dir"]), persistent_geo_posix)
            self.assertGreater(st["geo"]["last_updated"], 0)
            self.assertGreater(st["geo"]["sets"]["geoip_cn"]["v4_count"], 0)
            self.assertGreater(st["geo"]["sets"]["geosite_cn"]["domain_count"], 0)

            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; sh "{rpcd_bin}" call status', stdin_text="{}")
            self.assertEqual(rc, 0, f"rpcd status after reboot failed:\n{out}\n{err}")
            rpcd_st = json.loads(out)
            self.assertEqual(to_posix_path(rpcd_st["geo"]["geo_dir"]), persistent_geo_posix)
            self.assertGreater(rpcd_st["geo"]["sets"]["geoip_cn"]["v4_count"], 0)

            # Cron auto-update must include --force so scheduled updates refresh persistent files
            cron_file = sb.sys_root / "etc" / "crontabs" / "root"
            self.assertTrue(cron_file.is_file(), "Expected auto-update cron file")
            self.assertIn("update-geo --force", cron_file.read_text(encoding="utf-8"))

    def test_geo_migrates_legacy_var_lib_cache_on_upgrade(self) -> None:
        """Upgrading from legacy volatile /var/lib/opensplit/geo seamlessly migrates cached files to persistent geo_dir."""
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            persistent_geo = sb.root / "persistent_geo"
            persistent_geo_posix = to_posix_path(persistent_geo)

            # Populate legacy /var/lib/opensplit/geo inside sys_root
            legacy_geo = sb.sys_root / "var" / "lib" / "opensplit" / "geo"
            legacy_geo.mkdir(parents=True, exist_ok=True)
            (legacy_geo / "geoip_cn.v4").write_text("114.114.114.0/24\n223.5.5.0/24\n", encoding="utf-8", newline="\n")
            (legacy_geo / "geoip_cn.v6").write_text("2400:3200::/32\n", encoding="utf-8", newline="\n")
            (legacy_geo / "geosite_cn.domains").write_text("baidu.com\nqq.com\n", encoding="utf-8", newline="\n")
            (legacy_geo / "meta.json").write_text(
                json.dumps(
                    {
                        "last_updated": 1700001234,
                        "mirror": "jsdelivr",
                        "dnsmasq_nftset_supported": True,
                        "sets": {
                            "geoip_cn": {"v4_count": 2, "v6_count": 1},
                            "geosite_cn": {"domain_count": 2},
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )

            uci_path = sb.uci_dir / "opensplit"
            uci_orig = uci_path.read_text(encoding="utf-8")
            self.assertIn("\toption geo_mirror 'custom'\n", uci_orig)
            uci_txt = uci_orig.replace(
                "\toption geo_mirror 'custom'\n",
                f"\toption geo_dir '{persistent_geo_posix}'\n\toption geo_mirror 'custom'\n",
            )
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            # Disable network fetchers to prove migration works completely offline
            sb.remove_mock_bin("curl")
            sb.remove_mock_bin("uclient-fetch")

            cli = to_posix_path(sb.opensplit_bin)
            rc, out, err = sb.run_bash(f'unset OPENSPLIT_GEO_DIR; "{cli}" start')
            self.assertEqual(rc, 0, f"Start with legacy migration failed:\n{out}\n{err}")

            # Verify files were migrated into persistent_geo
            self.assertIn("114.114.114.0/24", (persistent_geo / "geoip_cn.v4").read_text(encoding="utf-8"))
            self.assertIn("2400:3200::/32", (persistent_geo / "geoip_cn.v6").read_text(encoding="utf-8"))
            self.assertIn("baidu.com", (persistent_geo / "geosite_cn.domains").read_text(encoding="utf-8"))

            full_nft = "\n".join(sb.read_nft_applies())
            self.assertIn("114.114.114.0/24", full_nft)
            self.assertIn("2400:3200::/32", full_nft)

            st = sb.read_state_json()
            self.assertEqual(to_posix_path(st["geo"]["geo_dir"]), persistent_geo_posix)
            self.assertEqual(st["geo"]["last_updated"], 1700001234)
            self.assertEqual(st["geo"]["sets"]["geoip_cn"]["v4_count"], 2)
            self.assertEqual(st["geo"]["sets"]["geosite_cn"]["domain_count"], 2)

    # ------------------------------------------------------------------
    # 5. Multi-Mirror Failover, HTML Error Rejection, %21 Fallback & Diagnostics
    # ------------------------------------------------------------------
    def test_geo_mirror_failover_html_rejection_and_bang_encoding(self) -> None:
        """Built-in jsdelivr mirror cascades on CDN resets, HTML 200 error pages, and literal '!' failures."""
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption geo_mirror 'custom'\n", "\toption geo_mirror 'jsdelivr'\n")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            custom_curl = sb.mock_bin / "curl"
            custom_curl.write_text(
                """#!/bin/sh
[ -n "${OPENSPLIT_MOCK_LOG:-}" ] && echo "curl $*" >> "$OPENSPLIT_MOCK_LOG"
OUT=""
URL=""
prev=""
for a in "$@"; do
    if [ "$prev" = "-o" ] || [ "$prev" = "--output" ]; then
        OUT="$a"
        prev=""
        continue
    fi
    case "$a" in
        -o|--output) prev="$a" ;;
        http://*|https://*) URL="$a" ;;
    esac
done
case "$URL" in
    https://cdn.jsdelivr.net/*/geoip/cn.list)
        cp "${OPENSPLIT_MOCK_HTTP_DIR}/geoip/cn.list" "$OUT"
        exit 0
        ;;
    https://cdn.jsdelivr.net/*/geosite/cn.list)
        printf '<!DOCTYPE html><html><head><title>502 Bad Gateway</title></head><body>error</body></html>\\n' > "$OUT"
        exit 0
        ;;
    https://testingcf.jsdelivr.net/*/geosite/cn.list)
        cp "${OPENSPLIT_MOCK_HTTP_DIR}/geosite/cn.list" "$OUT"
        exit 0
        ;;
    *geolocation-!cn.list)
        echo "curl: (56) Recv failure: Connection reset by peer" >&2
        exit 56
        ;;
    *geolocation-%21cn.list)
        cp "${OPENSPLIT_MOCK_HTTP_DIR}/geosite/geolocation-!cn.list" "$OUT"
        exit 0
        ;;
esac
echo "curl: (22) The requested URL returned error: 404" >&2
exit 22
""",
                encoding="utf-8",
                newline="\n",
            )
            custom_curl.chmod(0o755)

            rc, out, err = sb.run_opensplit(
                "update-geo --force",
                env_overrides={"OPENSPLIT_GEO_RETRY_DELAY": "0"},
            )
            self.assertEqual(rc, 0, f"update-geo mirror failover failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")

            # GeoSite cn must come from testingcf fallback, NOT the HTML error page
            cn_doms = (sb.geo_dir / "geosite_cn.domains").read_text(encoding="utf-8").splitlines()
            self.assertIn("baidu.com", cn_doms)
            self.assertNotIn("error", cn_doms)

            # GeoSite geolocation-!cn must succeed via %21 fallback
            overseas_doms = (sb.geo_dir / "geosite_geolocation_not_cn.domains").read_text(encoding="utf-8").splitlines()
            self.assertIn("google.com", overseas_doms)
            self.assertIn("github.com", overseas_doms)

            # Retry #2 must switch to IPv4 + HTTP/1.1, and fallback mirrors must be logged
            mock_log = "\n".join(sb.read_mock_log())
            self.assertIn("-4 --http1.1", mock_log)
            self.assertIn("testingcf.jsdelivr.net", mock_log)
            self.assertIn("geolocation-%21cn.list", mock_log)
            self.assertIn("HTML/JSON error page", err)
            self.assertIn("curl rc=56", err)

    def test_geo_download_all_mirrors_fail_preserves_cache_and_logs_reason(self) -> None:
        """When every mirror fails, existing cache stays intact and exact curl error is surfaced."""
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace("\toption geo_mirror 'custom'\n", "\toption geo_mirror 'jsdelivr'\n")
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            existing = sb.geo_dir / "geosite_geolocation_not_cn.domains"
            existing.write_text("preserved.example.com\n", encoding="utf-8", newline="\n")

            custom_curl = sb.mock_bin / "curl"
            custom_curl.write_text(
                """#!/bin/sh
[ -n "${OPENSPLIT_MOCK_LOG:-}" ] && echo "curl $*" >> "$OPENSPLIT_MOCK_LOG"
echo "curl: (28) Operation timed out after 30000 milliseconds" >&2
exit 28
""",
                encoding="utf-8",
                newline="\n",
            )
            custom_curl.chmod(0o755)

            rc, out, err = sb.run_opensplit(
                "update-geo --force --tag geolocation-!cn",
                env_overrides={"OPENSPLIT_GEO_RETRY_DELAY": "0", "OPENSPLIT_GEO_RETRIES": "1"},
            )
            self.assertEqual(rc, 1, f"Expected update-geo failure when all mirrors fail:\n{out}\n{err}")
            self.assertEqual(existing.read_text(encoding="utf-8"), "preserved.example.com\n")
            self.assertIn("curl rc=28", err)
            self.assertIn("Operation timed out", err)

            mock_log = "\n".join(sb.read_mock_log())
            for mirror_host in (
                "cdn.jsdelivr.net",
                "testingcf.jsdelivr.net",
                "gh-proxy.com",
                "gh-proxy.org",
                "fastly.jsdelivr.net",
                "gcore.jsdelivr.net",
                "raw.githubusercontent.com",
            ):
                self.assertIn(mirror_host, mock_log, f"Expected fallback attempt against {mirror_host}")

    def test_geo_fetch_uses_direct_dns_resolve_fallback_after_timeout(self) -> None:
        """When attempt #1 times out (e.g. Fake-IP blackhole while gateway down), retry #2 uses --resolve from direct_dns."""
        with SandboxEnv(
            sys_fixture="sys_ppe_nss_ok",
            opensplit_uci="opensplit_dedicated",
            firewall_uci="firewall_ppe_ok",
        ) as sb:
            uci_path = sb.uci_dir / "opensplit"
            uci_txt = uci_path.read_text(encoding="utf-8")
            uci_txt = uci_txt.replace(
                "\toption geo_mirror 'custom'\n",
                "\toption geo_mirror 'jsdelivr'\n\tlist direct_dns '223.5.5.5'\n",
            )
            uci_path.write_text(uci_txt, encoding="utf-8", newline="\n")

            # Custom curl: time out when --resolve is absent (simulating Fake-IP blackhole), succeed with --resolve
            custom_curl = sb.mock_bin / "curl"
            custom_curl.write_text(
                """#!/bin/sh
[ -n "${OPENSPLIT_MOCK_LOG:-}" ] && echo "curl $*" >> "$OPENSPLIT_MOCK_LOG"
OUT=""
RESOLVE=""
URL=""
prev=""
for a in "$@"; do
    if [ "$prev" = "-o" ] || [ "$prev" = "--output" ]; then
        OUT="$a"; prev=""; continue
    elif [ "$prev" = "--resolve" ]; then
        RESOLVE="$a"; prev=""; continue
    fi
    case "$a" in
        -o|--output|--resolve) prev="$a" ;;
        http://*|https://*) URL="$a" ;;
    esac
done
if [ -n "$RESOLVE" ]; then
    case "$URL" in
        */geoip/cn.list) cp "${OPENSPLIT_MOCK_HTTP_DIR}/geoip/cn.list" "$OUT"; exit 0 ;;
        */geosite/cn.list) cp "${OPENSPLIT_MOCK_HTTP_DIR}/geosite/cn.list" "$OUT"; exit 0 ;;
    esac
fi
echo "curl: (28) Connection timeout after 5001 ms" >&2
exit 28
""",
                encoding="utf-8",
                newline="\n",
            )
            custom_curl.chmod(0o755)

            rc, out, err = sb.run_opensplit(
                "update-geo --force --tag cn",
                env_overrides={"OPENSPLIT_GEO_RETRY_DELAY": "0"},
            )
            self.assertEqual(rc, 0, f"update-geo --resolve fallback failed:\nSTDOUT:\n{out}\nSTDERR:\n{err}")
            mock_log = "\n".join(sb.read_mock_log())
            self.assertIn("--resolve cdn.jsdelivr.net:443:93.184.216.34", mock_log)
            self.assertTrue((sb.geo_dir / "geoip_cn.v4").is_file())
            self.assertIn("1.0.1.0/24", (sb.geo_dir / "geoip_cn.v4").read_text(encoding="utf-8"))

if __name__ == "__main__":
    unittest.main()

pub mod cli;
pub mod config;
pub mod core;
pub mod dnsmasq;
pub mod env;
pub mod error;
pub mod flows;
pub mod geo;
pub mod lock;
pub mod log;
pub mod net;
pub mod nft;
pub mod nss;
pub mod platform;
pub mod route;
pub mod rpcd;
pub mod state;
pub mod test_route;
pub mod types;
pub mod uci;
pub mod watchdog;

use sha2::{Digest, Sha256};

/// Compute the lowercase 8-hex-character SHA-256 prefix matching `sha256sum`.
pub fn sha256_hex8(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::env::{AppEnv, DEFAULT_GEO_DIR, atomic_write, atomic_write_mode, is_valid_geo_dir};
    use crate::log::{LogConfig, LogLevel, format_log_line, log_with_config};
    use crate::platform;
    use crate::types::{
        ConntrackAcctState, DnsState, FlowEntry, FlowSummary, FlowsReport, GatewayState, GeoMeta,
        GeoSetInfo, LogsReport, NeighborDevice, NeighborsReport, NssCheckItem, NssCheckReport,
        NssSummary, ResolveGwV6Report, RttSample, RuntimeState, StackHealth, StateJson,
        TelemetryReport, TestRouteReport, WatchdogState,
    };

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "opensplit_m0_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn env_resolves_defaults_and_overrides() {
        let empty = BTreeMap::new();
        let def_env = AppEnv::from_map(&empty);
        assert_eq!(def_env.state_dir, PathBuf::from("/var/run/opensplit"));
        assert_eq!(def_env.geo_dir, PathBuf::from(DEFAULT_GEO_DIR));
        assert!(!def_env.geo_dir_from_env);
        assert!(def_env.sys_root.is_none());
        assert_eq!(def_env.uci_conf_dir, PathBuf::from("/etc/config"));
        assert!(!def_env.dry_run);
        assert_eq!(def_env.log_level, "info");
        assert!(def_env.log_stderr);
        assert!(!def_env.no_syslog);
        assert_eq!(def_env.geo_timeout, 30);
        assert_eq!(def_env.geo_retries, 3);
        assert_eq!(def_env.geo_retry_delay, 1);
        assert_eq!(def_env.acct_poll_interval, 30);
        assert_eq!(def_env.cfg_refresh_interval, 60);
        assert_eq!(def_env.nss_refresh_interval, 60);
        assert!(!def_env.auto_v6_probe);
        assert_eq!(def_env.sys_path("/proc/uptime"), PathBuf::from("/proc/uptime"));

        let mut map = BTreeMap::new();
        map.insert("UCI_CONFIG_DIR".to_string(), "/tmp/uci_fallback".to_string());
        let fallback_env = AppEnv::from_map(&map);
        assert_eq!(fallback_env.uci_conf_dir, PathBuf::from("/tmp/uci_fallback"));

        map.insert("OPENSPLIT_UCI_CONF_DIR".to_string(), "/tmp/uci_primary".to_string());
        map.insert("OPENSPLIT_SYS_ROOT".to_string(), "/tmp/sysroot/".to_string());
        map.insert("OPENSPLIT_GEO_DIR".to_string(), "/mnt/usb/geo".to_string());
        map.insert("OPENSPLIT_DRY_RUN".to_string(), "1".to_string());
        map.insert("OPENSPLIT_LOG_LEVEL".to_string(), "DEBUG".to_string());
        map.insert("OPENSPLIT_LOG_STDERR".to_string(), "0".to_string());
        map.insert("OPENSPLIT_NO_SYSLOG".to_string(), "1".to_string());
        map.insert("OPENSPLIT_GEO_TIMEOUT".to_string(), "12".to_string());
        map.insert("OPENSPLIT_GEO_RETRIES".to_string(), "5".to_string());
        map.insert("OPENSPLIT_GEO_RETRY_DELAY".to_string(), "0".to_string());
        map.insert("OPENSPLIT_ACCT_POLL_INTERVAL".to_string(), "15".to_string());
        map.insert("OPENSPLIT_CFG_REFRESH_INTERVAL".to_string(), "45".to_string());
        map.insert("OPENSPLIT_NSS_REFRESH_INTERVAL".to_string(), "90".to_string());
        map.insert("OPENSPLIT_AUTO_V6_PROBE".to_string(), "1".to_string());
        map.insert("OPENSPLIT_DNSMASQ_RELOAD_CMD".to_string(), "true".to_string());

        let mut custom = AppEnv::from_map(&map);
        assert_eq!(custom.uci_conf_dir, PathBuf::from("/tmp/uci_primary"));
        assert!(custom.sys_root.is_some());
        assert_eq!(
            custom.sys_path("/proc/uptime"),
            PathBuf::from("/tmp/sysroot").join("proc/uptime")
        );
        assert!(custom.geo_dir_from_env);
        assert_eq!(custom.resolve_geo_dir(Some("/etc/other")), PathBuf::from("/mnt/usb/geo"));
        assert!(custom.dry_run);
        assert_eq!(custom.log_level, "debug");
        assert!(!custom.log_stderr);
        assert!(custom.no_syslog);
        assert_eq!(custom.geo_timeout, 12);
        assert_eq!(custom.geo_retries, 5);
        assert_eq!(custom.geo_retry_delay, 0);
        assert_eq!(custom.acct_poll_interval, 15);
        assert_eq!(custom.cfg_refresh_interval, 45);
        assert_eq!(custom.nss_refresh_interval, 90);
        assert!(custom.auto_v6_probe);
        assert_eq!(custom.dnsmasq_reload_cmd.as_deref(), Some("true"));

        // Precedence when OPENSPLIT_GEO_DIR is not set
        custom.geo_dir_from_env = false;
        assert!(custom.apply_uci_geo_dir(Some("/mnt/sda1/geo/")));
        assert_eq!(custom.geo_dir, PathBuf::from("/mnt/sda1/geo"));
        assert!(!custom.apply_uci_geo_dir(Some("/etc/../bad")));
        assert_eq!(custom.geo_dir, PathBuf::from(DEFAULT_GEO_DIR));
        assert!(is_valid_geo_dir("/etc/opensplit/geo"));
        assert!(!is_valid_geo_dir("/"));
        assert!(!is_valid_geo_dir("relative/path"));
    }

    #[test]
    fn atomic_write_creates_and_replaces_files() {
        let dir = make_temp_dir("atomic");
        let target = dir.join("nested").join("sample.json");

        atomic_write(&target, b"{\"v\":1}\n").expect("first write");
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":1}\n");

        atomic_write_mode(&target, b"{\"v\":2}\n", 0o644).expect("overwrite with mode");
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn platform_helpers_work_cleanly() {
        #[cfg(windows)]
        {
            assert_eq!(
                platform::normalize_path_str("/c/Users/test/file"),
                r"C:\Users\test\file"
            );
            assert_eq!(platform::normalize_path_str("/d"), r"D:\");
        }
        #[cfg(not(windows))]
        {
            assert_eq!(
                platform::normalize_path_str("/var/run/opensplit"),
                "/var/run/opensplit"
            );
        }

        let dir = make_temp_dir("platform");
        fs::create_dir_all(dir.join("proc")).unwrap();
        fs::write(dir.join("proc/uptime"), "142.85 280.10\n").unwrap();

        let mut env = AppEnv::from_lookup(|_| None);
        env.sys_root = Some(dir.clone());
        assert_eq!(platform::uptime_secs(&env), Some(142));
        assert!(platform::is_pid_alive(std::process::id()));
        assert!(!platform::is_pid_alive(0));
        assert!(platform::now_epoch() > 0);
        // sha256("hello world")[..8] == "b94d27b9"
        assert_eq!(crate::sha256_hex8("hello world"), "b94d27b9");

        #[cfg(windows)]
        {
            let mock_dir = dir.join("mock_bin");
            fs::create_dir_all(&mock_dir).unwrap();
            let script = mock_dir.join("hello_mock");
            fs::write(&script, "#!/bin/sh\necho \"mock:$1\"\n").unwrap();
            let mut script_env = AppEnv::from_lookup(|_| None);
            script_env.bin_path = Some(mock_dir);
            let out = platform::run_command_output(&script_env, "hello_mock", &["ok"])
                .expect("execute shebang mock via POSIX shell");
            assert!(out.status.success());
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "mock:ok");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logger_respects_levels_and_stderr_toggle() {
        let mut buf: Vec<u8> = Vec::new();
        let cfg = LogConfig {
            level: LogLevel::Warn,
            stderr: true,
            no_syslog: true,
            bin_path: None,
        };
        log_with_config(&cfg, LogLevel::Info, "skip me", Some(&mut buf));
        log_with_config(&cfg, LogLevel::Warn, "keep warn", Some(&mut buf));
        log_with_config(&cfg, LogLevel::Error, "keep err", Some(&mut buf));

        let output = String::from_utf8(buf).unwrap();
        assert!(!output.contains("skip me"));
        assert!(output.contains(&format_log_line(LogLevel::Warn, "keep warn")));
        assert!(output.contains(&format_log_line(LogLevel::Error, "keep err")));

        let mut suppressed: Vec<u8> = Vec::new();
        let quiet_cfg = LogConfig {
            level: LogLevel::Debug,
            stderr: false,
            no_syslog: true,
            bin_path: None,
        };
        log_with_config(&quiet_cfg, LogLevel::Error, "silent", Some(&mut suppressed));
        assert!(suppressed.is_empty());
    }

    #[test]
    fn types_roundtrip_expected_json_schemas() {
        let mut state = StateJson {
            running: true,
            enabled: true,
            pid: 1234,
            started_at: 1700000000,
            updated_at: 1700000010,
            default_policy: "gw_main".to_string(),
            active_default_policy: "gw_main".to_string(),
            nss: NssSummary {
                configured_mode: "auto".to_string(),
                detected_stack: "ppe-nss".to_string(),
                status: "ok".to_string(),
                wifi_nss_active: true,
                hw_offload_flows: 42,
                ..Default::default()
            },
            dns: DnsState {
                enabled: true,
                default_mode: "gateway".to_string(),
                default_gateway: "gw_main".to_string(),
                default_server: "10.10.10.2#53".to_string(),
                direct_servers: vec!["223.5.5.5#53".to_string()],
                conf_file: "/tmp/dnsmasq.d/91-opensplit-dns.conf".to_string(),
            },
            ..Default::default()
        };
        state.geo.sets.insert(
            "geoip_cn".to_string(),
            GeoSetInfo {
                v4_count: Some(100),
                v6_count: Some(20),
                domain_count: None,
            },
        );
        state.gateways.insert(
            "gw_main".to_string(),
            GatewayState {
                name: "Main GW".to_string(),
                enabled: true,
                iface: "lan4".to_string(),
                topology: "dedicated".to_string(),
                ipv4: "10.10.10.2".to_string(),
                rt_table: 201,
                fwmark: "0x00010000".to_string(),
                status: "up".to_string(),
                v4: StackHealth {
                    configured: true,
                    status: "up".to_string(),
                    latency_ms: Some(1.5),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let raw_state = serde_json::to_string(&state).unwrap();
        let parsed_state: StateJson = serde_json::from_str(&raw_state).unwrap();
        assert_eq!(parsed_state, state);

        let mut geo_meta = GeoMeta::default();
        geo_meta.sets.insert(
            "geosite_cn".to_string(),
            GeoSetInfo {
                v4_count: None,
                v6_count: None,
                domain_count: Some(500),
            },
        );
        let geo_json = serde_json::to_string(&geo_meta).unwrap();
        assert!(!geo_json.contains("v4_count"));
        assert_eq!(serde_json::from_str::<GeoMeta>(&geo_json).unwrap(), geo_meta);

        let nss_report = NssCheckReport {
            detected_stack: "ppe-nss".to_string(),
            checks: vec![NssCheckItem {
                id: "fw4_flow_offloading".to_string(),
                level: "ok".to_string(),
                message: "ok".to_string(),
                remediation: String::new(),
            }],
            ..Default::default()
        };
        assert_eq!(
            serde_json::from_str::<NssCheckReport>(&serde_json::to_string(&nss_report).unwrap())
                .unwrap(),
            nss_report
        );

        let flows = FlowsReport {
            ok: true,
            error: None,
            source: "nf_conntrack".to_string(),
            summary: FlowSummary {
                total_flows: 1,
                offloaded_flows: 1,
                ..Default::default()
            },
            flows: vec![FlowEntry {
                family: "ipv4".to_string(),
                proto: "tcp".to_string(),
                state: "ESTABLISHED".to_string(),
                src: "192.168.1.50".to_string(),
                sport: "55000".to_string(),
                dst: "1.1.1.1".to_string(),
                dport: "443".to_string(),
                packets: 10,
                bytes: 2048,
                mark: "0x00010000".to_string(),
                bucket: "gw_main".to_string(),
                offloaded: true,
            }],
        };
        assert_eq!(
            serde_json::from_str::<FlowsReport>(&serde_json::to_string(&flows).unwrap()).unwrap(),
            flows
        );

        let test_route = TestRouteReport {
            target: "1.1.1.1".to_string(),
            resolved_ip: "1.1.1.1".to_string(),
            family: "ipv4".to_string(),
            rt_table: 201,
            ..Default::default()
        };
        assert_eq!(
            serde_json::from_str::<TestRouteReport>(&serde_json::to_string(&test_route).unwrap())
                .unwrap(),
            test_route
        );

        let gw_v6 = ResolveGwV6Report {
            ok: true,
            ipv4: "10.10.10.2".to_string(),
            ipv6: "fe80::2".to_string(),
            scope: "link-local".to_string(),
            iface: "lan4".to_string(),
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            candidates: vec!["fe80::2".to_string()],
            error: None,
        };
        assert_eq!(
            serde_json::from_str::<ResolveGwV6Report>(&serde_json::to_string(&gw_v6).unwrap())
                .unwrap(),
            gw_v6
        );

        let neighbors = NeighborsReport {
            devices: vec![NeighborDevice {
                mac: "aa:bb:cc:dd:ee:01".to_string(),
                hostname: "phone".to_string(),
                ipv4: vec!["192.168.1.50".to_string()],
                ipv6: vec!["fe80::1".to_string()],
                ipv6_suffixes: vec!["::1".to_string()],
                iface: "br-lan".to_string(),
                state: "REACHABLE".to_string(),
            }],
        };
        assert_eq!(
            serde_json::from_str::<NeighborsReport>(&serde_json::to_string(&neighbors).unwrap())
                .unwrap(),
            neighbors
        );

        let logs = LogsReport::default();
        assert_eq!(
            serde_json::from_str::<LogsReport>(&serde_json::to_string(&logs).unwrap()).unwrap(),
            logs
        );

        let mut tel = TelemetryReport::default();
        tel.rtt_history.entry("gw_main".to_string()).or_default().v4.push(RttSample {
            ts: 100,
            ok: true,
            ms: Some(2.0),
        });
        let tel_str = serde_json::to_string(&tel).unwrap();
        assert!(tel_str.contains("\"ms\":2"));
        assert_eq!(serde_json::from_str::<TelemetryReport>(&tel_str).unwrap(), tel);

        let wd = WatchdogState::default();
        assert_eq!(
            serde_json::from_str::<WatchdogState>(&serde_json::to_string(&wd).unwrap()).unwrap(),
            wd
        );

        let ct = ConntrackAcctState::default();
        assert_eq!(
            serde_json::from_str::<ConntrackAcctState>(&serde_json::to_string(&ct).unwrap())
                .unwrap(),
            ct
        );

        let rt = RuntimeState::default();
        assert_eq!(
            serde_json::from_str::<RuntimeState>(&serde_json::to_string(&rt).unwrap()).unwrap(),
            rt
        );
    }
}

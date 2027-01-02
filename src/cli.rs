use std::path::PathBuf;

use clap::{CommandFactory, Parser, Subcommand};

use crate::core;
use crate::dnsmasq;
use crate::env::AppEnv;
use crate::error::{OpenSplitError, Result};
use crate::flows;
use crate::geo;
use crate::log;
use crate::platform;
use crate::rpcd;
use crate::test_route;
use crate::watchdog::{self, WatchdogMode};

#[derive(Debug, Parser)]
#[command(
    name = "opensplit",
    version = env!("CARGO_PKG_VERSION"),
    about = "OpenSplit - OpenWrt L3 PBR Dual-Stack Gateway Split-Routing",
    disable_version_flag = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Print OpenSplit version
    #[arg(short = 'v', long = "version")]
    pub version: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start OpenSplit (routes, nftables, dnsmasq nftset, state)
    Start,
    /// Stop OpenSplit cleanly (preserves fw4 & NSS/Wi-Fi)
    Stop,
    /// Stop then start OpenSplit
    Restart,
    /// Atomically reload UCI config, routes, and nftables
    Reload,
    /// Show runtime status, gateway health, NSS summary, counters
    Status {
        /// Output compact JSON
        #[arg(long)]
        json: bool,
    },
    /// Download/normalize GeoIP & GeoSite lists and reload sets
    UpdateGeo {
        /// Force re-download even if cached files exist
        #[arg(short = 'f', long, overrides_with = "no_force")]
        force: bool,
        /// Do not force re-download if cached files exist (default)
        #[arg(long = "no-force", overrides_with = "force")]
        no_force: bool,
        /// Limit update to a single GeoIP/GeoSite tag
        #[arg(short = 't', long)]
        tag: Option<String>,
    },
    /// Run Qualcomm PPE+NSS / NSS-ECM compatibility & health audit
    CheckNss {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Simulate split-routing decision and kernel route lookup
    TestRoute {
        /// Target IPv4, IPv6, or domain
        target: String,
        /// Simulated LAN source IP
        #[arg(long = "src-ip")]
        src_ip: Option<String>,
        /// Simulated LAN source MAC
        #[arg(long = "src-mac")]
        src_mac: Option<String>,
        /// Simulated destination port
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Simulated protocol (tcp|udp|icmp|all)
        #[arg(long, default_value = "tcp")]
        proto: String,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Auto-discover a gateway's IPv6 next-hop from its IPv4 address
    ResolveGwV6 {
        /// Gateway IPv4 address
        ipv4: Option<String>,
        /// Optional interface hint
        #[arg(long)]
        iface: Option<String>,
        /// Optional MAC hint
        #[arg(long)]
        mac: Option<String>,
        /// Skip active ARP/NDP solicitation
        #[arg(long = "no-probe")]
        no_probe: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Refresh dynamic LAN IPv6 PD prefixes in @local_v6
    RefreshLocalV6,
    /// (Internal) Apply atomic gateway failover/failback transition
    ApplyFailover {
        gw_id: String,
        family: String,
        state: String,
        effective_target: Option<String>,
    },
    /// (Internal) Handle netifd interface up/update/down events
    HotplugIface {
        #[arg(default_value = "")]
        action: String,
        #[arg(default_value = "")]
        iface: String,
    },
    /// (Internal) Handle fw4 reload/restart events
    HotplugFw,
    /// (Internal/Diagnostic) Flush conntrack entries for a gateway fwmark
    DefunctGateway {
        family: String,
        gw_mark: String,
        mark_mask: Option<String>,
    },
    /// Run or query the dual-stack gateway health-check watchdog
    Watchdog {
        /// Run a single deterministic probe cycle
        #[arg(long)]
        once: bool,
        /// Run initial boot probe cycle (first failure immediately marks down)
        #[arg(long)]
        init: bool,
        /// Action: run (default), once, init, status
        action: Option<String>,
    },
    /// (Internal) OpenWrt rpcd/ubus backend handler
    Rpcd {
        action: String,
        method: Option<String>,
    },
    /// (Internal) Detached background worker for rpcd update_geo
    RpcdGeoWorker {
        #[arg(short = 'f', long)]
        force: bool,
    },
    /// Query live conntrack flows and offload status
    Flows {
        #[arg(long = "src-ip")]
        src_ip: Option<String>,
        #[arg(long)]
        bucket: Option<String>,
        #[arg(long)]
        offload: Option<String>,
        #[arg(long, default_value_t = 80)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Direct access to Geo pipeline operations
    Geo {
        #[command(subcommand)]
        action: GeoCommands,
    },
    /// Print OpenSplit version
    Version,
    /// Show this help message
    Help,
}

#[derive(Debug, Subcommand)]
pub enum GeoCommands {
    /// Update GeoIP & GeoSite lists (defaults force=true unless --no-force or '0')
    Update {
        #[arg(long = "no-force")]
        no_force: bool,
        #[arg(short = 'f', long)]
        force: bool,
        #[arg(short = 't', long)]
        tag: Option<String>,
        /// Optional positional force flag ('0' or '1') for compatibility
        pos_force: Option<String>,
    },
    /// Ensure GeoIP/GeoSite files exist on disk
    Ensure,
    /// Print required GeoIP & GeoSite tags from UCI rules
    Collect,
    /// Regenerate dnsmasq drop-in configs (90 & 91)
    Dnsmasq {
        #[arg(long = "no-restart")]
        no_restart: bool,
    },
    /// Regenerate dnsmasq DNS split-routing config (91 only)
    Dns {
        #[arg(long = "no-restart")]
        no_restart: bool,
    },
    /// Print Geo metadata JSON
    Meta,
    /// Format a normalized .v4/.v6 CIDR file into nftables elements
    Format {
        path: PathBuf,
    },
}

pub fn run_from_args<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let mut env = AppEnv::from_env();
    log::init_from_env(&env);

    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(err) => {
            use clap::error::ErrorKind;
            let kind = err.kind();
            let _ = err.print();
            return if matches!(kind, ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                0
            } else {
                1
            };
        }
    };

    if cli.version {
        println!("opensplit {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }

    match dispatch(&mut env, cli) {
        Ok(code) => code,
        Err(err) => {
            log::error(&err.to_string());
            err.exit_code()
        }
    }
}

pub fn dispatch(env: &mut AppEnv, cli: Cli) -> Result<i32> {
    let Some(cmd) = cli.command else {
        let mut c = Cli::command();
        let _ = c.print_help();
        println!();
        return Ok(0);
    };

    match cmd {
        Commands::Version => {
            println!("opensplit {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Commands::Help => {
            let mut c = Cli::command();
            let _ = c.print_help();
            println!();
            Ok(0)
        }
        Commands::Start => {
            core::start(env)?;
            Ok(0)
        }
        Commands::Stop => {
            core::stop(env)?;
            Ok(0)
        }
        Commands::Restart => {
            core::restart(env)?;
            Ok(0)
        }
        Commands::Reload => {
            core::reload(env)?;
            Ok(0)
        }
        Commands::Status { json } => {
            let out = core::status(env, json)?;
            print!("{out}");
            if !out.ends_with('\n') {
                println!();
            }
            Ok(0)
        }
        Commands::UpdateGeo {
            force,
            no_force,
            tag,
        } => {
            let eff_force = force && !no_force;
            core::update_geo(env, eff_force, tag.as_deref())?;
            Ok(0)
        }
        Commands::CheckNss { json } => {
            let (out, is_err) = core::check_nss_report(env, json)?;
            print!("{out}");
            if !out.ends_with('\n') {
                println!();
            }
            Ok(if is_err { 1 } else { 0 })
        }
        Commands::TestRoute {
            target,
            src_ip,
            src_mac,
            port,
            proto,
            json,
        } => {
            let mut cfg = core::load_env_and_cfg(env)?;
            let _ = crate::route::load_gateway_auto_v6(env, &mut cfg, false);
            let rep = test_route::simulate_test_route(
                env,
                &cfg,
                &target,
                src_ip.as_deref(),
                src_mac.as_deref(),
                port,
                &proto,
            )?;
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                print!("{}", test_route::format_test_route_human(&rep));
            }
            Ok(0)
        }
        Commands::ResolveGwV6 {
            ipv4,
            iface,
            mac,
            no_probe,
            json,
        } => {
            let ip_str = ipv4.as_deref().unwrap_or("");
            let (out, code) = core::resolve_gw_v6(
                env,
                ip_str,
                iface.as_deref(),
                mac.as_deref(),
                no_probe,
                json,
            )?;
            if !out.is_empty() {
                print!("{out}");
                if !out.ends_with('\n') {
                    println!();
                }
            }
            Ok(code)
        }
        Commands::RefreshLocalV6 => {
            core::refresh_local_v6(env)?;
            Ok(0)
        }
        Commands::ApplyFailover {
            gw_id,
            family,
            state,
            effective_target,
        } => {
            core::apply_failover(
                env,
                &gw_id,
                &family,
                &state,
                effective_target.as_deref(),
            )?;
            Ok(0)
        }
        Commands::HotplugIface { action, iface } => {
            core::hotplug_iface(env, &action, &iface)?;
            Ok(0)
        }
        Commands::HotplugFw => {
            core::hotplug_fw(env)?;
            Ok(0)
        }
        Commands::DefunctGateway {
            family,
            gw_mark,
            mark_mask,
        } => {
            core::defunct_gateway_cmd(env, &family, &gw_mark, mark_mask.as_deref())?;
            Ok(0)
        }
        Commands::Watchdog { once, init, action } => {
            let mode = if once {
                WatchdogMode::Once
            } else if init {
                WatchdogMode::Init
            } else {
                match action.as_deref().unwrap_or("run") {
                    "run" => WatchdogMode::Run,
                    "once" => WatchdogMode::Once,
                    "init" => WatchdogMode::Init,
                    "status" => WatchdogMode::Status,
                    other => {
                        return Err(OpenSplitError::Validation(format!(
                            "watchdog: unknown action '{other}' (expected run|once|init|status)"
                        )));
                    }
                }
            };
            let out = watchdog::run_watchdog(env, mode)?;
            if !out.is_empty() {
                print!("{out}");
                if !out.ends_with('\n') {
                    println!();
                }
            }
            Ok(0)
        }
        Commands::Rpcd { action, method } => {
            let (out, code) = rpcd::run_rpcd(env, &action, method.as_deref())?;
            if !out.is_empty() {
                print!("{out}");
                if !out.ends_with('\n') {
                    println!();
                }
            }
            Ok(code)
        }
        Commands::RpcdGeoWorker { force } => {
            rpcd::run_geo_worker(env, force)?;
            Ok(0)
        }
        Commands::Flows {
            src_ip,
            bucket,
            offload,
            limit,
            json,
        } => {
            let cfg = core::load_env_and_cfg(env)?;
            let rep = flows::query_flows(
                env,
                &cfg,
                src_ip.as_deref(),
                bucket.as_deref(),
                offload.as_deref(),
                limit,
            )?;
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                println!(
                    "Source: {} | Total: {} (offloaded: {}) | Direct: {} | Gateway: {}",
                    rep.source,
                    rep.summary.total_flows,
                    rep.summary.offloaded_flows,
                    rep.summary.direct_flows,
                    rep.summary.gateway_flows
                );
                for f in &rep.flows {
                    println!(
                        "  {} {} {}:{} -> {}:{} bucket={} bytes={} packets={} offloaded={}",
                        f.family,
                        f.proto,
                        f.src,
                        f.sport,
                        f.dst,
                        f.dport,
                        f.bucket,
                        f.bytes,
                        f.packets,
                        f.offloaded
                    );
                }
            }
            Ok(0)
        }
        Commands::Geo { action } => dispatch_geo(env, action),
    }
}

fn dispatch_geo(env: &mut AppEnv, action: GeoCommands) -> Result<i32> {
    let cfg = core::load_env_and_cfg(env)?;
    match action {
        GeoCommands::Update {
            no_force,
            force,
            tag,
            pos_force,
        } => {
            let eff_force = if no_force || pos_force.as_deref() == Some("0") {
                false
            } else {
                let _ = force;
                true
            };
            let res = geo::update_geo(env, &cfg, eff_force, tag.as_deref())?;
            Ok(if res.ok { 0 } else { 1 })
        }
        GeoCommands::Ensure => {
            geo::ensure_geo_files(env, &cfg)?;
            Ok(0)
        }
        GeoCommands::Collect => {
            let (v4v6, dom) = geo::collect_required_tags(&cfg);
            println!("geoip: {}", v4v6.join(" "));
            println!("geosite: {}", dom.join(" "));
            Ok(0)
        }
        GeoCommands::Dnsmasq { no_restart } => {
            dnsmasq::generate_and_apply_dnsmasq(env, &cfg, !no_restart)?;
            Ok(0)
        }
        GeoCommands::Dns { no_restart } => {
            dnsmasq::update_dns_conf_only(env, &cfg, !no_restart)?;
            Ok(0)
        }
        GeoCommands::Meta => {
            let meta = geo::read_geo_meta(env, &cfg);
            println!("{}", serde_json::to_string(&meta)?);
            Ok(0)
        }
        GeoCommands::Format { path } => {
            let norm_path = platform::normalize_path(&path.to_string_lossy());
            let out = geo::format_nft_elements(&norm_path)?;
            print!("{out}");
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_cli_subcommands_and_flags() {
        let c1 = Cli::try_parse_from(["opensplit", "version"]).unwrap();
        assert!(matches!(c1.command, Some(Commands::Version)));

        let c2 = Cli::try_parse_from(["opensplit", "-v"]).unwrap();
        assert!(c2.version);

        let c3 = Cli::try_parse_from(["opensplit", "update-geo"]).unwrap();
        match c3.command {
            Some(Commands::UpdateGeo {
                force,
                no_force,
                tag,
            }) => {
                assert!(!force);
                assert!(!no_force);
                assert!(tag.is_none());
            }
            _ => panic!("expected UpdateGeo"),
        }

        let c4 = Cli::try_parse_from(["opensplit", "update-geo", "-f", "--tag", "cn"]).unwrap();
        match c4.command {
            Some(Commands::UpdateGeo {
                force,
                no_force,
                tag,
            }) => {
                assert!(force);
                assert!(!no_force);
                assert_eq!(tag.as_deref(), Some("cn"));
            }
            _ => panic!("expected UpdateGeo"),
        }

        let c5 = Cli::try_parse_from([
            "opensplit",
            "test-route",
            "8.8.8.8",
            "--src-ip",
            "192.168.1.50",
            "--port",
            "443",
            "--proto",
            "tcp",
            "--json",
        ])
        .unwrap();
        assert!(matches!(c5.command, Some(Commands::TestRoute { .. })));

        let c6 = Cli::try_parse_from(["opensplit", "watchdog", "--once"]).unwrap();
        assert!(matches!(
            c6.command,
            Some(Commands::Watchdog { once: true, .. })
        ));

        let c7 = Cli::try_parse_from(["opensplit", "watchdog", "init"]).unwrap();
        match c7.command {
            Some(Commands::Watchdog { once, init, action }) => {
                assert!(!once);
                assert!(!init);
                assert_eq!(action.as_deref(), Some("init"));
            }
            _ => panic!("expected Watchdog"),
        }

        let c8 = Cli::try_parse_from(["opensplit", "rpcd", "call", "status"]).unwrap();
        assert!(matches!(c8.command, Some(Commands::Rpcd { .. })));

        let c9 = Cli::try_parse_from(["opensplit", "rpcd-geo-worker", "--force"]).unwrap();
        assert!(matches!(
            c9.command,
            Some(Commands::RpcdGeoWorker { force: true })
        ));

        let c10 = Cli::try_parse_from(["opensplit", "geo", "update", "--no-force"]).unwrap();
        assert!(matches!(
            c10.command,
            Some(Commands::Geo {
                action: GeoCommands::Update { no_force: true, .. }
            })
        ));
    }
}

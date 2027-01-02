#!/usr/bin/env python3
"""Shared test utilities and sandboxed Git Bash / OpenWrt mock harness."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
MOCK_BIN_SRC = FIXTURES_DIR / "mock_bin"


def find_bash() -> str:
    """Locate Git Bash on Windows or /bin/bash on POSIX."""
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        shutil.which("bash") or "",
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    raise RuntimeError("Could not locate bash executable")


BASH_EXE = find_bash()


def find_opensplit_bin() -> Path:
    """Locate the compiled Rust opensplit CLI/daemon binary."""
    env_bin = os.environ.get("OPENSPLIT_BIN", "").strip()
    if env_bin:
        p = Path(env_bin)
        if p.is_file():
            return p
        raise RuntimeError(f"OPENSPLIT_BIN points to missing file: {env_bin}")

    exe_name = "opensplit.exe" if os.name == "nt" else "opensplit"
    candidates = [
        REPO_ROOT / "target" / "debug" / exe_name,
        REPO_ROOT / "target" / "release" / exe_name,
        REPO_ROOT / "target" / "x86_64-unknown-linux-musl" / "release" / "opensplit",
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise RuntimeError(
        "Could not locate compiled Rust opensplit binary. "
        "Run 'cargo build' or set OPENSPLIT_BIN."
    )


def to_posix_path(path: Path | str) -> str:
    """Convert a Windows path to a Git Bash POSIX path (/c/...)."""
    s = str(path).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):(.*)$", s)
    if m:
        return f"/{m.group(1).lower()}{m.group(2)}"
    return s


class SandboxEnv:
    """Isolated test environment with mock /sys, UCI configs, and mock binaries."""

    def __init__(
        self,
        sys_fixture: str = "sys_ppe_nss_ok",
        opensplit_uci: str = "opensplit_dedicated",
        firewall_uci: str = "firewall_ppe_ok",
        dhcp_uci: str = "dhcp_default",
    ) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="opensplit_test_")
        self.root = Path(self._tmpdir.name).resolve()

        self.sys_root = self.root / "sysroot"
        self.uci_dir = self.root / "uci"
        self.state_dir = self.root / "state"
        self.geo_dir = self.root / "geo"
        self.dnsmasq_dir = self.root / "dnsmasq"
        self.mock_bin = self.root / "mock_bin"
        self.nft_dir = self.root / "nft_applies"
        self.http_dir = self.root / "http"
        self.mock_log = self.root / "mock.log"
        self.nft_stream = self.root / "nft_stream.log"
        self.syslog = self.root / "syslog.log"
        self.sysctl_file = self.root / "sysctl.conf"
        self.probe_state_file = self.root / "probe_state.conf"

        for d in (
            self.sys_root,
            self.uci_dir,
            self.state_dir,
            self.geo_dir,
            self.dnsmasq_dir,
            self.nft_dir,
            self.http_dir,
            self.sys_root / "etc" / "sysctl.d",
            self.sys_root / "tmp",
        ):
            d.mkdir(parents=True, exist_ok=True)

        # Copy sysroot fixture if specified
        if sys_fixture:
            src = FIXTURES_DIR / sys_fixture
            if src.is_dir():
                shutil.copytree(src, self.sys_root, dirs_exist_ok=True)

        # Copy mock binaries so test can remove/modify them safely
        shutil.copytree(MOCK_BIN_SRC, self.mock_bin, dirs_exist_ok=True)
        # Provide shim to the compiled Rust opensplit binary so rpcd/hotplug can invoke it via PATH
        self.opensplit_bin = find_opensplit_bin()
        cli_posix = to_posix_path(self.opensplit_bin)
        (self.mock_bin / "opensplit").write_text(
            f'#!/bin/sh\nexec "{cli_posix}" "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        # Ensure all mock binaries are executable on POSIX hosts (Linux CI / macOS)
        for mock_file in self.mock_bin.iterdir():
            if mock_file.is_file():
                mock_file.chmod(0o755)

        # Populate UCI configs
        if opensplit_uci:
            shutil.copyfile(FIXTURES_DIR / "uci" / opensplit_uci, self.uci_dir / "opensplit")
        if firewall_uci:
            shutil.copyfile(FIXTURES_DIR / "uci" / firewall_uci, self.uci_dir / "firewall")
        if dhcp_uci:
            shutil.copyfile(FIXTURES_DIR / "uci" / dhcp_uci, self.uci_dir / "dhcp")

        # Populate mock HTTP geo directory
        (self.http_dir / "geoip").mkdir(parents=True, exist_ok=True)
        (self.http_dir / "geosite").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIXTURES_DIR / "geo" / "sample_geoip_cn.list", self.http_dir / "geoip" / "cn.list")
        shutil.copyfile(FIXTURES_DIR / "geo" / "sample_geosite_cn.list", self.http_dir / "geosite" / "cn.list")
        shutil.copyfile(
            FIXTURES_DIR / "geo" / "sample_geosite_overseas.list",
            self.http_dir / "geosite" / "geolocation-!cn.list",
        )

        self.extra_env: Dict[str, str] = {}

    def close(self) -> None:
        self._tmpdir.cleanup()

    def __enter__(self) -> "SandboxEnv":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def remove_mock_bin(self, name: str) -> None:
        p = self.mock_bin / name
        if p.exists():
            p.unlink()

    def write_sysctl(self, values: Dict[str, str]) -> None:
        lines = [f"{k}={v}" for k, v in values.items()]
        self.sysctl_file.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        for k, v in values.items():
            proc_p = self.sys_root / "proc" / "sys" / Path(*k.split("."))
            proc_p.parent.mkdir(parents=True, exist_ok=True)
            proc_p.write_text(f"{v}\n", encoding="utf-8", newline="\n")

    def write_probe_state(self, values: Dict[str, str]) -> None:
        lines = [f"{k}={v}" for k, v in values.items()]
        self.probe_state_file.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    def build_env(self, overrides: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = os.environ.copy()
        mock_bin_posix = to_posix_path(self.mock_bin)
        env.update(
            {
                "OPENSPLIT_BIN": to_posix_path(self.opensplit_bin),
                "OPENSPLIT_STATE_DIR": to_posix_path(self.state_dir),
                "OPENSPLIT_GEO_DIR": to_posix_path(self.geo_dir),
                "OPENSPLIT_SYS_ROOT": to_posix_path(self.sys_root),
                "OPENSPLIT_UCI_CONF_DIR": to_posix_path(self.uci_dir),
                "OPENSPLIT_DNSMASQ_DIR": to_posix_path(self.dnsmasq_dir),
                "OPENSPLIT_BIN_PATH": mock_bin_posix,
                "OPENSPLIT_DRY_RUN": "0",
                "OPENSPLIT_MOCK_LOG": to_posix_path(self.mock_log),
                "OPENSPLIT_MOCK_NFT_DIR": to_posix_path(self.nft_dir),
                "OPENSPLIT_MOCK_NFT_STREAM": to_posix_path(self.nft_stream),
                "OPENSPLIT_MOCK_SYSLOG": to_posix_path(self.syslog),
                "OPENSPLIT_MOCK_HTTP_DIR": to_posix_path(self.http_dir),
                "OPENSPLIT_MOCK_SYSCTL_FILE": to_posix_path(self.sysctl_file),
                "OPENSPLIT_MOCK_PROBE_STATE": to_posix_path(self.probe_state_file),
                "MSYS_NO_PATHCONV": "1",
                "MSYS2_ARG_CONV_EXCL": "*",
            }
        )
        env.update(self.extra_env)
        if overrides:
            env.update(overrides)
        return env

    def run_bash(
        self,
        command: str,
        env_overrides: Optional[Dict[str, str]] = None,
        stdin_text: Optional[str] = None,
        timeout: int = 120,
    ) -> Tuple[int, str, str]:
        env = self.build_env(env_overrides)
        # Prepend OPENSPLIT_BIN_PATH cleanly inside bash so mocks shadow Windows/Git Bash tools
        wrapped = (
            'export PATH="${OPENSPLIT_BIN_PATH}:/usr/bin:/bin:$PATH"\n'
            + command
        )
        proc = subprocess.run(
            [BASH_EXE, "-c", wrapped],
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            cwd=str(REPO_ROOT),
        )
        return proc.returncode, proc.stdout, proc.stderr

    def run_opensplit(
        self,
        args: str,
        env_overrides: Optional[Dict[str, str]] = None,
        timeout: int = 120,
    ) -> Tuple[int, str, str]:
        cli = to_posix_path(self.opensplit_bin)
        return self.run_bash(f'"{cli}" {args}', env_overrides=env_overrides, timeout=timeout)

    def read_mock_log(self) -> List[str]:
        if not self.mock_log.exists():
            return []
        return [line.strip() for line in self.mock_log.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]

    def clear_mock_log(self) -> None:
        if self.mock_log.exists():
            self.mock_log.unlink()

    def read_nft_applies(self) -> List[str]:
        if not self.nft_dir.exists():
            return []
        files = sorted(
            self.nft_dir.glob("apply_*.nft"),
            key=lambda p: int(p.stem.split("_")[1]),
        )
        return [f.read_text(encoding="utf-8", errors="replace") for f in files]

    def read_state_json(self) -> Dict[str, Any]:
        p = self.state_dir / "state.json"
        if not p.exists():
            raise AssertionError(f"state.json not found at {p}")
        return json.loads(p.read_text(encoding="utf-8"))

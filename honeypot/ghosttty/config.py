"""Runtime configuration for the GhostTTY honeypot.

Everything is driven by environment variables so the container can be
configured without rebuilding the image. Defaults are chosen to look like a
stock Ubuntu 22.04 LTS cloud server.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Config:
    # --- Network / SSH ---------------------------------------------------
    listen_host: str = field(default_factory=lambda: _env("GHOSTTTY_LISTEN_HOST", "0.0.0.0"))
    listen_port: int = field(default_factory=lambda: _env_int("GHOSTTTY_LISTEN_PORT", 2222))
    host_key_path: str = field(default_factory=lambda: _env("GHOSTTTY_HOST_KEY", "/keys/ssh_host_ed25519_key"))
    # Presented to clients as the SSH software version. asyncssh prefixes
    # "SSH-2.0-" automatically, so this is only the software portion.
    server_version: str = field(default_factory=lambda: _env("GHOSTTTY_SSH_VERSION", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"))

    # --- Emulated identity ----------------------------------------------
    hostname: str = field(default_factory=lambda: _env("GHOSTTTY_HOSTNAME", "ubuntu-2204"))
    kernel: str = field(default_factory=lambda: _env("GHOSTTTY_KERNEL", "5.15.0-113-generic"))
    arch: str = field(default_factory=lambda: _env("GHOSTTTY_ARCH", "x86_64"))

    # Emulated hardware. Defaults present a high-end GPU compute node.
    cpu_model: str = field(default_factory=lambda: _env("GHOSTTTY_CPU_MODEL", "AMD EPYC 9654 96-Core Processor"))
    cpu_cores: int = field(default_factory=lambda: _env_int("GHOSTTTY_CPU_CORES", 96))
    cpu_mhz: str = field(default_factory=lambda: _env("GHOSTTTY_CPU_MHZ", "3707.812"))
    mem_total_kb: int = field(default_factory=lambda: _env_int("GHOSTTTY_MEM_KB", 1056561532))  # ~1 TiB
    gpu_model: str = field(default_factory=lambda: _env("GHOSTTTY_GPU", "NVIDIA H100 80GB HBM3"))
    gpu_count: int = field(default_factory=lambda: _env_int("GHOSTTTY_GPU_COUNT", 8))
    os_pretty: str = field(default_factory=lambda: _env("GHOSTTTY_OS_PRETTY", "Ubuntu 22.04.4 LTS"))
    os_version_id: str = field(default_factory=lambda: _env("GHOSTTTY_OS_VERSION_ID", "22.04"))
    os_codename: str = field(default_factory=lambda: _env("GHOSTTTY_OS_CODENAME", "jammy"))

    # Fake network identity surfaced by ip/ifconfig
    eth_ip: str = field(default_factory=lambda: _env("GHOSTTTY_ETH_IP", "10.0.0.5"))
    eth_netmask: str = field(default_factory=lambda: _env("GHOSTTTY_ETH_NETMASK", "255.255.255.0"))
    eth_gateway: str = field(default_factory=lambda: _env("GHOSTTTY_ETH_GATEWAY", "10.0.0.1"))
    eth_mac: str = field(default_factory=lambda: _env("GHOSTTTY_ETH_MAC", "02:42:0a:00:00:05"))

    # --- Authentication behaviour ---------------------------------------
    # accept_all  -> log every attempt, then accept any credentials
    # userdb      -> only accept username/password pairs from GHOSTTTY_USERDB
    auth_mode: str = field(default_factory=lambda: _env("GHOSTTTY_AUTH_MODE", "accept_all"))
    # For realism, optionally reject the first N attempts of a session so it
    # looks like the attacker "guessed" the password rather than the box
    # accepting anything instantly.
    auth_reject_first_n: int = field(default_factory=lambda: _env_int("GHOSTTTY_AUTH_REJECT_FIRST_N", 0))
    # "user:pass,user2:pass2" pairs used when auth_mode == userdb
    userdb_raw: str = field(default_factory=lambda: _env("GHOSTTTY_USERDB", "root:root,ubuntu:ubuntu,admin:admin"))
    max_auth_attempts: int = field(default_factory=lambda: _env_int("GHOSTTTY_MAX_AUTH_ATTEMPTS", 6))

    # --- Session limits (anti-abuse) ------------------------------------
    session_timeout: int = field(default_factory=lambda: _env_int("GHOSTTTY_SESSION_TIMEOUT", 600))
    max_input_bytes: int = field(default_factory=lambda: _env_int("GHOSTTTY_MAX_INPUT_BYTES", 8192))
    max_sessions: int = field(default_factory=lambda: _env_int("GHOSTTTY_MAX_SESSIONS", 128))

    # --- Logging --------------------------------------------------------
    log_dir: str = field(default_factory=lambda: _env("GHOSTTTY_LOG_DIR", "/data/logs"))
    log_to_stdout: bool = field(default_factory=lambda: _env_bool("GHOSTTTY_LOG_STDOUT", True))
    # Rotate events.jsonl once it passes this size (0 disables). Rotated files
    # (events.jsonl.1 ..) are kept so no data is lost; the dashboard tolerates it.
    log_max_mb: int = field(default_factory=lambda: _env_int("GHOSTTTY_LOG_MAX_MB", 512))
    log_keep: int = field(default_factory=lambda: _env_int("GHOSTTTY_LOG_KEEP", 5))

    def userdb(self) -> dict[str, str]:
        pairs: dict[str, str] = {}
        for item in self.userdb_raw.split(","):
            item = item.strip()
            if not item or ":" not in item:
                continue
            user, _, pw = item.partition(":")
            pairs[user] = pw
        return pairs


config = Config()

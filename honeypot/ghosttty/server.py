"""asyncssh server: connection handling, authentication policy, host key.

The server's only job is to accept SSH sessions, log every credential tried,
and hand successful logins to :func:`ghosttty.session.handle_client`. It never
runs a real shell.
"""
from __future__ import annotations

import asyncio
import os
import uuid

import asyncssh

from .config import config
from .logging_utils import event_log
from .session import handle_client

# Shared per-connection info, keyed by the peer's (ip, port) tuple, which is
# unique for the lifetime of a TCP connection.
SESSIONS: dict = {}


class HoneypotServer(asyncssh.SSHServer):
    def connection_made(self, conn):
        self._conn = conn
        peer = conn.get_extra_info("peername")
        self._peer = tuple(peer) if peer else None
        client_version = conn.get_extra_info("client_version", "")
        sid = uuid.uuid4().hex[:12]
        SESSIONS[self._peer] = {
            "session_id": sid,
            "src_ip": self._peer[0] if self._peer else "?",
            "src_port": self._peer[1] if self._peer else 0,
            "client_version": client_version,
            "auth_attempts": 0,
            "username": None,
        }
        event_log.event("connect", session_id=sid,
                        src_ip=self._peer[0] if self._peer else "?",
                        src_port=self._peer[1] if self._peer else 0,
                        client_version=client_version)

    def connection_lost(self, exc):
        info = SESSIONS.pop(self._peer, {})
        event_log.event("disconnect", session_id=info.get("session_id"),
                        src_ip=info.get("src_ip", "?"),
                        reason=repr(exc) if exc else "client disconnect")

    def begin_auth(self, username):
        # Returning True means authentication is required.
        return True

    def auth_completed(self):
        pass

    def password_auth_supported(self):
        return True

    def kbdint_auth_supported(self):
        return False

    def validate_password(self, username, password):
        info = SESSIONS.get(self._peer, {})
        info["auth_attempts"] = info.get("auth_attempts", 0) + 1
        attempt = info["auth_attempts"]
        accept = self._decide(username, password, attempt)
        event_log.event("auth_attempt", session_id=info.get("session_id"),
                        src_ip=info.get("src_ip", "?"), src_port=info.get("src_port", 0),
                        username=username, password=password, method="password",
                        success=bool(accept), attempt=attempt)
        if accept:
            info["username"] = username
        return accept

    @staticmethod
    def _decide(username, password, attempt):
        if config.auth_mode == "userdb":
            return config.userdb().get(username) == password
        # accept_all: optionally reject the first N tries for realism.
        return attempt > config.auth_reject_first_n

    # -- containment: never proxy, tunnel, or forward. Deny explicitly (do not
    #    rely on asyncssh defaults) and log the attempt -- an attacker trying to
    #    pivot through the honeypot is high-signal intel. --------------------
    def _sid(self):
        return SESSIONS.get(self._peer, {})

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        info = self._sid()
        event_log.event("tunnel_attempt", session_id=info.get("session_id"),
                        src_ip=info.get("src_ip", "?"), direction="local(-L/-D)",
                        dest_host=dest_host, dest_port=dest_port,
                        orig_host=orig_host, orig_port=orig_port)
        return False

    def server_requested(self, listen_host, listen_port):
        info = self._sid()
        event_log.event("tunnel_attempt", session_id=info.get("session_id"),
                        src_ip=info.get("src_ip", "?"), direction="remote(-R)",
                        listen_host=listen_host, listen_port=listen_port)
        return False

    def unix_connection_requested(self, dest_path):
        info = self._sid()
        event_log.event("tunnel_attempt", session_id=info.get("session_id"),
                        src_ip=info.get("src_ip", "?"), direction="unix-local",
                        dest_path=dest_path)
        return False

    def unix_server_requested(self, listen_path):
        info = self._sid()
        event_log.event("tunnel_attempt", session_id=info.get("session_id"),
                        src_ip=info.get("src_ip", "?"), direction="unix-remote",
                        listen_path=listen_path)
        return False


def _openssh_aligned_algs():
    """Return (kex, enc, mac, comp) algorithm lists ordered to match a stock
    OpenSSH 8.9p1 (Ubuntu 22.04) server, filtered to what this asyncssh build
    can actually negotiate.

    asyncssh's default KEXINIT leads with a raft of ``gss-*`` key exchanges and
    legacy ciphers that a real OpenSSH never offers -- a trivial fingerprint for
    honeypot-detection tooling. Advertising OpenSSH's own list (minus anything
    unsupported here) makes the transport-layer handshake look like the box it
    claims to be. Returns ``None`` if introspection fails, so we fall back to
    asyncssh defaults rather than break startup.
    """
    try:
        from asyncssh.kex import get_kex_algs
        from asyncssh.encryption import get_encryption_algs
        from asyncssh.mac import get_mac_algs
        from asyncssh.compression import get_compression_algs

        def names(fn):
            return {a.decode() if isinstance(a, bytes) else a for a in fn()}

        kex_ok, enc_ok = names(get_kex_algs), names(get_encryption_algs)
        mac_ok, cmp_ok = names(get_mac_algs), names(get_compression_algs)

        kex = [a for a in (
            "sntrup761x25519-sha512@openssh.com",
            "curve25519-sha256", "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
        ) if a in kex_ok]
        enc = [a for a in (
            "chacha20-poly1305@openssh.com",
            "aes128-ctr", "aes192-ctr", "aes256-ctr",
            "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
        ) if a in enc_ok]
        mac = [a for a in (
            "umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
            "hmac-sha1-etm@openssh.com",
            "umac-64@openssh.com", "umac-128@openssh.com",
            "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1",
        ) if a in mac_ok]
        comp = [a for a in ("none", "zlib@openssh.com") if a in cmp_ok]
        if kex and enc and mac and comp:
            return kex, enc, mac, comp
    except Exception as exc:  # pragma: no cover - defensive
        event_log.event("algs_align_failed", error=str(exc))
    return None


def load_or_create_host_key():
    path = config.host_key_path
    if os.path.exists(path):
        try:
            return asyncssh.read_private_key(path)
        except Exception:
            pass
    key = asyncssh.generate_private_key("ssh-ed25519", comment=f"root@{config.hostname}")
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        key.write_private_key(path)
        try:
            key.write_public_key(path + ".pub")
        except Exception:
            pass
    except OSError as exc:
        event_log.event("hostkey_ephemeral", error=str(exc))
    return key


async def start():
    host_key = load_or_create_host_key()
    extra = {}
    aligned = _openssh_aligned_algs()
    if aligned:
        kex, enc, mac, comp = aligned
        extra = {"kex_algs": kex, "encryption_algs": enc,
                 "mac_algs": mac, "compression_algs": comp}
    try:
        server = await asyncssh.create_server(
            HoneypotServer, config.listen_host, config.listen_port,
            server_host_keys=[host_key],
            process_factory=handle_client,
            server_version=config.server_version,
            encoding="utf-8", errors="replace",
            login_timeout=30,
            # We do our own raw line editing (see lineedit.py) so Ctrl-C works
            # and full-screen programs like vi can take over the terminal.
            line_editor=False,
            # Deny every forwarding channel explicitly -- the -L/-D/-R/unix
            # handlers below cover port/socket forwarding; this closes the one
            # asyncssh leaves permissive by default (`ssh -A` agent forwarding),
            # so no attacker request ever opens a real socket on the host.
            agent_forwarding=False,
            x11_forwarding=False,
            allow_scp=False,
            **extra,
        )
    except (OSError, asyncssh.Error) as exc:
        event_log.event("server_error", error=str(exc))
        raise
    event_log.event("server_start", host=config.listen_host, port=config.listen_port,
                    version=config.server_version, hostname=config.hostname)
    return server


async def run_forever():
    await start()
    await asyncio.Event().wait()

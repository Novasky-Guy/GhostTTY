"""Entry point: ``python -m ghosttty`` starts the honeypot SSH server."""
from __future__ import annotations

import asyncio
import signal
import sys

from .config import config
from .logging_utils import event_log
from .server import run_forever


def main() -> int:
    print(f"[ghosttty] starting SSH honeypot on {config.listen_host}:{config.listen_port} "
          f"(emulating {config.os_pretty} as '{config.hostname}')", flush=True)
    try:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        # Graceful shutdown on SIGTERM (docker stop) where supported.
        try:
            loop.add_signal_handler(signal.SIGTERM, loop.stop)
            loop.add_signal_handler(signal.SIGINT, loop.stop)
        except NotImplementedError:
            pass  # Windows
        loop.run_until_complete(run_forever())
    except (KeyboardInterrupt, RuntimeError):
        pass
    except Exception as exc:  # pragma: no cover
        event_log.event("fatal", error=repr(exc))
        print(f"[ghosttty] fatal: {exc!r}", file=sys.stderr)
        return 1
    finally:
        print("[ghosttty] shutting down", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Optional HTTP/HTTPS proxy adapter bridging HTTP_PROXY/HTTPS_PROXY to SAFEBOX_EGRESS_SOCKET.

Security model:
- NEVER opens an unrestricted listener on the host network.
- Designed to bridge local client sockets ONLY to the trusted host-side
  AF_UNIX egress proxy (`SAFEBOX_EGRESS_SOCKET`).
- Passes HTTP proxy requests and HTTPS CONNECT tunnels verbatim; ALL allowlist,
  port, DNS, anti-rebinding, byte-limit, timeout, and audit-log enforcement
  remains strictly inside the native C++ `EgressProxy`.
"""

from __future__ import annotations

import os
import select
import socket
import subprocess
import sys
import threading
from typing import Sequence


class LocalEgressBridge:
    """In-process loopback TCP -> AF_UNIX bridge for proxy-env-aware HTTP clients."""

    def __init__(self, unix_socket_path: str | None = None, *, timeout: float = 10.0) -> None:
        self.unix_socket_path = unix_socket_path or os.environ.get("SAFEBOX_EGRESS_SOCKET", "")
        if not self.unix_socket_path:
            raise ValueError("SAFEBOX_EGRESS_SOCKET is not set and unix_socket_path was not provided")
        self.timeout = timeout
        self._srv: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self.port: int = 0

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def proxy_env(self) -> dict[str, str]:
        url = self.proxy_url
        return {
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "http_proxy": url,
            "https_proxy": url,
        }

    def start(self) -> "LocalEgressBridge":
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(16)
        srv.settimeout(0.1)
        self._srv = srv
        self.port = int(srv.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "LocalEgressBridge":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            srv = self._srv
            if srv is None:
                break
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._relay, args=(client,), daemon=True).start()

    def _relay(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.settimeout(self.timeout)
            upstream.connect(self.unix_socket_path)
            client.settimeout(self.timeout)

            sockets = [client, upstream]
            while sockets and not self._stop.is_set():
                readable, _, _ = select.select(sockets, [], [], 0.2)
                if not readable:
                    continue
                for s in readable:
                    other = upstream if s is client else client
                    data = s.recv(8192)
                    if not data:
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        sockets.remove(s)
                        continue
                    other.sendall(data)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass


def main(argv: Sequence[str] | None = None) -> int:
    """Launch a child command with HTTP_PROXY/HTTPS_PROXY bridged to SAFEBOX_EGRESS_SOCKET."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        sys.stderr.write("Usage: python -m safebox.egress -- <command> [args...]\n")
        return 2
    with LocalEgressBridge() as bridge:
        env = os.environ.copy()
        env.update(bridge.proxy_env())
        proc = subprocess.run(args, env=env, check=False)
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())

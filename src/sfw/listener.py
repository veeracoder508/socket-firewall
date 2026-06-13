"""
SFW Module 1: Network Listener (The Front Gate)
-------------------------------------------------
Listens on a configurable port for incoming TCP connections.
Each accepted connection is dispatched to its own daemon thread so
one slow client never blocks others.

The listener wires all four modules together:
  Listener  →  RulesEngine  →  Forwarder / close  →  Logger
"""

import socket
import threading
from typing import Tuple

from .forwarder import Forwarder
from .logger import (
    log_allowed,
    log_blocked,
    log_bytes,
    log_dpi_block,
    log_error,
    log_info,
)
from .rules_engine import RulesEngine


class Listener:
    def __init__(
        self,
        listen_host: str = "0.0.0.0",
        listen_port: int = 8080,
        target_host: str = "127.0.0.1",
        target_port: int = 8000,
        rules_engine: RulesEngine | None = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.target_host = target_host
        self.target_port = target_port
        self.rules = rules_engine or RulesEngine()
        self._server_sock: socket.socket | None = None
        self._running = False
        # Track active connection count per IP for rate-limiting
        self._conn_counts: dict[str, int] = {}
        self._lock = threading.Lock()

    # ── Public ────────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the firewall listener (blocking). Press Ctrl-C to stop."""
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.listen_host, self.listen_port))
        self._server_sock.listen(128)
        self._running = True

        log_info(
            f"SFW listening on {self.listen_host}:{self.listen_port}  "
            f"→  upstream {self.target_host}:{self.target_port}"
        )

        try:
            while self._running:
                try:
                    client_sock, client_addr = self._server_sock.accept()
                except OSError:
                    break  # socket closed — shutting down

                t = threading.Thread(
                    target=self._handle,
                    args=(client_sock, client_addr),
                    daemon=True,
                )
                t.start()
        except KeyboardInterrupt:
            log_info("SFW shutting down (KeyboardInterrupt).")
        finally:
            self.stop()

    def stop(self) -> None:
        self._running = False
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass

    def reload_rules(self) -> None:
        """Hot-reload rules.json without restarting the listener."""
        self.rules.load()
        log_info("Rules reloaded from disk.")

    # ── Per-connection handler ────────────────────────────────────────────────

    def _handle(
        self, client_sock: socket.socket, client_addr: Tuple[str, int]
    ) -> None:
        client_ip, client_port = client_addr

        # Rate-limit check
        with self._lock:
            count = self._conn_counts.get(client_ip, 0) + 1
            self._conn_counts[client_ip] = count

        try:
            if count > self.rules.max_connections_per_ip:
                log_blocked(client_ip, client_port, "too many connections")
                client_sock.close()
                return

            # Rules Engine evaluation
            decision = self.rules.evaluate(client_ip, self.target_port)

            if not decision.allowed:
                log_blocked(client_ip, client_port, decision.reason)
                client_sock.close()
                return

            # Approved — hand off to Forwarder
            log_allowed(client_ip, client_port, self.target_host, self.target_port)
            fwd = Forwarder(
                client_sock=client_sock,
                client_addr=client_addr,
                target_host=self.target_host,
                target_port=self.target_port,
                dpi_check=self.rules.inspect_payload,
                on_bytes=log_bytes,
                on_dpi_block=log_dpi_block,
                on_error=log_error,
            )
            fwd.start()  # blocks until connection is done

        finally:
            with self._lock:
                self._conn_counts[client_ip] = max(
                    0, self._conn_counts.get(client_ip, 1) - 1
                )

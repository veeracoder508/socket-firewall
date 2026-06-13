"""
SFW Module 3: Traffic Forwarder (The Bridge)
----------------------------------------------
Once the Rules Engine approves a connection, this module:
  1. Opens a second socket to the upstream (target) server.
  2. Pipes data between the client socket and the upstream socket
     using two daemon threads (one per direction).
  3. Passes every chunk through the Rules Engine's DPI scanner;
     drops the connection if a forbidden keyword is found.
"""

import socket
import threading
from typing import Callable


BUFFER_SIZE = 4096  # bytes per recv() call


class Forwarder:
    def __init__(
        self,
        client_sock: socket.socket,
        client_addr: tuple,
        target_host: str,
        target_port: int,
        dpi_check: Callable[[bytes], str | None],  # rules_engine.inspect_payload
        on_bytes: Callable[[str, str, int], None],  # logger.log_bytes
        on_dpi_block: Callable[[str, str], None],   # logger.log_dpi_block
        on_error: Callable[[str, Exception], None], # logger.log_error
    ) -> None:
        self.client_sock = client_sock
        self.client_ip = client_addr[0]
        self.target_host = target_host
        self.target_port = target_port
        self._dpi_check = dpi_check
        self._on_bytes = on_bytes
        self._on_dpi_block = on_dpi_block
        self._on_error = on_error
        self._stop_event = threading.Event()

    # ── Public ────────────────────────────────────────────────────────────────

    def start(self) -> None:
        """Connect to upstream and start bidirectional piping (blocking)."""
        try:
            upstream = socket.create_connection(
                (self.target_host, self.target_port), timeout=10
            )
        except OSError as exc:
            self._on_error(
                f"upstream connect {self.target_host}:{self.target_port}", exc
            )
            self.client_sock.close()
            return

        # Thread: client → upstream  (inbound traffic, DPI applied)
        t_in = threading.Thread(
            target=self._pipe,
            args=(self.client_sock, upstream, "IN"),
            daemon=True,
        )
        # Thread: upstream → client  (outbound/response traffic)
        t_out = threading.Thread(
            target=self._pipe,
            args=(upstream, self.client_sock, "OUT"),
            daemon=True,
        )

        t_in.start()
        t_out.start()
        t_in.join()
        t_out.join()

        # Ensure both sockets are closed after piping ends
        for sock in (self.client_sock, upstream):
            try:
                sock.close()
            except OSError:
                pass

    # ── Internal ──────────────────────────────────────────────────────────────

    def _pipe(
        self,
        src: socket.socket,
        dst: socket.socket,
        direction: str,
    ) -> None:
        """Read from src, optionally DPI-scan, write to dst."""
        while not self._stop_event.is_set():
            try:
                data = src.recv(BUFFER_SIZE)
            except OSError:
                break

            if not data:
                break  # connection closed cleanly

            self._on_bytes(direction, self.client_ip, len(data))

            # DPI: only scan inbound client → upstream traffic
            if direction == "IN":
                keyword = self._dpi_check(data)
                if keyword:
                    self._on_dpi_block(self.client_ip, keyword)
                    self._stop_event.set()
                    break

            try:
                dst.sendall(data)
            except OSError:
                break

        self._stop_event.set()  # signal the other thread to stop too
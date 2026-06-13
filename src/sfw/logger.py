"""
SFW Module 4: Logger (The Auditor)
-----------------------------------
Records every firewall event with timestamps in a structured format.
Writes to both console and a rotating log file.
"""

import logging
import logging.handlers
import os
from datetime import datetime


LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
LOG_FILE = os.path.join(LOG_DIR, "firewall.log")

os.makedirs(LOG_DIR, exist_ok=True)


def _build_logger() -> logging.Logger:
    logger = logging.getLogger("SFW")
    if logger.handlers:
        return logger  # already configured

    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter(
        fmt="%(asctime)s  %(levelname)-8s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Console handler
    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)

    # Rotating file handler (5 MB × 3 backups)
    fh = logging.handlers.RotatingFileHandler(
        LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)

    logger.addHandler(ch)
    logger.addHandler(fh)
    return logger


_log = _build_logger()


# ── Public helpers ────────────────────────────────────────────────────────────

def log_allowed(client_ip: str, client_port: int, target_host: str, target_port: int) -> None:
    _log.info(
        f"ALLOWED  {client_ip}:{client_port}  →  {target_host}:{target_port}"
    )


def log_blocked(client_ip: str, client_port: int, reason: str) -> None:
    _log.warning(
        f"BLOCKED  {client_ip}:{client_port}  reason={reason}"
    )


def log_bytes(direction: str, client_ip: str, nbytes: int) -> None:
    """direction: 'IN' or 'OUT'"""
    _log.debug(f"BYTES    {direction}  {client_ip}  {nbytes}B")


def log_dpi_block(client_ip: str, keyword: str) -> None:
    _log.warning(
        f"DPI-BLOCK  {client_ip}  matched keyword='{keyword}'"
    )


def log_error(context: str, exc: Exception) -> None:
    _log.error(f"ERROR  [{context}]  {type(exc).__name__}: {exc}")


def log_info(msg: str) -> None:
    _log.info(msg)


def get_log_path() -> str:
    return LOG_FILE

"""
Socket FireWall (SFW) — Entry Point
--------------------------------------
Usage:
    python main.py                          # defaults
    python main.py --port 9090 --target-host example.com --target-port 80
    python main.py --help
"""

import argparse

from sfw.listener import Listener
from sfw.rules_engine import RulesEngine
from sfw.logger import log_info, get_log_path


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Socket FireWall (SFW) — reverse-proxy application firewall"
    )
    p.add_argument(
        "--host", default="0.0.0.0", help="Interface to listen on (default: 0.0.0.0)"
    )
    p.add_argument(
        "--port", type=int, default=8080, help="Port to listen on (default: 8080)"
    )
    p.add_argument(
        "--target-host",
        default="127.0.0.1",
        help="Upstream host to forward traffic to (default: 127.0.0.1)",
    )
    p.add_argument(
        "--target-port",
        type=int,
        default=8000,
        help="Upstream port to forward traffic to (default: 8000)",
    )
    p.add_argument(
        "--rules",
        default="rules.json",
        help="Path to rules.json (default: rules.json)",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()

    log_info(f"Log file: {get_log_path()}")
    log_info(f"Rules   : {args.rules}")

    engine = RulesEngine(rules_path=args.rules)
    firewall = Listener(
        listen_host=args.host,
        listen_port=args.port,
        target_host=args.target_host,
        target_port=args.target_port,
        rules_engine=engine,
    )
    firewall.start()


if __name__ == "__main__":
    main()

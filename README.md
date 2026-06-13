# Socket FireWall (SFW)

A modular, reverse-proxy application-layer firewall in pure Python.

## Project Structure

```
sfw/
├── main.py            # Entry point / CLI
├── rules.json         # Firewall rules (edit without restarting)
├── tests.py           # Full test suite (12 tests)
├── logs/
│   └── firewall.log   # Auto-created on first run
└── sfw/
    ├── listener.py    # Module 1 – Network Listener  (multi-threaded front gate)
    ├── rules_engine.py# Module 2 – Rules Engine      (IP/port/DPI evaluation)
    ├── forwarder.py   # Module 3 – Traffic Forwarder (bidirectional pipe)
    └── logger.py      # Module 4 – Logger            (rotating file + console)
```

## Quick Start

```bash
# Start a mock upstream to proxy to (new terminal)
python -m http.server 8000

# Start the firewall (new terminal)
python main.py

# Test it
curl http://localhost:8080
```

## CLI Options

```
python main.py --port 9090 --target-host example.com --target-port 80
python main.py --rules /etc/sfw/rules.json
python main.py --help
```

## rules.json

Edit `rules.json` at runtime — call `firewall.reload_rules()` or restart to apply.

| Key | Description |
|-----|-------------|
| `default_policy` | `"allow"` or `"deny"` for unmatched traffic |
| `max_connections_per_ip` | Rate-limit: simultaneous connections per source IP |
| `blocklist.ips` | Exact IPs or CIDR ranges (`"10.0.0.0/24"`) to block |
| `blocklist.ports` | Upstream ports to block (e.g. `22`, `445`) |
| `blocklist.keywords` | Strings that trigger Deep Packet Inspection block |
| `allowlist.ips` | IPs that bypass all block rules |

## Running Tests

```bash
python tests.py
```

## Development Phases (from blueprint)

| Phase | Status | Feature |
|-------|--------|---------|
| 1 | ✅ | Multi-threaded TCP proxy |
| 2 | ✅ | JSON rule integration (IP/port blocking) |
| 3 | ✅ | Deep Packet Inspection (keyword scanning) |
| 4 | ✅ | Rotating file logger + console output |
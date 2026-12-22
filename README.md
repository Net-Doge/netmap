# netmap

Interactive network map generator from masscan/nmap scan output. Parses scan results and produces a standalone HTML visualization using Sigma.js with WebGL rendering — handles 20k+ hosts.

![Python](https://img.shields.io/badge/python-3.6+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Features

- **Masscan & Nmap support** — auto-detects JSON and XML formats
- **Collapsible subnets** — starts collapsed, double-click to expand/collapse
- **Draggable groups** — drag a subnet gateway to reposition the entire cluster
- **Reverse DNS** — threaded hostname resolution (100 concurrent by default)
- **Traceroute mapping** — optional per-subnet traceroute with router hop visualization
- **Search** — filter by IP, hostname, port, or subnet (searches collapsed hosts too)
- **Zero dependencies** — Python stdlib only; Sigma.js loaded from CDN in output HTML

## Install

```bash
git clone https://github.com/YOUR_USER/netmap.git
cd netmap
chmod +x netmap.py
```

No pip install needed.

## Usage

```bash
# Basic — masscan JSON
python3 netmap.py scan.json

# Multiple scan files (ports merge per IP)
python3 netmap.py scan1.json scan2.xml scan3.json

# Specify output file
python3 netmap.py scan.json -o map.html

# Mix formats
python3 netmap.py masscan_output.json nmap_output.xml -o combined.html

# Skip DNS (fastest)
python3 netmap.py scan.json --no-dns

# With traceroute (needs root)
sudo python3 netmap.py scan.json --traceroute

# Custom DNS/trace settings
python3 netmap.py scan.json --dns-workers 200 --dns-timeout 3 --traceroute --trace-workers 30 --trace-hops 20
```

Then open the output HTML in a browser:

```bash
firefox netmap.html
```

## Generating Scan Data

```bash
# Masscan — fast, JSON output
masscan 10.0.0.0/16 -p1-65535 --rate 10000 -oJ scan.json

# Masscan — common ports only
masscan 10.0.0.0/16 -p21,22,80,443,445,3389,8080 --rate 10000 -oJ scan.json

# Masscan — XML output
masscan 10.0.0.0/16 -p1-65535 --rate 10000 -oX scan.xml

# Nmap — top ports
nmap -sS -T4 --top-ports 100 -oX scan.xml 10.0.0.0/16
```

## Interaction

| Action | Effect |
|--------|--------|
| Scroll | Zoom in/out |
| Drag canvas | Pan |
| Double-click gateway | Expand/collapse subnet hosts |
| Drag gateway | Move entire subnet group |
| Click node | Show details (IP, hostname, ports) |
| Hover node | Tooltip with quick info |
| Search box | Filter by IP, hostname, port, subnet |
| Legend click | Toggle subnet expand/collapse |

## Architecture

```
[Router] → [Router] → [gw:10.0.1.0/24] ← (collapsed: 254 hosts)
                              ↓ (double-click)
                       [gw:10.0.1.0/24]
                        ├── 10.0.1.1
                        ├── 10.0.1.2
                        └── 10.0.1.x ...
```

- **Gateway nodes** — one per /24 subnet, sized by host count, colored uniquely
- **Host nodes** — individual IPs with port data, shown on expand
- **Router nodes** — intermediate hops from traceroute (orange)
- **Route edges** — traceroute paths between routers and gateways
- **Subnet edges** — thin links from gateway to hosts

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `--no-dns` | off | Skip reverse DNS resolution |
| `--dns-workers` | 100 | Concurrent DNS lookup threads |
| `--dns-timeout` | 2.0 | DNS timeout per host (seconds) |
| `--traceroute` | off | Run traceroute per /24 subnet |
| `--trace-workers` | 20 | Concurrent traceroute threads |
| `--trace-hops` | 30 | Max hops per traceroute |

## Performance

| Hosts | Parse | DNS (100 threads) | Browser |
|-------|-------|--------------------|---------|
| 1k | <1s | ~20s | Smooth |
| 10k | ~1s | ~3min | Smooth |
| 20k | ~2s | ~6min | Smooth |
| 50k+ | ~5s | ~15min | Usable |

Browser uses WebGL rendering via Sigma.js. Starts collapsed so initial load is always fast regardless of host count.

## License

MIT

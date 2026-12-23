# netmap

Turn masscan or nmap scan results into an interactive network map you can explore in your browser.

Feed it one or more scan files and it builds a visual map of every host, grouped by subnet, with expandable nodes, search, traceroute paths, and more. Handles 20,000+ hosts.

![Python](https://img.shields.io/badge/python-3.6+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

## Screenshots

### Expanded Subnets with Load Balancer
![expanded](screenshots/EbjPeVhehd.png)
*Two /24 subnets expanded side by side showing individual hosts, hostnames, and a load balancer node*

### Host Details and Tooltip
![tooltip](screenshots/htIvEboGhU.png)
*Click a host to see its IP, hostname, ports, and scan sources. Hover for a quick tooltip.*

### Pivot Chain
![pivot](screenshots/L5j0QvdpPM.png)
*Select two nodes to trace the shortest path between them. Each hop is numbered and highlighted.*

### Port Search
![search](screenshots/sYrCxOYRzf.png)
*Search for `8080/tcp` to find every host with that port open across all subnets*

### Custom Labels
![labels](screenshots/jWNNwjzRbs.png)
*Add your own labels to any host for notes, target names, or status*

## What It Does

- Reads masscan JSON or nmap XML scan output
- Groups hosts by /24 subnet, then into larger supernets
- Shows each subnet as a single node you can expand to see every host
- Runs reverse DNS lookups to show hostnames (optional)
- Runs traceroute to map the path between you and each subnet (optional)
- Finds load balancers and labels them
- Tracks hosts across multiple scans with timestamps
- Marks stale hosts (ones that disappeared in newer scans) with an X
- Exports to draw.io format
- Saves and loads your custom layout

## Quick Start

### 1. Install

```bash
git clone https://github.com/YOUR_USER/netmap.git
cd netmap
```

No dependencies needed. Just Python 3.6+ (already on Kali).

### 2. Run a Scan

Pick a network range and scan it with masscan:

```bash
# Scan a /24 for common ports (fast, good starting point)
sudo masscan 10.0.0.0/24 -p21,22,23,25,53,80,110,143,443,445,993,995,3306,3389,5432,8080,8443 --rate 1000 -oJ scan.json

# Scan a /20 for the top ports
sudo masscan 192.168.0.0/20 -p1-1024,3306,3389,5432,5900,8080,8443 --rate 5000 -oJ scan.json

# Full port scan of a /24 (slower but thorough)
sudo masscan 10.0.0.0/24 -p1-65535 --rate 10000 -oJ scan.json
```

Or use nmap:

```bash
# Nmap top 1000 ports
sudo nmap -sS -T4 --top-ports 1000 -oX scan.xml 10.0.0.0/24
```

### 3. Build the Map

**Basic (no network traffic, safest):**

```bash
python3 netmap.py scan.json
```

This reads your scan file and writes `netmap.html`. No DNS lookups, no traceroute, no traffic leaves your machine.

**With DNS and traceroute (needs `--no-opsec` flag and root):**

```bash
sudo python3 netmap.py scan.json --no-opsec --traceroute
```

**Multiple scan files (merges them):**

```bash
python3 netmap.py scan1.json scan2.json scan3.xml -o mymap.html
```

Hosts found in multiple files get all their ports combined. The tool tracks which scan found each host and when.

### 4. Open It

```bash
firefox netmap.html
```

## How to Use the Map

| What to Do | How |
|---|---|
| Zoom in/out | Scroll wheel |
| Move the map | Click and drag the background |
| See host details | Click any node |
| Expand a subnet | Double-click a subnet node |
| Collapse a subnet | Double-click it again |
| Expand a supernet | Double-click the large supernet node |
| Move a subnet group | Drag the subnet node |
| Move a supernet group | Drag the supernet node (moves everything) |
| Search | Type in the search box (IP, hostname, port like `22/tcp`, subnet) |
| Trace a route | Click a node, then click "Trace Route" |
| Add a label | Click a node, type in the label field |
| Save your layout | Click the gear icon, then "Save Layout" |
| Load a saved layout | Click the gear icon, then "Load Layout" |
| Export to draw.io | Click the gear icon, then "Export Draw.io" |
| Switch light/dark mode | Click the gear icon, then "Light Mode" or "Dark Mode" |

## All Flags

| Flag | What It Does |
|---|---|
| `-o FILE` | Set the output file name (default: `netmap.html`) |
| `--no-opsec` | Allow network traffic. **Required** for DNS and traceroute. Without this, the tool only reads your scan files. |
| `--no-dns` | Skip DNS lookups (use with `--no-opsec`) |
| `--dns IP` | Use a specific DNS server. Can be repeated: `--dns 10.0.0.1 --dns 192.168.1.1` |
| `--dns-workers N` | Number of DNS threads (default: auto-scales to host count) |
| `--dns-timeout N` | Seconds to wait for each DNS reply (default: 10) |
| `--traceroute` | Map the route to each subnet. Needs root. |
| `--trace-workers N` | Number of traceroute threads (default: 20) |
| `--max-hops N` | Max hops per traceroute (default: 30) |
| `--scanner IP` | Override which IP is "you" on the map (auto-detected normally) |
| `-v` | Show more detail while running |
| `--debug` | Show network errors and debug info |

## Examples

**Office network scan with hostnames:**

```bash
sudo masscan 192.168.1.0/24 -p22,80,443,445,3389 --rate 500 -oJ office.json
sudo python3 netmap.py office.json --no-opsec --traceroute -o office_map.html
```

**Multiple cloud providers, no DNS:**

```bash
python3 netmap.py aws.json digitalocean.json vultr.json --no-opsec --no-dns --traceroute -o cloud_map.html
```

**Big scan, offline only (safest):**

```bash
python3 netmap.py big_scan.json -o big_map.html
```

**Custom DNS servers for split networks:**

```bash
sudo python3 netmap.py scan.json --no-opsec --dns 10.0.0.53 --dns 192.168.4.1 --traceroute
```

## How It Works

The map has layers you can expand and collapse:

```
You (scanner)
  |
  +-- Default Gateway (first hop)
       |
       +-- Supernet Last-Hop (last shared router before the network)
            |
            +-- Supernet (e.g. 167.71.0.0/20)
                 |
                 +-- Load Balancers / Internal Hops
                 |    |
                 |    +-- /24 Subnet (e.g. 167.71.5.0/24)
                 |         |
                 |         +-- Host 167.71.5.1 (ports: 22, 80, 443)
                 |         +-- Host 167.71.5.2 (ports: 80)
                 |         +-- ...
                 |
                 +-- /24 Subnet (e.g. 167.71.6.0/24)
                      +-- ...
```

**Supernets** group nearby /24 subnets together. If you scan a big range, the tool figures out which /24s are next to each other and groups them.

**Load balancers** are detected when traceroute shows multiple routers at the same hop depth going to the same subnet. They show up as orange `LB:` nodes.

**Stale hosts** appear as X-shaped nodes when you combine scans from different times. A host that was in an older scan but not the newest one gets marked stale.

## Performance

| Hosts | File Parse | DNS (auto threads) | Browser |
|---|---|---|---|
| 500 | instant | ~30s | smooth |
| 5,000 | <1s | ~2min | smooth |
| 10,000 | ~1s | ~4min | smooth |
| 20,000+ | ~2s | ~8min | smooth |

The browser stays fast because everything starts collapsed. Only the subnet nodes load at first. Hosts appear when you expand.

## License

MIT

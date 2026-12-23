#!/usr/bin/env python3
"""Parse masscan output (JSON/XML) and generate interactive network map HTML."""

import json
import xml.etree.ElementTree as ET
import sys
import os
import math
import hashlib
import socket
import argparse
import subprocess
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import ipaddress


def parse_masscan_json(path):
    """Parse masscan JSON output. Returns dict of ip -> list of (port, proto), and ip -> timestamp."""
    hosts = defaultdict(list)
    timestamps = {}
    with open(path) as f:
        raw = f.read().rstrip().rstrip(",")
        if not raw.endswith("]"):
            raw += "]"
        data = json.loads(raw)
    for entry in data:
        ip = entry.get("ip", "")
        ts = entry.get("timestamp", "")
        if ts and ip:
            ts_int = int(ts) if isinstance(ts, (int, float)) else int(ts)
            if ip not in timestamps or ts_int > timestamps[ip]:
                timestamps[ip] = ts_int
        for p in entry.get("ports", []):
            hosts[ip].append((p.get("port", 0), p.get("proto", "tcp")))
    return dict(hosts), timestamps


def parse_masscan_xml(path):
    """Parse masscan XML (nmap-compatible) output."""
    hosts = defaultdict(list)
    timestamps = {}
    tree = ET.parse(path)
    root = tree.getroot()
    for host in root.iter("host"):
        addr_el = host.find(".//address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find(".//address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        endtime = host.get("endtime", "")
        if endtime and ip:
            ts_int = int(endtime)
            if ip not in timestamps or ts_int > timestamps[ip]:
                timestamps[ip] = ts_int
        for port in host.iter("port"):
            portid = int(port.get("portid", 0))
            proto = port.get("protocol", "tcp")
            state = port.find("state")
            if state is not None and state.get("state") != "open":
                continue
            hosts[ip].append((portid, proto))
    return dict(hosts), timestamps


def parse_masscan(path):
    """Auto-detect format and parse. Returns (hosts_dict, timestamps_dict)."""
    with open(path) as f:
        head = f.read(512).strip()
    if head.startswith("[") or head.startswith("{"):
        return parse_masscan_json(path)
    elif head.startswith("<?xml") or head.startswith("<"):
        return parse_masscan_xml(path)
    else:
        sys.exit(f"Unknown format. Expected JSON or XML. Got: {head[:80]}")


def get_nic_dns():
    """Map local IP -> DNS server(s) using resolvectl or /etc/resolv.conf."""
    ip_to_iface = {}
    iface_dns = {}
    try:
        result = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
        current_iface = None
        for line in result.stdout.split("\n"):
            m = re.match(r"\d+:\s+(\S+):", line)
            if m:
                current_iface = m.group(1)
            m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m and current_iface:
                ip_to_iface[m.group(1)] = current_iface
    except Exception:
        pass

    try:
        result = subprocess.run(["resolvectl", "status"], capture_output=True, text=True, timeout=5)
        current_link = None
        for line in result.stdout.split("\n"):
            m = re.match(r"Link\s+\d+\s+\((\S+)\)", line)
            if m:
                current_link = m.group(1)
            m = re.search(r"DNS Servers?:\s+(.+)", line)
            if m and current_link:
                servers = [s.strip() for s in m.group(1).split() if re.match(r"\d+\.\d+\.\d+\.\d+", s.strip())]
                if servers:
                    iface_dns[current_link] = servers
    except Exception:
        pass

    if not iface_dns:
        try:
            fallback = []
            with open("/etc/resolv.conf") as f:
                for line in f:
                    m = re.match(r"nameserver\s+(\d+\.\d+\.\d+\.\d+)", line.strip())
                    if m:
                        fallback.append(m.group(1))
            if fallback:
                for iface in set(ip_to_iface.values()):
                    iface_dns[iface] = fallback
        except Exception:
            pass

    nic_dns = {}
    for lip, iface in ip_to_iface.items():
        if iface in iface_dns:
            nic_dns[lip] = iface_dns[iface]
    return nic_dns


def _dig_resolve(ip, srv, timeout=2, source=None):
    try:
        cmd = ["dig", "-x", ip, f"@{srv}", "+short", f"+time={int(timeout)}", "+tries=1", "+retry=0"]
        if source:
            cmd.extend(["-b", source])
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        for line in result.stdout.strip().split("\n"):
            name = line.strip().rstrip(".")
            if name and not name.startswith(";") and re.match(r"^[a-zA-Z0-9._-]+$", name):
                return name
    except Exception:
        pass
    return ""


def resolve_all(ips, workers=100, timeout=2, dns_servers=None, local_ips=None, verbose=False, debug=False):
    hostnames = {ip: "" for ip in ips}
    total = len(ips)
    _vp = print if verbose else (lambda *a, **k: None)
    _dp = print if debug else (lambda *a, **k: None)

    done = 0
    _vp(f"    System resolver for {total} hosts...")
    socket.setdefaulttimeout(timeout)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        def _sys_resolve(ip):
            try:
                return ip, socket.gethostbyaddr(ip)[0], None
            except (socket.herror, socket.timeout, OSError) as e:
                return ip, "", str(e)
        futures = {pool.submit(_sys_resolve, ip): ip for ip in ips}
        for f in as_completed(futures):
            ip, name, err = f.result()
            if name:
                hostnames[ip] = name
            elif err:
                _dp(f"    [DNS ERR] {ip}: {err}")
            done += 1
            if verbose and (done % 500 == 0 or done == total):
                print(f"    [{done}/{total}] queried...")
    socket.setdefaulttimeout(None)
    sys_resolved = sum(1 for v in hostnames.values() if v)
    _vp(f"    {sys_resolved} resolved from system resolver")

    if dns_servers:
        for srv in dns_servers:
            unresolved = [ip for ip in ips if not hostnames[ip]]
            if not unresolved:
                break
            src = pick_source(srv, local_ips) if local_ips else None
            if src:
                _vp(f"    Trying DNS {srv} (via {src}) for {len(unresolved)} remaining...")
            else:
                _vp(f"    Trying DNS {srv} for {len(unresolved)} remaining...")
            done = 0
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(_dig_resolve, ip, srv, timeout, src): ip for ip in unresolved}
                for f in as_completed(futures):
                    ip = futures[f]
                    try:
                        name = f.result()
                    except Exception as e:
                        _dp(f"    [DIG ERR] {ip} @{srv}: {e}")
                        name = ""
                    if name:
                        hostnames[ip] = name
                    elif debug:
                        _dp(f"    [DIG FAIL] {ip} @{srv}: no result")
                    done += 1
                    if verbose and (done % 500 == 0 or done == len(unresolved)):
                        print(f"    [{done}/{len(unresolved)}] queried...")
            resolved_this = sum(1 for ip in unresolved if hostnames[ip])
            _vp(f"    {resolved_this} resolved from {srv}")

    return hostnames


def trace_host(ip, timeout=2, max_hops=30, source=None):
    try:
        cmd = ["traceroute", "-n", "-q1", "-w", str(timeout), "-m", str(max_hops)]
        if source:
            cmd.extend(["-s", source])
        cmd.append(ip)
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=max_hops * timeout + 10
        )
        raw = []
        for i, line in enumerate(result.stdout.strip().split("\n")[1:]):
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            raw.append(m.group(1) if m else None)
        hops = []
        i = 0
        while i < len(raw):
            if raw[i] is not None:
                hops.append(raw[i])
                i += 1
            else:
                start = i
                while i < len(raw) and raw[i] is None:
                    i += 1
                if i - start == 1:
                    hops.append(f"???:hop{start+1}:{ip}")
                else:
                    hops.append(f"???:hops{start+1}-{i}:{ip}")
        return ip, hops
    except (subprocess.TimeoutExpired, FileNotFoundError, Exception):
        return ip, []


def get_local_ips():
    local = set()
    try:
        result = subprocess.run(
            ["ip", "-4", "addr", "show"],
            capture_output=True, text=True, timeout=5
        )
        for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)", result.stdout):
            local.add(m.group(1))
    except Exception:
        pass
    if not local:
        try:
            for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                local.add(info[4][0])
        except Exception:
            pass
    local.discard("127.0.0.1")
    local.discard("127.0.1.1")
    return local


_route_cache = {}

def pick_source(target_ip, local_ips):
    if not local_ips:
        return None
    if target_ip in _route_cache:
        return _route_cache[target_ip]
    try:
        result = subprocess.run(
            ["ip", "route", "get", target_ip],
            capture_output=True, text=True, timeout=5
        )
        m = re.search(r"src\s+(\d+\.\d+\.\d+\.\d+)", result.stdout)
        if m and m.group(1) in local_ips:
            _route_cache[target_ip] = m.group(1)
            return m.group(1)
    except Exception:
        pass
    _route_cache[target_ip] = None
    return None


def trace_subnets(subnets, workers=20, timeout=2, max_hops=30, local_ips=None, verbose=False, debug=False):
    _vp = print if verbose else (lambda *a, **k: None)
    _dp = print if debug else (lambda *a, **k: None)
    targets = {}
    for subnet, ips in subnets.items():
        targets[subnet] = sorted(ips)[0]

    all_routes = {}
    total = len(targets)
    done = 0
    nic_count = len(local_ips) if local_ips else 0
    if nic_count > 1:
        _vp(f"    Tracing {total} subnets ({workers} threads, {nic_count} NICs)...")
    else:
        _vp(f"    Tracing {total} subnets ({workers} threads)...")
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {}
        for subnet, ip in targets.items():
            src = pick_source(ip, local_ips) if local_ips else None
            futures[pool.submit(trace_host, ip, timeout, max_hops, src)] = subnet
        for f in as_completed(futures):
            subnet = futures[f]
            try:
                ip, hops = f.result()
                all_routes[subnet] = {"target": ip, "hops": hops}
                if not hops:
                    _dp(f"    [TRACE EMPTY] {subnet}: no hops returned")
                else:
                    _dp(f"    [TRACE OK] {subnet}: {len(hops)} hops")
            except Exception as e:
                _dp(f"    [TRACE ERR] {subnet}: {e}")
            done += 1
            if verbose and (done % 20 == 0 or done == total):
                print(f"    [{done}/{total}] traced...")

    return all_routes


def subnet_of(ip):
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return "unknown"


def hsl_to_hex(h, s, l):
    s /= 100
    l /= 100
    c = (1 - abs(2 * l - 1)) * s
    x = c * (1 - abs((h / 60) % 2 - 1))
    m = l - c / 2
    if h < 60: r, g, b = c, x, 0
    elif h < 120: r, g, b = x, c, 0
    elif h < 180: r, g, b = 0, c, x
    elif h < 240: r, g, b = 0, x, c
    elif h < 300: r, g, b = x, 0, c
    else: r, g, b = c, 0, x
    return "#{:02x}{:02x}{:02x}".format(int((r+m)*255), int((g+m)*255), int((b+m)*255))


def dim_color(hex_color, factor=0.6):
    """Dim a hex color by multiplying RGB channels."""
    hex_color = hex_color.lstrip("#")
    r = int(int(hex_color[0:2], 16) * factor)
    g = int(int(hex_color[2:4], 16) * factor)
    b = int(int(hex_color[4:6], 16) * factor)
    return f"#{r:02x}{g:02x}{b:02x}"


def color_for_subnet(subnet):
    h = int(hashlib.md5(subnet.encode()).hexdigest()[:6], 16)
    hue = h % 360
    return hsl_to_hex(hue, 70, 55)




def build_html(hosts, hostnames, routes, host_sources, scanner_ips, latest_hosts, scan_times, host_timestamps, latest_tags, output_path):
    """Generate standalone HTML with sigma.js network map."""
    subnets = defaultdict(list)
    for ip in hosts:
        subnets[subnet_of(ip)].append(ip)

    subnet_list = sorted(subnets.keys(), key=lambda s: [int(x) for x in s.replace("/24", "").split(".")])
    subnet_colors = {s: color_for_subnet(s) for s in subnet_list}

    router_set = set()
    edges = []
    subnet_gw_id = {}

    def subnet_to_int(s):
        parts = s.replace("/24", "").split(".")
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8)

    sorted_subs = sorted(subnet_list, key=subnet_to_int)
    supernets = defaultdict(list)
    group_id = 0
    prev_val = None
    for subnet in sorted_subs:
        val = subnet_to_int(subnet)
        if prev_val is not None and val - prev_val > 256:
            group_id += 1
        supernets[group_id].append(subnet)
        prev_val = val

    num_groups = len(supernets)
    num_routers = len(router_set)
    max_subnet_size = max(len(subnets[s]) for s in subnet_list) if subnet_list else 1
    expand_footprint = math.ceil(math.sqrt(max_subnet_size)) * 16
    outer_radius = max(200, num_groups * expand_footprint, num_routers * 8)

    # Compute gateway depth from routes (hop count to reach it)
    gw_depth = {}
    if routes:
        for subnet, rdata in routes.items():
            hops = rdata["hops"]
            gw_depth[subnet] = len(hops) + 1

    router_positions = {}
    # Build route tree for hybrid layout
    # Tree: scanner → shared hops → branching hops → last hops
    # Then subnets radially around last hops
    gw_positions = {}
    if routes:
        # Build tree from all route paths
        tree_children = defaultdict(set)  # parent -> children
        tree_leaves = defaultdict(list)   # last_router -> [subnets]
        scanner_id = sorted(scanner_ips)[0] if scanner_ips else "__root__"

        for subnet, rdata in routes.items():
            hops = rdata["hops"]
            route_routers = [h for h in hops if h in router_set or h in scanner_ips]
            if not route_routers:
                continue
            # Connect scanner to first hop
            if route_routers[0] not in scanner_ips:
                tree_children[scanner_id].add(route_routers[0])
            # Connect chain
            for i in range(len(route_routers) - 1):
                tree_children[route_routers[i]].add(route_routers[i+1])
            # Last router connects to this subnet
            tree_leaves[route_routers[-1]].append(subnet)

        # Count leaf descendants for each node (for Y space allocation)
        def count_leaves(node, visited=None):
            if visited is None:
                visited = set()
            if node in visited:
                return 0
            visited.add(node)
            children = tree_children.get(node, set())
            direct = len(tree_leaves.get(node, []))
            if not children and direct == 0:
                return 1
            return direct + sum(count_leaves(c, visited) for c in children)

        # Layout tree: X = depth, Y = allocated vertical space
        x_spacing = max(80, expand_footprint)
        y_spacing = max(50, expand_footprint * 0.6)

        def layout_tree(node, depth, y_start, y_end, visited=None):
            if visited is None:
                visited = set()
            if node in visited:
                return
            visited.add(node)
            y_mid = (y_start + y_end) / 2
            if node not in scanner_ips:
                router_positions[node] = (depth * x_spacing, y_mid)

            # Collect children + leaf subnets, allocate Y proportionally
            children = sorted(tree_children.get(node, set()))
            leaf_subnets = tree_leaves.get(node, [])
            items = []
            for c in children:
                if c not in visited:
                    w = max(1, count_leaves(c, set(visited)))
                    items.append(("router", c, w))
            for sn in sorted(leaf_subnets):
                items.append(("subnet", sn, 1))

            if not items:
                return

            total_weight = sum(w for _, _, w in items)
            y_cursor = y_start
            for kind, item, weight in items:
                slot = (y_end - y_start) * weight / total_weight
                if kind == "router":
                    layout_tree(item, depth + 1, y_cursor, y_cursor + slot, visited)
                else:
                    # Place gateway radially near parent router
                    parent_x, parent_y = router_positions.get(node, (depth * x_spacing, y_mid))
                    sy = y_cursor + slot / 2
                    gw_positions[item] = (parent_x + x_spacing * 0.7, sy)
                y_cursor += slot

        total_leaves = max(1, count_leaves(scanner_id))
        total_height = total_leaves * y_spacing
        router_positions_temp = {}
        router_positions = router_positions_temp
        layout_tree(scanner_id, 0, -total_height / 2, total_height / 2)
        router_positions = router_positions_temp

        # Place any gateways without routes (radial fallback)
        placed_subnets = set(gw_positions.keys())
        unplaced_gw = [s for s in subnet_list if s not in placed_subnets]
        if unplaced_gw:
            max_x = max((p[0] for p in gw_positions.values()), default=0)
            for ui, sn in enumerate(sorted(unplaced_gw)):
                angle = 2 * math.pi * ui / max(len(unplaced_gw), 1)
                r = outer_radius
                gw_positions[sn] = (max_x + r * math.cos(angle), r * math.sin(angle))
    else:
        # No routes — pure radial
        gi = 0
        for supernet in sorted(supernets.keys()):
            subs = supernets[supernet]
            group_angle = 2 * math.pi * gi / max(num_groups, 1)
            gcx = outer_radius * math.cos(group_angle)
            gcy = outer_radius * math.sin(group_angle)
            if len(subs) == 1:
                gw_positions[subs[0]] = (gcx, gcy)
            else:
                max_in_group = max(len(subnets[s]) for s in subs)
                group_footprint = math.ceil(math.sqrt(max_in_group)) * 18
                cluster_radius = max(group_footprint, len(subs) * group_footprint // 2)
                for si, subnet in enumerate(sorted(subs)):
                    sub_angle = 2 * math.pi * si / len(subs) + group_angle
                    sx = gcx + cluster_radius * math.cos(sub_angle)
                    sy = gcy + cluster_radius * math.sin(sub_angle)
                    gw_positions[subnet] = (sx, sy)
            gi += 1

    # Build supernet node data for multi-/24 groups
    supernet_nodes = []
    subnet_to_supernet = {}
    for gid, subs in supernets.items():
        if len(subs) > 1:
            # Compute CIDR for the supernet
            first_net = subs[0].replace("/24", "")
            total_hosts = sum(len(subnets[s]) for s in subs)
            n = len(subs)
            first_ip = ipaddress.ip_address(first_net)
            last_net = subs[-1].replace("/24", "")
            last_ip = ipaddress.ip_address(last_net) + 255
            nets = list(ipaddress.summarize_address_range(first_ip, last_ip))
            cidr_label = str(nets[0]) if len(nets) == 1 else f"{nets[0]}+"
            sn_id = f"sn:{cidr_label}"
            # Position = average of member gateway positions
            xs = [gw_positions.get(s, (0, 0))[0] for s in subs]
            ys = [gw_positions.get(s, (0, 0))[1] for s in subs]
            sx = sum(xs) / len(xs) if xs else 0
            sy = sum(ys) / len(ys) if ys else 0
            # Build IP range for inside/outside detection
            sn_networks = [ipaddress.ip_network(f"{s.replace('/24','')}/24") for s in subs]
            range_start = int(sn_networks[0].network_address)
            range_end = int(sn_networks[-1].broadcast_address)
            supernet_nodes.append({
                "id": sn_id,
                "label": f"{cidr_label} ({total_hosts})",
                "x": sx,
                "y": sy,
                "size": max(8, min(14, 6 + total_hosts // 100)),
                "color": subnet_colors[subs[0]],
                "subnets": subs,
                "host_count": total_hosts,
                "rangeStart": range_start,
                "rangeEnd": range_end,
                "nodeType": "supernet",
                "subnet_count": n,
            })
            for s in subs:
                subnet_to_supernet[s] = sn_id

    # Push supernets apart — minimum spacing based on subnet count
    if len(supernet_nodes) > 1:
        min_gap = expand_footprint * 3
        supernet_nodes.sort(key=lambda s: (s["y"], s["x"]))
        for i in range(1, len(supernet_nodes)):
            prev = supernet_nodes[i - 1]
            curr = supernet_nodes[i]
            dx = curr["x"] - prev["x"]
            dy = curr["y"] - prev["y"]
            dist = math.sqrt(dx * dx + dy * dy)
            if dist < min_gap:
                push = min_gap - dist
                angle = math.atan2(dy, dx) if dist > 0 else -math.pi / 2
                curr["x"] += push * math.cos(angle)
                curr["y"] += push * math.sin(angle)

    gw_nodes = []
    subnet_hosts = {}
    for subnet in subnet_list:
        ips = sorted(subnets[subnet], key=lambda ip: [int(x) for x in ip.split(".")])
        cols = max(1, int(math.sqrt(len(ips))))
        gw_id = f"gw:{subnet}"
        subnet_gw_id[subnet] = gw_id
        gx, gy = gw_positions.get(subnet, (0, 0))
        host_count = len(ips)
        gw_nodes.append({
            "id": gw_id,
            "label": f"{subnet} ({host_count})",
            "x": gx,
            "y": gy,
            "size": max(5, min(10, 4 + host_count // 40)),
            "color": subnet_colors[subnet],
            "subnet": subnet,
            "hostname": "",
            "ports": "",
            "port_count": 0,
            "nodeType": "gateway",
        })

        host_list = []
        host_color = dim_color(subnet_colors[subnet], 0.55)
        spacing = max(8, min(16, 6 + len(ips) // 20))
        rows_total = math.ceil(len(ips) / cols)
        for i, ip in enumerate(ips):
            ports = hosts[ip]
            port_str = ", ".join(f"{p}/{pr}" for p, pr in sorted(ports))
            hn = hostnames.get(ip, "")
            label = f"{hn} ({ip})" if hn else ip
            size = max(2, min(5, 2 + len(ports)))
            col = i % cols
            row = i // cols
            ox = col * spacing - (cols * spacing) / 2
            oy = -((row + 1) * spacing)
            sources = sorted(host_sources.get(ip, []))
            stale = ip not in latest_hosts and len(scan_times) > 1
            src_times = []
            for s in sources:
                if s in scan_times:
                    src_times.append(f"{s} ({datetime.fromtimestamp(scan_times[s]).strftime('%Y-%m-%d %H:%M')})")
                else:
                    src_times.append(s)
            host_list.append({
                "id": ip,
                "label": label,
                "ox": ox,
                "oy": oy,
                "size": size,
                "color": host_color,
                "subnet": subnet,
                "hostname": hn,
                "ports": port_str,
                "port_count": len(ports),
                "sources": ", ".join(src_times),
                "stale": stale,
                "lastSeen": datetime.fromtimestamp(host_timestamps[ip]).strftime('%Y-%m-%d %H:%M:%S') if ip in host_timestamps else "",
                "nodeType": "host",
            })
        subnet_hosts[subnet] = host_list

    host_to_gw = {}
    for subnet, ips in subnets.items():
        gw = subnet_gw_id.get(subnet)
        if gw:
            for ip in ips:
                host_to_gw[ip] = gw

    scanner_nodes = []
    if scanner_ips:
        for si, sip in enumerate(sorted(scanner_ips)):
            hn = hostnames.get(sip, "")
            label = f"{hn} ({sip})" if hn else sip
            spread = 40 if len(scanner_ips) > 1 else 0
            sx = (si - len(scanner_ips) / 2) * spread
            scanner_nodes.append({
                "id": sip,
                "label": f"SCANNER: {label}",
                "x": sx,
                "y": 0,
                "size": 12,
                "color": "#44ff44",
                "subnet": subnet_of(sip),
                "hostname": hn,
                "ports": "",
                "port_count": 0,
                "nodeType": "scanner",
            })

    def resolve_hop(hop):
        if hop.startswith("???:"):
            return hop
        if hop in scanner_ips:
            return hop
        if hop in host_to_gw:
            return host_to_gw[hop]
        return hop

    route_edges = []
    if routes:
        for subnet, rdata in routes.items():
            hops = rdata["hops"]
            for hop in hops:
                if hop not in hosts and hop not in scanner_ips:
                    router_set.add(hop)
            gw = subnet_gw_id.get(subnet)
            if not gw:
                continue
            resolved = [resolve_hop(h) for h in hops]
            if resolved:
                route_edges.append({"source": resolved[-1], "target": gw})
            for i in range(len(resolved) - 1):
                if resolved[i] != resolved[i+1]:
                    route_edges.append({"source": resolved[i], "target": resolved[i+1]})

    subnet_routes = {}
    if routes:
        for subnet, rdata in routes.items():
            hops = rdata["hops"]
            resolved = [resolve_hop(h) for h in hops]
            path = []
            for h in resolved:
                if not path or path[-1] != h:
                    path.append(h)
            gw = subnet_gw_id.get(subnet)
            if gw:
                path.append(gw)
            subnet_routes[subnet] = path

    router_depth = {}
    router_targets = defaultdict(set)
    max_depth = 0
    if routes:
        for subnet, rdata in routes.items():
            hops = rdata["hops"]
            route_routers = [h for h in hops if h in router_set]
            for di, hop in enumerate(route_routers):
                depth = di + 1
                if hop not in router_depth:
                    router_depth[hop] = depth
                else:
                    router_depth[hop] = min(router_depth[hop], depth)
                router_targets[hop].add(subnet)
                max_depth = max(max_depth, depth)

    depth_rings = defaultdict(list)
    for rip, depth in router_depth.items():
        depth_rings[depth].append(rip)

    # Identify last-hop routers — last real (non-???) hop before gateway
    last_hop_set = set()
    for subnet, rdata in (routes or {}).items():
        hops = rdata["hops"]
        resolved = [resolve_hop(h) for h in hops]
        for h in reversed(resolved):
            if not h.startswith("???:"):
                last_hop_set.add(h)
                break

    unplaced = router_set - set(router_positions.keys())
    for ri, rip in enumerate(sorted(unplaced)):
        angle = 2 * math.pi * ri / max(len(unplaced), 1)
        r = outer_radius * 0.3
        router_positions[rip] = (r * math.cos(angle), r * math.sin(angle))

    router_nodes = []
    for ri, rip in enumerate(sorted(router_set)):
        hn = hostnames.get(rip, "")
        if rip.startswith("???:"):
            hop_part = rip.split(":")[1]
            label = f"??? ({hop_part})"
        elif hn:
            label = f"{hn} ({rip})"
        else:
            label = rip
        rx, ry = router_positions.get(rip, (0, 0))
        depth = router_depth.get(rip, 0)
        is_last = rip in last_hop_set
        is_first = depth == 1
        rcolor = "#44ddff" if is_first else "#555566"
        rsize = 10 if is_first else 6
        router_nodes.append({
            "id": rip,
            "label": label,
            "x": rx,
            "y": ry,
            "size": rsize,
            "color": rcolor,
            "subnet": subnet_of(rip),
            "hostname": hn,
            "ports": "",
            "port_count": 0,
            "nodeType": "router",
            "routeRole": "first" if is_first else "last" if is_last else "mid",
        })

    seen_edges = set()
    deduped_edges = []
    for e in route_edges:
        key = f"{e['source']}-{e['target']}"
        rkey = f"{e['target']}-{e['source']}"
        if key not in seen_edges and rkey not in seen_edges:
            seen_edges.add(key)
            deduped_edges.append(e)
    route_edges = deduped_edges

    total_hosts = len(hosts)
    total_ports = sum(len(v) for v in hosts.values())
    total_routers = len(router_set)

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Network Map — {total_hosts} hosts</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ background: #0a0a0f; color: #c8c8d0; font-family: 'Consolas', 'Monaco', monospace; overflow: hidden; }}
#container {{ width: 100vw; height: 100vh; }}
#panel {{
    position: fixed; top: 12px; left: 12px; background: rgba(18,18,28,0.95);
    border: 1px solid #2a2a3a; border-radius: 8px; padding: 14px; width: 320px;
    max-height: 90vh; overflow-y: auto; z-index: 10; font-size: 13px;
}}
#panel h2 {{ font-size: 15px; color: #e0e0e8; margin-bottom: 8px; }}
#search {{
    width: 100%; padding: 7px 10px; background: #161620; border: 1px solid #2a2a3a;
    border-radius: 5px; color: #e0e0e8; font-family: inherit; font-size: 13px;
    margin-bottom: 10px; outline: none;
}}
#search:focus {{ border-color: #5a5aff; }}
#stats {{ color: #888; font-size: 12px; margin-bottom: 10px; line-height: 1.6; }}
#stats span {{ color: #aaa; font-weight: bold; }}
#info {{ display: none; background: #161620; border-radius: 5px; padding: 10px; margin-top: 8px; overflow-wrap: break-word; word-break: break-word; }}
#info h3 {{ color: #7a7aff; margin-bottom: 6px; font-size: 14px; overflow-wrap: break-word; word-break: break-word; }}
#info .ports {{ color: #aaa; font-size: 12px; line-height: 1.5; word-break: break-all; }}
#info .subnet-tag {{ display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 11px; margin-top: 4px; }}
#legend {{ margin-top: 10px; max-height: 200px; overflow-y: auto; }}
.leg-item {{ display: flex; align-items: center; gap: 6px; padding: 2px 0; font-size: 11px; cursor: pointer; }}
.leg-item:hover {{ color: #fff; }}
.leg-dot {{ width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }}
#help {{ position: fixed; bottom: 12px; right: 12px; color: #555; font-size: 11px; z-index: 10; }}
#tooltip {{
    position: fixed; display: none; background: rgba(10,10,20,0.95); border: 1px solid #4a4a6a;
    border-radius: 5px; padding: 8px 12px; color: #e0e0e8; font-size: 12px; z-index: 20;
    pointer-events: none; max-width: 400px; white-space: nowrap;
}}
#tooltip .tt-ip {{ color: #9a9aff; font-weight: bold; }}
#tooltip .tt-hn {{ color: #6adf6a; }}
#tooltip .tt-ports {{ color: #aaa; font-size: 11px; }}
.ctrl-btn {{
    background: #1e1e2e; border: 1px solid #3a3a4a; border-radius: 4px;
    color: #aaa; font-size: 11px; padding: 4px 10px; cursor: pointer;
    font-family: inherit; transition: all 0.15s;
}}
.ctrl-btn:hover {{ background: #2a2a3e; color: #ddd; border-color: #5a5aff; }}
.leg-item .leg-toggle {{
    margin-left: auto; font-size: 10px; color: #666; cursor: pointer;
    padding: 1px 6px; border-radius: 3px; border: 1px solid #333;
    background: none; font-family: inherit;
}}
.leg-item .leg-toggle:hover {{ color: #aaa; border-color: #555; }}
.leg-item .leg-toggle.active {{ color: #7a7aff; border-color: #5a5aff; }}
</style>
</head>
<body>
<div id="container"></div>
<div id="settings-wrap" style="position:fixed;top:10px;right:10px;z-index:25">
    <button id="btn-settings" class="ctrl-btn" style="font-size:18px;padding:6px 10px;background:rgba(20,20,35,0.85)">&#9881;</button>
    <div id="settings-menu" style="display:none;position:absolute;right:0;top:100%;margin-top:4px;background:#161620;border:1px solid #3a3a4a;border-radius:5px;padding:6px;z-index:30;min-width:160px">
        <button id="btn-expand-all" class="ctrl-btn" style="width:100%;margin-bottom:4px">Expand All</button>
        <button id="btn-collapse-all" class="ctrl-btn" style="width:100%;margin-bottom:4px">Collapse All</button>
        <button id="btn-toggle-routes" class="ctrl-btn" style="width:100%;margin-bottom:4px">Expand Routes</button>
        <button id="btn-layout" class="ctrl-btn" style="width:100%;margin-bottom:4px">Auto Layout</button>
        <button id="btn-save" class="ctrl-btn" style="width:100%;margin-bottom:4px">Save Layout</button>
        <button id="btn-load" class="ctrl-btn" style="width:100%;margin-bottom:4px">Load Layout</button>
        <button id="btn-clear" class="ctrl-btn" style="width:100%;margin-bottom:4px">Clear Layout</button>
        <hr style="border-color:#3a3a4a;margin:6px 0">
        <button id="btn-export-drawio" class="ctrl-btn" style="width:100%;margin-bottom:4px">Export draw.io</button>
        <input type="file" id="layout-file" style="display:none" accept=".json">
        <div style="margin-top:6px;border-top:1px solid #3a3a4a;padding-top:6px">
            <label style="color:#aaa;font-size:11px;display:block;margin-bottom:3px">Last Seen Filter</label>
            <select id="filter-scan" class="ctrl-btn" style="width:100%;background:#1a1a2e;color:#ccc;border:1px solid #3a3a4a;padding:4px">
                <option value="all">All Hosts</option>
                <option value="latest">Latest Scan Only</option>
                <option value="stale">Stale Only</option>
            </select>
        </div>
    </div>
</div>
<div id="panel">
    <h2>NETMAP</h2>
    <input id="search" type="text" placeholder="Search IP or port..." autocomplete="off">
    <div id="stats">
        Hosts: <span>{total_hosts}</span><br>
        Open ports: <span>{total_ports}</span><br>
        Subnets: <span>{len(subnet_list)}</span><br>
        Routers: <span>{total_routers}</span><br>
        Routes: <span>{len(route_edges)}</span><br>
        DNS resolved: <span>{sum(1 for v in hostnames.values() if v)}/{total_hosts}</span>
    </div>
    <div id="info">
        <h3 id="info-ip"></h3>
        <div id="info-hostname" style="color:#8a8aff;font-size:12px;margin-bottom:4px"></div>
        <div class="subnet-tag" id="info-subnet"></div>
        <div style="margin-top:6px">
            <input id="info-label" type="text" placeholder="add custom label..." style="width:100%;padding:4px 8px;background:#0a0a14;border:1px solid #2a2a3a;border-radius:4px;color:#e0e0e8;font-family:inherit;font-size:12px;outline:none">
        </div>
        <div class="ports" id="info-ports" style="margin-top:8px"></div>
        <div id="info-sources" style="color:#888;font-size:11px;margin-top:6px"></div>
        <button id="btn-trace" style="margin-top:8px;padding:4px 12px;background:#2a2a4a;border:1px solid #4a4a6a;border-radius:4px;color:#88aaff;cursor:pointer;font-family:inherit;font-size:12px">Pivot Chain</button>
    </div>
    <div id="legend"></div>
</div>
<div id="tooltip"></div>
<div id="help">scroll=zoom | drag=pan | dbl-click gateway=expand/collapse | drag gateway=move group | click=inspect</div>

<script src="https://cdnjs.cloudflare.com/ajax/libs/sigma.js/2.4.0/sigma.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/graphology/0.25.4/graphology.umd.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/graphology-layout-forceatlas2@0.10.1/build/graphology-layout-forceatlas2.min.js"></script>

<script>
const GW_NODES = {json.dumps(gw_nodes, separators=(',', ':'))};
const SUBNET_HOSTS = {json.dumps(subnet_hosts, separators=(',', ':'))};
const SUPERNET_NODES = {json.dumps(supernet_nodes, separators=(',', ':'))};
const SUBNET_TO_SUPERNET = {json.dumps(subnet_to_supernet, separators=(',', ':'))};
const ROUTERS = {json.dumps(router_nodes, separators=(',', ':'))};
const SCANNERS = {json.dumps(scanner_nodes, separators=(',', ':'))};
const ROUTE_EDGES = {json.dumps(route_edges, separators=(',', ':'))};
const SUBNET_ROUTES = {json.dumps(subnet_routes, separators=(',', ':'))};
const SCAN_TIMES = {json.dumps({t: datetime.fromtimestamp(mt).strftime('%Y-%m-%d %H:%M') for t, mt in scan_times.items()}, separators=(',', ':'))};
const LATEST_TAGS = {json.dumps(sorted(latest_tags), separators=(',', ':'))};

let activeFilter = "all";

const settingsBtn = document.getElementById("btn-settings");
const settingsMenu = document.getElementById("settings-menu");
settingsBtn.onclick = (e) => {{
    e.stopPropagation();
    settingsMenu.style.display = settingsMenu.style.display === "none" ? "block" : "none";
}};
document.addEventListener("click", () => {{ settingsMenu.style.display = "none"; }});
settingsMenu.addEventListener("click", (e) => {{ e.stopPropagation(); }});

const graph = new graphology.Graph({{multi: false, allowSelfLoops: false, type: "directed"}});
const expanded = new Set();
const expandedSupernets = new Set();

// Track which /24s belong to a supernet
const gwInSupernet = new Set();
Object.keys(SUBNET_TO_SUPERNET).forEach(sn => gwInSupernet.add("gw:" + sn));

// Add supernet nodes
SUPERNET_NODES.forEach(n => {{
    graph.addNode(n.id, {{
        x: n.x, y: n.y, size: n.size, color: n.color,
        label: n.label, hostname: "", subnet: "", ports: "", port_count: 0,
        nodeType: "supernet", originalColor: n.color, originalSize: n.size,
        subnets: n.subnets
    }});
}});

// Add /24 gateways — skip those in a supernet (added on expand)
GW_NODES.forEach(n => {{
    if (gwInSupernet.has(n.id)) return;
    graph.addNode(n.id, {{
        x: n.x, y: n.y, size: n.size, color: n.color,
        label: n.label, hostname: "", subnet: n.subnet, ports: "", port_count: 0,
        nodeType: "gateway", originalColor: n.color, originalSize: n.size
    }});
}});

// Build hop exclusivity map: which supernets does each router serve?
const hopExclusiveToSupernet = {{}};
(function() {{
    const hopToSns = {{}};
    Object.entries(SUBNET_ROUTES).forEach(([sn, path]) => {{
        const parentSn = SUBNET_TO_SUPERNET[sn] || ("standalone:" + sn);
        if (!path) return;
        path.forEach(hop => {{
            if (hop.startsWith("gw:") || hop.startsWith("sn:") || hop.startsWith("???:")) return;
            if (!hopToSns[hop]) hopToSns[hop] = new Set();
            hopToSns[hop].add(parentSn);
        }});
    }});
    Object.entries(hopToSns).forEach(([hop, sns]) => {{
        if (sns.size === 1) hopExclusiveToSupernet[hop] = [...sns][0];
    }});
}})();

// Per-supernet: find "last external hops" — the hop just before exclusive territory
// Multiple = load balancers, collapsed into one LB group node
const supLbGroups = {{}};  // snId -> {{ members: [{{id, label, hostname}}], lbNodeId: string }}
const lbGroupMembers = {{}};  // lbNodeId -> [{{id, label, hostname}}]
const hopReplacedByLb = {{}};  // original hop id -> lbNodeId
(function() {{
    SUPERNET_NODES.forEach(sn => {{
        const snId = sn.id;
        const subs = sn.subnets || [];
        const lastExtHops = new Set();
        subs.forEach(subnet => {{
            const path = SUBNET_ROUTES[subnet];
            if (!path || path.length === 0) return;
            // Walk path, find last non-exclusive hop before first exclusive hop
            let lastExt = null;
            for (let j = 0; j < path.length; j++) {{
                const hop = path[j];
                if (hop.startsWith("gw:") || hop.startsWith("sn:") || hop.startsWith("???:")) continue;
                if (hopExclusiveToSupernet[hop] === snId) break;
                lastExt = hop;
            }}
            if (lastExt) lastExtHops.add(lastExt);
        }});
        if (lastExtHops.size > 1) {{
            const members = [...lastExtHops].map(hid => {{
                const r = ROUTERS.find(rr => rr.id === hid);
                return {{ id: hid, label: r ? r.label : hid, hostname: r ? (r.hostname || hid) : hid }};
            }});
            const lbId = "lb:" + snId;
            supLbGroups[snId] = {{ members, lbNodeId: lbId }};
            lbGroupMembers[lbId] = members;
            lastExtHops.forEach(hid => {{ hopReplacedByLb[hid] = lbId; }});
        }}
    }});
}})();

const expandedLbGroups = new Set();
const lbChildren = {{}};

const midRouters = [];
const deferredRouters = [];  // exclusive to a supernet, added on expand
ROUTERS.forEach(n => {{
    if (n.routeRole === "mid") {{
        midRouters.push(n);
        return;
    }}
    if (hopExclusiveToSupernet[n.id] && n.routeRole !== "first") {{
        deferredRouters.push(n);
        return;
    }}
    if (hopReplacedByLb[n.id]) {{
        deferredRouters.push(n);
        return;
    }}
    if (!graph.hasNode(n.id)) {{
        graph.addNode(n.id, {{
            x: n.x, y: n.y, size: n.size, color: n.color,
            label: n.label, hostname: n.hostname || "", subnet: n.subnet, ports: "", port_count: 0,
            nodeType: "router", originalColor: n.color, originalSize: n.size,
            routeRole: n.routeRole
        }});
    }}
}});

// Add LB group nodes
Object.entries(supLbGroups).forEach(([snId, grp]) => {{
    const snNode = graph.hasNode(snId) ? graph.getNodeAttributes(snId) : null;
    const x = snNode ? snNode.x + 60 : 0;
    const y = snNode ? snNode.y + 30 : 0;
    const memberNames = grp.members.map(m => m.hostname || m.label).join(", ");
    graph.addNode(grp.lbNodeId, {{
        x, y, size: 10, color: "#ffaa44",
        label: `LB (${{grp.members.length}})`,
        hostname: memberNames, subnet: "", ports: "", port_count: 0,
        nodeType: "loadbalancer", originalColor: "#ffaa44", originalSize: 10,
        lbMembers: grp.members
    }});
}});

SCANNERS.forEach(sc => {{
    if (!graph.hasNode(sc.id)) {{
        graph.addNode(sc.id, {{
            x: sc.x, y: sc.y, size: sc.size, color: sc.color,
            label: sc.label, hostname: sc.hostname || "", subnet: sc.subnet,
            ports: "", port_count: 0, sources: "",
            nodeType: "scanner", originalColor: sc.color, originalSize: sc.size
        }});
    }}
}});

// Build collapsed route edges (skip mid-hop routers, remap hidden gateways to supernet)
const midIds = new Set(midRouters.map(r => r.id));
const deferredIds = new Set(deferredRouters.map(r => r.id));
function resolveNode(nodeId) {{
    if (graph.hasNode(nodeId)) return nodeId;
    // If it's a gateway hidden in a supernet, resolve to supernet
    const sn = nodeId.replace("gw:", "");
    if (SUBNET_TO_SUPERNET[sn]) return SUBNET_TO_SUPERNET[sn];
    // If hop replaced by LB group, resolve to LB node
    if (hopReplacedByLb[nodeId] && graph.hasNode(hopReplacedByLb[nodeId])) return hopReplacedByLb[nodeId];
    // If it's a deferred router exclusive to a supernet, resolve to that supernet
    if (hopExclusiveToSupernet[nodeId]) return hopExclusiveToSupernet[nodeId];
    return nodeId;
}}
function rebuildAllRouteEdges() {{
    // Drop existing route edges
    const toRemove = [];
    graph.forEachEdge((edge, attrs) => {{
        if (attrs.isRoute) toRemove.push(edge);
    }});
    toRemove.forEach(e => {{ try {{ graph.dropEdge(e); }} catch(ex) {{}} }});

    // Rebuild for every subnet
    Object.entries(SUBNET_ROUTES).forEach(([sn, path]) => {{
        const gwId = "gw:" + sn;
        const parentSn = SUBNET_TO_SUPERNET[sn] || null;
        const target = graph.hasNode(gwId) ? gwId : (parentSn || gwId);
        if (!graph.hasNode(target)) return;

        const resolved = [];
        let passedThroughSupernet = false;
        path.forEach(h => {{
            if (midIds.has(h)) return;
            // If this hop is exclusive to a supernet and supernet is on graph,
            // inject supernet node before the first internal hop
            const excSn = hopExclusiveToSupernet[h];
            if (excSn && graph.hasNode(excSn) && !passedThroughSupernet) {{
                resolved.push(excSn);
                passedThroughSupernet = true;
            }}
            if (graph.hasNode(h)) {{ resolved.push(h); return; }}
            const r = resolveNode(h);
            if (graph.hasNode(r)) resolved.push(r);
        }});
        // Ensure supernet is in path if target is a /24 inside it
        if (parentSn && graph.hasNode(parentSn) && !passedThroughSupernet) {{
            resolved.push(parentSn);
        }}
        if (resolved.length === 0 || resolved[resolved.length - 1] !== target) {{
            resolved.push(target);
        }}
        for (let i = 0; i < resolved.length - 1; i++) {{
            if (resolved[i] === resolved[i+1]) continue;
            if (graph.hasNode(resolved[i]) && graph.hasNode(resolved[i+1])) {{
                try {{ graph.addEdge(resolved[i], resolved[i+1], {{color: "#555566", size: 1.5, originalEdgeColor: "#555566", originalEdgeSize: 1.5, isRoute: true}}); }} catch(ex) {{}}
            }}
        }}
    }});
}}
const addCollapsedRouteEdges = rebuildAllRouteEdges;
addCollapsedRouteEdges();

// Spread router nodes that share edges to reduce crossings
(function spreadRouters() {{
    const routerIds = [];
    graph.forEachNode((id, attrs) => {{
        if (attrs.nodeType === "router" || attrs.nodeType === "firsthop") routerIds.push(id);
    }});
    // Group routers by their neighbors (shared edges = close neighbors)
    for (let pass = 0; pass < 8; pass++) {{
        routerIds.forEach(rid => {{
            if (!graph.hasNode(rid)) return;
            const neighbors = graph.neighbors(rid);
            const rAttrs = graph.getNodeAttributes(rid);
            // Push away from other routers at same depth
            routerIds.forEach(other => {{
                if (other === rid || !graph.hasNode(other)) return;
                const oAttrs = graph.getNodeAttributes(other);
                const dx = rAttrs.x - oAttrs.x;
                const dy = rAttrs.y - oAttrs.y;
                const dist = Math.sqrt(dx * dx + dy * dy) || 1;
                if (dist < 40) {{
                    const push = (40 - dist) / 2;
                    graph.setNodeAttribute(rid, "x", rAttrs.x + (dx / dist) * push);
                    graph.setNodeAttribute(rid, "y", rAttrs.y + (dy / dist) * push);
                }}
            }});
        }});
    }}
}})();

let routeViewExpanded = false;

function expandRoutes() {{
    // Remove collapsed route edges
    const toRemove = [];
    graph.forEachEdge((e, a) => {{ if (a.isRoute) toRemove.push(e); }});
    toRemove.forEach(e => {{ try {{ graph.dropEdge(e); }} catch(ex) {{}} }});
    // Add mid routers
    midRouters.forEach(n => {{
        if (!graph.hasNode(n.id)) {{
            graph.addNode(n.id, {{
                x: n.x, y: n.y, size: n.size, color: n.color,
                label: n.label, hostname: n.hostname || "", subnet: n.subnet, ports: "", port_count: 0,
                nodeType: "router", originalColor: n.color, originalSize: n.size,
                routeRole: "mid"
            }});
        }}
    }});
    // Add all route edges
    ROUTE_EDGES.forEach(e => {{
        if (graph.hasNode(e.source) && graph.hasNode(e.target)) {{
            try {{ graph.addEdge(e.source, e.target, {{color: "#555566", size: 1.5, originalEdgeColor: "#555566", originalEdgeSize: 1.5, isRoute: true}}); }} catch(ex) {{}}
        }}
    }});
    routeViewExpanded = true;
    renderer.refresh();
}}

function collapseRoutes() {{
    // Remove all route edges
    const toRemove = [];
    graph.forEachEdge((e, a) => {{ if (a.isRoute) toRemove.push(e); }});
    toRemove.forEach(e => {{ try {{ graph.dropEdge(e); }} catch(ex) {{}} }});
    // Remove mid routers
    midRouters.forEach(n => {{
        if (graph.hasNode(n.id)) {{
            graph.forEachEdge(n.id, (edge) => {{ try {{ graph.dropEdge(edge); }} catch(ex) {{}} }});
            graph.dropNode(n.id);
        }}
    }});
    addCollapsedRouteEdges();
    routeViewExpanded = false;
    renderer.refresh();
}}

// Legacy compat — still loads all edges from ROUTE_EDGES if no SUBNET_ROUTES
if (Object.keys(SUBNET_ROUTES).length === 0) {{
    ROUTE_EDGES.forEach(e => {{
        if (graph.hasNode(e.source) && graph.hasNode(e.target)) {{
            try {{ graph.addEdge(e.source, e.target, {{color: "#555566", size: 1.5, originalEdgeColor: "#555566", originalEdgeSize: 1.5, isRoute: true}}); }} catch(ex) {{}}
        }}
    }});
}}

function expandSubnet(subnet) {{
    const gwId = "gw:" + subnet;
    if (!graph.hasNode(gwId)) return;
    const gwAttrs = graph.getNodeAttributes(gwId);
    const hosts = SUBNET_HOSTS[subnet] || [];
    hosts.forEach(h => {{
        if (!graph.hasNode(h.id)) {{
            const isStale = h.stale || false;
            const nodeColor = isStale ? "#1a1a2e" : h.color;
            graph.addNode(h.id, {{
                x: gwAttrs.x + h.ox, y: gwAttrs.y + h.oy,
                size: h.size, color: nodeColor,
                label: h.label, hostname: h.hostname || "", subnet: h.subnet,
                ports: h.ports, port_count: h.port_count, sources: h.sources || "",
                lastSeen: h.lastSeen || "",
                nodeType: "host", originalColor: nodeColor, originalSize: h.size,
                stale: isStale, staleColor: isStale ? h.color : null
            }});
            try {{ graph.addEdge(gwId, h.id, {{color: "#2a2a35", size: 0.3, originalEdgeColor: "#2a2a35", originalEdgeSize: 0.3}}); }} catch(ex) {{}}
        }}
    }});
    expanded.add(subnet);
    graph.setNodeAttribute(gwId, "label", subnet + " [expanded]");
    // Restore custom labels on newly created host nodes
    hosts.forEach(h => {{ if (graph.hasNode(h.id) && customLabels[h.id]) applyCustomLabel(h.id); }});
    const q = searchInput.value.trim().toLowerCase();
    if (q) {{
        hosts.forEach(h => {{
            if (graph.hasNode(h.id)) {{
                const attrs = graph.getNodeAttributes(h.id);
                const match = attrs.label.toLowerCase().includes(q) || (attrs.hostname && attrs.hostname.toLowerCase().includes(q)) || (attrs.ports && attrs.ports.toLowerCase().includes(q)) || attrs.subnet.includes(q);
                const baseColor = attrs.stale ? "#1a1a2e" : attrs.originalColor;
                graph.setNodeAttribute(h.id, "color", match ? baseColor : "#222230");
                graph.setNodeAttribute(h.id, "size", match ? attrs.originalSize : 1);
            }}
        }});
    }}
}}

function collapseSubnet(subnet) {{
    const hosts = SUBNET_HOSTS[subnet] || [];
    hosts.forEach(h => {{
        if (graph.hasNode(h.id)) {{
            graph.forEachEdge(h.id, (edge) => graph.dropEdge(edge));
            graph.dropNode(h.id);
        }}
    }});
    const gwId = "gw:" + subnet;
    graph.forEachEdge(gwId, (edge, attrs, src, tgt) => {{
        if (!tgt.startsWith("gw:") && !graph.hasNode(tgt)) return;
        const otherAttrs = graph.getNodeAttributes(tgt === gwId ? src : tgt);
        if (otherAttrs && otherAttrs.nodeType === "host") {{
            try {{ graph.dropEdge(edge); }} catch(ex) {{}}
        }}
    }});
    expanded.delete(subnet);
    const count = hosts.length;
    graph.setNodeAttribute(gwId, "label", subnet + " (" + count + ")");
}}

function toggleSubnet(subnet) {{
    if (expanded.has(subnet)) collapseSubnet(subnet);
    else expandSubnet(subnet);
}}

// Drag state
let dragNode = null;
let isDragging = false;

const sigmaContainer = document.getElementById("container");

const renderer = new Sigma(graph, sigmaContainer, {{
    nodeReducer: (node, data) => {{
        const res = {{ ...data }};
        if (data.stale) {{
            res.color = "#1a1a2e";
        }}
        if (activeFilter === "latest" && data.stale && data.nodeType === "host") {{
            res.hidden = true;
        }}
        if (activeFilter === "stale" && !data.stale && data.nodeType === "host") {{
            res.hidden = true;
        }}
        return res;
    }},
    renderLabels: true,
    labelRenderedSizeThreshold: 4,
    labelColor: {{ color: "#dddddd" }},
    labelFont: "Consolas, Monaco, monospace",
    labelSize: 10,
    minCameraRatio: 0.01,
    maxCameraRatio: 20,
    defaultEdgeColor: "#1e1e28",
    defaultEdgeType: "arrow",
    enableEdgeEvents: false,
    edgeReducer: (edge, data) => {{
        const res = {{ ...data }};
        if (res.isRoute) {{
            res.size = Math.max(0.5, res.size || 1.5);
        }}
        return res;
    }},
    doubleClickZoomingDuration: 0,
    labelRenderer: (context, data, settings) => {{
        if (data.stale) {{
            const s = data.size * 0.7;
            context.strokeStyle = data.staleColor || data.originalColor || "#ff3333";
            context.lineWidth = 2;
            context.beginPath();
            context.moveTo(data.x - s, data.y - s);
            context.lineTo(data.x + s, data.y + s);
            context.moveTo(data.x + s, data.y - s);
            context.lineTo(data.x - s, data.y + s);
            context.stroke();
        }}
        if (data.size < 3) return;
        const size = settings.labelSize;
        const font = settings.labelFont;
        context.font = `${{size}}px ${{font}}`;
        context.fillStyle = settings.labelColor.color || "#dddddd";
        context.textAlign = "center";
        context.textBaseline = "bottom";
        let lbl = data.label;
        if (lbl.length > 30) lbl = lbl.substring(0, 27) + "...";
        context.fillText(lbl, data.x, data.y - data.size - 3);
    }},
    hoverRenderer: () => {{}},
}});



// Last Seen filter
document.getElementById("filter-scan").onchange = (e) => {{
    activeFilter = e.target.value;
    renderer.refresh();
}};

// Disable sigma double-click zoom
renderer.getMouseCaptor().on("doubleClick", (e) => {{
    e.preventSigmaDefault();
}});

// Track supernet children for group drag
const supernetChildren = {{}};

// IP to integer for range checks
function ipToInt(ip) {{
    const p = ip.split(".");
    return ((+p[0]) << 24 | (+p[1]) << 16 | (+p[2]) << 8 | (+p[3])) >>> 0;
}}

// Supernet expand/collapse
function expandSupernet(snId) {{
    if (!graph.hasNode(snId)) return;
    const snAttrs = graph.getNodeAttributes(snId);
    const subs = snAttrs.subnets || [];
    const count = subs.length;
    supernetChildren[snId] = [];
    // Build hop-to-supernet map: which supernets does each hop appear in routes for?
    const hopToSupernets = {{}};
    Object.entries(SUBNET_ROUTES).forEach(([sn, path]) => {{
        const parentSn = SUBNET_TO_SUPERNET[sn] || ("gw:" + sn);
        if (!path) return;
        path.forEach(hop => {{
            if (hop.startsWith("gw:") || hop.startsWith("sn:") || hop.startsWith("???:")) return;
            if (!hopToSupernets[hop]) hopToSupernets[hop] = new Set();
            hopToSupernets[hop].add(parentSn);
        }});
    }});

    // Internal = hop only appears in routes to THIS supernet's /24s
    const internalHops = new Set();
    const hopDepths = {{}};
    const subLastHop = {{}};

    subs.forEach(subnet => {{
        const path = SUBNET_ROUTES[subnet];
        if (!path || path.length === 0) return;
        let lastReal = null;
        path.forEach((hop, idx) => {{
            if (hop.startsWith("gw:") || hop.startsWith("sn:") || hop.startsWith("???:")) return;
            const serves = hopToSupernets[hop];
            const exclusive = serves && serves.size === 1 && serves.has(snId);
            if (exclusive) {{
                internalHops.add(hop);
                if (!hopDepths[hop]) hopDepths[hop] = new Set();
                hopDepths[hop].add(idx);
                lastReal = hop;
            }}
        }});
        if (lastReal) subLastHop[subnet] = lastReal;
    }});

    // Detect load balancers: multiple internal hops at same depth
    const depthToHops = {{}};
    internalHops.forEach(hop => {{
        (hopDepths[hop] || new Set()).forEach(d => {{
            if (!depthToHops[d]) depthToHops[d] = new Set();
            depthToHops[d].add(hop);
        }});
    }});
    const lbHops = new Set();
    Object.values(depthToHops).forEach(hops => {{
        if (hops.size > 1) hops.forEach(h => lbHops.add(h));
    }});

    const maxHostsInSub = Math.max(...subs.map(s => (SUBNET_HOSTS[s] || []).length), 1);
    const hostCols = Math.max(1, Math.ceil(Math.sqrt(maxHostsInSub)));
    const hostRows = Math.ceil(maxHostsInSub / hostCols);
    const hSpacing = 12;
    const xSpacing = Math.max(50, hostCols * hSpacing + 30);
    const ySpacing = Math.max(50, hostRows * hSpacing + 40);

    // Group /24s by their last-hop parent
    const hopToSubs = {{}};
    const noHopSubs = [];
    subs.forEach(subnet => {{
        const hop = subLastHop[subnet];
        if (hop) {{
            if (!hopToSubs[hop]) hopToSubs[hop] = [];
            hopToSubs[hop].push(subnet);
        }} else {{
            noHopSubs.push(subnet);
        }}
    }});

    // Only add internal hops that actually have /24s grouped under them
    const activeHops = Object.keys(hopToSubs);
    // Scale hop spacing by max subs per hop so columns don't overlap
    const maxSubsPerHop = Math.max(...activeHops.map(h => (hopToSubs[h] || []).length), 1);
    const subCols4hop = Math.max(1, Math.ceil(Math.sqrt(maxSubsPerHop)));
    const hopSpacing = Math.max(xSpacing * 4, subCols4hop * xSpacing + 40);
    const totalHopW = (activeHops.length - 1) * hopSpacing;
    let hopY = snAttrs.y - 40;

    activeHops.forEach((hop, hi) => {{
        const router = ROUTERS.find(r => r.id === hop);
        if (!router) return;
        const isLb = lbHops.has(hop);
        const lbl = isLb ? `LB: ${{router.label || hop}}` : (router.label || hop);
        const hx = snAttrs.x - totalHopW / 2 + hi * hopSpacing;
        if (!graph.hasNode(hop)) {{
            graph.addNode(hop, {{
                x: hx, y: hopY,
                size: isLb ? 8 : (router.size || 6),
                color: isLb ? "#ffaa44" : (router.color || "#555566"),
                label: lbl, hostname: router.hostname || "", subnet: "", ports: "", port_count: 0,
                nodeType: isLb ? "loadbalancer" : (router.nodeType || "router"),
                originalColor: isLb ? "#ffaa44" : (router.color || "#555566"),
                originalSize: isLb ? 8 : (router.size || 6), parentSupernet: snId
            }});
        }}
        supernetChildren[snId].push(hop);
        try {{ graph.addEdge(snId, hop, {{color: "#555566", size: 1.5, originalEdgeColor: "#555566", originalEdgeSize: 1.5, isRoute: true}}); }} catch(ex) {{}}

        // Place this hop's /24s in a column below it
        const mySubs = hopToSubs[hop];
        const subCols = Math.max(1, Math.ceil(Math.sqrt(mySubs.length)));
        const subTotalW = (subCols - 1) * xSpacing;
        mySubs.forEach((subnet, si) => {{
            const gwData = GW_NODES.find(g => g.id === "gw:" + subnet);
            if (!gwData) return;
            const col = si % subCols;
            const row = Math.floor(si / subCols);
            const gx = hx - subTotalW / 2 + col * xSpacing;
            const gy = hopY - 30 - (row + 1) * ySpacing;
            if (!graph.hasNode(gwData.id)) {{
                graph.addNode(gwData.id, {{
                    x: gx, y: gy, size: gwData.size, color: gwData.color,
                    label: gwData.label, hostname: "", subnet: gwData.subnet, ports: "", port_count: 0,
                    nodeType: "gateway", originalColor: gwData.color, originalSize: gwData.size,
                    parentSupernet: snId
                }});
            }}
            supernetChildren[snId].push(gwData.id);
            try {{ graph.addEdge(hop, gwData.id, {{color: "#333344", size: 1, originalEdgeColor: "#333344", originalEdgeSize: 1}}); }} catch(ex) {{}}
        }});
    }});

    // /24s with no last-hop go directly below supernet
    if (noHopSubs.length > 0) {{
        const nhCols = Math.max(1, Math.ceil(Math.sqrt(noHopSubs.length)));
        const nhTotalW = (nhCols - 1) * xSpacing;
        const nhBaseY = activeHops.length > 0 ? hopY - 30 : snAttrs.y;
        noHopSubs.forEach((subnet, si) => {{
            const gwData = GW_NODES.find(g => g.id === "gw:" + subnet);
            if (!gwData) return;
            const col = si % nhCols;
            const row = Math.floor(si / nhCols);
            const gx = snAttrs.x - nhTotalW / 2 + col * xSpacing;
            const gy = nhBaseY - (row + 1) * ySpacing;
            if (!graph.hasNode(gwData.id)) {{
                graph.addNode(gwData.id, {{
                    x: gx, y: gy, size: gwData.size, color: gwData.color,
                    label: gwData.label, hostname: "", subnet: gwData.subnet, ports: "", port_count: 0,
                    nodeType: "gateway", originalColor: gwData.color, originalSize: gwData.size,
                    parentSupernet: snId
                }});
            }}
            supernetChildren[snId].push(gwData.id);
            try {{ graph.addEdge(snId, gwData.id, {{color: "#333344", size: 1, originalEdgeColor: "#333344", originalEdgeSize: 1}}); }} catch(ex) {{}}
        }});
    }}

    // Rebuild all route edges with new nodes visible
    rebuildAllRouteEdges();

    // Remove orphaned internal hop nodes (no edges after rebuild)
    [...internalHops].forEach(hop => {{
        if (graph.hasNode(hop) && graph.degree(hop) === 0) {{
            graph.dropNode(hop);
            const idx = supernetChildren[snId].indexOf(hop);
            if (idx >= 0) supernetChildren[snId].splice(idx, 1);
        }}
    }});

    expandedSupernets.add(snId);
    renderer.refresh();
}}

function collapseSupernet(snId) {{
    if (!graph.hasNode(snId)) return;
    const snAttrs = graph.getNodeAttributes(snId);
    const subs = snAttrs.subnets || [];
    // Collapse any expanded /24s first
    subs.forEach(subnet => {{
        if (expanded.has(subnet)) collapseSubnet(subnet);
    }});
    // Remove all children (gateways + hops)
    const children = supernetChildren[snId] || [];
    children.forEach(cid => {{
        if (graph.hasNode(cid)) {{
            graph.forEachEdge(cid, (edge) => {{ try {{ graph.dropEdge(edge); }} catch(ex) {{}} }});
            graph.dropNode(cid);
        }}
    }});
    // Remove edges from supernet to children
    const toRemove = [];
    graph.forEachEdge(snId, (edge) => toRemove.push(edge));
    toRemove.forEach(e => {{ try {{ graph.dropEdge(e); }} catch(ex) {{}} }});
    delete supernetChildren[snId];
    expandedSupernets.delete(snId);
    addCollapsedRouteEdges();
    renderer.refresh();
}}

function toggleSupernet(snId) {{
    if (expandedSupernets.has(snId)) collapseSupernet(snId);
    else expandSupernet(snId);
}}

// LB group expand/collapse
function expandLbGroup(lbId) {{
    if (expandedLbGroups.has(lbId) || !graph.hasNode(lbId)) return;
    const lbAttrs = graph.getNodeAttributes(lbId);
    const members = lbGroupMembers[lbId] || [];
    if (members.length === 0) return;
    lbChildren[lbId] = [];
    const spacing = 25;
    const totalW = (members.length - 1) * spacing;
    members.forEach((m, i) => {{
        const router = ROUTERS.find(r => r.id === m.id);
        if (!router || graph.hasNode(m.id)) return;
        graph.addNode(m.id, {{
            x: lbAttrs.x - totalW / 2 + i * spacing,
            y: lbAttrs.y - 20,
            size: router.size || 6, color: "#ffaa44",
            label: m.hostname || m.label || m.id,
            hostname: m.hostname || "", subnet: "", ports: "", port_count: 0,
            nodeType: "router", originalColor: "#ffaa44", originalSize: router.size || 6,
            parentLb: lbId
        }});
        lbChildren[lbId].push(m.id);
        try {{ graph.addEdge(lbId, m.id, {{color: "#ffaa44", size: 1, originalEdgeColor: "#ffaa44", originalEdgeSize: 1}}); }} catch(ex) {{}}
    }});
    expandedLbGroups.add(lbId);
    rebuildAllRouteEdges();
    renderer.refresh();
}}

function collapseLbGroup(lbId) {{
    if (!expandedLbGroups.has(lbId)) return;
    const children = lbChildren[lbId] || [];
    children.forEach(cid => {{
        if (graph.hasNode(cid)) {{
            graph.forEachEdge(cid, (edge) => {{ try {{ graph.dropEdge(edge); }} catch(ex) {{}} }});
            graph.dropNode(cid);
        }}
    }});
    const toRemove = [];
    graph.forEachEdge(lbId, (edge) => toRemove.push(edge));
    toRemove.forEach(e => {{ try {{ graph.dropEdge(e); }} catch(ex) {{}} }});
    delete lbChildren[lbId];
    expandedLbGroups.delete(lbId);
    rebuildAllRouteEdges();
    renderer.refresh();
}}

// Double-click on gateway/supernet/lb = expand/collapse
sigmaContainer.addEventListener("dblclick", (e) => {{
    const nodeAtPos = renderer.getNodeAtPosition({{x: e.offsetX, y: e.offsetY}});
    if (!nodeAtPos) return;
    const attrs = graph.getNodeAttributes(nodeAtPos);
    if (attrs.nodeType === "supernet") {{
        toggleSupernet(nodeAtPos);
        updateLegendStates();
    }} else if (attrs.nodeType === "loadbalancer" && nodeAtPos.startsWith("lb:")) {{
        if (expandedLbGroups.has(nodeAtPos)) collapseLbGroup(nodeAtPos);
        else expandLbGroup(nodeAtPos);
    }} else if (attrs.nodeType === "gateway") {{
        toggleSubnet(attrs.subnet);
        updateLegendStates();
    }}
}});

// Custom labels
const labelsKey = "netmap_labels_" + getLayoutKey();
let customLabels = {{}};
try {{ customLabels = JSON.parse(localStorage.getItem(labelsKey)) || {{}}; }} catch(e) {{}}
function saveLabels() {{ localStorage.setItem(labelsKey, JSON.stringify(customLabels)); }}
function applyCustomLabel(nodeId) {{
    if (!graph.hasNode(nodeId)) return;
    const attrs = graph.getNodeAttributes(nodeId);
    const cl = customLabels[nodeId];
    const base = attrs.hostname ? `${{attrs.hostname}} (${{nodeId.replace("gw:","") }})` : nodeId.replace("gw:","");
    graph.setNodeAttribute(nodeId, "label", cl ? `${{cl}} — ${{base}}` : base);
}}
Object.keys(customLabels).forEach(nid => applyCustomLabel(nid));

let selectedNode = null;
const infoLabel = document.getElementById("info-label");

// Single click = info panel
renderer.on("clickNode", ({{ node }}) => {{
    if (isDragging) return;
    selectedNode = node;
    const attrs = graph.getNodeAttributes(node);
    infoIp.textContent = node.startsWith("gw:") ? node.replace("gw:", "") : node.startsWith("???:") ? (attrs.label || "??? (unknown hop)") : node;
    const typeLbl = attrs.nodeType === "router" ? " [ROUTER]" : attrs.nodeType === "gateway" ? " [GATEWAY]" : "";
    infoIp.textContent += typeLbl;
    infoHostname.textContent = attrs.hostname || (attrs.nodeType === "gateway" ? "dbl-click to expand/collapse" : "no PTR record");
    infoSubnet.textContent = attrs.subnet;
    infoSubnet.style.background = attrs.originalColor;
    infoSubnet.style.color = "#000";
    infoPorts.textContent = attrs.ports || "none";
    document.getElementById("info-sources").textContent = attrs.sources ? "scans: " + attrs.sources : "";
    infoLabel.value = customLabels[node] || "";
    infoDiv.style.display = "block";
}});

infoLabel.addEventListener("change", () => {{
    if (!selectedNode) return;
    const val = infoLabel.value.trim();
    if (val) {{ customLabels[selectedNode] = val; }}
    else {{ delete customLabels[selectedNode]; }}
    saveLabels();
    applyCustomLabel(selectedNode);
    renderer.refresh();
}});

// Pivot chain builder
let chainMode = false;
let chainNodes = [];
const btnTrace = document.getElementById("btn-trace");

function bfsPath(src, dst) {{
    if (src === dst) return [src];
    const visited = new Set([src]);
    const queue = [[src]];
    while (queue.length) {{
        const path = queue.shift();
        const cur = path[path.length - 1];
        const neighbors = graph.neighbors(cur);
        for (const nb of neighbors) {{
            if (nb === dst) return [...path, nb];
            if (!visited.has(nb)) {{
                visited.add(nb);
                queue.push([...path, nb]);
            }}
        }}
    }}
    return null;
}}

function renderChain() {{
    const pathNodes = new Set();
    const pathEdges = new Set();
    const pivotSet = new Set(chainNodes);

    // BFS between each consecutive pair
    for (let i = 0; i < chainNodes.length - 1; i++) {{
        const seg = bfsPath(chainNodes[i], chainNodes[i+1]);
        if (!seg) continue;
        seg.forEach(n => pathNodes.add(n));
        for (let j = 0; j < seg.length - 1; j++) {{
            graph.forEachEdge(seg[j], (edge, ea, src, tgt) => {{
                if ((src === seg[j] && tgt === seg[j+1]) || (tgt === seg[j] && src === seg[j+1]))
                    pathEdges.add(edge);
            }});
        }}
    }}

    // Build ordered full path for numbering + gradient
    const fullPath = [];
    for (let i = 0; i < chainNodes.length - 1; i++) {{
        const seg = bfsPath(chainNodes[i], chainNodes[i+1]);
        if (!seg) continue;
        if (i === 0) fullPath.push(...seg);
        else fullPath.push(...seg.slice(1));
    }}
    const pathOrder = {{}};
    fullPath.forEach((n, i) => {{ if (!(n in pathOrder)) pathOrder[n] = i; }});
    const maxStep = fullPath.length - 1 || 1;

    function stepColor(step) {{
        const t = step / maxStep;
        const r = Math.round(68 + (255 - 68) * t);
        const g = Math.round(255 - (255 - 68) * t);
        const b = 68;
        return `#${{r.toString(16).padStart(2,'0')}}${{g.toString(16).padStart(2,'0')}}${{b.toString(16).padStart(2,'0')}}`;
    }}

    graph.forEachNode((n, a) => {{
        if (n in pathOrder) {{
            const step = pathOrder[n];
            const col = stepColor(step);
            graph.setNodeAttribute(n, "color", col);
            const sz = pivotSet.has(n) ? a.originalSize * 1.5 : a.originalSize * 1.2;
            graph.setNodeAttribute(n, "size", sz);
            const num = step + 1;
            const base = a.hostname ? `${{a.hostname}} (${{n.replace("gw:","") }})` : n.replace("gw:","");
            graph.setNodeAttribute(n, "label", `[${{num}}] ${{base}}`);
        }} else {{
            graph.setNodeAttribute(n, "color", "#1a1a2e");
            graph.setNodeAttribute(n, "size", a.originalSize * 0.3);
        }}
    }});

    // Color edges along path with gradient too
    for (let i = 0; i < fullPath.length - 1; i++) {{
        const a = fullPath[i], b = fullPath[i+1];
        const col = stepColor(i);
        graph.forEachEdge(a, (edge, ea, src, tgt) => {{
            if ((src === a && tgt === b) || (tgt === a && src === b)) {{
                graph.setEdgeAttribute(edge, "color", col);
                graph.setEdgeAttribute(edge, "size", 3);
            }}
        }});
    }}
    graph.forEachEdge((e, a) => {{
        if (!pathEdges.has(e)) {{
            graph.setEdgeAttribute(e, "color", "#0a0a14");
            graph.setEdgeAttribute(e, "size", 0.1);
        }}
    }});
    renderer.refresh();
}}

function clearChain() {{
    chainMode = false;
    chainNodes = [];
    btnTrace.textContent = "Pivot Chain";
    btnTrace.style.background = "#2a2a4a";
    btnTrace.style.color = "#88aaff";
    graph.forEachNode((n, a) => {{
        const c = a.stale ? "#1a1a2e" : a.originalColor;
        graph.setNodeAttribute(n, "color", c);
        graph.setNodeAttribute(n, "size", a.originalSize);
        applyCustomLabel(n);
    }});
    graph.forEachEdge((e, a) => {{
        graph.setEdgeAttribute(e, "color", a.originalEdgeColor || "#2a2a35");
        graph.setEdgeAttribute(e, "size", a.originalEdgeSize || 0.3);
    }});
    renderer.refresh();
}}

btnTrace.onclick = () => {{
    if (chainNodes.length > 0 && !chainMode) {{
        clearChain();
        return;
    }}
    if (!chainMode) {{
        chainMode = true;
        chainNodes = [];
        btnTrace.textContent = "Click nodes...";
        btnTrace.style.background = "#2a4a2a";
        btnTrace.style.color = "#44ff44";
    }} else {{
        chainMode = false;
        btnTrace.textContent = "Clear Chain";
        btnTrace.style.background = "#4a2a2a";
        btnTrace.style.color = "#ffdd44";
        renderChain();
    }}
}};

// Add to chain on click when in chain mode
renderer.on("clickNode", ({{ node }}) => {{
    if (!chainMode || isDragging) return;
    if (chainNodes.includes(node)) return;
    chainNodes.push(node);
    graph.setNodeAttribute(node, "color", chainNodes.length === 1 ? "#44ff44" : "#ffdd44");
    graph.setNodeAttribute(node, "size", graph.getNodeAttributes(node).originalSize * 1.5);
    btnTrace.textContent = `${{chainNodes.length}} nodes — click Finish`;
    renderer.refresh();
}});

// Drag gateway = move group
let dragGwStartX = 0, dragGwStartY = 0;
let dragMouseStartX = null, dragMouseStartY = null;
let dragChildOffsets = [];

renderer.on("downNode", ({{ node }}) => {{
    const attrs = graph.getNodeAttributes(node);
    if (attrs.nodeType === "host") return;
    dragNode = node;
    isDragging = false;
    dragGwStartX = attrs.x;
    dragGwStartY = attrs.y;
    dragMouseStartX = null;
    dragMouseStartY = null;
    dragChildOffsets = [];
    if (attrs.nodeType === "supernet" && expandedSupernets.has(node)) {{
        // Collect all supernet children + their expanded hosts
        const children = supernetChildren[node] || [];
        children.forEach(cid => {{
            if (graph.hasNode(cid)) {{
                const ca = graph.getNodeAttributes(cid);
                dragChildOffsets.push({{id: cid, ox: ca.x - attrs.x, oy: ca.y - attrs.y}});
                // Also grab expanded hosts under gateway children
                if (ca.nodeType === "gateway" && expanded.has(ca.subnet)) {{
                    const hosts = SUBNET_HOSTS[ca.subnet] || [];
                    hosts.forEach(h => {{
                        if (graph.hasNode(h.id)) {{
                            const ha = graph.getNodeAttributes(h.id);
                            dragChildOffsets.push({{id: h.id, ox: ha.x - attrs.x, oy: ha.y - attrs.y}});
                        }}
                    }});
                }}
            }}
        }});
    }} else if (attrs.nodeType === "loadbalancer" && node.startsWith("lb:") && expandedLbGroups.has(node)) {{
        const children = lbChildren[node] || [];
        children.forEach(cid => {{
            if (graph.hasNode(cid)) {{
                const ca = graph.getNodeAttributes(cid);
                dragChildOffsets.push({{id: cid, ox: ca.x - attrs.x, oy: ca.y - attrs.y}});
            }}
        }});
    }} else if (attrs.nodeType === "gateway" && expanded.has(attrs.subnet)) {{
        const hosts = SUBNET_HOSTS[attrs.subnet] || [];
        hosts.forEach(h => {{
            if (graph.hasNode(h.id)) {{
                const ha = graph.getNodeAttributes(h.id);
                dragChildOffsets.push({{id: h.id, ox: ha.x - attrs.x, oy: ha.y - attrs.y}});
            }}
        }});
    }}
    renderer.getCamera().disable();
}});

renderer.getMouseCaptor().on("mousemovebody", (e) => {{
    if (tooltip.style.display === "block") {{
        tooltip.style.left = (e.original.clientX + 15) + "px";
        tooltip.style.top = (e.original.clientY + 15) + "px";
    }}
    if (!dragNode) return;
    e.preventSigmaDefault();
    e.original.preventDefault();
    e.original.stopPropagation();

    const mouseGraph = renderer.viewportToGraph(e);

    if (dragMouseStartX === null) {{
        dragMouseStartX = mouseGraph.x;
        dragMouseStartY = mouseGraph.y;
        return;
    }}

    isDragging = true;
    const dx = mouseGraph.x - dragMouseStartX;
    const dy = mouseGraph.y - dragMouseStartY;
    const newX = dragGwStartX + dx;
    const newY = dragGwStartY + dy;

    graph.setNodeAttribute(dragNode, "x", newX);
    graph.setNodeAttribute(dragNode, "y", newY);

    dragChildOffsets.forEach(c => {{
        graph.setNodeAttribute(c.id, "x", newX + c.ox);
        graph.setNodeAttribute(c.id, "y", newY + c.oy);
    }});
}});

renderer.getMouseCaptor().on("mouseup", () => {{
    if (dragNode) {{
        dragNode = null;
        dragChildOffsets = [];
        dragMouseStartX = null;
        dragMouseStartY = null;
        renderer.getCamera().enable();
        setTimeout(() => {{ isDragging = false; }}, 100);
    }}
}});

const tooltip = document.getElementById("tooltip");
const containerEl = document.getElementById("container");

renderer.on("enterNode", ({{ node }}) => {{
    const attrs = graph.getNodeAttributes(node);
    const hn = attrs.hostname ? `<div class="tt-hn">${{attrs.hostname}}</div>` : "";
    const ports = attrs.ports ? `<div class="tt-ports">${{attrs.ports}}</div>` : "";
    const src = attrs.sources ? `<div style="color:#888;font-size:10px;margin-top:2px">src: ${{attrs.sources}}</div>` : "";
    const lastSeen = attrs.lastSeen ? `<div style="color:#aaa;font-size:10px">last seen: ${{attrs.lastSeen}}</div>` : "";
    const staleTag = attrs.stale ? `<div style="color:#ff3333;font-size:11px;font-weight:bold">[STALE — not in latest scan]</div>` : "";
    let ntype = "";
    if (attrs.nodeType === "scanner") ntype = `<div style="color:#44ff44;font-size:11px">[SCANNER]</div>`;
    else if (attrs.nodeType === "loadbalancer" && node.startsWith("lb:")) {{
        const members = lbGroupMembers[node] || [];
        const memberList = members.map(m => `<div style="color:#ffaa44;font-size:10px;margin-left:8px">• ${{m.hostname || m.label}}</div>`).join("");
        ntype = `<div style="color:#ffaa44;font-size:11px">[LOAD BALANCER GROUP] dbl-click to expand</div>${{memberList}}`;
    }}
    else if (attrs.nodeType === "loadbalancer") ntype = `<div style="color:#ffaa44;font-size:11px">[LOAD BALANCER]</div>`;
    else if (attrs.nodeType === "router" && attrs.originalColor === "#44ddff") ntype = `<div style="color:#44ddff;font-size:11px">[DEFAULT GATEWAY]</div>`;
    else if (attrs.nodeType === "router") ntype = `<div style="color:#888;font-size:11px">[ROUTER]</div>`;
    else if (attrs.nodeType === "gateway") ntype = `<div style="color:#88aaff;font-size:11px">[GATEWAY] dbl-click to expand</div>`;
    else if (attrs.nodeType === "supernet") ntype = `<div style="color:#bb88ff;font-size:11px">[SUPERNET] dbl-click to expand</div>`;
    let dispId = node.startsWith("gw:") ? node.replace("gw:","") : node.startsWith("???:") ? attrs.label || "??? (unknown hop)" : node.startsWith("lb:") ? attrs.label : node.startsWith("sn:") ? attrs.label : node;
    tooltip.innerHTML = `<div class="tt-ip">${{dispId}}</div>${{ntype}}${{staleTag}}${{hn}}${{lastSeen}}${{ports}}${{src}}`;
    tooltip.style.display = "block";
    containerEl.style.cursor = "pointer";
}});

renderer.on("leaveNode", () => {{
    tooltip.style.display = "none";
    containerEl.style.cursor = "default";
}});

const infoDiv = document.getElementById("info");
const infoIp = document.getElementById("info-ip");
const infoSubnet = document.getElementById("info-subnet");
const infoPorts = document.getElementById("info-ports");
const infoHostname = document.getElementById("info-hostname");

const searchInput = document.getElementById("search");

renderer.on("clickStage", () => {{
    infoDiv.style.display = "none";
    if (searchInput.value.trim()) return;
    graph.forEachNode((node, attrs) => {{
        const c = attrs.stale ? "#1a1a2e" : attrs.originalColor;
        graph.setNodeAttribute(node, "color", c);
        graph.setNodeAttribute(node, "size", attrs.originalSize);
    }});
}});

searchInput.addEventListener("input", () => {{
    const q = searchInput.value.trim().toLowerCase();
    if (!q) {{
        graph.forEachNode((node, attrs) => {{
            const c = attrs.stale ? "#1a1a2e" : attrs.originalColor;
            graph.setNodeAttribute(node, "color", c);
            graph.setNodeAttribute(node, "size", attrs.originalSize);
        }});
        return;
    }}
    graph.forEachNode((node, attrs) => {{
        const cl = customLabels[node] || "";
        const match = attrs.label.toLowerCase().includes(q) || (attrs.hostname && attrs.hostname.toLowerCase().includes(q)) || (attrs.ports && attrs.ports.toLowerCase().includes(q)) || attrs.subnet.includes(q) || cl.toLowerCase().includes(q);
        const baseColor = attrs.stale ? "#1a1a2e" : attrs.originalColor;
        graph.setNodeAttribute(node, "color", match ? baseColor : "#222230");
        graph.setNodeAttribute(node, "size", match ? attrs.originalSize : 1);
    }});
    // also search collapsed hosts and highlight their gateways
    Object.entries(SUBNET_HOSTS).forEach(([subnet, hosts]) => {{
        if (expanded.has(subnet)) return;
        const gwId = "gw:" + subnet;
        if (!graph.hasNode(gwId)) return;
        const anyMatch = hosts.some(h => h.label.toLowerCase().includes(q) || (h.hostname && h.hostname.toLowerCase().includes(q)) || (h.ports && h.ports.toLowerCase().includes(q)));
        if (anyMatch) {{
            const attrs = graph.getNodeAttributes(gwId);
            graph.setNodeAttribute(gwId, "color", attrs.originalColor);
            graph.setNodeAttribute(gwId, "size", attrs.originalSize);
        }}
    }});
}});

// Legend
const subnetsMeta = {json.dumps({s: {"color": c, "count": len(subnets[s])} for s, c in subnet_colors.items()}, separators=(',', ':'))};
const legend = document.getElementById("legend");
const legItems = {{}};

function updateLegendStates() {{
    Object.entries(legItems).forEach(([s, btn]) => {{
        if (expanded.has(s)) {{
            btn.textContent = "−";
            btn.classList.add("active");
        }} else {{
            btn.textContent = "+";
            btn.classList.remove("active");
        }}
    }});
}}

Object.entries(subnetsMeta).sort((a,b) => b[1].count - a[1].count).forEach(([s, v]) => {{
    const d = document.createElement("div");
    d.className = "leg-item";

    const dot = document.createElement("div");
    dot.className = "leg-dot";
    dot.style.background = v.color;

    const label = document.createElement("span");
    label.textContent = `${{s}} (${{v.count}})`;
    label.style.cursor = "pointer";
    label.onclick = () => {{
        searchInput.value = s.replace("/24","");
        searchInput.dispatchEvent(new Event("input"));
    }};

    const toggle = document.createElement("button");
    toggle.className = "leg-toggle";
    toggle.textContent = "+";
    toggle.onclick = (e) => {{
        e.stopPropagation();
        toggleSubnet(s);
        updateLegendStates();
    }};
    legItems[s] = toggle;

    d.appendChild(dot);
    d.appendChild(label);
    d.appendChild(toggle);
    legend.appendChild(d);
}});

document.getElementById("btn-expand-all").onclick = () => {{
    Object.keys(subnetsMeta).forEach(s => {{
        if (!expanded.has(s)) expandSubnet(s);
    }});
    updateLegendStates();
}};

document.getElementById("btn-collapse-all").onclick = () => {{
    [...expanded].forEach(s => collapseSubnet(s));
    updateLegendStates();
}};

function getLayoutKey() {{
    const nodes = graph.nodes().sort().join(",");
    let h = 0;
    for (let i = 0; i < nodes.length; i++) {{
        h = ((h << 5) - h + nodes.charCodeAt(i)) | 0;
    }}
    return "netmap_layout_" + Math.abs(h);
}}

function savePositions() {{
    const pos = {{}};
    graph.forEachNode((n, attrs) => {{
        pos[n] = {{x: attrs.x, y: attrs.y}};
    }});
    pos.__expanded__ = [...expanded];
    return pos;
}}

function loadPositions(pos) {{
    // Restore expanded subnets first so host nodes exist
    if (pos.__expanded__) {{
        pos.__expanded__.forEach(sn => {{
            if (!expanded.has(sn)) expandSubnet(sn);
        }});
    }}
    graph.forEachNode((n, attrs) => {{
        if (pos[n]) {{
            graph.setNodeAttribute(n, "x", pos[n].x);
            graph.setNodeAttribute(n, "y", pos[n].y);
        }}
    }});
    renderer.refresh();
}}

function runForceLayout() {{
    if (typeof ForceAtlas2 !== "undefined") {{
        const settings = ForceAtlas2.inferSettings(graph);
        const nc = graph.order;
        settings.gravity = 0.1;
        settings.scalingRatio = nc > 100 ? 150 : 60;
        settings.barnesHutOptimize = true;
        settings.strongGravityMode = false;
        settings.slowDown = 10;
        const iters = nc > 500 ? 200 : nc > 100 ? 150 : 100;
        ForceAtlas2.assign(graph, {{settings: settings, iterations: iters}});
    }} else {{
        const nodes = graph.nodes();
        for (let iter = 0; iter < 500; iter++) {{
            const forces = {{}};
            nodes.forEach(n => forces[n] = {{fx: 0, fy: 0}});
            for (let i = 0; i < nodes.length; i++) {{
                const a = graph.getNodeAttributes(nodes[i]);
                for (let j = i + 1; j < nodes.length; j++) {{
                    const b = graph.getNodeAttributes(nodes[j]);
                    let dx = a.x - b.x, dy = a.y - b.y;
                    let d2 = dx*dx + dy*dy + 1;
                    let rep = 5000 / d2;
                    forces[nodes[i]].fx += dx * rep;
                    forces[nodes[i]].fy += dy * rep;
                    forces[nodes[j]].fx -= dx * rep;
                    forces[nodes[j]].fy -= dy * rep;
                }}
            }}
            graph.forEachEdge((e, ea, src, tgt) => {{
                const a = graph.getNodeAttributes(src);
                const b = graph.getNodeAttributes(tgt);
                let dx = b.x - a.x, dy = b.y - a.y;
                let d = Math.sqrt(dx*dx + dy*dy) + 0.1;
                let attr = (d - 40) * 0.005;
                forces[src].fx += dx * attr;
                forces[src].fy += dy * attr;
                forces[tgt].fx -= dx * attr;
                forces[tgt].fy -= dy * attr;
            }});
            nodes.forEach(n => {{
                const a = graph.getNodeAttributes(n);
                graph.setNodeAttribute(n, "x", a.x + Math.max(-8, Math.min(8, forces[n].fx)));
                graph.setNodeAttribute(n, "y", a.y + Math.max(-8, Math.min(8, forces[n].fy)));
            }});
        }}
    }}
    renderer.refresh();
    localStorage.setItem(getLayoutKey(), JSON.stringify(savePositions()));
}}

document.getElementById("btn-toggle-routes").onclick = () => {{
    if (routeViewExpanded) {{
        collapseRoutes();
        document.getElementById("btn-toggle-routes").textContent = "Expand Routes";
    }} else {{
        expandRoutes();
        document.getElementById("btn-toggle-routes").textContent = "Collapse Routes";
    }}
}};

document.getElementById("btn-layout").onclick = () => {{
    runForceLayout();
}};

document.getElementById("btn-save").onclick = () => {{
    const pos = savePositions();
    const data = {{positions: pos, labels: customLabels}};
    const blob = new Blob([JSON.stringify(data, null, 2)], {{type: "application/json"}});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "netmap_layout.json";
    a.click();
    localStorage.setItem(getLayoutKey(), JSON.stringify(pos));
}};

document.getElementById("btn-load").onclick = () => {{
    document.getElementById("layout-file").click();
}};

document.getElementById("btn-clear").onclick = () => {{
    localStorage.removeItem(getLayoutKey());
    localStorage.removeItem(labelsKey);
    location.reload();
}};

document.getElementById("layout-file").onchange = (ev) => {{
    const file = ev.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (e) => {{
        try {{
            const raw = JSON.parse(e.target.result);
            const pos = raw.positions || raw;
            if (raw.labels) {{
                Object.assign(customLabels, raw.labels);
                saveLabels();
                Object.keys(raw.labels).forEach(nid => applyCustomLabel(nid));
            }}
            loadPositions(pos);
            localStorage.setItem(getLayoutKey(), JSON.stringify(pos));
        }} catch(ex) {{ console.error("Bad layout file", ex); }}
    }};
    reader.readAsText(file);
}};

// Export draw.io
document.getElementById("btn-export-drawio").onclick = () => {{
    let xml = '<?xml version="1.0" encoding="UTF-8"?>\\n<mxfile>\\n<diagram name="netmap">\\n<mxGraphModel dx="0" dy="0" grid="1" background="#1a1a2e">\\n<root>\\n<mxCell id="0"/>\\n<mxCell id="1" parent="0"/>\\n';
    let cellId = 2;
    const nodeIds = {{}};
    const groupIds = {{}};
    const scale = 3;

    // Create subnet groups for expanded subnets
    const subnets = Object.keys(SUBNET_HOSTS);
    subnets.forEach(sn => {{
        const gwId = "gw:" + sn;
        if (!graph.hasNode(gwId)) return;
        const ga = graph.getNodeAttributes(gwId);
        const hosts = (SUBNET_HOSTS[sn] || []).filter(h => graph.hasNode(h.id));
        const isExp = expanded.has(sn);
        const col = ga.originalColor || "#666";

        // Group container
        const gid = cellId++;
        groupIds[sn] = gid;
        if (isExp && hosts.length > 0) {{
            let minX = ga.x, maxX = ga.x, minY = ga.y, maxY = ga.y;
            hosts.forEach(h => {{
                const ha = graph.getNodeAttributes(h.id);
                minX = Math.min(minX, ha.x); maxX = Math.max(maxX, ha.x);
                minY = Math.min(minY, ha.y); maxY = Math.max(maxY, ha.y);
            }});
            const pad = 20;
            const gx = Math.round((minX - pad) * scale);
            const gy = Math.round((minY - pad) * scale);
            const gw = Math.round((maxX - minX + pad * 2) * scale);
            const gh = Math.round((maxY - minY + pad * 2) * scale);
            xml += `<mxCell id="${{gid}}" value="${{sn}}" style="group;container=1;collapsible=1;fillColor=none;strokeColor=${{col}};strokeWidth=1;dashed=1;fontColor=#fff;fontSize=11;verticalAlign=top;fontStyle=1;" vertex="1" parent="1"><mxGeometry x="${{gx}}" y="${{gy}}" width="${{gw}}" height="${{gh}}" as="geometry"/></mxCell>\\n`;
        }}
    }});

    // Collect node XML first, assign IDs, then write edges before nodes for z-order
    const nodeXmlParts = [];
    graph.forEachNode((n, a) => {{
        const x = Math.round(a.x * scale);
        const y = Math.round(a.y * scale);
        const curSize = graph.getNodeAttributes(n).size || a.originalSize;
        const sz = Math.max(16, Math.round(curSize * 4));
        const curColor = graph.getNodeAttributes(n).color || a.originalColor || "#666";
        const label = graph.getNodeAttributes(n).label || customLabels[n] || a.hostname || n.replace("gw:","");

        let shape = "ellipse";
        if (a.nodeType === "host") shape = "rounded=1";
        else if (a.nodeType === "router") shape = "shape=hexagon";
        else if (a.nodeType === "scanner") shape = "shape=doubleCircle";
        else if (a.nodeType === "gateway") shape = "ellipse";

        const style = `${{shape}};whiteSpace=wrap;fillColor=${{curColor}};strokeColor=#333;fontColor=#fff;fontSize=10;verticalAlign=bottom;spacingBottom=2;labelPosition=center;align=center;`;
        const esc = label.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");

        let parent = "1";
        const sn = a.subnet;
        if (sn && groupIds[sn] && expanded.has(sn)) {{
            parent = groupIds[sn];
            const ga = graph.getNodeAttributes("gw:" + sn);
            if (ga) {{
                const pad = 20;
                const hosts = (SUBNET_HOSTS[sn] || []).filter(h => graph.hasNode(h.id));
                let minX = ga.x, minY = ga.y;
                hosts.forEach(h => {{
                    const ha = graph.getNodeAttributes(h.id);
                    minX = Math.min(minX, ha.x);
                    minY = Math.min(minY, ha.y);
                }});
                minX = Math.min(minX, ga.x);
                minY = Math.min(minY, ga.y);
                const relX = Math.round((a.x - minX + pad) * scale - sz/2);
                const relY = Math.round((a.y - minY + pad) * scale - sz/2);
                nodeXmlParts.push(`<mxCell id="${{cellId}}" value="${{esc}}" style="${{style}}" vertex="1" parent="${{parent}}"><mxGeometry x="${{relX}}" y="${{relY}}" width="${{sz}}" height="${{sz}}" as="geometry"/></mxCell>\\n`);
                nodeIds[n] = cellId++;
                return;
            }}
        }}
        nodeXmlParts.push(`<mxCell id="${{cellId}}" value="${{esc}}" style="${{style}}" vertex="1" parent="1"><mxGeometry x="${{x - sz/2}}" y="${{y - sz/2}}" width="${{sz}}" height="${{sz}}" as="geometry"/></mxCell>\\n`);
        nodeIds[n] = cellId++;
    }});

    // Edges first (behind nodes in draw.io z-order)
    graph.forEachEdge((e, a, src, tgt) => {{
        if (!(src in nodeIds) || !(tgt in nodeIds)) return;
        const curColor = graph.getEdgeAttributes(e).color || a.originalEdgeColor || "#555";
        const curSize = graph.getEdgeAttributes(e).size || a.originalEdgeSize || 1;
        xml += `<mxCell id="${{cellId++}}" edge="1" source="${{nodeIds[src]}}" target="${{nodeIds[tgt]}}" parent="1" style="strokeColor=${{curColor}};strokeWidth=${{Math.max(1, Math.round(curSize))}};rounded=1;"><mxGeometry relative="1" as="geometry"/></mxCell>\\n`;
    }});

    // Nodes on top
    xml += nodeXmlParts.join("");
    xml += '</root>\\n</mxGraphModel>\\n</diagram>\\n</mxfile>';
    const blob = new Blob([xml], {{type: "application/xml"}});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "netmap.drawio";
    a.click();
}};


// Auto-load saved layout or run gentle FA2
const savedLayout = localStorage.getItem(getLayoutKey());
if (savedLayout) {{
    try {{
        loadPositions(JSON.parse(savedLayout));
    }} catch(ex) {{
        runForceLayout();
    }}
}} else {{
    runForceLayout();
}}
</script>
</body>
</html>"""

    resolved_count = sum(1 for v in hostnames.values() if v)
    with open(output_path, "w") as f:
        f.write(html)
    print(f"[+] Map written: {output_path}")
    print(f"    {total_hosts} hosts, {total_ports} ports, {len(subnet_list)} subnets, {total_routers} routers, {resolved_count}/{total_hosts} DNS")


def main():
    parser = argparse.ArgumentParser(description="masscan/nmap → interactive network map")
    parser.add_argument("infile", nargs="+", help="masscan/nmap JSON or XML output file(s)")
    parser.add_argument("-o", "--outfile", default="netmap.html", help="output HTML (default: netmap.html)")
    parser.add_argument("--no-opsec", action="store_true",
                        help="allow network connections (DNS, traceroute). Without this flag, no traffic leaves the host.")
    parser.add_argument("--no-dns", action="store_true", help="skip reverse DNS (requires --no-opsec)")
    parser.add_argument("--dns-workers", type=int, default=0, help="concurrent DNS threads (default: auto-scaled to host count)")
    parser.add_argument("--dns-timeout", type=float, default=10, help="DNS timeout per host in seconds (default: 10)")
    parser.add_argument("--dns", action="append", metavar="SERVER_IP",
                        help="DNS server(s) to query (requires --no-opsec). Repeatable.")
    parser.add_argument("--traceroute", action="store_true", help="run traceroute per /24 subnet (requires --no-opsec, needs root)")
    parser.add_argument("--trace-workers", type=int, default=20, help="concurrent traceroute threads (default: 20)")
    parser.add_argument("--max-hops", type=int, default=30, help="max hops per traceroute (default: 30)")
    parser.add_argument("--scanner", type=str, default=None, help="override scanner IP (auto-detected by default)")
    parser.add_argument("-v", "--verbose", action="store_true", help="verbose output")
    parser.add_argument("--debug", action="store_true", help="show network errors and debug info")
    args = parser.parse_args()

    V = args.verbose or args.debug
    DBG = args.debug
    def vprint(*a, **kw):
        if V:
            print(*a, **kw)
    def dprint(*a, **kw):
        if DBG:
            print(*a, **kw)

    net_flags = []
    if args.traceroute:
        net_flags.append("--traceroute")
    if args.dns:
        net_flags.append("--dns")
    if not args.no_dns and not args.no_opsec:
        pass
    if net_flags and not args.no_opsec:
        sys.exit(f"[!] OPSEC: {', '.join(net_flags)} requires --no-opsec to send network traffic. "
                 f"Run without network flags for offline-only map, or add --no-opsec to allow connections.")

    if args.no_opsec:
        print("[!] OPSEC OFF — network connections enabled (DNS, traceroute)")
    else:
        print("[+] OPSEC ON — offline only, no network traffic")
        args.no_dns = True
        args.traceroute = False

    hosts = {}
    host_sources = defaultdict(set)
    host_timestamps = {}
    scan_times = {}
    latest_time = 0
    latest_hosts = set()
    for infile in args.infile:
        if not os.path.isfile(infile):
            sys.exit(f"File not found: {infile}")
        tag = os.path.basename(infile)
        mtime = os.path.getmtime(infile)
        vprint(f"[*] Parsing {infile}...")
        parsed, file_timestamps = parse_masscan(infile)
        if file_timestamps:
            file_time = max(file_timestamps.values())
            scan_times[tag] = file_time
            vprint(f"    Using scan timestamp: {datetime.fromtimestamp(file_time).strftime('%Y-%m-%d %H:%M:%S')}")
        else:
            scan_times[tag] = mtime
            vprint(f"    No timestamp in data, using file mtime: {datetime.fromtimestamp(mtime).strftime('%Y-%m-%d %H:%M:%S')}")
        if scan_times[tag] >= latest_time:
            latest_time = scan_times[tag]
        for ip, ports in parsed.items():
            existing = set(hosts.get(ip, []))
            existing.update(ports)
            hosts[ip] = list(existing)
            host_sources[ip].add(tag)
            ts = file_timestamps.get(ip, scan_times[tag])
            if ip not in host_timestamps or ts > host_timestamps[ip]:
                host_timestamps[ip] = ts
        vprint(f"    {len(parsed)} hosts from this file.")
    latest_tags = {t for t, mt in scan_times.items() if mt == latest_time}
    for ip, tags in host_sources.items():
        if tags & latest_tags:
            latest_hosts.add(ip)
    if not hosts:
        sys.exit("No hosts found in scan data.")
    print(f"[*] {len(hosts)} unique hosts total.")

    if args.dns_workers == 0:
        n = len(hosts)
        if n <= 50:
            args.dns_workers = 10
        elif n <= 200:
            args.dns_workers = 20
        elif n <= 1000:
            args.dns_workers = 30
        else:
            args.dns_workers = min(50, n // 20)

    local_ips = get_local_ips()
    vprint(f"[+] Detected local NICs: {', '.join(sorted(local_ips))}" if local_ips else "[*] No local NICs detected")

    dns_servers = args.dns or []
    if not args.no_dns:
        vprint(f"[+] DNS servers: {', '.join(dns_servers)}" if dns_servers else "")
        hostnames = {}
        vprint(f"[*] Resolving hostnames ({args.dns_workers} threads, {args.dns_timeout}s timeout)...")
        hostnames = resolve_all(list(hosts.keys()), workers=args.dns_workers, timeout=args.dns_timeout, dns_servers=dns_servers, local_ips=local_ips, verbose=V, debug=DBG)
        resolved = sum(1 for v in hostnames.values() if v)
        vprint(f"[+] Resolved {resolved}/{len(hosts)} hostnames.")
    else:
        hostnames = {}
        vprint("[*] DNS skipped.")

    routes = {}
    if args.traceroute:
        subs = defaultdict(list)
        for ip in hosts:
            subs[subnet_of(ip)].append(ip)
        vprint(f"[*] Running traceroute on {len(subs)} subnets...")
        routes = trace_subnets(dict(subs), workers=args.trace_workers, max_hops=args.max_hops, local_ips=local_ips, verbose=V, debug=DBG)
        vprint(f"[+] Traced {len(routes)} routes.")
        if not args.no_dns:
            router_ips = set()
            for rd in routes.values():
                for h in rd["hops"]:
                    if h not in hostnames and not h.startswith("???:"):
                        router_ips.add(h)
            if router_ips:
                vprint(f"[*] Resolving {len(router_ips)} router hostnames...")
                rhn = resolve_all(list(router_ips), workers=args.dns_workers, timeout=args.dns_timeout, dns_servers=dns_servers, local_ips=local_ips, verbose=V, debug=DBG)
                hostnames.update(rhn)

    scanner_ips = set()
    if args.scanner:
        scanner_ips.add(args.scanner)
    else:
        for lip in local_ips:
            if lip in hosts or (routes and any(lip in rd["hops"] for rd in routes.values())):
                scanner_ips.add(lip)
        if scanner_ips:
            vprint(f"[+] Scanner NICs in scan/routes: {', '.join(sorted(scanner_ips))}")
    build_html(hosts, hostnames, routes, dict(host_sources), scanner_ips, latest_hosts, scan_times, host_timestamps, latest_tags, args.outfile)



if __name__ == "__main__":
    main()

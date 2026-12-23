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
        hops = []
        for line in result.stdout.strip().split("\n")[1:]:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if m:
                hops.append(m.group(1))
            else:
                hops.append("*")
        return ip, [h for h in hops if h != "*"]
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
    expand_footprint = math.ceil(math.sqrt(max_subnet_size)) * 28
    outer_radius = max(200, num_groups * expand_footprint, num_routers * 8)

    gw_positions = {}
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
            "size": max(8, min(14, 6 + host_count // 20)),
            "color": subnet_colors[subnet],
            "subnet": subnet,
            "hostname": "",
            "ports": "",
            "port_count": 0,
            "nodeType": "gateway",
        })

        host_list = []
        host_color = dim_color(subnet_colors[subnet], 0.55)
        spacing = max(14, min(28, 10 + len(ips) // 10))
        rows_total = math.ceil(len(ips) / cols)
        for i, ip in enumerate(ips):
            ports = hosts[ip]
            port_str = ", ".join(f"{p}/{pr}" for p, pr in sorted(ports))
            hn = hostnames.get(ip, "")
            label = f"{hn} ({ip})" if hn else ip
            size = max(3, min(7, 3 + len(ports)))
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
            angle = 2 * math.pi * si / max(len(scanner_ips), 1)
            spread = 6 if len(scanner_ips) > 1 else 0
            scanner_nodes.append({
                "id": sip,
                "label": f"SCANNER: {label}",
                "x": spread * math.cos(angle),
                "y": spread * math.sin(angle),
                "size": 18,
                "color": "#44ff44",
                "subnet": subnet_of(sip),
                "hostname": hn,
                "ports": "",
                "port_count": 0,
                "nodeType": "scanner",
            })

    def resolve_hop(hop):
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

    router_positions = {}

    all_chains = []
    if routes:
        for subnet, rdata in routes.items():
            hops = rdata["hops"]
            chain = [h for h in hops if h in router_set]
            if chain:
                all_chains.append(chain)

    if all_chains:
        trie = {}
        for chain in all_chains:
            node = trie
            for hop in chain:
                if hop not in node:
                    node[hop] = {}
                node = node[hop]

        branches = []
        def walk_trie(node, path, depth):
            children = list(node.keys())
            if not children:
                branches.append(list(path))
                return
            if len(children) == 1:
                path.append(children[0])
                walk_trie(node[children[0]], path, depth + 1)
            else:
                branches.append(list(path))
                for c in children:
                    walk_trie(node[c], [c], depth + 1)
        first_keys = list(trie.keys())
        for k in first_keys:
            walk_trie(trie[k], [k], 0)

        trunk = []
        if all_chains:
            ref = all_chains[0]
            for i, hop in enumerate(ref):
                if all(len(c) > i and c[i] == hop for c in all_chains):
                    trunk.append(hop)
                else:
                    break

        trunk_angle = math.pi / 2
        gw_angles = []
        for s, pos in gw_positions.items():
            gw_angles.append(math.atan2(pos[1], pos[0]))
        if gw_angles:
            avg = math.atan2(
                sum(math.sin(a) for a in gw_angles),
                sum(math.cos(a) for a in gw_angles)
            )
            trunk_angle = avg + math.pi

        spacing = outer_radius * 0.6 / max(len(trunk), 1)
        for di, hop in enumerate(trunk):
            dist = 30 + (di + 1) * spacing
            router_positions[hop] = (
                dist * math.cos(trunk_angle),
                dist * math.sin(trunk_angle)
            )

        remaining = sorted(router_set - set(trunk))
        if remaining:
            by_target_count = defaultdict(list)
            for rip in remaining:
                n_targets = len(router_targets.get(rip, set()))
                by_target_count[n_targets].append(rip)

            trunk_end = router_positions[trunk[-1]] if trunk else (0, 0)
            fan_start = len(trunk)
            fan_routers = remaining
            n_fan = len(fan_routers)
            fan_spread = min(math.pi * 0.8, n_fan * 0.15)
            for fi, rip in enumerate(fan_routers):
                targets = router_targets.get(rip, set())
                if len(targets) == 1:
                    t = list(targets)[0]
                    gp = gw_positions.get(t, (0,0))
                    tgt_angle = math.atan2(gp[1] - trunk_end[1], gp[0] - trunk_end[0])
                else:
                    tgt_angle = trunk_angle + (fi - n_fan / 2) * 0.2

                depth = router_depth.get(rip, fan_start + 1)
                dist_from_trunk = 30 + (depth - len(trunk)) * 25
                rx = trunk_end[0] + dist_from_trunk * math.cos(tgt_angle)
                ry = trunk_end[1] + dist_from_trunk * math.sin(tgt_angle)
                router_positions[rip] = (rx, ry)
    else:
        for ri, rip in enumerate(sorted(router_set)):
            angle = 2 * math.pi * ri / max(len(router_set), 1)
            r = outer_radius * 0.5
            router_positions[rip] = (r * math.cos(angle), r * math.sin(angle))

    unplaced = router_set - set(router_positions.keys())
    for ri, rip in enumerate(sorted(unplaced)):
        angle = 2 * math.pi * ri / max(len(unplaced), 1)
        r = outer_radius * 0.5
        router_positions[rip] = (r * math.cos(angle), r * math.sin(angle))

    router_nodes = []
    for ri, rip in enumerate(sorted(router_set)):
        hn = hostnames.get(rip, "")
        label = f"{hn} ({rip})" if hn else rip
        rx, ry = router_positions.get(rip, (0, 0))
        depth = router_depth.get(rip, 0)
        rcolor = "#44ddff" if depth == 1 else "#555566"
        rsize = 14 if depth == 1 else 8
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
#info {{ display: none; background: #161620; border-radius: 5px; padding: 10px; margin-top: 8px; }}
#info h3 {{ color: #7a7aff; margin-bottom: 6px; font-size: 14px; }}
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
        <button id="btn-layout" class="ctrl-btn" style="width:100%;margin-bottom:4px">Auto Layout</button>
        <button id="btn-save" class="ctrl-btn" style="width:100%;margin-bottom:4px">Save Layout</button>
        <button id="btn-load" class="ctrl-btn" style="width:100%;margin-bottom:4px">Load Layout</button>
        <button id="btn-clear" class="ctrl-btn" style="width:100%;margin-bottom:4px">Clear Layout</button>
        <input type="file" id="layout-file" style="display:none" accept=".json">
        <div style="margin-top:6px;border-top:1px solid #3a3a4a;padding-top:6px;margin-bottom:6px">
            <label style="color:#aaa;font-size:11px;display:block;margin-bottom:3px">Export</label>
            <button id="btn-export-drawio" class="ctrl-btn" style="width:100%;margin-bottom:4px">Export draw.io</button>
            <button id="btn-export-csv" class="ctrl-btn" style="width:100%">Export CSV (Visio)</button>
        </div>
        <div style="border-top:1px solid #3a3a4a;padding-top:6px">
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
        <button id="btn-trace" style="margin-top:8px;padding:4px 12px;background:#2a2a4a;border:1px solid #4a4a6a;border-radius:4px;color:#88aaff;cursor:pointer;font-family:inherit;font-size:12px">Trace Route</button>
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

GW_NODES.forEach(n => {{
    graph.addNode(n.id, {{
        x: n.x, y: n.y, size: n.size, color: n.color,
        label: n.label, hostname: "", subnet: n.subnet, ports: "", port_count: 0,
        nodeType: "gateway", originalColor: n.color, originalSize: n.size
    }});
}});

ROUTERS.forEach(n => {{
    if (!graph.hasNode(n.id)) {{
        graph.addNode(n.id, {{
            x: n.x, y: n.y, size: n.size, color: n.color,
            label: n.label, hostname: n.hostname || "", subnet: n.subnet, ports: "", port_count: 0,
            nodeType: "router", originalColor: n.color, originalSize: n.size
        }});
    }}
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

ROUTE_EDGES.forEach(e => {{
    if (graph.hasNode(e.source) && graph.hasNode(e.target)) {{
        try {{ graph.addEdge(e.source, e.target, {{color: "#555566", size: 1.5, originalEdgeColor: "#555566", originalEdgeSize: 1.5}}); }} catch(ex) {{}}
    }}
}});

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
    labelRenderedSizeThreshold: 6,
    labelColor: {{ color: "#dddddd" }},
    labelFont: "Consolas, Monaco, monospace",
    labelSize: 12,
    minCameraRatio: 0.01,
    maxCameraRatio: 20,
    defaultEdgeColor: "#1e1e28",
    defaultEdgeType: "arrow",
    enableEdgeEvents: false,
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
        const size = settings.labelSize;
        const font = settings.labelFont;
        context.font = `${{size}}px ${{font}}`;
        context.fillStyle = settings.labelColor.color || "#dddddd";
        context.textAlign = "center";
        context.textBaseline = "bottom";
        context.fillText(data.label, data.x, data.y - data.size - 3);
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

// Double-click on gateway = expand/collapse
sigmaContainer.addEventListener("dblclick", (e) => {{
    const nodeAtPos = renderer.getNodeAtPosition({{x: e.offsetX, y: e.offsetY}});
    if (!nodeAtPos) return;
    const attrs = graph.getNodeAttributes(nodeAtPos);
    if (attrs.nodeType === "gateway") {{
        toggleSubnet(attrs.subnet);
        updateLegendStates();
    }}
}});

// Custom labels — stored in localStorage
const labelsKey = "netmap_labels_" + graphHash;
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
const btnTrace = document.getElementById("btn-trace");

// Single click = info panel
renderer.on("clickNode", ({{ node }}) => {{
    if (isDragging) return;
    selectedNode = node;
    const attrs = graph.getNodeAttributes(node);
    infoIp.textContent = node.startsWith("gw:") ? node.replace("gw:", "") : node;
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

// Save custom label on input
infoLabel.addEventListener("change", () => {{
    if (!selectedNode) return;
    const val = infoLabel.value.trim();
    if (val) {{
        customLabels[selectedNode] = val;
    }} else {{
        delete customLabels[selectedNode];
    }}
    saveLabels();
    applyCustomLabel(selectedNode);
    renderer.refresh();
}});

// Trace route — find path from scanner to this node
let activeTrace = null;
function getRouteToNode(nodeId) {{
    const attrs = graph.hasNode(nodeId) ? graph.getNodeAttributes(nodeId) : null;
    if (!attrs) return [];
    let subnet = attrs.subnet;
    if (attrs.nodeType === "host") subnet = attrs.subnet;
    if (attrs.nodeType === "gateway") subnet = nodeId.replace("gw:", "");
    const path = SUBNET_ROUTES[subnet];
    if (!path) return [nodeId];
    const full = [...path];
    if (attrs.nodeType === "host") full.push(nodeId);
    return full;
}}

function highlightTrace(path) {{
    activeTrace = new Set(path);
    const edgeSet = new Set();
    for (let i = 0; i < path.length - 1; i++) {{
        edgeSet.add(path[i] + ">>" + path[i+1]);
        edgeSet.add(path[i+1] + ">>" + path[i]);
    }}
    graph.forEachNode((node, attrs) => {{
        if (activeTrace.has(node)) {{
            graph.setNodeAttribute(node, "color", "#ffdd44");
            graph.setNodeAttribute(node, "size", Math.max(attrs.originalSize, 8));
        }} else {{
            graph.setNodeAttribute(node, "color", "#181825");
            graph.setNodeAttribute(node, "size", 1);
        }}
    }});
    graph.forEachEdge((edge, attrs, source, target) => {{
        const k = source + ">>" + target;
        const rk = target + ">>" + source;
        if (edgeSet.has(k) || edgeSet.has(rk)) {{
            graph.setEdgeAttribute(edge, "color", "#ffdd44");
            graph.setEdgeAttribute(edge, "size", 3);
        }} else {{
            graph.setEdgeAttribute(edge, "color", "#0a0a14");
            graph.setEdgeAttribute(edge, "size", 0.1);
        }}
    }});
    renderer.refresh();
}}

function clearTrace() {{
    if (!activeTrace) return;
    activeTrace = null;
    graph.forEachNode((node, attrs) => {{
        const c = attrs.stale ? "#1a1a2e" : attrs.originalColor;
        graph.setNodeAttribute(node, "color", c);
        graph.setNodeAttribute(node, "size", attrs.originalSize);
    }});
    graph.forEachEdge((edge, attrs) => {{
        graph.setEdgeAttribute(edge, "color", attrs.originalEdgeColor || "#2a2a35");
        graph.setEdgeAttribute(edge, "size", attrs.originalEdgeSize || 0.3);
    }});
    renderer.refresh();
}}

btnTrace.addEventListener("click", () => {{
    if (activeTrace) {{
        clearTrace();
        btnTrace.textContent = "Trace Route";
        btnTrace.style.color = "#88aaff";
        return;
    }}
    if (!selectedNode) return;
    const path = getRouteToNode(selectedNode);
    if (path.length === 0) return;
    highlightTrace(path);
    btnTrace.textContent = "Clear Trace";
    btnTrace.style.color = "#ffdd44";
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
    if (attrs.nodeType === "gateway" && expanded.has(attrs.subnet)) {{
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
    const ntype = attrs.nodeType === "scanner" ? `<div style="color:#44ff44;font-size:11px">[SCANNER]</div>` : attrs.nodeType === "router" && attrs.originalColor === "#44ddff" ? `<div style="color:#44ddff;font-size:11px">[DEFAULT GATEWAY]</div>` : attrs.nodeType === "router" ? `<div style="color:#888;font-size:11px">[ROUTER]</div>` : attrs.nodeType === "gateway" ? `<div style="color:#88aaff;font-size:11px">[GATEWAY] dbl-click to expand</div>` : "";
    tooltip.innerHTML = `<div class="tt-ip">${{node.startsWith("gw:") ? node.replace("gw:","") : node}}</div>${{ntype}}${{staleTag}}${{hn}}${{lastSeen}}${{ports}}${{src}}`;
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
    selectedNode = null;
    if (activeTrace) {{
        clearTrace();
        btnTrace.textContent = "Trace Route";
        btnTrace.style.color = "#88aaff";
    }}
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
        const anyMatch = hosts.some(h => {{ const cl = customLabels[h.id] || ""; return h.label.toLowerCase().includes(q) || (h.hostname && h.hostname.toLowerCase().includes(q)) || (h.ports && h.ports.toLowerCase().includes(q)) || cl.toLowerCase().includes(q); }});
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
    return pos;
}}

function loadPositions(pos) {{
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
        settings.gravity = 0.5;
        settings.scalingRatio = 30;
        settings.barnesHutOptimize = true;
        settings.strongGravityMode = false;
        settings.slowDown = 3;
        ForceAtlas2.assign(graph, {{settings: settings, iterations: 500}});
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
                    let rep = 2000 / d2;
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

// Auto-load saved layout or run force layout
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

// === Export: draw.io ===
function escXml(s) {{ return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }}

document.getElementById("btn-export-drawio").onclick = () => {{
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    graph.forEachNode((n, a) => {{
        if (a.x < minX) minX = a.x;
        if (a.y < minY) minY = a.y;
        if (a.x > maxX) maxX = a.x;
        if (a.y > maxY) maxY = a.y;
    }});
    const scale = 8;
    const pad = 100;
    const ox = -minX * scale + pad;
    const oy = -minY * scale + pad;

    const shapeMap = {{
        gateway: "shape=ellipse;",
        router: "shape=hexagon;perimeter=hexagonPerimeter2;",
        scanner: "shape=doubleCircle;",
        host: "rounded=1;",
    }};

    let cells = `<mxCell id="0"/><mxCell id="1" parent="0"/>`;
    let cellId = 2;
    const nodeIdMap = {{}};

    graph.forEachNode((node, attrs) => {{
        const cid = "n" + cellId++;
        nodeIdMap[node] = cid;
        const x = Math.round(attrs.x * scale + ox);
        const y = Math.round(attrs.y * scale + oy);
        const sz = Math.max(Math.round(attrs.originalSize * 3), 20);
        const shape = shapeMap[attrs.nodeType] || "rounded=1;";
        const fill = attrs.originalColor || "#555566";
        const cl = customLabels[node] || "";
        const lbl = cl ? `${{cl}}\\n${{attrs.label}}` : attrs.label;
        const portsInfo = attrs.ports ? `\\n${{attrs.ports}}` : "";
        const style = `${{shape}}whiteSpace=wrap;html=1;fillColor=${{fill}};strokeColor=#333;fontColor=#eee;fontSize=10;`;
        cells += `<mxCell id="${{cid}}" value="${{escXml(lbl + portsInfo)}}" style="${{escXml(style)}}" vertex="1" parent="1"><mxGeometry x="${{x}}" y="${{y}}" width="${{sz * 2}}" height="${{sz}}" as="geometry"/></mxCell>`;
    }});

    graph.forEachEdge((edge, attrs, source, target) => {{
        const cid = "e" + cellId++;
        const srcId = nodeIdMap[source];
        const tgtId = nodeIdMap[target];
        if (!srcId || !tgtId) return;
        const ecolor = attrs.originalEdgeColor || attrs.color || "#555";
        const style = `strokeColor=${{ecolor}};endArrow=classic;curved=1;`;
        cells += `<mxCell id="${{cid}}" style="${{escXml(style)}}" edge="1" source="${{srcId}}" target="${{tgtId}}" parent="1"><mxGeometry relative="1" as="geometry"/></mxCell>`;
    }});

    const pageW = Math.round((maxX - minX) * scale + pad * 2);
    const pageH = Math.round((maxY - minY) * scale + pad * 2);
    const xml = `<?xml version="1.0" encoding="UTF-8"?><mxfile><diagram name="Network Map" id="netmap"><mxGraphModel dx="0" dy="0" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="${{pageW}}" pageHeight="${{pageH}}" background="#0a0a0f"><root>${{cells}}</root></mxGraphModel></diagram></mxfile>`;
    const blob = new Blob([xml], {{type: "application/xml"}});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "netmap.drawio";
    a.click();
}};

// === Export: CSV (Visio) ===
document.getElementById("btn-export-csv").onclick = () => {{
    function csvEsc(s) {{ return '"' + String(s).replace(/"/g, '""') + '"'; }}
    let nodesCSV = "id,label,type,subnet,hostname,ports,x,y,color,custom_label\\n";
    graph.forEachNode((node, attrs) => {{
        const cl = customLabels[node] || "";
        nodesCSV += [
            csvEsc(node), csvEsc(attrs.label), csvEsc(attrs.nodeType),
            csvEsc(attrs.subnet), csvEsc(attrs.hostname || ""),
            csvEsc(attrs.ports || ""),
            Math.round(attrs.x * 8), Math.round(attrs.y * 8),
            csvEsc(attrs.originalColor || ""), csvEsc(cl)
        ].join(",") + "\\n";
    }});

    let edgesCSV = "source,target,type,color\\n";
    graph.forEachEdge((edge, attrs, source, target) => {{
        const etype = (attrs.originalEdgeColor === "#555566") ? "route" : "subnet";
        edgesCSV += [csvEsc(source), csvEsc(target), csvEsc(etype), csvEsc(attrs.originalEdgeColor || attrs.color || "")].join(",") + "\\n";
    }});

    const nodesBlob = new Blob([nodesCSV], {{type: "text/csv"}});
    const edgesBlob = new Blob([edgesCSV], {{type: "text/csv"}});
    const a1 = document.createElement("a");
    a1.href = URL.createObjectURL(nodesBlob);
    a1.download = "netmap_nodes.csv";
    a1.click();
    setTimeout(() => {{
        const a2 = document.createElement("a");
        a2.href = URL.createObjectURL(edgesBlob);
        a2.download = "netmap_edges.csv";
        a2.click();
    }}, 500);
}};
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
                    if h not in hostnames:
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

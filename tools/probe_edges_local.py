#!/usr/bin/env python3
"""在你自己的电脑上实测 Cloudflare 入口，生成 edge_hosts.txt。

为什么必须在本机测：同一个 Cloudflare IP，从你家宽带连过去和从 GitHub 机房连过去，
会落到完全不同的机房（香港 / 洛杉矶 / 圣何塞），SSTP 握手时间能差一倍。
流水线在 GitHub 上跑，它测出来的「最快入口」是给弗吉尼亚那台机器用的，不是给你的。

用法::

    # 换一批：本机优选工具里复制结果，一条命令贴进去（推荐日常用）
    python tools/probe_edges_local.py --clipboard --no-probe --write

    # 或者直接给一串
    python tools/probe_edges_local.py --entries 104.18.31.44:443,104.20.29.222:443 --no-probe --write

    # 让我帮你测：按实测落点 + RTT 自动挑最合适的几个
    python tools/probe_edges_local.py --write
    python tools/probe_edges_local.py --clipboard --write --keep 4

    # 只测不改文件，打印排名和一行 EDGE_HOSTS=...
    python tools/probe_edges_local.py

环境变量：``CHECK_WORKER``（完整地址）或 ``DOMAIN``（只填 host）指定你的 Worker。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import ssl
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit

# 没装 requests 也能跑：这里只依赖标准库，DEFAULT 入口从 vpngate.py 里读，读不到就用内置表。
FALLBACK_ENTRIES = [
    "104.18.17.82:443",
    "104.26.10.39:443",
    "104.26.14.148:443",
    "104.21.47.110:443",
    "104.18.31.133:443",
    "172.67.73.203:443",
    "104.21.33.12:443",
    "104.18.31.44:443",
    "172.67.74.102:443",
    "104.20.29.222:443",
    "172.66.0.118:443",
    "172.66.0.172:443",
    "104.17.145.145:443",
]

EDGE_HOSTS_FILE = "edge_hosts.txt"
NODE_LINE = re.compile(r"^(\[[0-9a-fA-F:]+\]|[0-9.]+):(\d{1,5})#([^#$]*)\$sstp://vpn:vpn@(.+):(\d{1,5})$")

# 和 vpngate.py 里的 CLOUDFLARE_CIDRS 保持一致；只用来过滤明显不是 Cloudflare 的 IP。
CLOUDFLARE_CIDRS = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)


def out(text: str = "") -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    print(text)


def normalize_endpoint(raw: str) -> str | None:
    item = (raw or "").strip()
    if not item:
        return None
    item = item.removeprefix("https://").removeprefix("http://").rstrip("/")
    if item.startswith("["):
        end = item.find("]")
        if end == -1:
            return None
        host, rest = item[1:end], item[end + 1 :]
        port = rest[1:] if rest.startswith(":") else "443"
        return f"[{host}]:{port}"
    if ":" in item:
        if item.count(":") >= 2:  # 裸 IPv6，没有端口
            return f"[{item}]:443"
        host, port = item.rsplit(":", 1)
        return f"{host}:{port}" if host and port.isdigit() else None
    return f"{item}:443"


def split_endpoint(endpoint: str) -> tuple[str, int]:
    host, port = endpoint.rsplit(":", 1)
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


def default_entries() -> list[str]:
    try:
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from vpngate import DEFAULT_EDGE_HOSTS  # noqa: PLC0415

        return list(DEFAULT_EDGE_HOSTS)
    except Exception:  # noqa: BLE001 - 只做兜底
        return list(FALLBACK_ENTRIES)


def read_entries_file(path: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle]
    except OSError:
        return []
    return [line for line in lines if line and not line.startswith("#")]


def resolve_worker() -> str:
    single = os.environ.get("CHECK_WORKER", "").strip()
    if single:
        return single
    domain = os.environ.get("DOMAIN", "").strip()
    if domain:
        return f"https://{domain}/check?sstp=vpn:vpn@"
    return ""


def guess_target() -> str:
    for path in (os.path.join("public", "nodes.txt"), "nodes.txt"):
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    matched = NODE_LINE.match(line.strip())
                    if matched:
                        return f"{matched.group(4)}:{matched.group(5)}"
        except OSError:
            continue
    return ""


def tcp_once(host: str, port: int, timeout: float) -> float | None:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return (time.perf_counter() - started) * 1000
    except OSError:
        return None


def dechunk(data: bytes) -> bytes:
    out_bytes = bytearray()
    while data:
        line, separator, rest = data.partition(b"\r\n")
        if not separator:
            break
        try:
            size = int(line.split(b";")[0], 16)
        except ValueError:
            break
        if size <= 0:
            break
        out_bytes += rest[:size]
        data = rest[size + 2 :]
    return bytes(out_bytes)


def check_via_edge(edge: str, worker_base: str, target: str, timeout: float) -> dict | None:
    """固定连到入口 IP，SNI/Host 仍用 Worker 域名，才能看出这个入口把你送到哪个机房。"""
    host, port = split_endpoint(edge)
    parts = urlsplit(worker_base)
    sni = parts.hostname or ""
    if not sni:
        return None
    path = f"{parts.path or '/check'}?{parts.query}{quote(target, safe='')}"
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                request = (
                    f"GET {path} HTTP/1.1\r\n"
                    f"Host: {sni}\r\n"
                    "User-Agent: probe-edges-local/1.0\r\n"
                    "Accept: application/json\r\n"
                    "Accept-Encoding: identity\r\n"
                    "Connection: close\r\n\r\n"
                )
                tls.sendall(request.encode("ascii"))
                chunks: list[bytes] = []
                total = 0
                while total < 65536:
                    data = tls.recv(8192)
                    if not data:
                        break
                    chunks.append(data)
                    total += len(data)
    except (OSError, ssl.SSLError, ValueError):
        return None
    wall = (time.perf_counter() - started) * 1000
    head, _, body = b"".join(chunks).partition(b"\r\n\r\n")
    if not body:
        return None
    if b"transfer-encoding: chunked" in head.lower():
        body = dechunk(body)
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    payload["_wall_ms"] = wall
    return payload


def probe(endpoint: str, worker_base: str, target: str, timeout: float, samples: int) -> dict:
    host, port = split_endpoint(endpoint)
    tcp = [value for value in (tcp_once(host, port, timeout) for _ in range(samples)) if value]
    row = {
        "endpoint": endpoint,
        "tcp_ms": statistics.median(tcp) if tcp else None,
        "tcp_min": min(tcp) if tcp else None,
        "tcp_fail": samples - len(tcp),
        "colo": None,
        "handshake_ms": None,
        "ok": False,
        "error": "",
    }
    if not tcp:
        row["error"] = "TCP 不通"
        return row
    payload = check_via_edge(endpoint, worker_base, target, timeout)
    if not payload:
        row["error"] = "Worker 无响应"
        return row
    handshake = payload.get("responseTime")
    row["handshake_ms"] = handshake if isinstance(handshake, int) else None
    row["colo"] = payload.get("colo")
    row["ok"] = bool(payload.get("success"))
    row["error"] = str(payload.get("error") or "")[:40]
    return row


def score(row: dict) -> float:
    tcp = row["tcp_ms"] or 0.0
    handshake = row["handshake_ms"] or 0
    return tcp + handshake


def split_clipboard_text(text: str) -> list[str]:
    """把粘贴进来的一坨文本拆成入口：支持逗号、空格、换行、制表符分隔。"""
    return [item for item in re.split(r"[\s,;]+", text or "") if item]


def read_clipboard() -> str:
    """读系统剪贴板，省得把一长串 IP 再粘到命令行里。"""
    commands = (
        ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"],
        ["pbpaste"],
        ["xclip", "-selection", "clipboard", "-o"],
    )
    import subprocess

    for command in commands:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=8)
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout
    return ""


def filter_cloudflare(endpoints: list[str]) -> tuple[list[str], list[str]]:
    """剔除不在 Cloudflare 网段里的入口（域名、内网 IP、写错的端口都会被挡掉）。"""
    import ipaddress

    networks = [ipaddress.ip_network(cidr) for cidr in CLOUDFLARE_CIDRS]
    kept: list[str] = []
    dropped: list[str] = []
    seen: set[str] = set()
    for endpoint in endpoints:
        if endpoint.startswith("["):
            end = endpoint.find("]")
            host = endpoint[1:end] if end != -1 else endpoint
        elif ":" in endpoint:
            host = endpoint.rsplit(":", 1)[0]
        else:
            host = endpoint
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            dropped.append(endpoint)
            continue
        if not any(address.version == network.version and address in network for network in networks):
            dropped.append(endpoint)
            continue
        if endpoint in seen:
            continue
        seen.add(endpoint)
        kept.append(endpoint)
    return kept, dropped


def normalize_worker_base(raw: str) -> str:
    """把 `host` / `https://host/check` / 完整地址统一成 `...?sstp=vpn:vpn@` 前缀。"""
    value = (raw or "").strip()
    if not value:
        return ""
    if "://" not in value:
        value = "https://" + value
    parts = urlsplit(value)
    path = parts.path or "/check"
    query = parts.query
    if "sstp=" not in query:
        query = f"{query}&sstp=vpn:vpn@" if query else "sstp=vpn:vpn@"
    elif not query.endswith("@"):
        query += "@"
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def write_edge_hosts(endpoints: list[str], note: str) -> None:
    header = (
        "# 我自己优选的 Cloudflare 入口，tools/probe_edges_local.py 生成；每行一个，改完直接提交。\n"
        f"# {note}\n"
        "# 重新测：python tools/probe_edges_local.py --write\n"
        "# 只想换一批（比如本机优选工具刚测出来的）：python tools/probe_edges_local.py --clipboard --no-probe --write\n"
    )
    with open(EDGE_HOSTS_FILE, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(header + "\n".join(endpoints) + "\n")
    out(f"已写入 {EDGE_HOSTS_FILE}（{len(endpoints)} 个入口），提交后流水线会直接用它。")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="在本机优选 Cloudflare 入口，生成 edge_hosts.txt")
    parser.add_argument("--entries", default="", help="候选入口，逗号/换行分隔；默认读 edge_hosts.txt 或内置表")
    parser.add_argument("--clipboard", action="store_true", help="从系统剪贴板读取候选入口（适合直接粘贴优选结果）")
    parser.add_argument("--no-probe", action="store_true", help="只做格式校验和 CF 网段过滤，不实测落点")
    parser.add_argument("--target", default="", help="探针节点 host:port；默认取 nodes.txt 的第一行")
    parser.add_argument("--worker", default="", help="Worker 地址；默认读 CHECK_WORKER / DOMAIN")
    parser.add_argument("--keep", type=int, default=6, help="固定几个入口（默认 6）")
    parser.add_argument("--margin", type=int, default=60, help="比最快入口的 TCP RTT 慢多少毫秒内仍保留（默认 60）")
    parser.add_argument("--timeout", type=float, default=15.0, help="单个请求超时秒数")
    parser.add_argument("--samples", type=int, default=3, help="每个入口 TCP 采样次数")
    parser.add_argument("--write", action="store_true", help="把结果写入 edge_hosts.txt")
    args = parser.parse_args(argv)

    if args.entries:
        raw_entries = args.entries
        source = "命令行 --entries"
    elif args.clipboard:
        raw_entries = read_clipboard()
        source = "剪贴板"
        if not raw_entries.strip():
            out("剪贴板是空的：先在本机优选工具里复制结果，再运行这条命令。")
            return 2
    else:
        raw_entries = "\n".join(read_entries_file(EDGE_HOSTS_FILE))
        source = EDGE_HOSTS_FILE
        if not raw_entries.strip():
            raw_entries = "\n".join(default_entries())
            source = "内置入口表"

    candidates = [item for item in (normalize_endpoint(x) for x in split_clipboard_text(raw_entries)) if item]
    candidates, dropped = filter_cloudflare(candidates)
    out(f"候选来源 : {source}，过滤后 {len(candidates)} 个入口")
    if dropped:
        out(f"已剔除   : {len(dropped)} 个不是 Cloudflare 网段的（{', '.join(dropped[:5])}{' ...' if len(dropped) > 5 else ''}）")
    if not candidates:
        out("没有可用的 Cloudflare 入口：检查粘贴内容，格式应为 `IP:443` 或 `IP`（默认 443）。")
        return 2

    if args.no_probe:
        out("")
        for endpoint in candidates:
            out(f"  {endpoint}")
        out("")
        out("EDGE_HOSTS=" + ",".join(candidates))
        if args.write:
            write_edge_hosts(candidates, f"{time.strftime('%Y-%m-%d %H:%M:%S')} 从{source}导入，未实测落点。")
        else:
            out("加上 --write 就会写入 edge_hosts.txt。")
        return 0

    worker_base = normalize_worker_base(args.worker or resolve_worker())
    if not worker_base:
        out("找不到 Worker 地址：请设置环境变量 CHECK_WORKER / DOMAIN，或用 --worker 指定。")
        return 2

    target = (args.target or guess_target()).strip()
    if not target:
        out("找不到探针节点：请用 --target 指定一个可用的 SSTP 节点（host:port）。")
        return 2

    out(f"Worker   : {worker_base}")
    out(f"探针节点 : {target}")
    out(f"开始实测 : {len(candidates)} 个入口，每个 {args.samples} 次 TCP 采样")
    out("")

    with ThreadPoolExecutor(max_workers=min(8, len(candidates))) as executor:
        rows = list(executor.map(lambda ep: probe(ep, worker_base, target, args.timeout, args.samples), candidates))

    rows.sort(key=lambda r: (r["tcp_ms"] is None, score(r)))
    out(f"{'入口':<22}{'落点':<6}{'TCP中位':>9}{'握手':>8}{'合计':>8}  状态")
    for row in rows:
        colo = row["colo"] or "-"
        tcp_text = f"{row['tcp_ms']:.0f}" if row["tcp_ms"] else "-"
        hs_text = f"{row['handshake_ms']}" if row["handshake_ms"] else "-"
        total_text = f"{score(row):.0f}" if row["tcp_ms"] else "-"
        state = "ok" if row["ok"] else (row["error"] or "握手失败")
        out(f"{row['endpoint']:<22}{colo:<6}{tcp_text:>9}{hs_text:>8}{total_text:>8}  {state}")

    usable = [row for row in rows if row["tcp_ms"] and row["handshake_ms"]]
    if not usable:
        out("\n没有测到可用入口，检查 Worker 地址和探针节点是否有效。")
        return 1

    # 入口的差别首先是「把你送到哪个机房」，其次是本机到入口的 RTT。
    # 握手耗时受上游节点当时的负载影响很大（同一入口能差 1 秒），所以先用同一机房的
    # 中位耗时选出落点，再在这个落点里按 TCP RTT 挑入口，避免被单次抖动带偏。
    by_colo: dict[str, list[dict]] = {}
    for row in usable:
        by_colo.setdefault(row["colo"] or "-", []).append(row)
    best_colo = min(by_colo, key=lambda colo: statistics.median(score(r) for r in by_colo[colo]))
    same_colo = sorted(by_colo[best_colo], key=lambda r: r["tcp_ms"])
    fastest_tcp = same_colo[0]["tcp_ms"]
    picked = [row for row in same_colo if row["tcp_ms"] <= fastest_tcp + args.margin][: max(1, args.keep)]
    endpoints = [row["endpoint"] for row in picked]

    out("")
    out("机房分布: " + ", ".join(f"{colo}×{len(group)}" for colo, group in by_colo.items()))
    out(f"选中机房 {best_colo}，本机 RTT {fastest_tcp:.0f} ms；保留 {len(picked)} 个入口：")
    for endpoint in endpoints:
        out(f"  {endpoint}")
    out("")
    out("EDGE_HOSTS=" + ",".join(endpoints))

    if args.write:
        write_edge_hosts(
            endpoints,
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} 实测生成，探针 {target}，选中机房 {best_colo}。",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

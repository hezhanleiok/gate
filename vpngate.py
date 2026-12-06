#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测流水线（v2）。

流程:
  1. 抓取多源候选：官方 API / 镜像 / 社区节点池 / 上一轮候选池
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口）
  3. 合并成候选池 → 每台服务器优先用 IP、其次用域名探测
  4. 并发调用检测 Worker（支持多个检测端，Worker 异常时换端点复检）
  5. 多信号判定住宅 / 机房 / 未知，按稳定性与延迟排序
  6. 生成 public/{data.json,pool.json,index.html,nodes*.txt}

与 v1 的差异:
  - 订阅行格式保持不变：`入口:端口#备注$sstp://vpn:vpn@上游:端口`
  - data.json 升级到 schema 2（保留 v1 字段，dashboard 无需改动）
  - 入口池只保留 Cloudflare 网段，避免把订阅指向不可用主机

配置全部来自环境变量。模板仓库约定：用户只需配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 2
POOL_SCHEMA_VERSION = 1

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP；部分网络 http 可用 https 不可用。
DEFAULT_VPNGATE_APIS = (
    "https://www.vpngate.net/api/iphone/",
    "http://www.vpngate.net/api/iphone/",
)
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_OPTIMAL_API = "https://cf.090227.xyz/ct?ips=6&port=443"

# 社区节点池：都是本项目的 fork，各自定时跑同一套流程并公开 data.json。
# 它们只用来「发现候选」，所有节点都会用你自己的 Worker 重新检测。
# 想关闭：COMMUNITY_SOURCES=""；想换成自己的：逗号分隔的 data.json / nodes.txt 地址。
DEFAULT_COMMUNITY_SOURCES = (
    "https://bb0635.github.io/gate/data.json",
    "https://sdfiuhwieuh.github.io/gate/data.json",
    "https://JohnYan1980.github.io/gate/data.json",
    "https://teddy4556.github.io/gate/data.json",
    "https://lxyzsky520-star.github.io/gate/data.json",
    "https://sikongxiaobai-source.github.io/gate/data.json",
)

PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# Cloudflare 边缘网段（anycast），用于过滤静态入口池里的非 CF 主机。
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

# 静态优选域名池（可用 EDGE_HOSTS 整体覆盖）；v2 会再按 Cloudflare 网段过滤一次。
DEFAULT_EDGE_HOSTS = [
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
]

# 本机实测后固定下来的入口清单（tools/probe_edges_local.py 生成）。
# 有这个文件时优先用它，不再混入优选 API 的 IP：不同 Cloudflare IP 会把你送到不同机房，
# 而「送到哪个机房」只取决于你自己的宽带出口，GitHub 机房测不出来。
DEFAULT_EDGE_HOSTS_FILE = "edge_hosts.txt"

# 机房 ASN（数字），用于多信号投票。
HOSTING_ASNS = frozenset(
    {
        13335,  # Cloudflare
        16509,  # Amazon
        14618,  # Amazon
        15169,  # Google
        396982,  # Google Cloud
        8075,  # Microsoft
        14061,  # DigitalOcean
        20473,  # Vultr / Constant
        16276,  # OVH
        24940,  # Hetzner
        213230,  # Hetzner
        63949,  # Linode / Akamai
        197540,  # netcup
        9009,  # M247
        51167,  # Contabo
        12876,  # Scaleway
        45102,  # Alibaba Cloud
        37963,  # Alibaba Cloud
        45090,  # Tencent Cloud
        31898,  # Oracle
        36352,  # ColoCrossing
        46844,  # Sharktech
        53667,  # FranTech / BuyVM
        62240,  # Clouvider
        49505,  # Timeweb
        9123,  # Timeweb
        210644,  # Aeza
        401115,  # PQ Hosting
        200373,  # G-Core
        209854,  # Stark Industries
        29802,  # HIVELOCITY
        40676,  # Psychz
        30633,  # Leaseweb USA
        28753,  # Leaseweb DE
        136907,  # Huawei Cloud
    }
)

HOSTING_ORG_KEYWORDS = (
    "AMAZON", "AWS", "MICROSOFT", "AZURE", "GOOGLE", "CLOUDFLARE", "DIGITALOCEAN",
    "DIGITAL OCEAN", "OVH", "HETZNER", "LINODE", "AKAMAI", "VULTR", "CHOOPA",
    "LEASEWEB", "CONTABO", "SCALEWAY", "ALIBABA", "ALIYUN", "TENCENT", "HUAWEI CLOUD",
    "ORACLE", "IBM CLOUD", "RACKSPACE", "EQUINIX", "M247", "COLOCROSSING", "PSYCHZ",
    "BUYVM", "HOSTHATCH", "HOSTING", "HOSTED", "SERVER", "DATACENTER", "DATA CENTER",
    "VPS", "IDC", "G-CORE", "AEZA", "STARK INDUSTRIES", "IONOS", "NETCUP",
    "HOSTINGER", "NAMECHEAP", "NAME-CHEAP", "FASTLY", "BUNNY", "BACKBLAZE",
    "WASABI", "UPCLOUD", "EXOSCALE", "HOSTKEY", "TIME4VPS", "INTERSERVER",
    "LIQUIDWEB", "RAMNODE", "HOSTDARE", "GREENCLOUD", "VIRTUAL", "CLOUD",
)

RESIDENTIAL_ORG_KEYWORDS = (
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "NTT DOCOMO",
    "KDDI", "DOCOMO", "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN",
    "BIGLOBE", "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY",
    "VERIZON", "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE",
    "DEUTSCHE TELEKOM", "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE",
    "BT OPEN", "KOREA TELECOM", "KT CORPORATION", "SK BROADBAND", "LG POWERCOMM",
    "LG U+", "ROSTELECOM", "BEELINE", "TOT", "AIS", "TRUE", "VIETTEL",
    "VNPT", "FPT", "TELEKOM", "TELIA", "TELSTRA", "OPTUS", "SPARK", "CHORUS",
    "BRASIL TELECOM", "TELEFONICA", "CLARO", "T-MOBILE", "SPRINT", "CENTURYLINK",
    "COX", "CHARTER", "SPECTRUM", "FRONTIER", "WINDSTREAM", "MEDIACOM",
)

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)
_SSTP_LINK_RE = re.compile(r"\$sstp://(?:[^@\s]*@)?([^\s:]+):(\d{1,5})", re.I)
_TIME_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?\s*(?:UTC|Z|\+00:00)?$"
)

_CF_NETS = tuple(ipaddress.ip_network(cidr) for cidr in CLOUDFLARE_CIDRS)

# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 时间工具
# ---------------------------------------------------------------------------
def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime | None) -> str | None:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment else None


def parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    match = _TIME_RE.match(text)
    if match:
        year, month, day, hour, minute, second = match.groups()
        return datetime(
            int(year), int(month), int(day), int(hour), int(minute), int(second or 0),
            tzinfo=timezone.utc,
        )
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


def human_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off", "")


def _split_env(name: str) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return []
    return [item.strip() for item in re.split(r"[,\n]", raw) if item.strip()]


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def split_endpoint(endpoint: str) -> tuple[str, int]:
    host, port = endpoint.rsplit(":", 1)
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host, int(port)


def read_edge_hosts_file(path: str) -> str:
    """读取本机实测后固定下来的入口清单；每行一个入口，`#` 开头是注释。"""
    if not path:
        return ""
    try:
        with open(path, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle]
    except OSError:
        return ""
    return "\n".join(line for line in lines if line and not line.startswith("#"))


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in re.split(r"[,\n]", raw or ""):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def is_cloudflare_ip(host: str) -> bool:
    """判断主机是否为 Cloudflare 边缘 IP（域名无法离线判断，返回 False）。"""
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return any(address in network for network in _CF_NETS)


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


def derive_asset_url(nodes_url: str, filename: str) -> str:
    if nodes_url.endswith("nodes.txt"):
        return nodes_url[: -len("nodes.txt")] + filename
    return nodes_url.rstrip("/") + "/" + filename


@dataclass(frozen=True)
class Config:
    vpngate_apis: tuple[str, ...]
    vpngate_mirror: str
    worker_bases: tuple[str, ...]
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    max_candidates: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    min_success_count: int
    max_residential_per_country: int
    max_datacenter_per_country: int
    max_unknown_per_country: int
    community_sources: tuple[str, ...]
    community_max_age_hours: float
    history_ttl_hours: float
    try_443: bool
    prefer_ip: bool
    enable_intel: bool
    edge_verify: bool
    pool_url: str
    edge_probe: bool = False
    edge_probe_margin_ms: int = 700
    edge_probe_min_hold: int = 3
    edge_hosts_locked: bool = False
    # 把检测请求钉到这些 Cloudflare 入口 IP 上。留空 = 按 Worker 域名连接，
    # 那样 Worker 会在「离调用者最近」的机房执行，测出来的握手耗时和你没关系。
    check_via: tuple[str, ...] = ()

    @property
    def worker_base(self) -> str:
        """兼容 v1 的调用方。"""
        return self.worker_bases[0]

    @classmethod
    def load(cls) -> "Config":
        raw_workers = _split_env("CHECK_WORKERS")
        if not raw_workers:
            single = os.environ.get("CHECK_WORKER", "").strip()
            if not single:
                domain = os.environ.get("DOMAIN", "").strip()
                if domain:
                    single = f"https://{domain}/check?sstp=vpn:vpn@"
            raw_workers = [single]
        worker_bases = tuple(normalize_worker_base(item) for item in raw_workers if item)
        if not worker_bases:
            raise ConfigError(
                "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
                "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
                "或本地运行时设置环境变量 CHECK_WORKER。"
            )

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        if not static_raw:
            static_raw = read_edge_hosts_file(os.environ.get("EDGE_HOSTS_FILE", DEFAULT_EDGE_HOSTS_FILE))
            if static_raw:
                log("EDGE POOL", f"使用 {DEFAULT_EDGE_HOSTS_FILE} 里固定的入口清单（本机实测优选）")
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        edge_hosts_locked = bool(edge_hosts)
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        community_raw = os.environ.get("COMMUNITY_SOURCES", "").strip()
        if community_raw:
            community_sources = tuple(_split_env("COMMUNITY_SOURCES"))
        else:
            community_sources = () if "COMMUNITY_SOURCES" in os.environ else DEFAULT_COMMUNITY_SOURCES

        nodes_url = derive_nodes_url()
        pool_url_raw = os.environ.get("POOL_URL", "").strip()
        if pool_url_raw.lower() in ("none", "off", "-"):
            pool_url = ""
        else:
            pool_url = pool_url_raw or derive_asset_url(nodes_url, "pool.json")
        return cls(
            vpngate_apis=tuple(
                item for item in _split_env("VPNGATE_API") if item
            ) or DEFAULT_VPNGATE_APIS,
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_bases=worker_bases,
            concurrency=_env_int("CHECK_CONCURRENCY", 24, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1500.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 0),
            max_candidates=_env_int("MAX_CANDIDATES", 400),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=nodes_url,
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.1, minimum=0.0),
            min_success_count=_env_int("MIN_SUCCESS_COUNT", 5),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 30),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 15),
            max_unknown_per_country=_env_int("MAX_UNKNOWN_PER_COUNTRY", 5),
            community_sources=community_sources,
            community_max_age_hours=_env_float("COMMUNITY_MAX_AGE_HOURS", 72.0, minimum=1.0),
            history_ttl_hours=_env_float("HISTORY_TTL_HOURS", 48.0, minimum=1.0),
            try_443=_env_bool("SSTP_TRY_443", False),
            prefer_ip=_env_bool("PREFER_IP", False),
            enable_intel=_env_bool("ENABLE_IP_INTEL", True),
            edge_verify=_env_bool("EDGE_VERIFY", True),
            pool_url=pool_url,
            # 入口实测只在你自己的网络里才有意义：从 GitHub 机房测出来的是 CI→Cloudflare
            # 的路径，会把「对你最快」的入口筛掉。默认关闭，本机跑流水线时再开。
            edge_probe=_env_bool("EDGE_PROBE", False),
            edge_probe_margin_ms=_env_int("EDGE_PROBE_MARGIN_MS", 700),
            edge_probe_min_hold=_env_int("EDGE_PROBE_MIN_HOLD", 3, minimum=1),
            edge_hosts_locked=edge_hosts_locked,
            check_via=tuple(
                endpoint
                for endpoint in (normalize_endpoint(x) for x in _split_env("CHECK_VIA"))
                if endpoint
            ),
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        connect=retries,
        read=retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker/2.0)"})
    return session


_thread_local = threading.local()


def thread_session(concurrency: int) -> requests.Session:
    """每个线程一个 Session；requests.Session 并不是线程安全的。"""
    session = getattr(_thread_local, "session", None)
    if session is None:
        session = make_session(pool_size=max(4, min(concurrency, 32)), retries=0)
        _thread_local.session = session
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析
# ---------------------------------------------------------------------------
def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    for api_url in cfg.vpngate_apis:
        try:
            log("VPN GATE", f"获取官方 API: {api_url}")
            resp = session.get(api_url, timeout=cfg.http_timeout)
            resp.raise_for_status()
            rows = parse_csv(resp.text)
            if rows:
                log("VPN GATE", f"主源(官方 API) 获取到 {len(rows)} 个原始节点")
                return rows, "vpngate.net/api/iphone"
            raise RuntimeError("官方 API 返回 0 行数据")
        except Exception as exc:  # noqa: BLE001 - 需要继续尝试下一个地址
            log("VPN GATE", f"官方 API 获取失败: {exc}")

    try:
        log("VPN GATE", f"回退镜像: {cfg.vpngate_mirror}")
        resp = session.get(cfg.vpngate_mirror, timeout=cfg.http_timeout)
        resp.raise_for_status()
        rows = parse_mirror_json(resp.json())
        if rows:
            log("VPN GATE", f"回退源(镜像) 获取到 {len(rows)} 个原始节点")
            return rows, "github-mirror"
    except Exception as exc:  # noqa: BLE001
        log("VPN GATE", f"回退镜像也失败: {exc}")
    # 两种官方源都拿不到时不要直接退出：本机（尤其国内）经常连不上 vpngate.net，
    # 但仓库里已经发布的 pool.json 是能下载的。交给 main 判断手上还有没有候选。
    log("VPN GATE", "官方 API 与回退镜像均不可用，改用已有的候选池")
    return [], "unavailable"


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_operator = pick("operator")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "operator": cell(idx_operator),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "operator": str(server.get("operator") or "").strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 节点模型
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None
    operator: str = ""
    source: str = "api"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
            "operator": self.operator,
            "source": self.source,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]], source: str = "api") -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
                operator=(row.get("operator") or "").strip(),
                source=source,
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    seen: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        key = (node.host, node.port)
        if key in seen:
            continue
        seen.add(key)
        unique.append(node)
    return unique


def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


# ---------------------------------------------------------------------------
# 社区节点池
# ---------------------------------------------------------------------------
def parse_community_json(payload: Any, max_age_hours: float) -> list[Node]:
    if not isinstance(payload, dict):
        return []
    countries = payload.get("countries")
    if not isinstance(countries, dict):
        return []
    cutoff = now_utc() - timedelta(hours=max_age_hours)
    nodes: list[Node] = []
    for group in countries.values():
        if not isinstance(group, dict):
            continue
        for item in group.get("nodes") or []:
            if not isinstance(item, dict) or not item.get("success"):
                continue
            host = str(item.get("host") or "").strip().lower()
            port = item.get("port")
            if not host or not isinstance(port, int):
                continue
            checked = parse_time(item.get("checked_at"))
            if checked and checked < cutoff:
                continue
            nodes.append(
                Node(
                    host=host,
                    port=port,
                    ip=str(item.get("ip") or "").strip(),
                    country=str(item.get("country") or "").strip(),
                    country_code=str(item.get("country_code") or "").strip().upper(),
                    ping=item.get("ping") if isinstance(item.get("ping"), int) else None,
                    source="community",
                )
            )
    return nodes


def parse_community_text(text: str) -> list[Node]:
    nodes: list[Node] = []
    for line in text.splitlines():
        match = _SSTP_LINK_RE.search(line)
        if not match:
            continue
        host, port = match.group(1).lower(), int(match.group(2))
        if not 1 <= port <= 65535:
            continue
        nodes.append(Node(host=host, port=port, ip="", country="", country_code="", source="community"))
    return nodes


def harvest_community(cfg: Config, session: requests.Session) -> list[Node]:
    """从社区 fork 的 data.json / nodes.txt 收集候选节点（只用于发现，不代表可用）。"""
    if not cfg.community_sources:
        return []
    collected: list[Node] = []
    for url in cfg.community_sources:
        try:
            response = session.get(url, timeout=min(cfg.http_timeout, 20))
            if response.status_code != 200:
                log("COMMUNITY", f"{url} -> HTTP {response.status_code}")
                continue
            if url.lower().endswith(".json"):
                nodes = parse_community_json(response.json(), cfg.community_max_age_hours)
            else:
                nodes = parse_community_text(response.text)
            collected.extend(nodes[:800])
            log("COMMUNITY", f"{url} -> {len(nodes)} 个成功节点")
        except Exception as exc:  # noqa: BLE001 - 单个社区源失败不影响整体
            log("COMMUNITY", f"{url} 拉取失败: {type(exc).__name__}: {exc}")
    log("COMMUNITY", f"社区候选合计 {len(collected)} 条")
    return collected


# ---------------------------------------------------------------------------
# 候选池
# ---------------------------------------------------------------------------
def pool_key(host: str, ip: str, port: int) -> str:
    base = (ip or host).strip().lower()
    return f"{base}:{int(port)}"


def load_previous_pool(cfg: Config, session: requests.Session) -> dict[str, dict[str, Any]]:
    if not cfg.pool_url:
        log("POOL", "已禁用上一轮候选恢复（POOL_URL=none）")
        return {}
    urls = [cfg.pool_url, derive_asset_url(cfg.nodes_url, "data.json")]
    for url in urls:
        if not url or url.startswith("https://<"):
            continue
        try:
            response = session.get(url, timeout=min(cfg.http_timeout, 20))
            if response.status_code != 200:
                continue
            payload = response.json()
            entries = payload.get("entries") if isinstance(payload, dict) else None
            if isinstance(entries, list):
                pool: dict[str, dict[str, Any]] = {}
                for entry in entries:
                    if isinstance(entry, dict) and entry.get("host") and entry.get("port"):
                        key = str(entry.get("key") or pool_key(entry["host"], entry.get("ip") or "", entry["port"]))
                        entry["key"] = key
                        pool[key] = entry
                if pool:
                    log("POOL", f"从 {url} 恢复 {len(pool)} 条候选记录")
                    return pool
        except Exception as exc:  # noqa: BLE001
            log("POOL", f"读取上一轮候选失败 ({url}): {type(exc).__name__}")
    log("POOL", "没有可用的上一轮候选记录，按全新候选池开始")
    return {}


def build_pool(
    previous: dict[str, dict[str, Any]],
    api_nodes: Iterable[Node],
    community_nodes: Iterable[Node],
    cfg: Config,
) -> dict[str, dict[str, Any]]:
    pool: dict[str, dict[str, Any]] = {key: dict(value) for key, value in previous.items() if isinstance(value, dict)}
    moment = now_utc()

    # 同一台服务器可能以「IP:端口」或「主机名:端口」两种键出现，先建索引避免重复。
    by_host_port: dict[str, str] = {}
    by_ip_port: dict[str, str] = {}
    for pool_key_name, entry in pool.items():
        port_value = int(entry.get("port") or 0)
        by_host_port.setdefault(f"{entry.get('host')}:{port_value}", pool_key_name)
        if entry.get("ip"):
            by_ip_port.setdefault(f"{entry['ip']}:{port_value}", pool_key_name)

    def upsert(node: Node) -> None:
        port = int(node.port)
        key = pool_key(node.host, node.ip, port)
        host_port = f"{node.host}:{port}"
        ip_port = f"{node.ip}:{port}" if node.ip else ""

        existing_key = None
        if ip_port:
            existing_key = by_ip_port.get(ip_port)
        if existing_key is None:
            existing_key = by_host_port.get(host_port)
        if existing_key is None and key in pool:
            existing_key = key

        if existing_key is not None:
            entry = pool[existing_key]
            # API 数据优先：补全 IP / 国家 / 运营商
            if node.source == "api":
                entry["source"] = "api"
                entry["ip"] = node.ip or entry.get("ip", "")
                entry["country"] = node.country or entry.get("country", "")
                entry["country_code"] = node.country_code or entry.get("country_code", "")
                entry["ping"] = node.ping if node.ping is not None else entry.get("ping")
                entry["score"] = node.score if node.score is not None else entry.get("score")
            entry["host"] = entry.get("host") or node.host
            entry["key"] = existing_key
            by_host_port.setdefault(f"{entry.get('host')}:{port}", existing_key)
            if entry.get("ip"):
                by_ip_port.setdefault(f"{entry['ip']}:{port}", existing_key)
            return

        entry = {
            "key": key,
            "host": node.host,
            "ip": node.ip,
            "port": port,
            "country": node.country,
            "country_code": node.country_code,
            "operator": node.operator,
            "ping": node.ping,
            "score": node.score,
            "source": node.source,
            "first_seen": iso(moment),
            "last_checked": None,
            "last_ok": None,
            "fails": 0,
            "ok_streak": 0,
        }
        pool[key] = entry
        by_host_port.setdefault(host_port, key)
        if ip_port:
            by_ip_port.setdefault(ip_port, key)

    for node in api_nodes:
        upsert(node)
    for node in community_nodes:
        upsert(node)
    return pool


def prune_pool(pool: dict[str, dict[str, Any]], cfg: Config) -> dict[str, dict[str, Any]]:
    moment = now_utc()
    kept: dict[str, dict[str, Any]] = {}
    for key, entry in pool.items():
        last_checked = parse_time(entry.get("last_checked"))
        last_ok = parse_time(entry.get("last_ok"))
        fails = int(entry.get("fails") or 0)

        if last_checked and moment - last_checked > timedelta(days=21):
            if not last_ok or moment - last_ok > timedelta(days=10):
                continue
        if fails >= 8 and (not last_ok or moment - last_ok > timedelta(days=3)):
            continue
        entry["key"] = key
        kept[key] = entry

    if len(kept) > 6000:
        ordered = sorted(
            kept.items(),
            key=lambda kv: (kv[1].get("last_ok") or "", kv[1].get("last_checked") or "", kv[1].get("first_seen") or ""),
            reverse=True,
        )
        kept = dict(ordered[:6000])
    return kept


def select_candidates(pool: dict[str, dict[str, Any]], cfg: Config) -> list[dict[str, Any]]:
    """按「近期可用 → 官方新节点 → 从未检测 → 可重试」的顺序挑选本轮要检测的候选。"""
    moment = now_utc()
    ttl = timedelta(hours=cfg.history_ttl_hours)

    alive: list[dict[str, Any]] = []
    fresh_api: list[dict[str, Any]] = []
    fresh_other: list[dict[str, Any]] = []
    retry: list[dict[str, Any]] = []

    for entry in pool.values():
        last_ok = parse_time(entry.get("last_ok"))
        last_checked = parse_time(entry.get("last_checked"))
        if last_ok and moment - last_ok <= ttl:
            alive.append(entry)
        elif not last_checked:
            (fresh_api if entry.get("source") == "api" else fresh_other).append(entry)
        elif int(entry.get("fails") or 0) < 3:
            retry.append(entry)

    alive.sort(key=lambda e: e.get("last_ok") or "", reverse=True)
    fresh_api.sort(key=lambda e: (int(e.get("score") or 0), e.get("first_seen") or ""), reverse=True)
    fresh_other.sort(key=lambda e: e.get("first_seen") or "", reverse=True)
    retry.sort(key=lambda e: e.get("last_checked") or "")

    ordered = alive + fresh_api + fresh_other + retry
    limit = cfg.max_check_nodes if cfg.max_check_nodes > 0 else cfg.max_candidates
    if limit > 0:
        ordered = ordered[:limit]
    return ordered


def update_pool(pool: dict[str, dict[str, Any]], results: list[dict[str, Any]]) -> None:
    moment = now_utc()
    by_key = {r.get("key"): r for r in results}
    for key, entry in pool.items():
        result = by_key.get(key)
        if not result:
            continue
        entry["last_checked"] = iso(moment)
        if result.get("success"):
            entry["last_ok"] = iso(moment)
            entry["fails"] = 0
            entry["ok_streak"] = int(entry.get("ok_streak") or 0) + 1
            if result.get("endpoint"):
                entry["endpoint"] = result["endpoint"]
        else:
            entry["fails"] = int(entry.get("fails") or 0) + 1
            entry["ok_streak"] = 0


# ---------------------------------------------------------------------------
# 分类（多信号投票）
# ---------------------------------------------------------------------------
def _match_keyword(text: str, keywords: Iterable[str]) -> str | None:
    upper = (text or "").upper()
    if not upper:
        return None
    for keyword in keywords:
        if keyword in upper:
            return keyword
    return None


def _asn_number(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    text = str(value or "")
    match = re.search(r"(\d{2,7})", text)
    return int(match.group(1)) if match else None


def classify_detail(
    org: str | None,
    is_datacenter: bool | None,
    asn: Any = None,
    intel: dict[str, Any] | None = None,
) -> tuple[str, float, dict[str, Any]]:
    """返回 (分类, 置信度, 信号明细)。分类取值: residential / datacenter / unknown。"""
    signals: dict[str, Any] = {}
    dc = 0
    res = 0

    if is_datacenter is True:
        dc += 2
        signals["worker_is_hosting"] = True
    elif is_datacenter is False:
        res += 1
        signals["worker_is_hosting"] = False

    if intel:
        if intel.get("hosting") is True:
            dc += 2
            signals["ipapi_hosting"] = True
        elif intel.get("hosting") is False:
            res += 1
            signals["ipapi_hosting"] = False
        if intel.get("proxy") is True:
            dc += 1
            signals["ipapi_proxy"] = True

    asn_number = _asn_number(asn) or _asn_number((intel or {}).get("as"))
    if asn_number is not None:
        signals["asn"] = asn_number
        if asn_number in HOSTING_ASNS:
            dc += 3
            signals["asn_hosting"] = True

    asn_name = " ".join(
        str(part or "")
        for part in ((intel or {}).get("as"), (intel or {}).get("asname"), (intel or {}).get("isp"), org)
    )
    hosting_hit = _match_keyword(asn_name, HOSTING_ORG_KEYWORDS)
    if hosting_hit:
        dc += 2
        signals["org_keyword"] = hosting_hit
    else:
        residential_hit = _match_keyword(asn_name, RESIDENTIAL_ORG_KEYWORDS)
        if residential_hit:
            res += 1
            signals["org_keyword_residential"] = residential_hit

    if dc > res and dc >= 2:
        category = "datacenter"
    elif res > dc:
        category = "residential"
    elif dc == res == 0:
        category = "unknown"
    else:
        category = "unknown"

    total = dc + res
    confidence = round(max(dc, res) / total, 2) if total else 0.0
    signals["votes"] = {"datacenter": dc, "residential": res}
    return category, confidence, signals


def classify_network(
    org: str | None,
    is_datacenter: bool | None,
    asn: Any = None,
    intel: dict[str, Any] | None = None,
) -> str:
    return classify_detail(org, is_datacenter, asn, intel)[0]


def enrich_ip_intel(ips: list[str], session: requests.Session, cfg: Config) -> dict[str, dict[str, Any]]:
    """用 ip-api 批量补全 ASN / 是否机房，作为分类的第二票。"""
    if not cfg.enable_intel:
        return {}
    unique = [ip for ip in dict.fromkeys(ips) if ip and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", ip)]
    if not unique:
        return {}

    fields = "status,message,country,countryCode,city,isp,org,as,asname,hosting,proxy,query"
    result: dict[str, dict[str, Any]] = {}
    for start in range(0, min(len(unique), 300), 100):
        chunk = unique[start:start + 100]
        try:
            response = session.post(
                f"http://ip-api.com/batch?fields={fields}",
                json=chunk,
                timeout=min(cfg.http_timeout, 25),
            )
            if response.status_code != 200:
                log("IP INTEL", f"ip-api 返回 HTTP {response.status_code}")
                break
            for item in response.json() or []:
                if isinstance(item, dict) and item.get("query"):
                    result[item["query"]] = item
        except Exception as exc:  # noqa: BLE001
            log("IP INTEL", f"ip-api 查询失败: {type(exc).__name__}: {exc}")
            break
        if start + 100 < len(unique):
            time.sleep(1.5)
    log("IP INTEL", f"补全 {len(result)} / {len(unique)} 个 IP 的归属信息")
    return result


# ---------------------------------------------------------------------------
# 检测
# ---------------------------------------------------------------------------
def worker_for(host: str, cfg: Config) -> str:
    index = int(hashlib.sha1(host.encode("utf-8")).hexdigest()[:8], 16) % len(cfg.worker_bases)
    return cfg.worker_bases[index]


def build_attempts(entry: dict[str, Any], cfg: Config) -> list[tuple[str, int]]:
    """返回按优先级排列的探测目标。

    默认先用主机名（v1 验证过的路径），再用 IP 兜底；`PREFER_IP=1` 时顺序反过来。
    两者只在都有值且不同时才产生第二次尝试。`SSTP_TRY_443` 打开后再补一个 443 端口。
    """
    port = int(entry["port"])
    host = entry["host"]
    ip = (entry.get("ip") or "").strip()
    primary = ip if (cfg.prefer_ip and ip) else host
    secondary = host if primary != host else (ip or "")

    attempts: list[tuple[str, int]] = [(primary, port)]
    if secondary and secondary != primary:
        attempts.append((secondary, port))
    if cfg.try_443 and port != 443:
        attempts.append((primary, 443))
    return attempts


def _request_check(worker_base: str, host: str, port: int, cfg: Config) -> tuple[dict[str, Any] | None, str | None, str]:
    target = f"{host}:{port}"
    if cfg.check_via:
        return _request_check_via_edge(worker_base, target, cfg)
    url = worker_base + quote(target, safe="")
    try:
        response = thread_session(cfg.concurrency).get(url, timeout=cfg.check_timeout)
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        return None, f"{type(exc).__name__}: {exc}", "worker"
    if response.status_code != 200:
        kind = "worker" if response.status_code >= 500 or response.status_code == 429 else "http"
        return None, f"HTTP {response.status_code}", kind
    try:
        payload = response.json()
    except ValueError:
        return None, "Worker 返回了非 JSON 内容", "worker"
    return (payload if isinstance(payload, dict) else None), None, "ok"


def _request_check_via_edge(
    worker_base: str,
    target: str,
    cfg: Config,
) -> tuple[dict[str, Any] | None, str | None, str]:
    """把检测请求固定到指定入口 IP，让 Worker 在那个机房执行。

    入口 IP 决定请求落到哪个 Cloudflare 机房，而 Worker 就在那里执行、从那里拨 SSTP。
    想让检测结果代表你自己的线路，就得钉在你实际会用的入口上；只按域名连接时，
    Worker 会跑在「离调用者最近」的机房（CI 里就是弗吉尼亚），测出来的耗时不代表你。
    """
    edges = cfg.check_via
    start = int(hashlib.sha1(target.encode("utf-8")).hexdigest()[:8], 16) % len(edges)
    last_error = ""
    for offset in range(min(len(edges), 2)):
        edge = edges[(start + offset) % len(edges)]
        payload = _http_get_via_edge(edge, worker_base, target, cfg.check_timeout)
        if payload is not None:
            return payload, None, "ok"
        last_error = f"经入口 {edge} 连接 Worker 失败"
    return None, last_error, "edge"


def check_one(entry: dict[str, Any], cfg: Config) -> dict[str, Any]:
    result: dict[str, Any] = {
        "key": entry.get("key") or pool_key(entry["host"], entry.get("ip") or "", entry["port"]),
        "host": entry["host"],
        "port": int(entry["port"]),
        "ip": entry.get("ip") or "",
        "country": entry.get("country") or "",
        "country_code": (entry.get("country_code") or "").upper(),
        "operator": entry.get("operator") or "",
        "source": entry.get("source") or "api",
        "ping": entry.get("ping"),
        "score": entry.get("score"),
        "protocol": "sstp",
        "endpoint": None,
        "link": None,
        "status": "failed",
        "success": False,
        "checked_at": human_time(now_utc()),
        "exit": None,
        "latency_ms": None,
        "colo": None,
        "error": None,
        "error_kind": None,
        "worker_error": False,
        "residential": "unknown",
        "confidence": 0.0,
        "signals": {},
        "attempts": 0,
        "tried": [],
    }

    attempts = build_attempts(entry, cfg)
    for index, (host, port) in enumerate(attempts):
        result["attempts"] += 1
        result["tried"].append(f"{host}:{port}")
        payload, error, kind = _request_check(worker_for(host, cfg), host, port, cfg)
        result["error_kind"] = kind
        result["worker_error"] = kind == "worker"

        if kind != "ok" or payload is None:
            result["error"] = error
            if kind == "worker":
                continue  # Worker 侧异常，换端点再试一次
            break

        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = payload.get("responseTime")
        result["colo"] = payload.get("colo")
        if not success:
            result["error"] = payload.get("error") or payload.get("message") or "check failed"
            result["worker_error"] = False
            # 换一个目标主机再试（主机名 ↔ IP）；同主机只是换端口就没必要重复
            next_attempt = attempts[index + 1] if index + 1 < len(attempts) else None
            if next_attempt and next_attempt[0] != host:
                continue
            break

        result["error"] = None
        result["endpoint"] = f"{host}:{port}"
        result["link"] = f"sstp://vpn:vpn@{host}:{port}"
        result["exit"] = _parse_exit(payload)
        break

    return result


def _parse_exit(payload: dict[str, Any]) -> dict[str, Any] | None:
    exit_info = payload.get("exit")
    if not isinstance(exit_info, dict) or not exit_info:
        return None
    asn_info = exit_info.get("asn") or {}
    asn_number = asn_info.get("asn") if isinstance(asn_info, dict) else asn_info
    org = ""
    if isinstance(asn_info, dict):
        org = str(asn_info.get("org") or asn_info.get("name") or "")
    return {
        "ip": exit_info.get("ip"),
        "country": exit_info.get("country"),
        "country_code": exit_info.get("country_code"),
        "city": exit_info.get("city"),
        "continent": exit_info.get("continent"),
        "asn": asn_number,
        "org": org,
        "is_datacenter": exit_info.get("is_datacenter"),
        "is_proxy": exit_info.get("is_proxy"),
    }


def check_all(candidates: list[dict[str, Any]], cfg: Config) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 整体超时未完成数量)。"""
    results: list[dict[str, Any]] = []
    if not candidates:
        return results, 0

    deadline = time.monotonic() + cfg.deadline_s
    pool = ThreadPoolExecutor(max_workers=cfg.concurrency)
    futures = {pool.submit(check_one, entry, cfg): entry for entry in candidates}
    pending = set(futures)
    try:
        for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
            pending.discard(future)
            results.append(future.result())
    except TimeoutError:
        log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")
    finally:
        timed_out = 0
        for future in pending:
            entry = futures[future]
            if future.done() and not future.cancelled():
                try:
                    results.append(future.result())
                    continue
                except Exception:  # noqa: BLE001
                    pass
            future.cancel()  # 只对未开始的请求生效，已在跑的请求靠 check_timeout 收尾
            stub = {
                "key": entry.get("key") or pool_key(entry["host"], entry.get("ip") or "", entry["port"]),
                "host": entry["host"],
                "port": int(entry["port"]),
                "ip": entry.get("ip") or "",
                "country": entry.get("country") or "",
                "country_code": (entry.get("country_code") or "").upper(),
                "source": entry.get("source") or "api",
                "protocol": "sstp",
                "endpoint": None,
                "link": None,
                "status": "failed",
                "success": False,
                "checked_at": human_time(now_utc()),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "整体检测超时，未完成",
                "error_kind": "timeout",
                "worker_error": False,
                "residential": "unknown",
                "confidence": 0.0,
                "signals": {},
                "attempts": 0,
            }
            results.append(stub)
            timed_out += 1
        pool.shutdown(wait=False, cancel_futures=True)
    return results, timed_out


def run_canary(candidates: list[dict[str, Any]], cfg: Config) -> list[dict[str, Any]]:
    """先用前几个候选探一下检测通道是否可用。

    这里要区分两种失败：
      - 节点本身挂了（握手超时等）：正常，继续跑
      - Cloudflare 报 `TCP Loop detected`：检测端出口被拦，所有节点都会同样失败
    只有全部探针都命中第二种情况才提前终止，避免白跑 400 次并给出明确原因。
    """
    probes = candidates[:3]
    out: list[dict[str, Any]] = []
    for entry in probes:
        host, port = build_attempts(entry, cfg)[0]
        payload, error, kind = _request_check(worker_for(host, cfg), host, port, cfg)
        info = {
            "target": f"{host}:{port}",
            "success": bool(payload.get("success")) if payload else False,
            "colo": (payload or {}).get("colo"),
            "error": (payload or {}).get("error") or error or "",
        }
        out.append(info)
        log(
            "CANARY",
            f"{info['target']} -> success={info['success']} colo={info['colo']} "
            f"error={str(info['error'])[:90]}",
        )

    if out and not any(i["success"] for i in out) and all("loop" in str(i["error"]).lower() for i in out):
        colos = ", ".join(sorted({str(i["colo"]) for i in out if i["colo"]})) or "unknown"
        die(
            "CLOUDFLARE WORKER",
            f"检测通道被 Cloudflare 出口拦截（colo={colos}，错误：TCP Loop detected）。"
            "这是检测端所在机房的问题，不是 VPN Gate 节点的问题；"
            "换一个检测 Worker、或等下一次调度落到别的 colo 再试。本次不发布。",
        )
    return out


def summarize_failures(results: list[dict[str, Any]]) -> tuple[list[tuple[str, int]], list[tuple[str, int]]]:
    """统计失败原因与 colo，用于在日志里直接说明「为什么全红」。"""
    errors: Counter[str] = Counter()
    colos: Counter[str] = Counter()
    for result in results:
        if result.get("success"):
            continue
        message = str(result.get("error") or "unknown").strip().replace("\n", " ")[:90]
        errors[message] += 1
        colos[str(result.get("colo") or "-")] += 1
    return errors.most_common(5), colos.most_common(5)


def classify_results(results: list[dict[str, Any]], session: requests.Session, cfg: Config) -> None:
    ips = [str(r.get("ip") or "") for r in results if r.get("success")]
    intel = enrich_ip_intel(ips, session, cfg)
    for result in results:
        if not result.get("success"):
            continue
        exit_info = result.get("exit") or {}
        org = str(exit_info.get("org") or "")
        category, confidence, signals = classify_detail(
            org,
            exit_info.get("is_datacenter"),
            exit_info.get("asn"),
            intel.get(str(result.get("ip") or "")),
        )
        result["residential"] = category
        result["confidence"] = confidence
        result["signals"] = signals


# ---------------------------------------------------------------------------
# 优选入口
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def verify_edge_endpoint(endpoint: str) -> bool:
    host, port = split_endpoint(endpoint)
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def filter_edge_hosts(endpoints: Iterable[str], verify: bool = False) -> tuple[list[str], list[str]]:
    kept: list[str] = []
    dropped: list[str] = []
    seen: set[str] = set()
    for endpoint in endpoints:
        if not endpoint or endpoint in seen:
            continue
        seen.add(endpoint)
        host, _ = split_endpoint(endpoint)
        if not is_cloudflare_ip(host):
            dropped.append(endpoint)
            continue
        if verify and not verify_edge_endpoint(endpoint):
            dropped.append(endpoint)
            continue
        kept.append(endpoint)
    return kept, dropped


def _dechunk(data: bytes) -> bytes:
    """解 HTTP chunked 编码；解析失败就原样返回。"""
    out = bytearray()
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
        out += rest[:size]
        data = rest[size + 2:]
    return bytes(out)


def _http_get_via_edge(edge: str, worker_base: str, target: str, timeout: float) -> dict[str, Any] | None:
    """固定连接到一个入口 IP，但 SNI/Host 仍用 Worker 域名。

    这样才能测量「这个入口会把你送到哪个 Cloudflare 机房」，普通 requests 做不到
    （它只按 URL 里的主机名连接）。
    """
    host, port = split_endpoint(edge)
    parts = urlsplit(worker_base)
    sni = parts.hostname or ""
    if not sni:
        return None
    request_path = f"{parts.path or '/check'}?{parts.query}{quote(target, safe='')}"

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=sni) as tls:
                request = (
                    f"GET {request_path} HTTP/1.1\r\n"
                    f"Host: {sni}\r\n"
                    "User-Agent: gate-edge-probe/1.0\r\n"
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

    raw_bytes = b"".join(chunks)
    head, _, body = raw_bytes.partition(b"\r\n\r\n")
    if not body:
        return None
    if b"transfer-encoding: chunked" in head.lower():
        body = _dechunk(body)
    try:
        payload = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def probe_edges(
    endpoints: list[str],
    worker_base: str,
    target: str,
    timeout: float,
    concurrency: int = 8,
) -> list[tuple[str, int | None, str | None]]:
    """逐个入口实测一次，返回 (入口, 握手耗时, 落点 colo)。"""

    def probe(endpoint: str) -> tuple[str, int | None, str | None]:
        payload = _http_get_via_edge(endpoint, worker_base, target, timeout)
        if not payload:
            return endpoint, None, None
        response_ms = payload.get("responseTime")
        if not isinstance(response_ms, int):
            response_ms = None
        return endpoint, response_ms, payload.get("colo")

    if not endpoints:
        return []
    with ThreadPoolExecutor(max_workers=max(1, min(concurrency, len(endpoints)))) as executor:
        return list(executor.map(probe, endpoints))


def select_fast_edges(
    probes: list[tuple[str, int | None, str | None]],
    margin_ms: int = 700,
    min_hold: int = 3,
) -> tuple[list[str], list[str]]:
    """保留握手指令接近最优的入口；探测失败的、明显更慢的剔除。"""
    alive = sorted(
        ((endpoint, ms, colo) for endpoint, ms, colo in probes if ms is not None),
        key=lambda item: item[1],
    )
    dropped = [endpoint for endpoint, ms, _ in probes if ms is None]
    if not alive:
        return [], dropped

    best = alive[0][1]
    kept = [endpoint for endpoint, ms, _ in alive if ms <= best + margin_ms]
    if len(kept) < min_hold:
        kept = [endpoint for endpoint, _, _ in alive[:max(min_hold, len(kept))]]
    kept_set = set(kept)
    dropped.extend(endpoint for endpoint, _, _ in alive if endpoint not in kept_set)
    return kept, dropped


def _pick_probe_target(results: list[dict[str, Any]]) -> str | None:
    """挑一个本轮刚测活的节点当入口探针，保证探测能真正跑完握手。"""
    for node in sorted((r for r in results if r.get("success")), key=_rank_key):
        endpoint = node.get("endpoint")
        if endpoint:
            return str(endpoint)
    return None


def get_combined_edge_hosts(
    cfg: Config,
    session: requests.Session,
    probe_target: str | None = None,
) -> list[str]:
    if cfg.edge_hosts_locked:
        # 已经有本机实测固定的入口清单，就不再混入优选 API 的 IP：
        # 那些 IP 可能把你送到完全不同的机房，反而把最好的入口稀释掉。
        api_endpoints: list[str] = []
    else:
        api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined, dropped = filter_edge_hosts(
        list(cfg.edge_hosts) + api_endpoints,
        verify=cfg.edge_verify,
    )
    if dropped:
        log("EDGE POOL", f"剔除 {len(dropped)} 个非 Cloudflare 或不可达的入口: {', '.join(dropped[:6])}")
    if not combined:
        log("EDGE POOL", "过滤后为空，回退到内置 Cloudflare 入口")
        combined, _ = filter_edge_hosts([normalize_endpoint(x) or "" for x in DEFAULT_EDGE_HOSTS])
    if not combined:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")

    if cfg.edge_probe and probe_target and len(combined) > 1:
        probes = probe_edges(
            combined,
            cfg.worker_base,
            probe_target,
            timeout=min(cfg.check_timeout, 20),
        )
        ordered = sorted(probes, key=lambda item: (item[1] is None, item[1] or 0))
        log(
            "EDGE POOL",
            "入口实测(" + probe_target + "): "
            + ", ".join(f"{endpoint}={ms}ms/{colo}" for endpoint, ms, colo in ordered),
        )
        kept, gone = select_fast_edges(probes, cfg.edge_probe_margin_ms, cfg.edge_probe_min_hold)
        if kept:
            combined = kept
            log("EDGE POOL", f"按实测延迟保留 {len(kept)} 个入口，剔除 {len(gone)} 个")

    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 可用 {len(combined)} 个",
    )
    return combined


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def _rank_key(node: dict[str, Any]) -> tuple:
    category = node.get("residential")
    tier = 0 if category == "residential" else 1 if category == "datacenter" else 2
    latency = node.get("latency_ms")
    return (
        tier,
        -int(node.get("ok_streak") or 0),
        latency is None,
        latency or 0,
        int(node.get("fails") or 0),
        str(node.get("host") or ""),
    )


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    worker_host: str,
    duration_s: float,
    timed_out: int,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    extra = extra or {}
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        code = (node.get("country_code") or "").upper() or "??"
        name = node.get("country") or COUNTRY_ZH.get(code) or code
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(key=_rank_key)

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "candidates": extra.get("candidates", len(results)),
        "pool_size": extra.get("pool_size", 0),
        "community_seen": extra.get("community_seen", 0),
        "history_used": extra.get("history_used", 0),
        "sources": extra.get("sources", {}),
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": now_utc().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config, unlimited: bool = False) -> str:
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    lines: list[str] = []
    seen_links: set[str] = set()
    index = 0
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for code, group in ordered:
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        nodes = sorted(group["nodes"], key=_rank_key)
        residential = [n for n in nodes if n.get("residential") == "residential"]
        datacenter = [n for n in nodes if n.get("residential") == "datacenter"]
        unknown = [n for n in nodes if n.get("residential") not in ("residential", "datacenter")]

        cap_r = len(residential) if unlimited else cfg.max_residential_per_country
        cap_d = len(datacenter) if unlimited else cfg.max_datacenter_per_country
        cap_u = len(unknown) if unlimited else cfg.max_unknown_per_country
        chosen = residential[:cap_r] + datacenter[:cap_d] + unknown[:cap_u]

        counters = {"residential": 0, "datacenter": 0, "unknown": 0}
        for node in chosen:
            endpoint = node.get("endpoint") or f"{node['host']}:{node['port']}"
            link = f"sstp://vpn:vpn@{endpoint}"
            if link in seen_links:
                continue
            seen_links.add(link)
            kind_key = node.get("residential") if node.get("residential") in counters else "unknown"
            counters[kind_key] += 1
            kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[kind_key]
            entry = edge_hosts[index % len(edge_hosts)]
            index += 1
            lines.append(f"{entry}#{sanitize_remark(f'{name}-{kind}-{counters[kind_key]:02d}')}${link}")
    return "\n".join(lines) + ("\n" if lines else "")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def write_outputs(
    data: dict[str, Any],
    cfg: Config,
    edge_hosts: list[str],
    pool: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, str, str]:
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    atomic_write_text(data_path, json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    if pool is not None:
        pool_payload = {
            "schema_version": POOL_SCHEMA_VERSION,
            "generated_at": data.get("generated_at"),
            "entries": sorted(
                pool.values(),
                key=lambda e: (e.get("last_ok") or "", e.get("last_checked") or "", e.get("host") or ""),
                reverse=True,
            ),
        }
        atomic_write_text(
            os.path.join(cfg.public_dir, "pool.json"),
            json.dumps(pool_payload, ensure_ascii=False, separators=(",", ":")),
        )

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>out.textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>out.textContent='加载失败: '+e)</script></html>"
        )
    atomic_write_text(html_path, html)
    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    atomic_write_text(nodes_path, nodes_text)

    variants = {
        "nodes.all.txt": build_nodes_text(data, edge_hosts, cfg, unlimited=True),
        "nodes.residential.txt": _build_tier_text(data, edge_hosts, "residential"),
        "nodes.datacenter.txt": _build_tier_text(data, edge_hosts, "datacenter"),
    }
    for filename, text in variants.items():
        atomic_write_text(os.path.join(cfg.public_dir, filename), text)

    return data_path, html_path, nodes_path, nodes_text


def _build_tier_text(data: dict[str, Any], edge_hosts: list[str], tier: str) -> str:
    subset: dict[str, Any] = {"countries": {}}
    for code, group in data["countries"].items():
        nodes = [n for n in group["nodes"] if n.get("residential") == tier]
        if nodes:
            subset["countries"][code] = dict(group, nodes=nodes, count=len(nodes))
    if not subset["countries"]:
        return ""
    lines: list[str] = []
    index = 0
    seen: set[str] = set()
    for code, group in subset["countries"].items():
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        for i, node in enumerate(sorted(group["nodes"], key=_rank_key), start=1):
            endpoint = node.get("endpoint") or f"{node['host']}:{node['port']}"
            link = f"sstp://vpn:vpn@{endpoint}"
            if link in seen:
                continue
            seen.add(link)
            kind = "住宅" if tier == "residential" else "机房"
            entry = edge_hosts[index % len(edge_hosts)]
            index += 1
            lines.append(f"{entry}#{sanitize_remark(f'{name}-{kind}-{i:02d}')}${link}")
    return "\n".join(lines) + ("\n" if lines else "")


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 候选池 | {stats.get('pool_size', 0)}（本轮检测 {stats.get('candidates', 0)}）|\n",
        f"| 社区候选 | {stats.get('community_seen', 0)} |\n",
        f"| 可用 | {stats['success']} |\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 发布节点行数 | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 | 机房 |\n| :--- | ---: | ---: | ---: |\n")
        for group in top:
            rows.append(
                f"| {group['name']}（{group['code']}）| {group['count']} | "
                f"{group['residential']} | {group['datacenter']} |\n"
            )
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    session = make_session(pool_size=max(8, min(cfg.concurrency, 32)))
    log("CONFIG", f"检测地址: {cfg.worker_bases[0].rsplit('?', 1)[0]}?sstp=***（共 {len(cfg.worker_bases)} 个）")
    log(
        "CONFIG",
        f"并发 {cfg.concurrency}, 单节点超时 {cfg.check_timeout}s, 整体截止 {cfg.deadline_s}s, "
        f"单轮候选上限 {cfg.max_candidates}",
    )

    rows, source = fetch_vpngate(cfg, session)
    raw_count = len(rows)
    sstp_nodes = to_sstp_nodes(rows) if raw_count else []
    sstp_count = len(sstp_nodes)

    previous = load_previous_pool(cfg, session)
    if not sstp_nodes and not previous:
        if raw_count == 0:
            die("VPN GATE", "VPN Gate 官方 API、回退镜像和已有候选池都不可用，拒绝生成空结果")
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点，且没有已有候选池")
    if not sstp_nodes:
        log(
            "VPN GATE",
            f"官方源不可用（{source}），本轮只用已有候选池 + 社区源（历史 {len(previous)} 条）",
        )

    community = harvest_community(cfg, session)
    if community:
        community = dedupe_nodes(community)

    pool = build_pool(previous, sstp_nodes, community, cfg)
    candidates = select_candidates(pool, cfg)

    log(
        "POOL",
        f"候选池 {len(pool)} 条（官方 {len(sstp_nodes)} / 社区 {len(community)} / 历史 {len(previous)}），"
        f"本轮检测 {len(candidates)} 条",
    )

    run_canary(candidates, cfg)

    check_started = time.time()
    results, timed_out = check_all(candidates, cfg)
    elapsed = time.time() - check_started

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]

    log(
        "CLOUDFLARE WORKER",
        f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, 用时 {elapsed:.1f}s",
    )
    if failed:
        top_errors, top_colos = summarize_failures(results)
        log("CLOUDFLARE WORKER", "失败原因 Top: " + " | ".join(f"{msg} ×{n}" for msg, n in top_errors))
        log("CLOUDFLARE WORKER", "失败请求 colo 分布: " + " | ".join(f"{colo} ×{n}" for colo, n in top_colos))
        for sample in failed[:3]:
            log(
                "CLOUDFLARE WORKER",
                f"样例 {sample.get('host')}:{sample.get('port')} 尝试 {sample.get('tried')} -> "
                f"{str(sample.get('error'))[:120]}",
            )

    if candidates and not success and len(worker_errors) == len(candidates):
        die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")
    if candidates and not success:
        top_errors, top_colos = summarize_failures(results)
        hint = top_errors[0][0] if top_errors else "unknown"
        colo = top_colos[0][0] if top_colos else "-"
        die(
            "RESULT",
            f"所有节点检测失败，本次不发布（保留上一次产物）。"
            f"最常见错误：{hint}（colo={colo}）；若错误含 TCP Loop detected，属于检测端出口问题，不是节点问题。",
        )

    api_checked = [r for r in results if r.get("source") == "api"]
    api_success = [r for r in api_checked if r.get("success")]
    if api_checked:
        ratio = len(api_success) / len(api_checked)
        if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
            die(
                "RESULT",
                f"官方节点成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
                "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
            )
    if len(success) < cfg.min_success_count:
        die(
            "RESULT",
            f"可用节点只有 {len(success)} 个，低于 MIN_SUCCESS_COUNT={cfg.min_success_count}，"
            "本次不发布（保留上一次产物）",
        )

    classify_results(results, session, cfg)
    update_pool(pool, results)
    pool = prune_pool(pool, cfg)

    stability = {
        key: (int(entry.get("ok_streak") or 0), int(entry.get("fails") or 0))
        for key, entry in pool.items()
    }
    for result in results:
        streak, fails = stability.get(result.get("key"), (0, 0))
        result["ok_streak"] = streak
        result["fails"] = fails

    worker_host = urlsplit(cfg.worker_bases[0]).netloc or "unknown"
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        worker_host=worker_host,
        duration_s=time.time() - started,
        timed_out=timed_out,
        extra={
            "candidates": len(candidates),
            "pool_size": len(pool),
            "community_seen": len(community),
            "history_used": len(previous),
            "sources": {"api": len(sstp_nodes), "community": len(community), "history": len(previous)},
        },
    )

    edge_hosts = get_combined_edge_hosts(cfg, session, probe_target=_pick_probe_target(results))
    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts, pool)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    log(
        "RESULT",
        f"可用节点 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, "
        f"nodes.txt {nodes_count} 行（住宅 {data['stats']['residential_est']} / 机房 {data['stats']['datacenter_est']}）",
    )
    log("WEBSITE", f"生成 {os.path.relpath(data_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(html_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(nodes_path, REPO_DIR)}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")

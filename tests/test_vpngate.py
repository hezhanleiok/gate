import base64
from datetime import timedelta

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_apis=("http://example.invalid/api",),
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_bases=("https://worker.example.com/check?sstp=vpn:vpn@",),
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        max_candidates=400,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("104.18.17.82:443",),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        min_success_count=0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
        max_unknown_per_country=5,
        community_sources=(),
        community_max_age_hours=72.0,
        history_ttl_hours=48.0,
        try_443=False,
        prefer_ip=True,
        enable_intel=False,
        edge_verify=False,
        pool_url="none",
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


def test_split_endpoint_ipv6():
    assert vpngate.split_endpoint("[2001:db8::1]:443") == ("2001:db8::1", 443)
    assert vpngate.split_endpoint("104.18.17.82:443") == ("104.18.17.82", 443)


# ---------------------------------------------------------------------------
# Cloudflare 入口过滤
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "host,expected",
    [
        ("104.18.17.82", True),
        ("172.67.73.203", True),
        ("162.158.1.1", True),
        ("52.76.68.185", False),
        ("159.195.112.41", False),
        ("64.176.35.237", False),
        ("139.180.140.55", False),
        ("edge.example.com", False),
    ],
)
def test_is_cloudflare_ip(host, expected):
    assert vpngate.is_cloudflare_ip(host) is expected


def test_filter_edge_hosts_drops_non_cloudflare():
    kept, dropped = vpngate.filter_edge_hosts(
        [
            "104.18.17.82:443",
            "52.76.68.185:443",
            "172.67.73.203:443",
            "64.176.35.237:443",
            "104.18.17.82:443",
        ]
    )
    assert kept == ["104.18.17.82:443", "172.67.73.203:443"]
    assert dropped == ["52.76.68.185:443", "64.176.35.237:443"]


# ---------------------------------------------------------------------------
# 入口实测筛选
# ---------------------------------------------------------------------------
def test_select_fast_edges_drops_slow_and_failed():
    probes = [
        ("104.26.10.39:443", 1254, "HKG"),
        ("104.18.31.44:443", 1300, "HKG"),
        ("172.67.74.102:443", 1201, "HKG"),
        ("172.66.0.172:443", 2179, "LAX"),
        ("104.17.145.145:443", 2218, "SJC"),
        ("172.66.1.250:443", None, None),
    ]
    kept, dropped = vpngate.select_fast_edges(probes, margin_ms=700, min_hold=3)
    assert kept == ["172.67.74.102:443", "104.26.10.39:443", "104.18.31.44:443"]
    assert "172.66.0.172:443" in dropped
    assert "104.17.145.145:443" in dropped
    assert "172.66.1.250:443" in dropped


def test_select_fast_edges_keeps_minimum_when_all_close():
    probes = [
        ("a:443", 1200, "HKG"),
        ("b:443", 1250, "HKG"),
        ("c:443", 1300, "HKG"),
        ("d:443", 1350, "HKG"),
    ]
    kept, dropped = vpngate.select_fast_edges(probes, margin_ms=100, min_hold=3)
    assert len(kept) == 3
    assert dropped == ["d:443"]


def test_select_fast_edges_all_failed_returns_empty():
    kept, dropped = vpngate.select_fast_edges([("a:443", None, None), ("b:443", None, None)])
    assert kept == []
    assert len(dropped) == 2


def test_dechunk_decodes_body():
    raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    assert vpngate._dechunk(raw) == b"hello world"


def test_pick_probe_target_prefers_residential_success():
    results = [
        {"host": "dc", "port": 443, "success": True, "endpoint": "dc:443", "residential": "datacenter"},
        {"host": "res", "port": 443, "success": True, "endpoint": "res:443", "residential": "residential"},
        {"host": "dead", "port": 443, "success": False, "endpoint": None, "residential": "unknown"},
    ]
    assert vpngate._pick_probe_target(results) == "res:443"
    assert vpngate._pick_probe_target([{"success": False}]) is None


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45
    assert rows[0]["operator"] == "op"

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 社区节点池
# ---------------------------------------------------------------------------
def test_parse_community_json_filters_stale_and_failed():
    payload = {
        "countries": {
            "JP": {
                "nodes": [
                    {
                        "host": "vpn1.opengw.net",
                        "port": 1256,
                        "ip": "126.0.0.1",
                        "country": "Japan",
                        "country_code": "JP",
                        "success": True,
                        "checked_at": vpngate.human_time(vpngate.now_utc()),
                    },
                    {
                        "host": "vpn2.opengw.net",
                        "port": 443,
                        "success": True,
                        "checked_at": vpngate.human_time(vpngate.now_utc() - timedelta(days=30)),
                    },
                    {"host": "vpn3.opengw.net", "port": 443, "success": False},
                ]
            }
        }
    }
    nodes = vpngate.parse_community_json(payload, 72)
    assert [n.host for n in nodes] == ["vpn1.opengw.net"]
    assert nodes[0].source == "community"


def test_parse_community_text_extracts_sstp_links():
    text = (
        "104.18.17.82:443#日本-住宅-01$sstp://vpn:vpn@vpn1.opengw.net:1256\n"
        "garbage line\n"
        "172.67.73.203:443#KR$sstp://vpn:vpn@1.2.3.4:443\n"
    )
    nodes = vpngate.parse_community_text(text)
    assert [(n.host, n.port) for n in nodes] == [("vpn1.opengw.net", 1256), ("1.2.3.4", 443)]


# ---------------------------------------------------------------------------
# 候选池
# ---------------------------------------------------------------------------
def test_pool_merges_api_and_community_without_duplicates():
    cfg = make_config()
    api = [Node("vpn1.opengw.net", 1256, "126.0.0.1", "Japan", "JP", source="api")]
    community = [
        Node("vpn1.opengw.net", 1256, "", "Japan", "JP", source="community"),
        Node("vpn2.opengw.net", 443, "", "Japan", "JP", source="community"),
    ]
    pool = vpngate.build_pool({}, api, community, cfg)
    assert len(pool) == 2
    entry = pool[vpngate.pool_key("vpn1.opengw.net", "126.0.0.1", 1256)]
    assert entry["ip"] == "126.0.0.1"
    assert entry["source"] == "api"


def test_select_candidates_prioritizes_alive_then_api():
    cfg = make_config(max_candidates=3)
    now = vpngate.iso(vpngate.now_utc())
    pool = {
        "a:1": {"key": "a:1", "host": "a", "port": 1, "last_ok": now, "last_checked": now, "fails": 0, "source": "community"},
        "b:2": {"key": "b:2", "host": "b", "port": 2, "last_checked": None, "fails": 0, "source": "api", "score": 100},
        "c:3": {"key": "c:3", "host": "c", "port": 3, "last_checked": None, "fails": 0, "source": "community"},
        "d:4": {"key": "d:4", "host": "d", "port": 4, "last_checked": "2020-01-01T00:00:00Z", "fails": 2, "source": "community"},
    }
    selected = vpngate.select_candidates(pool, cfg)
    assert [e["key"] for e in selected] == ["a:1", "b:2", "c:3"]


def test_prune_pool_drops_repeated_failures():
    cfg = make_config()
    old = vpngate.iso(vpngate.now_utc() - timedelta(days=5))
    fresh = vpngate.iso(vpngate.now_utc())
    pool = {
        "dead:1": {"host": "dead", "port": 1, "fails": 9, "last_ok": old, "last_checked": fresh},
        "alive:2": {"host": "alive", "port": 2, "fails": 0, "last_ok": fresh, "last_checked": fresh},
    }
    pruned = vpngate.prune_pool(pool, cfg)
    assert list(pruned) == ["alive:2"]


def test_build_attempts_prefers_ip_and_falls_back_to_host():
    cfg = make_config(prefer_ip=True, try_443=True)
    entry = {"host": "vpn1.opengw.net", "ip": "126.0.0.1", "port": 1256}
    assert vpngate.build_attempts(entry, cfg) == [
        ("126.0.0.1", 1256),
        ("vpn1.opengw.net", 1256),
        ("126.0.0.1", 443),
    ]


def test_build_attempts_defaults_to_hostname_then_ip():
    """默认走 v1 验证过的主机名路径，IP 只做兜底。"""
    cfg = make_config(prefer_ip=False)
    entry = {"host": "vpn1.opengw.net", "ip": "126.0.0.1", "port": 1256}
    assert vpngate.build_attempts(entry, cfg) == [
        ("vpn1.opengw.net", 1256),
        ("126.0.0.1", 1256),
    ]


def test_build_attempts_single_target_when_no_ip():
    cfg = make_config(prefer_ip=False)
    entry = {"host": "vpn1.opengw.net", "ip": "", "port": 443}
    assert vpngate.build_attempts(entry, cfg) == [("vpn1.opengw.net", 443)]


def test_check_one_retries_alternate_host_on_failure(monkeypatch):
    cfg = make_config(prefer_ip=False)
    calls = []

    def fake_request(worker_base, host, port, config):
        calls.append(host)
        if host == "vpn1.opengw.net":
            return {"success": False, "error": "handshake timeout", "colo": "NRT"}, None, "ok"
        return {"success": True, "responseTime": 90, "colo": "NRT", "exit": {}}, None, "ok"

    monkeypatch.setattr(vpngate, "_request_check", fake_request)
    result = vpngate.check_one({"host": "vpn1.opengw.net", "ip": "126.0.0.1", "port": 1256}, cfg)

    assert calls == ["vpn1.opengw.net", "126.0.0.1"]
    assert result["success"] is True
    assert result["endpoint"] == "126.0.0.1:1256"
    assert result["attempts"] == 2


def test_check_one_stops_after_success(monkeypatch):
    cfg = make_config(prefer_ip=False)
    calls = []

    def fake_request(worker_base, host, port, config):
        calls.append(host)
        return {"success": True, "responseTime": 50, "colo": "NRT", "exit": {}}, None, "ok"

    monkeypatch.setattr(vpngate, "_request_check", fake_request)
    result = vpngate.check_one({"host": "vpn1.opengw.net", "ip": "126.0.0.1", "port": 1256}, cfg)

    assert calls == ["vpn1.opengw.net"]
    assert result["endpoint"] == "vpn1.opengw.net:1256"


def test_run_canary_aborts_when_worker_egress_blocked(monkeypatch):
    def fake_request(worker_base, host, port, config):
        return (
            {"success": False, "colo": "SIN", "error": "TCP Loop detected, contact us if this doesn't seem right."},
            None,
            "ok",
        )

    monkeypatch.setattr(vpngate, "_request_check", fake_request)
    candidates = [
        {"host": f"vpn{i}.opengw.net", "ip": f"1.1.1.{i}", "port": 443} for i in range(3)
    ]
    with pytest.raises(SystemExit) as excinfo:
        vpngate.run_canary(candidates, make_config())
    assert excinfo.value.code == 2


def test_run_canary_continues_when_failures_are_node_level(monkeypatch):
    def fake_request(worker_base, host, port, config):
        return {"success": False, "colo": "NRT", "error": "sstp handshake timeout"}, None, "ok"

    monkeypatch.setattr(vpngate, "_request_check", fake_request)
    candidates = [{"host": "a.opengw.net", "ip": "1.1.1.1", "port": 443}]
    out = vpngate.run_canary(candidates, make_config())
    assert out[0]["success"] is False
    assert out[0]["colo"] == "NRT"


def test_summarize_failures_counts_reason_and_colo():
    results = [
        {"success": False, "error": "TCP Loop detected", "colo": "SIN"},
        {"success": False, "error": "TCP Loop detected", "colo": "SIN"},
        {"success": False, "error": "timeout", "colo": "NRT"},
        {"success": True, "error": None, "colo": "NRT"},
    ]
    errors, colos = vpngate.summarize_failures(results)
    assert errors[0] == ("TCP Loop detected", 2)
    assert colos[0] == ("SIN", 2)


# ---------------------------------------------------------------------------
# 分类：多信号
# ---------------------------------------------------------------------------
def test_classify_prefers_asn_and_hosting_signal():
    category, _, signals = vpngate.classify_detail("Hosted America", False, "AS62560")
    assert category == "datacenter"
    assert signals["org_keyword"] == "HOSTED"


def test_classify_residential_when_all_signals_agree():
    intel = {"status": "success", "hosting": False, "org": "NTT EAST", "as": "AS4713 NTT"}
    category, confidence, signals = vpngate.classify_detail("NTT EAST", False, 4713, intel)
    assert category == "residential"
    assert confidence > 0
    assert signals["votes"]["datacenter"] == 0


def test_classify_unknown_without_signals():
    assert vpngate.classify_network("", None) == "unknown"
    assert vpngate.classify_network(None, None) == "unknown"


def test_classify_worker_flag_still_wins_when_asn_unknown():
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"


def test_classify_google_org_beats_worker_false_flag():
    assert vpngate.classify_network("Google LLC", False) == "datacenter"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "endpoint": "1.1.1.1:443", "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "endpoint": "1.1.1.2:443", "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "endpoint": "1.1.1.3:443", "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0] == "a.example.com:443#日本-住宅-01$sstp://vpn:vpn@1.1.1.1:443"
    assert lines[1] == "a.example.com:443#日本-机房-01$sstp://vpn:vpn@1.1.1.3:443"


def test_build_nodes_text_unlimited_ignores_caps():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg, unlimited=True)
    assert len(text.strip().splitlines()) == 3


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "endpoint": "1.1.1.1:443", "residential": "unknown", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "endpoint": "1.1.1.1:443", "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="w1.gate-runner.workers.dev",
        duration_s=12.34,
        timed_out=0,
        extra={"candidates": 8, "pool_size": 12, "community_seen": 30},
    )
    assert data["schema_version"] == 2
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    assert data["stats"]["pool_size"] == 12
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_rank_key_prefers_stable_residential():
    stable = {"residential": "residential", "latency_ms": 200, "ok_streak": 5}
    flaky = {"residential": "residential", "latency_ms": 50, "ok_streak": 0}
    dc = {"residential": "datacenter", "latency_ms": 10, "ok_streak": 9}
    assert sorted([flaky, dc, stable], key=vpngate._rank_key) == [stable, flaky, dc]


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []


def test_time_parsing_accepts_legacy_and_iso_formats():
    assert vpngate.parse_time("2026-12-06 03:14 UTC") == vpngate.parse_time("2026-12-06T03:14:00Z")
    assert vpngate.parse_time("not-a-time") is None


# ---------------------------------------------------------------------------
# 本机实测固定的入口清单（edge_hosts.txt）
# ---------------------------------------------------------------------------
def test_read_edge_hosts_file_skips_comments_and_blanks(tmp_path):
    path = tmp_path / "edge_hosts.txt"
    path.write_text("# 注释行\n104.18.17.82:443\n\n172.67.74.102:443\n", encoding="utf-8")
    raw = vpngate.read_edge_hosts_file(str(path))
    assert vpngate.parse_edge_hosts(raw) == ["104.18.17.82:443", "172.67.74.102:443"]


def test_read_edge_hosts_file_missing_returns_empty(tmp_path):
    assert vpngate.read_edge_hosts_file(str(tmp_path / "nope.txt")) == ""
    assert vpngate.read_edge_hosts_file("") == ""


def test_config_locks_edge_hosts_when_file_present(monkeypatch, tmp_path):
    (tmp_path / "edge_hosts.txt").write_text("104.18.17.82:443\n104.20.29.222:443\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CHECK_WORKER", "w1.gate-runner.workers.dev")
    monkeypatch.delenv("EDGE_HOSTS", raising=False)
    monkeypatch.delenv("HOSTS_ENTRY", raising=False)

    cfg = vpngate.Config.load()

    assert cfg.edge_hosts == ("104.18.17.82:443", "104.20.29.222:443")
    assert cfg.edge_hosts_locked is True


def test_config_without_fixed_edges_falls_back_to_defaults(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CHECK_WORKER", "w1.gate-runner.workers.dev")
    monkeypatch.delenv("EDGE_HOSTS", raising=False)
    monkeypatch.delenv("HOSTS_ENTRY", raising=False)

    cfg = vpngate.Config.load()

    assert cfg.edge_hosts_locked is False
    assert cfg.edge_hosts[0] in vpngate.DEFAULT_EDGE_HOSTS


def test_edge_probe_is_off_by_default(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CHECK_WORKER", "w1.gate-runner.workers.dev")
    monkeypatch.delenv("EDGE_PROBE", raising=False)

    assert vpngate.Config.load().edge_probe is False


def test_locked_edge_hosts_skip_optimal_api(monkeypatch):
    cfg = make_config(edge_hosts_locked=True)
    calls = []

    def fake_fetch(config, session):
        calls.append("api")
        return ["172.66.0.118:443"]

    monkeypatch.setattr(vpngate, "fetch_optimal_endpoints", fake_fetch)

    hosts = vpngate.get_combined_edge_hosts(cfg, object())

    assert calls == []
    assert hosts == ["104.18.17.82:443"]


# ---------------------------------------------------------------------------
# 检测机位：把请求钉到指定入口 IP，让 Worker 在你要用的机房里执行
# ---------------------------------------------------------------------------
def test_config_load_parses_check_via(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "abc.workers.dev")
    monkeypatch.setenv("CHECK_VIA", "104.18.31.44, 172.67.74.102:8443")
    monkeypatch.setenv("EDGE_HOSTS", "104.18.17.82:443")
    monkeypatch.delenv("CHECK_WORKERS", raising=False)

    cfg = vpngate.Config.load()

    assert cfg.check_via == ("104.18.31.44:443", "172.67.74.102:8443")


def test_config_load_check_via_empty_by_default(monkeypatch):
    monkeypatch.setenv("CHECK_WORKER", "abc.workers.dev")
    monkeypatch.delenv("CHECK_VIA", raising=False)
    monkeypatch.delenv("CHECK_WORKERS", raising=False)

    assert vpngate.Config.load().check_via == ()


def test_request_check_pins_given_edge(monkeypatch):
    cfg = make_config(check_via=("104.18.31.44:443",))
    seen = []

    def fake_edge(edge, worker_base, target, timeout):
        seen.append((edge, worker_base, target, timeout))
        return {"success": True, "responseTime": 800, "colo": "HKG"}

    monkeypatch.setattr(vpngate, "_http_get_via_edge", fake_edge)
    payload, error, kind = vpngate._request_check(
        "https://worker.example.com/check?sstp=vpn:vpn@", "vpn1.opengw.net", 443, cfg
    )

    assert kind == "ok"
    assert error is None
    assert payload["colo"] == "HKG"
    assert seen == [
        (
            "104.18.31.44:443",
            "https://worker.example.com/check?sstp=vpn:vpn@",
            "vpn1.opengw.net:443",
            5.0,
        )
    ]


def test_request_check_via_edge_falls_back_to_next_entry(monkeypatch):
    cfg = make_config(check_via=("104.18.31.44:443", "172.67.74.102:443"))
    calls = []

    def fake_edge(edge, worker_base, target, timeout):
        calls.append(edge)
        return None if len(calls) == 1 else {"success": True, "responseTime": 900}

    monkeypatch.setattr(vpngate, "_http_get_via_edge", fake_edge)
    payload, error, kind = vpngate._request_check(
        "https://worker.example.com/check?sstp=vpn:vpn@", "vpn1.opengw.net", 443, cfg
    )

    assert kind == "ok" and payload["success"] is True
    assert len(calls) == 2
    assert calls[0] != calls[1]


def test_request_check_via_edge_reports_after_two_failures(monkeypatch):
    cfg = make_config(check_via=("104.18.31.44:443", "172.67.74.102:443"))
    monkeypatch.setattr(vpngate, "_http_get_via_edge", lambda *args, **kwargs: None)

    payload, error, kind = vpngate._request_check(
        "https://worker.example.com/check?sstp=vpn:vpn@", "vpn1.opengw.net", 443, cfg
    )

    assert payload is None
    assert kind == "edge"
    assert "连接 Worker 失败" in error


def test_check_one_marks_edge_failure_without_retrying(monkeypatch):
    cfg = make_config(prefer_ip=False, check_via=("104.18.31.44:443",))
    calls = []

    def fake_request(worker_base, host, port, config):
        calls.append(host)
        return None, "经入口 104.18.31.44:443 连接 Worker 失败", "edge"

    monkeypatch.setattr(vpngate, "_request_check", fake_request)
    result = vpngate.check_one({"host": "vpn1.opengw.net", "ip": "126.0.0.1", "port": 1256}, cfg)

    assert calls == ["vpn1.opengw.net"]
    assert result["success"] is False
    assert result["error_kind"] == "edge"
    assert result["worker_error"] is False
    assert "104.18.31.44:443" in result["error"]


# ---------------------------------------------------------------------------
# 数据源降级：本机连不上 vpngate.net 时用已发布的候选池继续
# ---------------------------------------------------------------------------
def test_fetch_vpngate_degrades_instead_of_dying():
    class Boom:
        def get(self, url, timeout=None):
            raise RuntimeError("no route to host")

    rows, source = vpngate.fetch_vpngate(make_config(), Boom())

    assert rows == []
    assert source == "unavailable"

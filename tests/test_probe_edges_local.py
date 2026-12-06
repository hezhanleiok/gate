import importlib.util
from pathlib import Path

import pytest

MODULE_PATH = Path(__file__).resolve().parent.parent / "tools" / "probe_edges_local.py"


def load_module():
    spec = importlib.util.spec_from_file_location("probe_edges_local", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pel = load_module()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("104.18.31.44", "104.18.31.44:443"),
        ("104.18.31.44:8443", "104.18.31.44:8443"),
        ("https://104.18.31.44/", "104.18.31.44:443"),
        ("2606:4700::1", "[2606:4700::1]:443"),
        ("[2606:4700::1]:443", "[2606:4700::1]:443"),
        ("  ", None),
        ("1.2.3.4:abc", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert pel.normalize_endpoint(raw) == expected


def test_split_clipboard_text_accepts_mixed_separators():
    text = "104.18.31.44:443,104.20.29.222\n172.67.74.102\t2606:4700::1"
    assert pel.split_clipboard_text(text) == [
        "104.18.31.44:443",
        "104.20.29.222",
        "172.67.74.102",
        "2606:4700::1",
    ]


def test_filter_cloudflare_drops_non_cf_and_duplicates():
    kept, dropped = pel.filter_cloudflare(
        [
            "104.18.31.44:443",
            "1.2.3.4:443",
            "104.18.31.44:443",
            "[2606:4700::1]:443",
            "not-an-ip:443",
        ]
    )
    assert kept == ["104.18.31.44:443", "[2606:4700::1]:443"]
    assert sorted(dropped) == ["1.2.3.4:443", "not-an-ip:443"]


def test_write_edge_hosts_skips_probe_metadata(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    pel.write_edge_hosts(["104.18.31.44:443", "104.20.29.222:443"], "test")

    text = (tmp_path / "edge_hosts.txt").read_text(encoding="utf-8")
    assert text.endswith("104.18.31.44:443\n104.20.29.222:443\n")
    assert text.count("#") >= 2
    assert pel.read_entries_file(str(tmp_path / "edge_hosts.txt")) == [
        "104.18.31.44:443",
        "104.20.29.222:443",
    ]


def test_main_no_probe_writes_file_without_worker(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CHECK_WORKER", raising=False)
    monkeypatch.delenv("DOMAIN", raising=False)

    code = pel.main(["--entries", "104.18.31.44:443, 1.2.3.4:443", "--no-probe", "--write"])

    assert code == 0
    assert (tmp_path / "edge_hosts.txt").exists()
    assert "104.18.31.44:443" in (tmp_path / "edge_hosts.txt").read_text(encoding="utf-8")
    assert "1.2.3.4:443" not in (tmp_path / "edge_hosts.txt").read_text(encoding="utf-8")

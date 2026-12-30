"""Include the offline dashboard tests in pytest wherever Node.js 18+ is available."""

import shutil
import subprocess
from pathlib import Path

import pytest


def test_dashboard():
    node = shutil.which("node")
    if not node or int(subprocess.check_output([node, "-p", "process.versions.node.split('.')[0]"])) < 18:
        pytest.skip("Dashboard tests require Node.js 18+")
    suite = Path(__file__).with_name("dashboard.test.cjs")
    subprocess.run([node, "--test", str(suite)], check=True, timeout=30)

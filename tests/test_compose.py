import re
from pathlib import Path

COMPOSE_NPM = Path(__file__).resolve().parent.parent / "compose.npm.yaml"


def test_npm_compose_publishes_only_proxy_ports():
    text = COMPOSE_NPM.read_text(encoding="utf-8")
    assert re.search(r"(?m)^ +image: jc21/nginx-proxy-manager:\d+\.\d+\.\d+$", text)
    for port in ('"127.0.0.1:81:81"', '"80:80"', '"443:443"'):
        assert port in text
    for line in text.splitlines():
        assert ':8000"' not in line and '- "8000' not in line, line
        if line.strip().startswith('- "') and ":81" in line:
            assert "127.0.0.1:81:81" in line, line

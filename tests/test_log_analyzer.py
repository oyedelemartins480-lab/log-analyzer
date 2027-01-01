import gzip
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from log_analyzer.cli import clean, main, size
from log_analyzer.parse import Hit, parse
from log_analyzer.rules import Watcher, decode

SAMPLE = Path(__file__).parent.parent / "examples/access.log"
T0 = datetime(2026, 11, 20, tzinfo=timezone.utc)


def hit(path="/", status=200, method="GET", seconds=0, ip="192.0.2.1"):
    return Hit(ip, T0 + timedelta(seconds=seconds), method, path, status, 0, "")


def found(*hits):
    w = Watcher()
    for h in hits:
        w.see(h)
    return {(f.level, f.what): f.count for f in w.report()}


def test_parses_nginx_and_apache():
    h = parse('192.0.2.1 - ada [20/Nov/2026:10:05:00 +0100] "GET /a b?x=1 HTTP/1.1" 200 1234 "https://x.co/" "Mozilla \\"5\\""')
    assert (h.ip, h.method, h.path, h.status, h.size) == ("192.0.2.1", "GET", "/a b?x=1", 200, 1234)
    assert h.time.utcoffset() == timedelta(hours=1)
    assert parse('::1 - - [20/Nov/2026:10:05:00 +0000] "HEAD / HTTP/2.0" 304 -').size == 0


def test_garbage_is_kept_as_a_clue_and_nonsense_is_skipped():
    h = parse('192.0.2.1 - - [20/Nov/2026:10:05:00 +0000] "\\x16\\x03\\x01" 400 150 "-" "-"')
    assert h.method == "-" and found(h) == {("low", "sent something that isn't HTTP"): 1}
    assert parse("hello") is None
    assert parse('1.1.1.1 - - [99/Nov/2026:10:05:00 +0000] "GET / HTTP/1.1" 200 1') is None


@pytest.mark.parametrize("path", ["/.env", "/app/.git/config", "/backup.sql", "/wp-config.php.bak", "/%2eenv"])
def test_private_files(path):
    assert found(hit(path, 404)) == {("medium", "looked for private files"): 1}
    assert found(hit(path, 200)) == {("high", "got a private file"): 1}


@pytest.mark.parametrize("path", ["/", "/environment", "/blog/union-jobs-select-committee", "/login-help", "/docs/git", "/search?q=select+a+union", "/key-dates", "/a/../b"])
def test_ordinary_pages_are_left_alone(path):
    assert found(hit(path)) == {}


def test_attacks_hidden_by_encoding():
    assert decode("/%252e%252e/%252e%252e/x") == "/../../x"
    assert ("medium", "tried to escape the web folder") in found(hit("/s/%252e%252e/%252e%252e/etc/passwd", 400))
    assert ("medium", "tried to inject code") in found(hit("/p?id=1+UNION+ALL+SELECT+1", 400))


def login(n, status=401, gap=2, start=0):
    return [hit("/login", status, "POST", start + i * gap) for i in range(n)]


def test_password_guessing():
    assert found(*login(9)) == {}
    assert found(*login(25)) == {("medium", "guessed passwords"): 25}
    assert found(*login(25, gap=60)) == {}  # 25 in 25 minutes is a forgetful office
    many = [hit("/login", 401, "POST", i, ip=f"192.0.2.{i}") for i in range(30)]
    assert found(*many) == {}


def test_success_after_guessing_is_the_alarm():
    got = found(*login(20), hit("/login", 302, "POST", 60))
    assert got[("high", "got in after guessing passwords")] == 1
    assert found(*login(2), hit("/login", 302, "POST", 60)) == {}
    assert ("high", "got in after guessing passwords") not in found(*login(20), hit("/login", 302, "POST", 9999))


def test_log_text_cannot_control_the_terminal():
    assert clean("/\x1b[2J\x07x") == "/\\x1b[2J\\x07x"
    assert len(clean("a" * 500)) == 70


def test_size():
    assert [size(n) for n in (5, 1500, 2_000_000)] == ["5 B", "1.5 KB", "2.0 MB"]


def test_cli(tmp_path, capsys):
    assert main([str(SAMPLE)]) == 0
    out = capsys.readouterr().out
    assert "HIGH   203.0.113.66 got in after guessing passwords" in out and "192.0.2.14 " not in out
    assert main([str(SAMPLE), "--fail-on", "high"]) == 1
    gz = tmp_path / "a.log.gz"
    gz.write_bytes(gzip.compress(SAMPLE.read_bytes()))
    capsys.readouterr()
    main([str(gz), "--json"])
    assert json.loads(capsys.readouterr().out)["findings"][0]["level"] == "high"
    (tmp_path / "x").write_text("nope\n")
    assert main([str(tmp_path / "x")]) == 2 and main([str(tmp_path / "none")]) == 2


def test_truncated_gzip_is_reported_not_crashed(tmp_path):
    path = tmp_path / "cut.log.gz"
    path.write_bytes(gzip.compress(SAMPLE.read_bytes())[:-20])
    assert main([str(path)]) == 2

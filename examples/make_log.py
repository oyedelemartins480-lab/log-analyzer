"""Write examples/access.log: an invented day, with a few unwelcome guests.

The addresses come from ranges reserved for documentation, so they belong to nobody.
"""
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

rng = random.Random(4)
lagos = timezone(timedelta(hours=1))
day = datetime(2026, 11, 20, tzinfo=lagos)
PAGES = {"/": 30, "/products": 22, "/products/kettle": 12, "/about": 6, "/static/app.css": 25, "/static/logo.svg": 20, "/cart": 8, "/old-blog": 2}
BROWSER = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/142.0 Mobile Safari/537.36"
rows = []


def add(when, ip, request, status, size=512, agent=BROWSER):
    rows.append((when, f'{ip} - - [{when:%d/%b/%Y:%H:%M:%S %z}] "{request}" {status} {size} "-" "{agent}"'))


for _ in range(2400):
    when = day + timedelta(hours=min(23.9, max(0, rng.gauss(15, 4.5))), seconds=rng.random() * 60)
    page = rng.choices(list(PAGES), PAGES.values())[0]
    add(when, f"192.0.2.{rng.randint(1, 180)}", f"GET {page} HTTP/1.1", 404 if page == "/old-blog" else 200, rng.randint(400, 60_000))
for i in range(46):  # guesses passwords, and one works
    add(day + timedelta(hours=3, seconds=i * 4), "203.0.113.66", "POST /login HTTP/1.1", 302 if i == 45 else 401, 210, "python-requests/2.32")
for i, path in enumerate(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.sql", "/wp-admin/"]):
    add(day + timedelta(hours=4, seconds=i), "198.51.100.23", f"GET {path} HTTP/1.1", 404, 150, "curl/8.5.0")
add(day + timedelta(hours=5), "198.51.100.77", "GET /products?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1", 400, 150, "sqlmap/1.8")
add(day + timedelta(hours=5, seconds=9), "198.51.100.77", "GET /static/%252e%252e/%252e%252e/%252e%252e/etc/passwd HTTP/1.1", 400, 150, "sqlmap/1.8")
for i in range(3):  # a real person who forgot their password
    add(day + timedelta(hours=10, seconds=i * 20), "192.0.2.14", "POST /login HTTP/1.1", 401 if i < 2 else 302, 210)
Path(__file__).with_name("access.log").write_text("\n".join(line for _, line in sorted(rows)) + "\n")

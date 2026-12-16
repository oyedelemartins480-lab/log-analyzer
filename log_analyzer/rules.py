"""What suspicious looks like. Each rule explains itself, so you can disagree with it."""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

from .parse import Hit

# Files that should never be reachable. Someone asking is checking whether you slipped up.
SECRETS = re.compile(r"/\.(?:env|git|aws|ssh|svn|htpasswd)\b|/(?:wp-config|config)\.(?:php|json|ya?ml)(?:\.|~|$)|\.(?:sql|bak|pem|key)$|/id_rsa", re.I)
# Admin pages of software most sites don't run.
PROBES = re.compile(r"/(?:wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|pma|adminer|cgi-bin|actuator|server-status|vendor/phpunit)", re.I)
INJECTION = re.compile(r"\bunion\b[\s(/*!]+(?:(?:all|distinct)\b[\s(/*!]*)?select\b|'\s*or\s*'?\d*'?\s*=|\bsleep\s*\(\s*\d|<script\b|\bonerror\s*=|\$\{jndi:", re.I)
TRAVERSAL = re.compile(r"(?:\.\./){2,}|/etc/passwd")
LOGIN = re.compile(r"/(?:log-?in|sign-?in|auth|token|session)s?(?:[/.?]|$)", re.I)

WINDOW, FAILURES = timedelta(minutes=5), 10
ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    level: str
    ip: str
    what: str
    count: int = 0
    example: str = ""
    first: datetime | None = None
    last: datetime | None = None


@dataclass
class Visitor:
    recent_failures: deque = field(default_factory=deque)
    guessing: bool = False


def decode(path: str) -> str:
    """Undo %2e%2e tricks. Twice, because %252e is a common way to hide one."""
    return unquote_plus(unquote_plus(path)).replace("\\", "/")


class Watcher:
    def __init__(self):
        self.findings: dict[tuple[str, str], Finding] = {}
        self.visitors: dict[str, Visitor] = defaultdict(Visitor)

    def _note(self, level: str, hit: Hit, what: str, count: int = 1) -> None:
        f = self.findings.setdefault((hit.ip, what), Finding(level, hit.ip, what, example=f"{hit.method} {hit.path}", first=hit.time))
        if ORDER[level] < ORDER[f.level]:
            f.level, f.example = level, f"{hit.method} {hit.path}"
        f.count += count
        f.last = hit.time

    def see(self, hit: Hit) -> None:
        path = decode(hit.path)
        worked = 200 <= hit.status < 300

        if SECRETS.search(path.split("?")[0]):
            # The answer matters more than the question. 404 is noise; 200 is an emergency.
            self._note("high" if worked else "medium", hit, "got a private file" if worked else "looked for private files")
        elif PROBES.search(path):
            self._note("low", hit, "looked for admin pages")
        if INJECTION.search(path):
            self._note("medium", hit, "tried to inject code")
        if TRAVERSAL.search(path):
            self._note("medium", hit, "tried to escape the web folder")
        if hit.method == "-":
            self._note("low", hit, "sent something that isn't HTTP")

        if hit.method == "POST" and LOGIN.search(path):
            v = self.visitors[hit.ip]
            while v.recent_failures and hit.time - v.recent_failures[0] > WINDOW:
                v.recent_failures.popleft()
            if hit.status in (400, 401, 403, 422, 429):
                v.recent_failures.append(hit.time)
                if v.guessing:
                    self._note("medium", hit, "guessed passwords")
                elif len(v.recent_failures) >= FAILURES:
                    v.guessing = True
                    self._note("medium", hit, "guessed passwords", len(v.recent_failures))
            elif hit.status < 400:
                if len(v.recent_failures) >= FAILURES:
                    self._note("high", hit, "got in after guessing passwords")
                v.recent_failures.clear()
                v.guessing = False

    def report(self) -> list[Finding]:
        return sorted(self.findings.values(), key=lambda f: (ORDER[f.level], -f.count, f.ip))

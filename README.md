<p align="center"><img src="assets/banner.svg" alt="log-analyzer" width="100%"></p>

[![CI](https://github.com/oyedelemartins480-lab/log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/oyedelemartins480-lab/log-analyzer/actions/workflows/ci.yml) ![Python 3.10+](https://img.shields.io/badge/Python%203.10%2B-5eead4?style=flat&labelColor=0e131b) ![nginx + Apache](https://img.shields.io/badge/nginx%20%2B%20Apache-5eead4?style=flat&labelColor=0e131b) ![zero dependencies](https://img.shields.io/badge/zero%20dependencies-5eead4?style=flat&labelColor=0e131b) [![MIT](https://img.shields.io/badge/licence-MIT-8b98a9?style=flat)](LICENSE)

Put a server on the internet and strangers start trying the doors within hours. It's all in your access log, between thousands of ordinary lines nobody reads.

```console
$ log-analyzer examples/access.log -n 4
2,457 requests from 183 addresses, 73.6 MB sent
20 Nov 00:00 to 20 Nov 23:54

2xx 96%   3xx 0%   4xx 4%

By hour     ▂▁▁▂▂▃▃▄▅▇▇██▇▆▅▅▃▃▂▃  (midnight to 11pm)

Popular
     553  /
     473  /static/app.css
     443  /products
     401  /static/logo.svg

Not found
      42  /old-blog
       1  /.env
       1  /.git/config
       1  /wp-login.php

Worth a look
  HIGH   203.0.113.66 got in after guessing passwords, 1 time
         POST /login
  MEDIUM 203.0.113.66 guessed passwords, 45 times
         POST /login
  MEDIUM 198.51.100.23 looked for private files, 3 times
         GET /.env
  MEDIUM 198.51.100.77 tried to inject code, 1 time
         GET /products?id=1%20UNION%20SELECT%20password%20FROM%20users
  MEDIUM 198.51.100.77 tried to escape the web folder, 1 time
         GET /static/%252e%252e/%252e%252e/%252e%252e/etc/passwd
  LOW    198.51.100.23 looked for admin pages, 3 times
         GET /wp-login.php
```

The HIGH line is the one to act on. Someone failed 45 logins in three minutes, and then one worked. The log is [invented](examples/make_log.py), with addresses reserved for documentation.

## Install

```bash
pip install git+https://github.com/oyedelemartins480-lab/log-analyzer
```

```bash
log-analyzer /var/log/nginx/access.log
log-analyzer /var/log/nginx/access.log*        # old ones too, .gz included
log-analyzer access.log --json
log-analyzer access.log --fail-on high         # for a daily job that should shout
```

It reads the standard format that nginx and Apache both write. Files are read one line at a time, so a large log won't fill your memory.

## What it looks for

| Finding | Level | Why |
| --- | --- | --- |
| Got a private file, such as `/.env` | **high** | Your server *answered*. Change those passwords now |
| Got in after guessing passwords | **high** | 10 or more failures in five minutes, then a success |
| Looked for private files | medium | Same request, but you said no |
| Guessed passwords | medium | 10 or more failed logins in five minutes |
| Tried to inject code, or escape the web folder | medium | Includes attempts hidden with `%252e` |
| Looked for admin pages | low | Robots do this to everyone, all day |

The important idea is that **the answer matters more than the question.** Everybody gets asked for `/.env`. It only matters if you handed it over.

## What to do about it

- **Private file served:** block it, then treat every key inside as stolen and replace it.
- **Someone got in:** end that account's sessions, reset its password, and look at what it did.
- **Lots of guessing:** rate limit the login page and add two-step login. [fail2ban](https://github.com/fail2ban/fail2ban) can block repeat offenders automatically.
- **Low findings:** nothing. Keep your software updated and move on.

## What it can't see

- **Anything in the body of a request.** Access logs record the address, not the form. An attack sent by POST looks normal here.
- **Guessing spread over many addresses.** It counts per address.
- **Real visitors behind a proxy.** If every line shows the same address, set up `real_ip` in nginx first.
- **Logins that answer 200 when they fail.** The rule relies on your app sending 401 or similar.

It's a fast first look, not a security product.

## A detail you might not expect

Attackers choose what goes in your log. A request can contain invisible codes that clear your screen or disguise the line above when you print it. Those are shown as `\x1b` here, and never sent to your terminal.

## Licence

MIT. See [LICENSE](LICENSE).

---

Built by [Martins Oyedele](https://wmars.live) in Lagos, Nigeria.

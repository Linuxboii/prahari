# prahari

Find attacks in web server access logs and rank the clients behind them.

**Hat:** Blue (detection and incident response)

## The name

*Prahari* (प्रहरी) is Sanskrit for "sentinel", the guard who keeps watch at the gate.

## Why

When a site misbehaves, the access log usually holds the answer, buried under normal traffic. `prahari` reads Nginx and Apache logs, picks out requests that look like attacks, groups them by client, and points out the ones your server **answered with a 2xx**. Those are the ones to look at first.

## Features

- Reads common and combined log formats, plain or `.gz`, from files or stdin.
- Undoes up to three layers of URL encoding before matching, so `%252e%252e%252f` is seen as `../`.
- Checks the User-Agent and Referer for Log4Shell, command and SQL injection, not only the URL.
- Counts bursts of 401, 403 and 404 responses, which catches directory brute forcing with no known payload.
- Prints bare IPs with `--ips-only`, ready for a firewall set.
- Replaces control characters before printing, so a hostile log line cannot send escape codes to your terminal.

## Install

Python 3.11 or newer, standard library only.

```sh
git clone https://github.com/Linuxboii/prahari
cd prahari
pip install .
```

Or run it from the checkout without installing: `python -m prahari --help`.

## Usage

```sh
prahari /var/log/nginx/access.log                   # one log
prahari /var/log/nginx/access.log*                  # rotated logs, .gz included
ssh web1 cat /var/log/nginx/access.log | prahari -  # remote log
prahari access.log --ips-only > suspects.txt        # feed another tool
prahari access.log --burst 50 --window 30           # tune burst detection
prahari access.log --json | jq '.flagged[].ip'      # script it
```

| Option | Meaning | Default |
| --- | --- | --- |
| `--min-score N` | Score at which a client is flagged | 5 |
| `--burst N` | Number of 401/403/404 responses that counts as a burst | 20 |
| `--window S` | Burst window in seconds | 60 |
| `--top N` | Clients shown in the text report | 20 |
| `--ips-only` | Flagged IPs, one per line | off |
| `--json` | Full report as JSON | off |

## Sample output

This is a real run against [`examples/access.log`](examples/access.log):

```console
$ prahari examples/access.log
8 requests, 5 clients, 3 flagged, 0 unparsed

CLIENT       SCORE  REQS  4XX  FIRST SEEN           CATEGORIES
-----------  -----  ----  ---  -------------------  -----------------------------
203.0.113.9  18     2     0    2026-12-14 09:02:11  sqli:2, scanner-agent:2
192.0.2.140  10     1     0    2026-12-14 09:07:00  log4shell:1
192.0.2.77   8      2     2    2026-12-14 09:05:40  sensitive-file:1, traversal:1

203.0.113.9
  sqli            /item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users
  scanner-agent   /item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users
  ANSWERED 200    sqli, 48211 bytes: /item?id=1'%20or%20'1'='1

192.0.2.140
  log4shell       /
  ANSWERED 200    log4shell, 5120 bytes: /

192.0.2.77
  sensitive-file  /.env
  traversal       /download?f=%252e%252e%252f%252e%252e%252fetc/passwd
$ echo $?
1
```

The line `ANSWERED 200` with 48211 bytes is the finding that matters: an injection attempt received a large successful response. The blog post `/blog/how-to-select-a-union` was not flagged.

## What it detects

| Category | Weight | Examples |
| --- | --- | --- |
| `log4shell` | 10 | `${jndi:ldap://...}`, including nested lookups |
| `rce` | 8 | `;id`, `$(curl ...)`, `php://input` |
| `sqli` | 5 | `UNION SELECT`, `' or '1'='1`, `sleep(5)` |
| `traversal` | 5 | `../../`, `/etc/passwd`, `/proc/self/` |
| `ssrf` | 5 | Cloud metadata addresses, `gopher://` |
| `error-burst` | 5 once | Many 401/403/404 responses in the window |
| `scanner-agent` | 4 | sqlmap, Nikto, Nuclei, ffuf and similar |
| `xss` | 3 | `<script`, `onerror=` |
| `sensitive-file` | 3 | `/.env`, `/.git`, `*.sql`, `*.bak` |
| `admin-probe` | 1 | `/wp-login.php`, `/phpmyadmin` |

Each matching request adds its weight to the client's score.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No client reached the score |
| 1 | At least one client was flagged |
| 2 | File error, or no line could be parsed |

## Limitations

- Access logs do not contain POST bodies, so payloads sent there are invisible.
- A 2xx answer means the request was served, not that the attack worked. Confirm by hand.
- Behind a proxy, log the real client address, or every request will appear to come from the proxy.
- Pattern matching can be evaded and can misfire. Treat the result as triage, not as a verdict.

## Responsible use

Use it only on systems and data you own or are authorised to assess.

## Tests

```sh
python -m unittest
```

## License

MIT. See [LICENSE](LICENSE).

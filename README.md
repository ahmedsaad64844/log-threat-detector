# log-threat-detector

Reads authentication logs and reports the patterns that matter: brute force,
credential stuffing, distributed guessing, logins outside working hours and
impossible travel. Rules are small classes with configurable thresholds, so a
new detection is a new file rather than a change to the engine.

Python 3.9 or newer, standard library only.

## Quick start

```
python -m log_threat_detector data/sample_auth.log --geo data/geoip_sample.json
```

```
log-threat-detector 0.1.0
Source : data/sample_auth.log (sshd)
Events : 56 parsed, 2 skipped
Rules  : brute_force, credential_stuffing, distributed_brute_force, impossible_travel, off_hours
Run at : 2027-01-01T15:31:14Z

Summary: 4 high, 0 medium, 1 low, 0 info

Alerts
------
HIGH   brute_force              Successful login after repeated failures
       alice failed 8 times against alice from 203.0.113.5 between 10:10:00 and 10:10:42 and then succeeded.
       - 2027-01-01 10:10:00 alice@203.0.113.5 failure
       - 2027-01-01 10:10:06 alice@203.0.113.5 failure
       - 2027-01-01 10:10:12 alice@203.0.113.5 failure
       - 2027-01-01 10:10:18 alice@203.0.113.5 failure
       - 2027-01-01 10:10:24 alice@203.0.113.5 failure
       - 2027-01-01 10:10:30 alice@203.0.113.5 failure
       - ... and 3 more event(s)
       action: Treat the account as compromised: rotate its credentials, revoke its sessions, and block or challenge the source address.

HIGH   credential_stuffing      Credential stuffing pattern
       198.51.100.77 tried 14 distinct accounts in 15 minutes with 0 success(es).

HIGH   distributed_brute_force  Distributed brute force against one account
       root was attacked from 12 addresses in 60 minutes, at most 2 attempts each.

HIGH   impossible_travel        Impossible travel between two logins
       carol signed in from London (203.0.113.9) and then from Tokyo (192.0.2.44) 1.0 hours later, 9559 km apart, which needs 9559 km/h.

LOW    off_hours                Login outside working hours
       bob signed in 1 time(s) outside 07:00-19:00 on 2027-01-01 (UTC).
```

The full report is in `examples/sample-report.txt`, and the log it was produced
from is `data/sample_auth.log`.

## Rules

| Rule | What it looks for | Defaults |
| --- | --- | --- |
| `brute_force` | Repeated failures from one address against one account inside a window; a success after them raises the severity to high | `threshold=5`, `window_minutes=10` |
| `credential_stuffing` | One address trying many accounts in a short window with a low success rate, which is a leaked list rather than a mistyped password | `window_minutes=15`, `min_accounts=10`, `max_success_ratio=0.2` |
| `distributed_brute_force` | Many addresses against one account, few attempts each, which per-source thresholds never see | `window_minutes=60`, `min_sources=10`, `max_failures_per_source=3` |
| `off_hours` | Successful logins outside the working window, optionally weekdays only, in a chosen timezone | `start_hour=7`, `end_hour=19`, `weekdays_only=true`, `timezone=UTC` |
| `impossible_travel` | Consecutive successful logins too far apart for the time between them at a top speed | `max_speed_kmh=900`, `min_distance_km=100` |

```
$ log-threat-detector --list-rules
brute_force              Brute force
                         Repeated authentication failures from one source address against one account inside a short window, and any success that follows them.
                         defaults: {"threshold": 5, "window_minutes": 10}
...
```

Every alert carries the events behind it, a one line summary, a recommended
action and the numbers the rule used in `details`, so a report can be checked
rather than trusted.

## Log formats

`--format auto` (the default) picks the format from the file:

* `sshd` - OpenSSH lines with or without a syslog prefix. Handles
  `Failed password`, `Failed password for invalid user`, `Accepted password`,
  `Accepted publickey`, `Invalid user` and `maximum authentication attempts
  exceeded`. Syslog lines carry no year, so `--year` sets one (default: the
  current year).
* `json` - one JSON object per line, with the usual key aliases:
  `timestamp`/`ts`/`time`, `user`/`username`, `source_ip`/`src_ip`/`ip`,
  `result`/`status`/`outcome`. Epoch timestamps are accepted.
* `generic` - `key=value` lines such as
  `ts=2027-01-01T10:00:00Z user=alice src=203.0.113.5 result=failure`.

Lines that do not parse are counted as skipped and do not stop the run.

## Configuration

Thresholds live in a JSON file passed with `--config`:

```json
{
  "rules": {
    "brute_force": {"threshold": 8, "window_minutes": 15},
    "off_hours": {"start_hour": 8, "end_hour": 18, "timezone": "Africa/Cairo"}
  },
  "disabled": ["impossible_travel"]
}
```

`enabled` restricts the run to the rules named there; `--enable` and `--disable`
do the same from the command line. `data/sample-config.json` holds a working
example.

## Geolocation

`impossible_travel` needs coordinates and the tool ships no location database.
Pass `--geo` a JSON map of address or network to a point:

```json
{
  "203.0.113.9": {"lat": 51.5074, "lon": -0.1278, "country": "GB", "label": "London"},
  "192.0.2.0/24": {"lat": 48.8566, "lon": 2.3522, "country": "FR", "label": "Paris"}
}
```

Exact addresses win over networks and the most specific network wins. Addresses
with no entry are treated as unknown and the pair is skipped, so the rule stays
silent rather than guessing. Distance is the great-circle distance, and the
implied speed is that distance divided by the time between the two logins.

## Extending

A rule is a class with an id, defaults and an `evaluate` method. Drop it in
`log_threat_detector/rules/`, import it in `rules/__init__.py`, and it is
registered:

```python
from ..engine import Alert, Rule, register


@register
class NewDevice(Rule):
    id = "new_device"
    name = "New device"
    description = "A successful login from an address never seen for that account."
    default_config = {"lookback_days": 30}

    def evaluate(self, events, context):
        alerts = []
        seen = {}
        for event in events:
            if not event.is_success:
                continue
            known = seen.setdefault(event.user, set())
            if event.source_ip not in known and known:
                alerts.append(
                    Alert(
                        rule_id=self.id,
                        title="Login from a new address",
                        severity="medium",
                        summary="%s signed in from a new address %s." % (event.user, event.source_ip),
                        events=[event],
                        recommendation="Confirm the login with the account owner.",
                    )
                )
            known.add(event.source_ip)
        return alerts
```

Rules receive every event sorted by time and a `RuleContext` with the geo
provider, so a rule can look up whatever it needs without touching the engine. A
rule that raises is recorded in the report's errors and the remaining rules
still run.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No alert at or above `--fail-on` (default `high`) |
| `1` | At least one alert at or above `--fail-on` |
| `2` | Usage error |

```yaml
- name: Authentication log review
  run: log-threat-detector /var/log/auth.log --geo geoip.json --fail-on high
```

## JSON output

```json
{
  "source": "data/sample_auth.log",
  "format": "sshd",
  "events_parsed": 56,
  "events_skipped": 2,
  "rules": ["brute_force", "credential_stuffing", "distributed_brute_force", "impossible_travel", "off_hours"],
  "counts": {"high": 4, "medium": 0, "low": 1, "info": 0},
  "alerts": [
    {
      "rule": "impossible_travel",
      "title": "Impossible travel between two logins",
      "severity": "high",
      "summary": "carol signed in from London (203.0.113.9) and then from Tokyo (192.0.2.44) 1.0 hours later, 9559 km apart, which needs 9559 km/h.",
      "details": {"distance_km": 9558.6, "hours_between": 1.0, "implied_speed_kmh": 9558.6},
      "recommendation": "Treat the session as hijacked until proven otherwise: ...",
      "events": [
        {"timestamp": "2027-01-01T11:00:00+00:00", "user": "carol", "source_ip": "203.0.113.9", "outcome": "success"},
        {"timestamp": "2027-01-01T12:00:00+00:00", "user": "carol", "source_ip": "192.0.2.44", "outcome": "success"}
      ]
    }
  ],
  "errors": []
}
```

## Tests

```
python -m unittest discover -s tests -t . -v
```

Sixty-seven tests cover the three parsers, the window helper, the geo lookup and
distance, every rule (positive, negative and configured thresholds), the engine
and the CLI. No network access and no fixture generation is needed: the sample
log in `data/` is the input for the end-to-end tests.

## Limitations

* It reads a file, not a live stream. For continuous use, run it from cron or a
  log shipper over the rotated files.
* It has no reputation data: it judges behaviour inside the log, not whether an
  address is known bad.
* `off_hours` and `impossible_travel` are only as good as the configuration.
  Set `timezone` and the working window per environment, and treat a travel
  alert as a lead, not a conclusion.
* Baseline rules assume one shared clock: timestamps are compared as given, and
  syslog lines without a year are assigned the current one.

## Layout

```
log_threat_detector/
  cli.py        argument parsing, report output, exit codes
  parsers.py    sshd, json and key=value parsers, format detection
  events.py     the normalised AuthEvent
  engine.py     Rule base class, registry, Alert, Engine
  geo.py        offline geo lookup and great-circle distance
  windows.py    sliding window helper
  report.py     text and JSON renderers
  rules/        brute_force, credential_stuffing, distributed_brute_force,
                off_hours, impossible_travel
```

## Licence

MIT. See [LICENSE](LICENSE).

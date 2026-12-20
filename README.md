# Kashif API

**A leaked key is found, judged and replaced before anyone can use it.** Kashif (كاشف, Arabic for "the one who
uncovers") reads code for leaked secrets, watches who uses the company's keys, works out what a thief could reach,
and weighs what is cheaper: to switch a key off now, to replace it without a gap, or to wait for a quiet hour. It acts
alone inside limits that people set, and asks for everything else.

This repository is the backend: Python, FastAPI, PostgreSQL, NumPy.
Web app (Next.js): **[Autonomous-Cyber-Threat-Secret-Leak-Detection-Engine-fe](https://github.com/vaseem148/Autonomous-Cyber-Threat-Secret-Leak-Detection-Engine-fe)**

> The demo company "Falaj Delivery" is simulated: its code, its keys, its thieves. That is the point. In a simulated
> company the truth is known, so every alarm and every decision can be graded. A real company never learns which thefts
> it missed.

## Contents

[What it does](#what-it-does) · [The result in numbers](#the-result-in-numbers) · [Architecture](#architecture) ·
[Quick start](#quick-start) · [Is it a secret?](#1-is-it-a-real-secret) · [Is a stranger using it?](#2-is-a-stranger-using-the-key) ·
[What can they reach?](#3-what-does-the-key-open) · [What to do?](#4-revoke-replace-or-wait) ·
[Who decides](#who-decides) · [Your own company](#connect-your-own-code-and-logs) · [Security](#security) ·
[The simulator](#the-simulated-company) · [Tests](#tests) · [Deploy](#deploy) · [Limits](#limits)

## What it does

- **Finds** secrets of more than 30 providers in files, in commits and in what was deleted later, also behind base64, hex,
  Kubernetes secrets and joined strings. A model says how sure it is, and which words and shapes made it think so.
- **Watches** every key. When somebody new uses one, the evidence for a thief is added up hour by hour, with a limit on
  false alarms that holds for all keys together.
- **Follows** the doors that a key opens, and the keys that lie behind them, and puts a price on the result.
- **Decides** between three options by expected cost, shows the sum, and carries it out: make a second key, switch the
  services one by one, look at the log, switch the old key off.
- **Sets traps**: decoy keys that open nothing. Whoever tries one is reported within a second, and cannot have done so
  by accident.
- **Keeps a record** of every decision in a chain of hashes, which shows if somebody changed it afterwards.
- **Grades itself** against the truth of the simulated company, next to the rules that are common today.

## The result in numbers

Twenty weeks of the demo company: 3,895 commits, 36 keys, 11 services. For the first eight weeks nobody watched;
then Kashif was installed. `/api/workspaces/{id}/accuracy` calculates these tables from the database.

**Findings.** 66 real secrets and 636 strings that only look like one: examples from documentation, test data,
hashes, public keys.

| | Right when it reports | Finds | False reports |
| --- | ---: | ---: | ---: |
| A list of patterns | 10.9% | 80.3% | 431 |
| Patterns with an entropy limit | 11.7% | 80.3% | 399 |
| **Kashif** | **92.7%** | **95.5%** | **5** |

**Alarms.** 8 stolen keys were used while Kashif watched.

| | Thefts noticed | After | False alarms a month |
| --- | ---: | ---: | ---: |
| Alarm on every new network | 8 of 8 | 33 minutes | 26.3 |
| Alarm on unusual volume | 1 of 8 | 18 minutes | 65.7 |
| **Kashif** | **8 of 8** | **33 minutes** | **0.3** |

Kashif was told to be wrong at most once a month.

**Decisions.** 38 leaked keys, with the same leaks and the same thieves for every habit.

| | Services stood still | Thieves took | Together |
| --- | ---: | ---: | ---: |
| Revoke everything at once | AED 95,571 | AED 0 | AED 95,571 |
| Open a ticket, done after 5 days | AED 0 | AED 6,688,543 | AED 6,688,543 |
| **Kashif** | **AED 11,877** | **AED 4,229** | **AED 16,106** |

Before the installation, a leaked key stayed valid for 26 days (median), since then for 2.1 hours.

The simulator and the engines have the same author, so read the order of the rows and not the decimals. [Limits](#limits)
says what was assumed.

## Architecture

```mermaid
flowchart LR
  subgraph company [A company]
    CODE["Code<br/>kashif.py in CI, hook, history"]
    LOGS["Logs of the providers<br/>who used which key"]
  end
  SIM["Simulated company"]
  THIEF["Whoever tries a decoy"]
  CODE -- "masks and fingerprints" --> LEAKS["Leaks"]
  LOGS -- "hourly counts" --> WATCH["Watch<br/>evidence per key"]
  SIM --> LEAKS
  SIM --> WATCH
  THIEF --> DESK
  LEAKS --> DESK["Desk<br/>reach, costs, decision, steps"]
  WATCH --> DESK
  DESK --> PG[("PostgreSQL<br/>cases, audit chain, jobs")]
  PG -- "NOTIFY" --> HUB["WebSocket hub"]
  PG --> API["FastAPI"]
  HUB --> WEB["Web app"]
  API --> WEB
  DESK -- "signed webhook" --> company
```

| Concern | Choice |
| --- | --- |
| API | FastAPI, Pydantic v2, Python 3.12, [uv](https://docs.astral.sh/uv/) |
| Database | PostgreSQL 16, SQLAlchemy 2 (async) with asyncpg, Alembic; embedded through `pgserver` in development |
| Jobs | A queue in Postgres (`FOR UPDATE SKIP LOCKED`, leases, retries); no Redis |
| Realtime | WebSocket, fanned out with `LISTEN/NOTIFY`; an event of a rolled back transaction is never sent |
| Maths | NumPy and the standard library: logistic regression, e-detectors, Beta-binomial Bayes factors, Dijkstra, expected cost |
| AI | Claude writes the summary of a case, on request, through the Anthropic SDK with structured output. Without it, rules write the summary and say so. Claude decides nothing |
| Auth | Argon2id, 15 minute access tokens, rotating refresh cookie, single-use WebSocket tickets, three roles |
| Operations | structlog with request ids, Prometheus at `/metrics`, `/api/health` |
| Quality | pytest, Hypothesis, mypy strict, ruff |

```
app/
  scanner/     kashif.py: patterns, decoding, classifier, command line tool, all in one file
  engine/      pure maths, no database: evidence, blast, decision
  modules/     HTTP: leaks, threats, incidents, decoys, accuracy, audit, ingest, webhooks, auth, workspaces, demo
  sim/ seed/   the simulated company and its history
  core/        settings, database, jobs, realtime, security, errors
scripts/       seed.py, train_classifier.py
tests/
```

## Quick start

Needs [uv](https://docs.astral.sh/uv/) and nothing else. PostgreSQL comes as a Python package.

```bash
uv sync
uv run python -m app
```

The first start builds the demo company in the background (about two minutes; `/api/health` shows the progress).
Docs: http://localhost:4009/api/docs. Logins: `owner@kashif.demo`, `analyst@kashif.demo`, `viewer@kashif.demo`, password
`Demo@123`. `.env.example` explains every setting.

```bash
uv run pytest                                  # everything
uv run ruff check . && uv run mypy app tests scripts
uv run python scripts/seed.py --reset          # a fresh demo company
uv run python scripts/train_classifier.py      # trains the scanner and measures it on unseen templates
```

## 1. Is it a real secret?

Patterns alone do not help: most strings with the shape of a key are examples. [`kashif.py`](app/scanner/kashif.py) works in
two steps.

1. **Patterns** for 46 kinds of secrets: the keys of more than 30 providers, passwords, private keys and addresses with
   a password. Text that hides something is decoded first and searched again, three levels deep.
2. **A logistic regression** over what a person would look at: how random the string is, what its variable is called,
   whether the file is a test, a lock file or a page of documentation, whether the key says "test" or is a published
   example, whether a checksum fits. The result is a probability, and each feature's share in it is the reason
   shown to people.

Its weights are part of the file. Nothing is sent anywhere to judge a string, and no provider is asked whether a key
works, because that would already be a use of the key.

**Training.** [`train_classifier.py`](scripts/train_classifier.py) writes 12,000 files in the style of one invented company,
with secrets and look-alikes in known places, and fits the weights in less than half a minute. The strength of the
regularization and the calibration come from templates that were held out. Then it grades the result on 8,000 files in the
style of a second company, the one of the demo, which shares no template, name or wording with the first:

| 583 real secrets, 9,997 look-alikes | Right when it reports | Finds | False reports |
| --- | ---: | ---: | ---: |
| Patterns | 5.5% | 80.3% | 8,060 |
| Patterns and entropy | 7.6% | 78.2% | 5,581 |
| **Kashif** | **92.7%** | **89.0%** | **41** |

This is not a blind test. Both companies have the same author, the same key formats and the same kinds of look-alikes, and the
totals of the second one were looked at while the rules were written. It compares methods; it does not promise these numbers
for your code. One changed file takes about 50 microseconds.

## 2. Is a stranger using the key?

[`evidence.py`](app/engine/evidence.py). When a key is used from somewhere new, two stories compete: *one of ours in a new place*, and
*a thief who started in this hour*. Kashif asks how much better the second one explains the log:

| Evidence | What is compared |
| --- | --- |
| Where from | kind of network (cloud, office, home, hosting, hidden) and whether the country is new for this key |
| Looking around | share of calls that only ask "who am I, what is here", with a Beta-binomial model on both sides |
| Refusals | share of calls that were not allowed, in the same way |
| Data | megabytes per hour against the usual use of the key |

The odds are multiplied (added in log10) over the whole stay of the new user, not per hour. A service that is only
misconfigured fails in the same way every hour, and that is one fact, not a hundred.

**The alarm line is not a feeling.** If nobody steals anything, such a bet does not win on average: its expected value
stays at one. One bet starts per key and hour, so the odds of *A* to 1 are reached at most *(keys × hours) / A* times by
chance. For 36 keys and one false alarm a month the line is 36 × 730 = 26,280 to 1. This is an *e-detector* (Shin, Ramdas and
Rinaldo, 2022), and unlike a threshold on a score, it keeps its promise no matter how long one watches, as long as the
first story describes our own people well enough. The simulated company measures whether it does.

A new user that stays calm for a week, with a dozen active hours, counts as one of ours from then on.

## 3. What does the key open?

[`blast.py`](app/engine/blast.py). Systems are nodes; a door has the probability that a thief gets through it. Often a key lies behind the
first door (a database password in a storage bucket), so the search goes on. The most likely way to each system is the path
with the largest product of probabilities, found with Dijkstra's algorithm on −log *p*. The sum of *probability × value* over all
systems is what the key is worth to a thief.

## 4. Revoke, replace or wait?

[`decision.py`](app/engine/decision.py). Two costs pull in opposite directions:

- **Downtime.** A key that dies without warning stops the services that use it for about 90 minutes. The price depends on
  the hour: a delivery company loses far more at dinner time than at four in the morning. The calls in the log say which
  services these are.
- **Theft.** Every hour that the old key lives gives a thief more time, both one who is there already (the odds above) and
  one who may still come (the rate at which published keys are found).

| Option | Downtime | Theft |
| --- | --- | --- |
| Switch off now | in full | none |
| Make a second key, switch the services, then switch off the old one | almost none | for as long as it takes |
| Wait for a quiet hour | small | until then |

Both are money, so they can be added, and the smallest sum wins.

## Who decides

People set the limits: whether Kashif may replace a key without a gap, whether it may switch one off while a stranger is
using it, and up to which cost. Above that, or if its best plan is not allowed, the case waits for a person with the sums
laid out, and can be refused with a reason. Nobody can loosen the policy by writing something into a commit, because no
language model takes part in the decision.

Every decision goes into an audit log in which each entry contains the hash of the one before. `GET
/api/workspaces/{id}/audit/check` recomputes the chain and names the first entry that does not fit.

## Connect your own code and logs

Register, create an API key in the settings, then:

```bash
curl -O http://localhost:4009/api/cli/kashif.py     # one file, Python 3.9 or newer, no packages
python kashif.py scan .                              # works without any account
python kashif.py scan --history                      # every commit, also what was deleted later
python kashif.py install-hook                        # stops a secret before it is committed
KASHIF_KEY=kashif_… python kashif.py scan --history --upload http://localhost:4009
```

It leaves with 1 when it finds something, so that a pipeline stops, and with 2 when it could not work. `--format json`
is for other programs, `--min 0.9` for fewer reports. `--history` does not read merge commits: a secret that was typed
while solving a conflict is found by `scan .` and not there.

An upload contains masks (`AKIA••••••••4F2K`) and fingerprints, never the secret. The fingerprint is an HMAC with a key of
your workspace, so the server recognises the same secret in code and in logs without knowing it, and a stolen database
does not help to guess one.

Usage comes from the logs of the providers (CloudTrail, audit logs, API gateways), as hourly counts per key and user:

```http
POST /api/usage
Authorization: Bearer kashif_…

{"rows": [{"fingerprint": "…", "name": "Ledger export", "rule": "aws_access_key", "hour": "2026-06-17T07:00:00Z",
  "actor": "203.0.113.x", "network": "Example Hosting", "networkKind": "hosting", "country": "NL",
  "calls": 48, "probes": 12, "denied": 7, "mb": 3.5}]}
```

Sending an hour twice changes nothing. Kashif holds no credentials of your providers, so in a real workspace it tells
your own systems what to do through a webhook, signed with HMAC-SHA256 over time and body (`Kashif-Signature: t=…,v1=…`), and
people confirm when it is done.

## Security

- An upload never contains a real secret: one without a mask is refused (`NOT_MASKED`). Text that is pasted into the public
  scanner is neither stored nor logged.
- Fingerprint keys and webhook keys are encrypted with Fernet. API keys are stored as hashes and shown once.
- Webhook addresses are typed in by people, so they are resolved first, private networks are refused, and the connection
  goes to exactly the address that was checked.
- About somebody who tries a decoy, only the address without its last part, the program and the time are kept.
- Every query is bound to the workspace of the caller; foreign ids answer 404. Inputs have limits, also in depth and number.
- This repository contains no realistic keys. Samples, tests and the simulated company generate them when they run.

## The simulated company

[`app/sim/`](app/sim) writes 20 weeks of "Falaj Delivery", a delivery company in Dubai: 18 developers who commit code to 14
repositories, services that use their keys at their own hours, people who work from home or travel, deployments that break. And
thieves, who find published keys, or use one so quietly that only its origin and its questions give them away. The engines
see the code and the hourly counts and never the truth, which is stored apart and only read by the accuracy report.

A clock of its own runs while somebody has the dashboard open. Visitors can start an attack with one click and watch what
happens: a key in a public repository, a thief without any leak, or a false trail that must not raise an alarm.

## Tests

`uv run pytest` starts its own PostgreSQL. 177 tests, among them:

- honest behaviour wins no bet on average: the sum over every possible outcome, not a sample
- the expected loss against a numerical integral over all moments at which a thief could arrive
- property tests with Hypothesis: the scanner never crashes and never prints a secret, for any text
- the command line tool in a temporary git repository: history, hook, exit codes, upload
- two clocks at once, a worker that dies half-way, a stolen refresh token, an audit entry changed by hand
- the demo company: four weeks are built, graded and attacked, and no value of a key is found in any table

## Deploy

- **Database:** [Neon](https://neon.tech) (free tier). Use the direct connection string; `LISTEN/NOTIFY` does not work through
  a pooler.
- **API:** `render.yaml` is a Render blueprint. Set `DATABASE_URL`, `WEB_ORIGIN` and `SECRETS_KEY`. Fill the database from your
  own machine first with `scripts/seed.py`, with the same two secrets; a tenth of a processor would need far longer.
- **Anywhere else:** the `Dockerfile` runs as a normal user and has a health check.

`ANTHROPIC_API_KEY` is optional.

## Limits

- **The promise about false alarms is as good as the first story.** Where our own people connect from, and how often, are
  assumptions at the top of `evidence.py`. The share of looking around, refusals and data is learned per key. In a company
  that differs a lot, count the false alarms and correct the assumptions.
- **Money is estimated.** The value of a system and the cost of an hour without a service are entered by people. The
  decision is right for these numbers.
- **The accuracy report exists for simulated companies only.** On real code the scanner will be less precise than on
  sentences and files that the same author wrote, even though the test uses templates that the training never saw.
- **A thief who behaves exactly like a service, from the same network, is not found by the log.** The decoys and the scan of
  the code are there for that case.
- **Kashif does not call providers.** Making and switching off keys in AWS, Stripe or GitHub needs a small program on your side
  that listens to the webhook.
- The free tier sleeps after 15 minutes; the first request then takes up to a minute.

## License

[MIT](LICENSE)

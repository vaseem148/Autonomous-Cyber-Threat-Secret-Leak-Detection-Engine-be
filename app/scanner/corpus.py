"""Labelled synthetic code of a delivery company: real leaks, look-alikes and ordinary files.

The scanner learns from the split "train" and is graded on the split "demo". The two share nothing
but the formats of the keys: other templates, other names, another company and other wording, so a
good result on the demo is not a result of having seen it before.

Everything is made from a random.Random, so the same seed gives the same code. No secret is written in
this file: keys are built when they are needed, with the checksums that real ones have.
"""

import base64
import json
import random
import re
import string
import uuid
from collections.abc import Callable
from dataclasses import dataclass, replace
from urllib.parse import quote

from app.scanner import kashif

LANGUAGES = ("python", "typescript", "go", "terraform", "yaml", "dart")
SPLITS = ("train", "demo")

HEX = "0123456789abcdef"
ALNUM = string.ascii_letters + string.digits
URLSAFE = ALNUM + "-_"
BASE64 = ALNUM + "+/"
# The account numbers that AWS uses in its own documentation, so no real account is named.
AWS_ACCOUNTS = ("444455556666", "111122223333", "777788889999")


@dataclass(frozen=True)
class Planted:
    value: str
    identity: str
    line: int
    real: bool
    kind: str  # the rule of a real secret, or the kind of look-alike


@dataclass(frozen=True)
class Snippet:
    path: str
    text: str
    planted: tuple[Planted, ...]
    template: str = ""  # what it was made from, to hold out whole templates in training


# -- keys --------------------------------------------------------------------------------------


def _draw(rng: random.Random, letters: str, size: int) -> str:
    return "".join(rng.choices(letters, k=size))


def _mixed(rng: random.Random, letters: str, size: int) -> str:
    """A random string that has small letters, capitals and digits, as nearly every real key has."""
    while True:
        value = _draw(rng, letters, size)
        if any(c.isdigit() for c in value) and value.upper() != value != value.lower():
            return value


def _aws_key_id(rng: random.Random) -> str:
    account = int(rng.choice(AWS_ACCOUNTS))
    number = (1 << 47) | (account << 7) | rng.getrandbits(7)
    return "AKIA" + base64.b32encode(number.to_bytes(6, "big") + rng.randbytes(4)).decode()


def aws_secret_half(key_id: str) -> str:
    """The secret that belongs to a key id. The same id always has the same one."""
    return _mixed(random.Random(f"aws {key_id}"), BASE64, 40)


def _pem(rng: random.Random, kind: str | None = None) -> str:
    """A private key with the right outer structure around random numbers."""
    kind = kind or rng.choice(("ec", "ed25519", "rsa"))
    if kind == "ed25519":
        raw = bytes.fromhex("302e020100300506032b657004220420") + rng.randbytes(32)
        label = "PRIVATE KEY"
    elif kind == "ec":
        raw = bytes.fromhex("30770201010420") + rng.randbytes(32)
        raw += bytes.fromhex("a00a06082a8648ce3d030107a144034200") + b"\x04" + rng.randbytes(64)
        label = "EC PRIVATE KEY"
    else:
        raw = bytes.fromhex("3082025c02010002818100") + rng.randbytes(597)
        label = "RSA PRIVATE KEY"
    if kind == "gcp":
        raw = bytes.fromhex("308204bd020100300d06092a864886f70d0101010500048204a7")
        raw += rng.randbytes(1191)
        label = "PRIVATE KEY"
    body = base64.b64encode(raw).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join((f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"))


def _service_account(rng: random.Random, company: str) -> str:
    project = f"{company}-{rng.choice(('routing', 'dispatch', 'analytics', 'proofs'))}-prod"
    name = rng.choice(("dispatch-worker", "eta-batch", "proof-uploader", "bq-export"))
    return json.dumps(
        {
            "type": "service_account",
            "project_id": project,
            "private_key_id": _draw(rng, HEX, 40),
            "private_key": _pem(rng, "gcp") + "\n",
            "client_email": f"{name}@{project}.iam.gserviceaccount.com",
            "client_id": "1" + _draw(rng, string.digits, 20),
            "token_uri": "https://oauth2.googleapis.com/token",
        },
        indent=2,
    )


def _segment(data: dict[str, object]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _jwt(rng: random.Random, claims: dict[str, object], *, size: int = 43) -> str:
    head = _segment({"alg": "HS256", "typ": "JWT"})
    return f"{head}.{_segment(claims)}.{_draw(rng, URLSAFE, size)}"


_SIGNS = "!*-_+=^"
_HUMAN = {
    "demo": ("Wadi", "Dhow", "Marina", "Souq", "Falcon", "Saffron", "Creek", "Palm"),
    "train": ("Harbor", "Cedar", "Rocket", "Lantern", "Pepper", "Comet", "Granite", "Maple"),
}


def _password(rng: random.Random, split: str) -> str:
    """Two thirds come from a generator, the others were invented by a person."""
    if rng.random() < 0.67:
        size = rng.choice((14, 16, 18, 20, 24))
        return _mixed(rng, ALNUM + (_SIGNS if rng.random() < 0.5 else ""), size)
    first, second = rng.sample(_HUMAN[split], 2)
    year, sign = rng.randint(2019, 2027), rng.choice("@!*-_")
    return rng.choice(
        (f"{first}{sign}{second}{rng.randint(10, 999)}", f"{first}{second}{sign}{year}")
    )


_COMPANY = {"demo": "falaj", "train": "barqly"}
_DB_USERS = {
    "demo": ("falaj_app", "dispatch", "courier_api", "reporting", "eta_service"),
    "train": ("barqly", "svc_parcels", "app_writer", "ledger", "ingest"),
}
_DB_HOSTS = {
    "demo": (
        "deliveries-prod.{id}.me-central-1.rds.amazonaws.com:5432/deliveries",
        "pg-orders.falaj.internal:5432/orders",
        "10.20.4.{n}:5432/dispatch",
    ),
    "train": (
        "parcels-main.{id}.eu-west-1.rds.amazonaws.com:5432/parcels",
        "db1.prod.barqly.internal/ledger",
        "172.18.6.{n}:5433/tracking",
        "pg-{id}.b.aivencloud.com:13039/defaultdb",
    ),
}


def _database_url(rng: random.Random, split: str) -> str:
    place = rng.choice(_DB_HOSTS[split]).format(
        id=_draw(rng, string.ascii_lowercase + string.digits, 12), n=rng.randint(10, 240)
    )
    scheme = "postgres"
    if rng.random() < 0.35:
        scheme = rng.choice(("postgresql", "mysql", "mongodb+srv", "rediss", "amqps"))
        place = place.split(":")[0].split("/")[0] if scheme in ("rediss", "amqps") else place
    user = rng.choice(_DB_USERS[split])
    return f"{scheme}://{user}:{quote(_password(rng, split), safe='!*-_+=^')}@{place}"


def _web_address(rng: random.Random, split: str) -> str:
    company = _COMPANY[split]
    user, host = rng.choice(
        {
            "demo": (("grafana", "metrics"), ("reports", "bi"), ("courier-sync", "erp")),
            "train": (("kibana", "logs"), ("partner", "sftp-gw"), ("printer", "labels")),
        }[split]
    )
    password = quote(_password(rng, split), safe="!*-_+=^")
    return f"https://{user}:{password}@{host}.{company}.internal/api"


_MAKERS: dict[str, Callable[[random.Random, str], str]] = {
    "aws_access_key": lambda r, s: _aws_key_id(r),
    "aws_secret_key": lambda r, s: _mixed(r, BASE64, 40),
    "gcp_service_account": lambda r, s: _service_account(r, _COMPANY[s]),
    "google_api_key": lambda r, s: "AIzaSy" + _mixed(r, URLSAFE, 33),
    "google_oauth_secret": lambda r, s: "GOCSPX-" + _mixed(r, URLSAFE, 28),
    "azure_storage_key": lambda r, s: (
        _mixed(r, BASE64, 76) + "+ASt" + _draw(r, BASE64, 5) + r.choice("AQgw") + "=="
    ),
    "azure_client_secret": lambda r, s: (
        _draw(r, ALNUM, 3) + r.choice(string.digits) + "Q~" + _mixed(r, URLSAFE + ".~", 34)
    ),
    "github_pat": lambda r, s: _with_checksum("ghp_", _mixed(r, ALNUM, 30)),
    "gitlab_pat": lambda r, s: "glpat-" + _mixed(r, URLSAFE, 20),
    "npm_token": lambda r, s: _with_checksum("npm_", _mixed(r, ALNUM, 30)),
    "pypi_token": lambda r, s: "pypi-AgEIcHlwaS5vcmc" + _mixed(r, URLSAFE, 150),
    "dockerhub_pat": lambda r, s: "dckr_pat_" + _mixed(r, URLSAFE, 27),
    "cloudflare_token": lambda r, s: _mixed(r, URLSAFE, 40),
    "terraform_token": lambda r, s: _mixed(r, ALNUM, 14) + ".atlasv1." + _mixed(r, URLSAFE, 67),
    "vault_token": lambda r, s: "hvs.CAESI" + _mixed(r, URLSAFE, 90),
    "stripe_live_key": lambda r, s: "sk_live_51" + _mixed(r, ALNUM, 97),
    "stripe_test_key": lambda r, s: "sk_test_51" + _mixed(r, ALNUM, 97),
    "stripe_webhook_secret": lambda r, s: "whsec_" + _mixed(r, ALNUM, 32),
    "database_url": _database_url,
    "slack_bot_token": lambda r, s: (
        f"xoxb-{_digits(r, 12)}-{_digits(r, 13)}-{_mixed(r, ALNUM, 24)}"
    ),
    "slack_app_token": lambda r, s: (
        f"xapp-1-A0{_draw(r, string.ascii_uppercase + string.digits, 9)}-{_digits(r, 13)}"
        f"-{_draw(r, HEX, 64)}"
    ),
    "slack_webhook": lambda r, s: (
        "https://hooks.slack.com/services/"
        + "/".join(letter + _draw(r, string.ascii_uppercase + string.digits, 10) for letter in "TB")
        + "/"
        + _mixed(r, ALNUM, 24)
    ),
    "telegram_bot_token": lambda r, s: f"{_digits(r, 10)}:AA{_mixed(r, URLSAFE, 33)}",
    "twilio_auth_token": lambda r, s: _draw(r, HEX, 32),
    "sendgrid_key": lambda r, s: f"SG.{_mixed(r, URLSAFE, 22)}.{_mixed(r, URLSAFE, 43)}",
    "mailgun_key": lambda r, s: "key-" + _draw(r, HEX, 32),
    "datadog_api_key": lambda r, s: _draw(r, HEX, 32),
    "sentry_dsn_secret": lambda r, s: (
        f"https://{_draw(r, HEX, 32)}:{_draw(r, HEX, 32)}@o{_digits(r, 7)}.ingest.sentry.io"
        f"/{_digits(r, 7)}"
    ),
    "sentry_auth_token": lambda r, s: "sntryu_" + _draw(r, HEX, 64),
    "grafana_token": lambda r, s: f"glsa_{_mixed(r, ALNUM, 32)}_{_draw(r, HEX, 8)}",
    "anthropic_key": lambda r, s: f"sk-ant-api03-{_mixed(r, URLSAFE, 93)}AA",
    "openai_key": lambda r, s: f"sk-proj-{_mixed(r, URLSAFE, 74)}T3BlbkFJ{_mixed(r, URLSAFE, 74)}",
    "huggingface_token": lambda r, s: "hf_" + _draw(r, string.ascii_letters, 34),
    "digitalocean_token": lambda r, s: "dop_v1_" + _draw(r, HEX, 64),
    "mapbox_token": lambda r, s: (
        f"sk.{_segment({'u': _COMPANY[s], 'a': 'cl' + _draw(r, HEX, 23)})}.{_mixed(r, URLSAFE, 22)}"
    ),
    "firebase_key": lambda r, s: f"AAAA{_mixed(r, URLSAFE, 7)}:APA91b{_mixed(r, URLSAFE, 134)}",
    "supabase_key": lambda r, s: "sbp_" + _draw(r, HEX, 40),
    "databricks_token": lambda r, s: "dapi" + _draw(r, HEX, 32),
    "postman_key": lambda r, s: f"PMAK-{_draw(r, HEX, 24)}-{_draw(r, HEX, 34)}",
    "linear_key": lambda r, s: "lin_api_" + _mixed(r, ALNUM, 40),
    "age_key": lambda r, s: "AGE-SECRET-KEY-1" + _draw(r, "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 58),
    "private_key": lambda r, s: _pem(r),
    "jwt": lambda r, s: _jwt(
        r,
        {
            "iss": f"auth.{_COMPANY[s]}.internal",
            "sub": f"svc-{r.choice(('billing', 'dispatch', 'partner', 'routing'))}",
            "scope": "service",
            "iat": 1_767_000_000 + r.randrange(10_000_000),
            **({"exp": 1_830_000_000 + r.randrange(90_000_000)} if r.random() < 0.6 else {}),
        },
    ),
    "basic_auth_url": _web_address,
    "generic_password": _password,
    "generic_api_key": lambda r, s: (
        _draw(r, HEX, r.choice((32, 40, 64)))
        if r.random() < 0.4
        else _mixed(r, ALNUM, r.choice((32, 36, 40, 48)))
    ),
}


def _digits(rng: random.Random, size: int) -> str:
    return rng.choice("123456789") + _draw(rng, string.digits, size - 1)


def _with_checksum(prefix: str, body: str) -> str:
    return prefix + body + kashif.checksum62(body)


def new_secret(rng: random.Random, rule: str, *, split: str = "demo") -> str:
    """A random key in the format of its provider, with a right checksum where the format has one."""
    return _MAKERS[rule](rng, split)


# -- the files of the two companies -------------------------------------------------------------

# Barqly, a parcel company in the Netherlands and Belgium. The classifier learns from its code.
_TRAIN = r'''
=== code python src/labels/printer.py
import socket

from src.labels.zpl import render_label
from src.models import Parcel
@@


class LabelPrinter:
    """Sends labels to the printer of a packing table."""

    def __init__(self, host: str, port: int = 91@nn@) -> None:
        self.host = host
        self.port = port

    def print(self, parcel: Parcel, copies: int = 1) -> int:
        label = render_label(parcel, width_mm=@n@, height_mm=@big@)
        with socket.create_connection((self.host, self.port), timeout=@small@) as link:
            for _ in range(copies):
                link.sendall(label)
        return copies
=== code python src/lanes/balance.py
from collections import defaultdict

from src.models import Parcel, Van
@@


def plan_lanes(parcels: list[Parcel], vans: list[Van]) -> dict[str, list[Parcel]]:
    """Fill the vans lane by lane, heavy parcels first."""
    plan: dict[str, list[Parcel]] = defaultdict(list)
    room = {van.plate: van.volume_l - @n@ for van in vans}
    for parcel in sorted(parcels, key=lambda p: p.weight_g, reverse=True):
        plate = max(room, key=room.__getitem__)
        if room[plate] < parcel.volume_l:
            raise ValueError(f"no van has room for {parcel.code}")
        plan[plate].append(parcel)
        room[plate] -= parcel.volume_l
    return dict(plan)
=== code python src/tracking/events.py
import json
import logging

from src.queue import consumer
@@

log = logging.getLogger("tracking")
STATES = ("announced", "sorted", "in_van", "in_locker", "returned")


def read_scans(limit: int = @big@) -> int:
    """Move scans from the queue to the parcel table."""
    seen = 0
    for message in consumer("scans", batch=@n@):
        scan = json.loads(message.body)
        if scan["state"] not in STATES:
            log.warning("unknown state %s", scan["state"])
            continue
        save_scan(scan["parcel"], scan["state"], scan["at"])
        seen += 1
        if seen >= limit:
            break
    return seen
=== code typescript web/src/lockers/LockerMap.tsx
import { useMemo } from "react";
import { Marker, TileLayer } from "./map";
import type { Locker } from "../types";
@@

type Props = { lockers: Locker[]; selected?: string; onSelect: (code: string) => void };

export function LockerMap({ lockers, selected, onSelect }: Props) {
  const free = useMemo(() => lockers.filter((l) => l.freeBoxes > @small@), [lockers]);
  return (
    <TileLayer zoom={@nn@} center={free[0]?.position}>
      {free.map((locker) => (
        <Marker
          key={locker.code}
          position={locker.position}
          active={locker.code === selected}
          onClick={() => onSelect(locker.code)}
        />
      ))}
    </TileLayer>
  );
}
=== code typescript server/returns.ts
import type { Request, Response } from "express";
import { db } from "./db";
import { bookPickup } from "./vans";
@@

export async function createReturn(req: Request, res: Response) {
  const parcel = await db.parcel.findUnique({ where: { code: req.params.code } });
  if (!parcel) return res.status(404).json({ message: "unknown parcel" });

  const days = (Date.now() - parcel.deliveredAt.getTime()) / 86_400_000;
  if (days > @n@) return res.status(410).json({ message: "too late to return" });

  const slot = await bookPickup(parcel.address, { weightG: parcel.weightG });
  await db.parcel.update({ where: { id: parcel.id }, data: { state: "returning" } });
  return res.status(201).json({ pickup: slot.start, label: `/labels/${parcel.code}.pdf` });
}
=== code typescript web/src/api/parcels.ts
import type { Parcel, ScanEvent } from "../types";
@@

const BASE = import.meta.env.VITE_TRACKING_URL;

export async function findParcel(code: string): Promise<Parcel | null> {
  const response = await fetch(`${BASE}/parcels/${encodeURIComponent(code)}`);
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`tracking answered ${response.status}`);
  return response.json();
}

export function latestScan(events: ScanEvent[]): ScanEvent | undefined {
  return [...events].sort((a, b) => b.at.localeCompare(a.at))[0];
}

export const POLL_EVERY_MS = @n@_000;
=== code go pkg/sorter/lane.go
package sorter

import (
	"errors"
	"sync"
)
@@

type Lane struct {
	mu    sync.Mutex
	queue []Parcel
	limit int
}

var ErrFull = errors.New("lane is full")

func (l *Lane) Push(p Parcel) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.queue) >= l.limit-@small@ {
		return ErrFull
	}
	l.queue = append(l.queue, p)
	return nil
}
=== code go cmd/tracker/main.go
package main

import (
	"log/slog"
	"net/http"
	"os"

	"barqly/pkg/tracking"
)
@@

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("GET /parcels/{code}", tracking.Handler(@big@))

	slog.Info("tracker is up", "port", @port@)
	if err := http.ListenAndServe(":@port@", mux); err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}
=== code terraform modules/queue/main.tf
variable "name" {
  type = string
}
@@

resource "aws_sqs_queue" "scans" {
  name                       = "${var.name}-scans"
  visibility_timeout_seconds = @big@
  message_retention_seconds  = 12@nn@600

  tags = {
    team    = "tracking"
    country = "nl"
  }
}

output "url" {
  value = aws_sqs_queue.scans.id
}
=== code terraform live/eu/network.tf
locals {
  halls = ["rotterdam", "gent", "breda"]
}
@@

resource "aws_vpc" "halls" {
  cidr_block           = "172.@nn@.0.0/16"
  enable_dns_hostnames = true
}

resource "aws_subnet" "hall" {
  count             = length(local.halls)
  vpc_id            = aws_vpc.halls.id
  cidr_block        = cidrsubnet(aws_vpc.halls.cidr_block, 8, count.index + @small@)
  availability_zone = "eu-west-1a"

  tags = {
    Name = "hall-${local.halls[count.index]}"
  }
}
=== code yaml ops/alerts.yaml
groups:
  - name: sorting-hall
    interval: @n@s
    rules:
      - alert: LaneStuck
        expr: rate(sorter_parcels_total[5m]) == 0
        for: @nn@m
        labels:
          severity: page
        annotations:
          summary: "Lane {{ $labels.lane }} does not move"
      @@
      - alert: LockersFull
        expr: sum(locker_free_boxes) by (city) < @n2@
        for: 1h
        labels:
          severity: ticket
=== code yaml .github/workflows/check.yml
name: check

on:
  push:
    branches: [main]
  schedule:
    - cron: "@nn@ 4 * * 1"
@@

jobs:
  lint:
    runs-on: ubuntu-24.04
    timeout-minutes: @n@
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
          cache: npm
      - run: npm ci
      - run: npm run lint
      - run: npm test -- --maxWorkers=@small@
=== code dart lib/scan/scan_view.dart
import 'package:mobile_scanner/mobile_scanner.dart';

import '../parcels/parcel_store.dart';
@@

class ScanView extends StatefulWidget {
  const ScanView({super.key, required this.store});

  final ParcelStore store;

  @override
  State<ScanView> createState() => _ScanViewState();
}

class _ScanViewState extends State<ScanView> {
  String? last;

  void _onDetect(BarcodeCapture capture) {
    setState(() => last = capture.barcodes.first.rawValue);
    widget.store.markScanned(last, hall: @nn@);
  }

  @override
  Widget build(BuildContext context) => MobileScanner(onDetect: _onDetect);
}
=== code dart lib/routes/route_list.dart
import 'package:flutter/material.dart';

import 'stop.dart';
@@

class RouteList extends StatelessWidget {
  const RouteList({super.key, required this.stops});

  final List<Stop> stops;

  @override
  Widget build(BuildContext context) {
    final open = stops.where((s) => !s.done).toList();
    return ListView.builder(
      itemCount: open.length,
      itemExtent: @n@,
      itemBuilder: (context, i) => ListTile(
        title: Text(open[i].street),
        subtitle: Text('${open[i].parcels} parcels, box @nn@'),
      ),
    );
  }
}
=== code * docs/halls.md
# Sorting halls

| Hall      | Lanes | Opens | Contact  |
|-----------|-------|-------|----------|
| Rotterdam | @nn@    | 04:30 | @person@ |
| Gent      | @small@     | 05:00 | @person2@ |
| Breda     | @small2@     | 05:15 | @person@ |

Parcels that arrive after 22:00 are sorted the next morning. A hall that has more than @big@ parcels
waiting can send a van to the next hall. Please write in the channel of the hall before you do that.

The belt stops by itself when a lane is full. Press the green button twice to start it again.
=== leak:env * .env
NODE_ENV=production
APP_PORT=@port@
TRACKING_PAGE=https://track.barqly.internal
SORTER_LANES=@nn@
@NAME@=@env@
LABEL_FORMAT=zpl
RETRY_LIMIT=@small@
HALL=rotterdam
VAN_CHECK_MINUTES=@n@
=== leak:compose python,typescript,go,yaml docker-compose.yml
services:
  tracker:
    image: registry.barqly.internal/tracker:@n@
    restart: unless-stopped
    ports:
      - "@port@:8000"
    environment:
      HALL: gent
      SCAN_BATCH: "@big@"
      @NAME@: @yaml@
    depends_on:
      - broker
  broker:
    image: rabbitmq:3.13-alpine
=== leak:kubernetes_secret python,typescript,go,yaml ops/k8s/@service@-secrets.yaml
apiVersion: v1
kind: Secret
metadata:
  name: @service@-secrets
  namespace: halls
  labels:
    app: @service@
type: Opaque
data:
  hall: @b64:rotterdam@
  @NAME@: @b64@
=== leak:kubernetes_secret python,typescript,go,yaml ops/k8s/base/secret.yaml
apiVersion: v1
kind: Service
metadata:
  name: @service@
spec:
  selector:
    app: @service@
  ports:
    - port: 80
      targetPort: @port@
---
apiVersion: v1
kind: Secret
metadata:
  name: @service@
data:
  @kebab@: @b64@
=== leak:ci * .gitlab-ci.yml
stages: [build, release]

variables:
  IMAGE: registry.barqly.internal/@service@
  @NAME@: @yaml@

build:
  stage: build
  script:
    - docker build -t $IMAGE:$CI_COMMIT_SHORT_SHA .
    - docker push $IMAGE:$CI_COMMIT_SHORT_SHA

release:
  stage: release
  when: manual
  script:
    - ./bin/release.sh $CI_COMMIT_SHORT_SHA
=== leak:notebook python notebooks/parcel_forecast.ipynb
{
 "cells": [
  {
   "cell_type": "markdown",
   "metadata": {},
   "source": ["# How many parcels arrive on a Monday"]
  },
  {
   "cell_type": "code",
   "execution_count": @nn@,
   "metadata": {},
   "outputs": [],
   "source": [
    "import os, requests\n",
    "os.environ[\"@NAME@\"] = \"@value@\"\n",
    "frame = load_scans(weeks=@n@)\n",
    "frame.groupby(frame.at.dt.weekday).parcel.count().plot.bar()"
   ]
  }
 ],
 "nbformat": 4,
 "nbformat_minor": 5
}
=== leak:chat * docs/notes/@date@-support-thread.md
# Export of the thread "labels do not print"

**@person@** @time@
The printer in Gent gets no labels since this morning. The service says it is not allowed to log in.

**@person2@** @time2@
It lost its settings after the update. Here is the @provider@ key that the other halls use:
`@value@`

**@person@** @time2@
Works again, thanks. I put it in the config of the hall.

**@person2@** @time2@
Good. We should really not send these around in the chat.
=== leak:shell * bin/restore.sh
#!/usr/bin/env bash
# Puts the parcel table of last night back.
set -euo pipefail

day="${1:-yesterday}"
export @NAME@=@sh@

file="parcels-${day}.dump"
aws s3 cp "s3://barqly-backups/${file}" /tmp/ --region eu-west-1
pg_restore --clean --jobs @small@ --dbname tracking "/tmp/${file}"
rm "/tmp/${file}"
echo "restored ${file}"
=== leak:json python,typescript,go,dart config/default.json
{
  "hall": "breda",
  "lanes": @nn@,
  "labels": { "format": "zpl", "dpi": 203 },
  "tracking": {
    "pollSeconds": @n@,
    "@name@": @json@
  },
  "returns": { "days": 30, "pickup": true }
}
=== leak:tfvars terraform live/eu/terraform.tfvars
region        = "eu-west-1"
hall_count    = @small@
instance_type = "t4g.medium"
alert_mail    = "halls@barqly.internal"
@snake@ = @hcl@
tags = {
  team = "platform"
  cost = "halls-@n@"
}
=== leak:variable terraform modules/tracker/variables.tf
variable "replicas" {
  type    = number
  default = @small@
}

variable "@snake@" {
  description = "Used by the tracker at start"
  type        = string
  default     = @hcl@
}

variable "log_level" {
  type    = string
  default = "info"
}
=== leak:values yaml charts/tracker/values.prod.yaml
replicaCount: @small@

image:
  repository: registry.barqly.internal/tracker
  tag: "1.@n@.0"

tracker:
  halls: [rotterdam, gent, breda]
  scanBatch: @big@
  @name@: @yaml@

resources:
  limits:
    memory: @big2@Mi
=== leak:test python tests/test_label_api.py
import pytest

from src.labels.client import LabelClient

@NAME@ = @py@


@pytest.fixture
def client() -> LabelClient:
    return LabelClient("https://labels.barqly.internal", @snake@=@NAME@)


@pytest.mark.network
def test_the_service_prints_a_label(client: LabelClient) -> None:
    job = client.print("3SBQ@big@@big2@", copies=1)
    assert job.state in {"queued", "printed"}
    assert job.width_mm == @n@
=== leak:test typescript web/src/api/parcels.test.ts
import { describe, expect, it } from "vitest";
import { createClient } from "./client";

const client = createClient({
  baseUrl: "https://track.barqly.internal",
  @name@: @js@,
});

describe("parcels", () => {
  it("finds a parcel by its code", async () => {
    const parcel = await client.find("3SBQ@big@@big2@");
    expect(parcel?.state).toBe("in_van");
  });

  it("answers null for an unknown code", async () => {
    expect(await client.find("nothing")).toBeNull();
  });
});
=== leak:test go pkg/sorter/client_test.go
package sorter

import "testing"

func TestLaneIsFound(t *testing.T) {
	client := NewClient("https://sorter.barqly.internal", @go@)
	lane, err := client.Lane(@nn@)
	if err != nil {
		t.Fatalf("lane: %v", err)
	}
	if lane.Number != @nn@ {
		t.Errorf("got lane %d", lane.Number)
	}
}
=== leak:test dart test/label_api_test.dart
import 'package:test/test.dart';
import 'package:barqly/labels/label_api.dart';

void main() {
  late LabelApi api;

  setUp(() {
    api = LabelApi(host: 'labels.barqly.internal', @name@: @dart@);
  });

  test('prints one label', () async {
    final job = await api.print('3SBQ@big@@big2@');
    expect(job.copies, 1);
  });
}
=== leak:npmrc * .npmrc
registry=https://registry.npmjs.org/
save-exact=true
fund=false
engine-strict=true
//registry.npmjs.org/:_authToken=@value@
@barqly:registry=https://registry.npmjs.org/
audit-level=high
loglevel=warn
=== leak:docker * ops/docker/config.json
{
  "auths": {
    "registry.barqly.internal": {},
    "https://index.docker.io/v1/": {
      "auth": "@login@"
    }
  },
  "credHelpers": {},
  "detachKeys": "ctrl-q"
}
=== leak:keyfile * certs/@service@.pem
Bag Attributes
    friendlyName: @service@.barqly.internal
Key Attributes: <No Attributes>
@raw@
subject=CN = @service@.barqly.internal, O = Barqly
issuer=CN = Barqly internal CA
notAfter=@date2@
=== leak:keyfile_json * keys/@service@.json
@raw@
=== form:constant python
@NAME@ = @py@
=== form:constant typescript
export const @NAME@ = @js@;
=== form:constant go
const @name@ = @go@
=== form:constant dart
const String @name@ = @dart@;
=== form:fallback python
def connect(host: str = "hub.barqly.internal", *, @snake@: str = @py@) -> Session:
    return Session(host, @snake@, retries=@small@)
=== form:fallback typescript
const @name@ = process.env.@NAME@ || @js@;
=== form:fallback go
var @name@ = getenv("@NAME@", @go@)
=== form:fallback dart
Client connect({String @name@ = @dart@}) => Client(@name@);
=== form:comment python
# TODO(@person@): read this from the secret manager. Until we have one: @value@
=== form:comment typescript
// the old key @value@ still works, remove it after the move to the new hub
=== form:comment go
// @person@ asked to keep the @provider@ key here for now: @value@
=== form:comment dart
// temporary, from @person@: @value@
=== form:comment terraform
# hard-coded until the pipeline can pass it: @value@
=== form:comment yaml
# @person@ used @value@ here before we had the vault
=== form:joined python
@NAME@ = "@p1@" + "@p2@"
=== form:joined typescript
const @name@ = '@p1@' + '@p2@';
=== form:joined go
var @name@ = "@p1@" + "@p2@"
=== form:joined dart
final @name@ = '@p1@' + '@p2@';
=== form:base64 python
@NAME@ = base64.b64decode("@b64@").decode()
=== form:base64 typescript
const @name@ = Buffer.from("@b64@", "base64").toString("utf8");
=== form:base64 go
raw, _ := base64.StdEncoding.DecodeString("@b64@")
=== form:base64 dart
final @name@ = utf8.decode(base64.decode('@b64@'));
=== form:call python
hub = Hub("https://hub.barqly.internal", auth=@py@, timeout=@n@)
=== form:call typescript
const hub = new Hub({ url: "https://hub.barqly.internal", credential: @js@ });
=== form:call go
var hub = NewHub("https://hub.barqly.internal", WithAuth(@go@))
=== form:call dart
final hub = Hub('https://hub.barqly.internal', auth: @dart@);
=== look:example_key * docs/backup-setup.md
# Nightly backup

The backup job copies the parcel table to a bucket. Create a user that may only write, and put its
keys in the environment of the job:

    export AWS_ACCESS_KEY_ID=@=aws_example_id@
    export AWS_SECRET_ACCESS_KEY=@=aws_example_secret@

These are the example values from the AWS documentation. Run `make backup` once to check the setup,
then look for the file of today in the bucket. Files are deleted after @n@ days.
=== look:example_key * README.md
# barqly-tracker

Shows customers where their parcel is.

## Start

1. Create a personal access token with the scope `repo` and put it in your shell:
   `export GITHUB_TOKEN=@=fake:github_pat@`
2. Run `make install`, then `make dev`.
3. Open http://localhost:3000 and search for the parcel `3SBQ@big@`.

The token above only shows the format.
=== look:example_key python,typescript,go,dart docs/api/login.md
## Logging in

Send your token with every request:

```
curl https://api.barqly.internal/v2/parcels \
  -H "Authorization: Bearer @=jwt_example@"
```

The answer is a list of at most @big@ parcels. A sample token like the one above is refused with the
status 401. Ask @person@ for an account of the test hall.
=== look:placeholder * .env.example
NODE_ENV=development
APP_PORT=3000
TRACKING_PAGE=http://localhost:8000
SMTP_PASSWORD=@=(changeme)@
WEATHER_API_KEY=@=(your-weather-api-key)@
SIGNING_SECRET=@=(xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx)@
LABEL_FORMAT=zpl
HALL=rotterdam
SORTER_LANES=@nn@
=== look:placeholder python,typescript,go,yaml ops/k8s/secret.sample.yaml
# Copy this file to secret.yaml and fill in the values.
apiVersion: v1
kind: Secret
metadata:
  name: @service@-secrets
  namespace: halls
type: Opaque
data:
  db-password: @=b64:replace-me-please@
  partner-token: @=b64:your-token-goes-here@
  hall: @b64:gent@
=== look:placeholder terraform live/eu/terraform.tfvars.sample
region         = "eu-west-1"
hall_count     = @small@
db_password    = "@=(REPLACE_WITH_A_LONG_PASSWORD)@"
partner_token  = "@=(<token from the partner portal>)@"
instance_type  = "t4g.medium"
alert_mail     = "you@yourcompany.com"
log_level      = "info"
backup_days    = @n@
=== look:placeholder typescript,dart,go config/example.json
{
  "hall": "breda",
  "lanes": @nn@,
  "labels": { "format": "zpl", "dpi": 203 },
  "tracking": {
    "pollSeconds": @n@,
    "apiKey": "@=(insert-your-key-here)@",
    "clientSecret": "@=(00000000000000000000000000000000)@"
  }
}
=== look:test_mode typescript,dart server/stripe.test-mode.ts
import Stripe from "stripe";

// Test mode: no card is charged and no money moves.
const stripe = new Stripe("@=stripe_test@");

export async function checkoutForTests(parcel: string) {
  return stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price: "price_shipping_@small@kg", quantity: 1 }],
    metadata: { parcel },
    success_url: "http://localhost:3000/done",
  });
}
=== look:test_mode * .env.development
NODE_ENV=development
APP_PORT=3000
STRIPE_TEST_KEY=@=stripe_test@
STRIPE_TEST_WEBHOOK=@=sandbox_webhook@
LABEL_FORMAT=pdf
HALL=gent
RETRY_LIMIT=@small@
VAN_CHECK_MINUTES=@n@
=== look:git_hash * ops/release.yaml
service: @service@
released_at: "@date@T@time@:00Z"
released_by: @person@
commit: @=sha1@
previous_commit: @=sha1b@
image: registry.barqly.internal/@service@@@=image_digest@
halls:
  - rotterdam
  - gent
canary_minutes: @n@
=== look:git_hash * .github/workflows/image.yml
name: image

on:
  push:
    tags: ["v*"]

jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@@=sha1@ # v4.2.2
      - uses: docker/setup-buildx-action@@=sha1b@ # v3.10.0
      - run: docker build --build-arg GIT_SHA=$GITHUB_SHA -t @service@ .
        env:
          BASE_IMAGE_KEY: @=sha1c@
      - run: ./bin/smoke.sh @service@ @small@
=== look:integrity_hash typescript package-lock.json
{
  "name": "barqly-web",
  "version": "2.@nn@.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/jsonwebtoken": {
      "version": "9.0.@small@",
      "resolved": "https://registry.npmjs.org/jsonwebtoken/-/jsonwebtoken-9.0.2.tgz",
      "integrity": "@=sri512@"
    },
    "node_modules/keyv": {
      "version": "4.5.4",
      "resolved": "https://registry.npmjs.org/keyv/-/keyv-4.5.4.tgz",
      "integrity": "@=sri512b@"
    }
  }
}
=== look:integrity_hash python,yaml requirements.lock
# made by uv pip compile --generate-hashes
certifi==2026.1.@nn@ \
    --hash=sha256:@=sha256@
pyjwt==2.10.1 \
    --hash=sha256:@=sha256b@
tokenizers==0.21.@small@ \
    --hash=sha256:@=sha256c@
requests==2.32.3 \
    --hash=sha256:@sha256@
idna==3.10 \
    --hash=sha256:@sha256b@
=== look:integrity_hash go go.sum
github.com/golang-jwt/jwt/v5 v5.2.1 h1:@=h1@
github.com/golang-jwt/jwt/v5 v5.2.1/go.mod h1:@=h1b@
github.com/jackc/pgx/v5 v5.7.@small@ h1:@h1@
github.com/jackc/pgx/v5 v5.7.@small@/go.mod h1:@h1b@
github.com/redis/go-redis/v9 v9.7.0 h1:@=h1c@
github.com/redis/go-redis/v9 v9.7.0/go.mod h1:@h1c@
golang.org/x/sync v0.1@small@.0 h1:@h1d@
golang.org/x/sync v0.1@small@.0/go.mod h1:@h1e@
=== look:integrity_hash terraform .terraform.lock.hcl
# This file is maintained automatically by "terraform init".

provider "registry.terraform.io/hashicorp/aws" {
  version     = "5.@nn@.0"
  constraints = "~> 5.0"
  hashes = [
    "h1:@=h1@",
    "zh:@=sha256@",
    "zh:@=sha256b@",
  ]
}
=== look:integrity_hash dart pubspec.lock
packages:
  crypto:
    dependency: transitive
    description:
      name: crypto
      sha256: "@=sha256@"
      url: "https://pub.dev"
    source: hosted
    version: "3.0.@small@"
  flutter_secure_storage:
    dependency: "direct main"
    description:
      name: flutter_secure_storage
      sha256: "@=sha256b@"
      url: "https://pub.dev"
    source: hosted
    version: "9.2.4"
=== look:uuid python,typescript,go,dart fixtures/halls.json
[
  {
    "id": "@=uuid@",
    "name": "Rotterdam",
    "lanes": @nn@,
    "deviceToken": "@=uuidb@"
  },
  {
    "id": "@=uuidc@",
    "name": "Gent",
    "lanes": @small@,
    "deviceToken": null
  }
]
=== look:uuid * ops/tenants.yaml
tenants:
  - name: postal-partner
    tenant_key: @=uuid@
    halls: [rotterdam]
    quota: @big@
  - name: book-shop
    tenant_key: @=uuidb@
    halls: [gent, breda]
    quota: @big2@
defaults:
  retry: @small@
  correlation_token: @=uuidc@
=== look:public_key * certs/hall-gateway.pub.pem
Public key of the hall gateway. Scanners use it to check signed updates.

@=pem_public@

Valid from @date@. The gateway team changes it once a year and sends the new one to all halls.
Questions go to @person@.
Scanner image: 1.@nn@
Halls: rotterdam, gent, breda
=== look:public_key python,typescript,dart,go web/src/settings.ts
// These values are part of the page that every visitor downloads.
export const settings = {
  stripePublishableKey: "@=publishable@",
  sentry: "@=dsn_public@",
  mapStyle: "streets-v@nn@",
  supportMail: "help@barqly.com",
  publicKey: "@=point_public@",
  pollSeconds: @n@,
};

export type Settings = typeof settings;
=== look:public_key * ops/authorized_keys.yaml
# Who may open a shell on the hall computers.
users:
  - name: @person@
    ssh_key: "@=ssh_public@"
    halls: [rotterdam, gent]
  - name: @person2@
    ssh_key: "@=ssh_publicb@"
    halls: [breda]
idle_timeout_minutes: @n@
port: 2@nn@2
=== look:encrypted * ops/secrets.enc.yaml
tracker:
    db_password: @=sops@
    partner_token: @=sopsb@
hall: @sops@
sops:
    kms:
        - arn: arn:aws:kms:eu-west-1:111122223333:key/@uuid@
          created_at: "@date@T@time@:00Z"
    lastmodified: "@date2@T@time2@:00Z"
    version: 3.9.@small@
=== look:encrypted python,yaml,terraform ops/ansible/group_vars/halls.yml
hall_user: sorter
hall_port: @port@
hall_password: !vault |
  $ANSIBLE_VAULT;1.1;AES256
  @=vault_hex@
  @vault_hex@
  @vault_hexb@
retry_minutes: @small@
lanes: @nn@
=== look:encrypted python,go,typescript src/partners/credentials.py
"""Keys of the partners, encrypted with the key of the KMS. They are decrypted at start."""

from src.kms import decrypt

PARTNER_KEYS = {
    "postal": decrypt("@=kms@"),
    "books": decrypt("@=kmsb@"),
}


def key_for(partner: str) -> str:
    if partner not in PARTNER_KEYS:
        raise LookupError(f"no key for {partner}")
    return PARTNER_KEYS[partner]
=== look:vault_reference python,typescript,go,yaml ops/k8s/@service@.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: @service@
spec:
  replicas: @small@
  template:
    spec:
      containers:
        - name: app
          image: registry.barqly.internal/@service@:@n@
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: @service@-secrets
                  key: @=(db-password)@
            - name: PARTNER_TOKEN
              value: "@=(vault:secret/data/halls/partner#token)@"
=== look:vault_reference * .github/workflows/release.yml
name: release

on:
  workflow_dispatch:

jobs:
  release:
    runs-on: ubuntu-24.04
    environment: production
    steps:
      - uses: actions/checkout@v4
      - run: ./bin/release.sh
        env:
          NPM_TOKEN: @=(${{ secrets.NPM_TOKEN }})@
          DB_PASSWORD: @=(${{ secrets.TRACKER_DB_PASSWORD }})@
          HALL: rotterdam
      - run: ./bin/smoke.sh --lanes @nn@
=== look:vault_reference terraform live/eu/tracker.tf
data "aws_secretsmanager_secret_version" "tracker" {
  secret_id = "halls/tracker"
}

module "tracker" {
  source        = "../../modules/tracker"
  replicas      = @small@
  db_password   = @=(data.aws_secretsmanager_secret_version.tracker.secret_string)@
  partner_token = @=(var.partner_token)@
  smtp_password = "@=(${data.aws_ssm_parameter.smtp.value})@"
  log_level     = "info"
}
=== look:vault_reference python,go,dart,typescript src/settings.py
"""Settings of the tracker. Secrets come from the environment."""

import os

from src.vault import read_secret

HALL = os.environ.get("HALL", "gent")
SCAN_BATCH = int(os.environ.get("SCAN_BATCH", "@big@"))
DB_PASSWORD = @=(os.environ["DB_PASSWORD"])@
PARTNER_TOKEN = read_secret("@=(halls/tracker/partner-token)@")
API_KEY = "@=(op://halls/tracker/api-key)@"
LABEL_FORMAT = "zpl"
=== look:random_id python,typescript,go src/storage/keys.py
"""Names of the files in the bucket."""

import datetime as dt

LAST_EXPORT_KEY = "@=(exports/2026/@nn@/parcels-@big@-full.parquet)@"
CACHE_KEY = "@=(lanes:v@small@:rotterdam:by-hour)@"


def scan_key(parcel: str, at: dt.datetime) -> str:
    """One folder a day keeps the listing short."""
    return f"scans/{at:%Y/%m/%d}/{parcel}.json"


def is_old(key: str, days: int = @n@) -> bool:
    return key < scan_key("", dt.datetime.now(dt.UTC) - dt.timedelta(days=days))
=== look:random_id python,typescript,go,dart fixtures/page.json
{
  "items": [
    { "code": "3SBQ@big@@big2@", "state": "in_van", "trace": "@=hex32@" },
    { "code": "3SBQ@big2@@big@", "state": "sorted", "trace": "@hex32b@" }
  ],
  "nextPageToken": "@=cursor@",
  "requestKey": "@=ulid@",
  "total": @big@
}
=== look:random_id dart,typescript lib/push/devices.dart
// A phone gets a new address when the app is installed again.
const hallPhones = {
  'rotterdam': Phone(
    pushToken: '@=push_address@',
    model: 'TC2@small@',
  ),
  'gent': Phone(pushToken: null, model: 'TC5@small2@'),
};

Phone? phoneOf(String hall) => hallPhones[hall.toLowerCase()];

const pushTimeout = Duration(seconds: @nn@);
=== look:minified typescript,dart,python web/dist/assets/app.min.js
/*! barqly-web 2.@nn@.0 */
!function(e,t){"use strict";
var n={key:"@=(KeyboardEventHandler)@",token:"@=(cancellationTokenSource)@"};
function r(e){return e&&e.password?e.password.length>@small@:!1}
var o="@=hex32@",i=e.crypto||{},a={secretKey:"@=(aG9sbGFuZGhhbGxz)@",s:[0,4129,8258,12387,16516]};
t.exports={validate:r,hash:o,k:i,q:a};
for(var s=0;s<@n@;s++)n["k"+s]=s*@big@;
}(window,module);
//# sourceMappingURL=app.min.js.map
=== look:password_field typescript,dart web/src/account/PasswordForm.tsx
import { useState } from "react";

const LABELS = {
  password: "@=(Wachtwoord)@",
  newPassword: "@=(new-password)@",
  forgotPassword: "@=(/account/forgot-password)@",
};

export function PasswordForm({ onSave }: { onSave: (password: string) => void }) {
  const [password, setPassword] = useState("");
  const tooShort = password.length < @nn@;
  return (
    <form onSubmit={() => onSave(password)}>
      <input type="password" autoComplete={LABELS.newPassword} aria-label={LABELS.password} />
      <button disabled={tooShort}>Save</button>
    </form>
  );
}
=== look:password_field python,go src/accounts/rules.py
"""Rules for the passwords of the hall accounts."""

PASSWORD_MIN_LENGTH = @nn@
PASSWORD_COLUMN = "@=(accounts.password_digest)@"
SECRET_QUESTION = "@=(first-pet-or-street)@"
TOKEN_HEADER = "@=(X-Barqly-Hall-Token)@"


def check(password: str, name: str) -> list[str]:
    problems = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append("too short")
    if name.lower() in password.lower():
        problems.append("contains the name")
    return problems
=== look:password_field terraform,yaml modules/database/main.tf
resource "random_password" "main" {
  length  = @n@
  special = false
}

resource "aws_db_instance" "main" {
  identifier                  = "parcels-main"
  engine                      = "postgres"
  instance_class              = "db.t4g.medium"
  username                    = "barqly"
  password                    = @=(random_password.main.result)@
  manage_master_user_password = null
  kms_key_id                  = @=(aws_kms_key.database.arn)@
}
=== look:password_hash python,go,typescript,dart fixtures/accounts.json
[
  {
    "name": "@person@",
    "hall": "gent",
    "password": "@=bcrypt@",
    "active": true
  },
  {
    "name": "@person2@",
    "hall": "breda",
    "password": "@=bcryptb@",
    "active": true
  }
]
=== look:password_hash python,yaml,terraform migrations/0@nn@_accounts.sql
-- First accounts of the halls. The passwords are hashed, the plain ones were sent by post.
insert into accounts (name, hall, password_digest, created_at) values
  ('@person@', 'rotterdam', '@=argon2@', now()),
  ('@person2@', 'gent', '@=argon2b@', now());

create index accounts_by_hall on accounts (hall);
alter table accounts add column locked_at timestamptz;
update accounts set locked_at = null where hall = 'gent';
-- halls: rotterdam, gent, breda
=== look:revoked * docs/postmortems/@date@-leaked-key.md
# A key was in a public repository

**What happened.** @person@ pushed the settings of the tracker. The @provider@ key
`@=live:*@` was readable for @n@ minutes.

**What we did.** The key was revoked at @time@ and replaced at @time2@. It no longer works. Nobody
else had used it.

**What we change.** The check before every commit is now on for all repositories. @person2@ writes
the new page for the handbook.

Next review: @date2@
=== look:revoked python,typescript,go,yaml ops/rotation.yaml
# Keys that were rotated this year. All old ones are revoked and kept here for the audit only.
rotations:
  - owner: @person@
    old_key: @=live:line@
    revoked_at: "@date@"
    reason: yearly rotation
  - owner: @person2@
    old_key: @=live:line2@
    revoked_at: "@date2@"
    reason: left the team
checked_every_days: @n@
=== look:fake_key python tests/test_hub_login.py
import pytest

from src.hub import Hub, LoginError

FAKE_KEY = "@=fake:*@"


def test_a_wrong_key_is_refused(hub_server) -> None:
    hub_server.accepts = []
    with pytest.raises(LoginError):
        Hub(hub_server.url, auth=FAKE_KEY).login()


def test_the_key_is_not_in_the_error(hub_server) -> None:
    error = pytest.raises(LoginError, Hub(hub_server.url, auth=FAKE_KEY).login).value
    assert FAKE_KEY not in str(error)
    assert error.attempts == @small@
=== look:fake_key typescript server/hub.test.ts
import { describe, expect, it, vi } from "vitest";
import { Hub } from "./hub";

describe("hub", () => {
  it("sends the key in the header", async () => {
    const send = vi.fn().mockResolvedValue({ status: 200 });
    const hub = new Hub({ apiKey: "@=fake:*@", send });
    await hub.parcels(@nn@);
    expect(send.mock.calls[0][1].headers.authorization).toContain("Bearer");
  });

  it("gives up after three tries", async () => {
    const send = vi.fn().mockRejectedValue(new Error("down"));
    await expect(new Hub({ apiKey: "mock-key", send }).parcels(1)).rejects.toThrow("down");
  });
});
=== look:fake_key go pkg/hub/hub_test.go
package hub

import (
	"net/http/httptest"
	"testing"
)

func TestLoginSendsTheKey(t *testing.T) {
	server := httptest.NewServer(fakeHub(t))
	defer server.Close()

	client := New(server.URL, WithKey("@=fake:*@"))
	if err := client.Login(); err != nil {
		t.Fatal(err)
	}
	if got := client.Halls(); len(got) != @small@ {
		t.Errorf("got %d halls", len(got))
	}
}
=== look:fake_key dart test/hub_test.dart
import 'package:mocktail/mocktail.dart';
import 'package:test/test.dart';

class MockHub extends Mock implements Hub {}

void main() {
  const dummyKey = '@=fake:*@';

  test('the key goes into the header', () {
    final request = signRequest(Uri.parse('http://localhost:@port@'), dummyKey);
    expect(request.headers['authorization'], contains(dummyKey));
  });

  test('a closed hall has no lanes', () {
    expect(Hall(open: false, lanes: @nn@).usable, 0);
  });
}
=== look:fake_key yaml,terraform ops/tests/render.test.yaml
# Values for the render test of the charts. Nothing here is used on a server.
tracker:
  halls: [rotterdam]
  partnerToken: @=fake:*@
  dbPassword: @=(not-a-real-password)@
  scanBatch: @big@
image:
  tag: test
expected:
  deployments: @small@
  services: @small2@
=== look:local_default * docker-compose.dev.yml
services:
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: @=(postgres)@
      POSTGRES_DB: tracking
    ports: ["5432:5432"]
  broker:
    image: rabbitmq:3.13-alpine
    environment:
      RABBITMQ_DEFAULT_PASS: @=(guest123)@
  tracker:
    build: .
    environment:
      DATABASE_URL: "@=db_local@"
    ports: ["@port@:8000"]
=== look:local_default python,go,typescript src/dev/seed.py
"""Fills the database of a developer. Never runs on a server."""

import sys

from src.db import connect

LOCAL_DSN = "@=db_local@"
DEMO_PASSWORD = "@=(hall1234)@"


def main() -> int:
    with connect(LOCAL_DSN) as db:
        for number in range(@n@):
            db.add_parcel(f"3SBQ{number:08d}", hall="gent")
        db.add_account("demo", DEMO_PASSWORD)
    return 0


if __name__ == "__main__":
    sys.exit(main())
=== look:harmless_base64 python,typescript,dart,go web/src/labels/icons.ts
// Small pictures for the labels, so that they need no extra request.
export const ICONS = {
  locker: "data:image/png;base64,@=png64@",
  van: "data:image/svg+xml;base64,@=svg64@",
};

export const EMPTY_LABEL = "@=b64:^XA^FO50,50^ADN,36,20^FDempty^FS^XZ@";

export function icon(name: keyof typeof ICONS): string {
  return ICONS[name];
}

export const ICON_SIZE = @n@;
=== look:harmless_base64 yaml,terraform,python ops/hall-agent.yaml
agent:
  version: 1.@nn@.0
  halls: [rotterdam, gent]
  # the greeting on the screen of the hall, in base64 because of the line breaks
  banner: @=b64:Welcome to the sorting hall. Please wear your vest and your badge.@
  settings: @=b64:{"lanes": 12, "night": true, "printer": "zpl", "language": "nl"}@
  poll_seconds: @n@
  port: @port@
=== host:env * ops/env/halls.env
HALL=gent
APP_PORT=@port@
@@
SORTER_LANES=@nn@
LABEL_FORMAT=zpl
TIMEZONE=Europe/Amsterdam
VAN_CHECK_MINUTES=@n@
SCAN_BATCH=@big@
=== host:env * services/@service@/.env
LOG_LEVEL=info
WORKERS=@small@

# connections
@@

# behaviour
RETRY_LIMIT=@small2@
OPENING_HOUR=6
MAX_PARCELS=@big@
=== host:yaml * ops/settings/@service@.yaml
service: @service@
halls: [rotterdam, gent]
limits:
  parcels_per_van: @big@
  retries: @small@
connection:
  timeout_seconds: @n@
  @@
opening_hours:
  monday: "06:00"
  saturday: "08:00"
=== host:yaml * deploy/@service@/settings.yaml
name: @service@
replicas: @small@
@@
resources:
  cpu: 500m
  memory: @big@Mi
probes:
  path: /ready
  interval_seconds: @n@
=== host:json * config/halls.json
{
  "hall": "@place@",
  "lanes": @nn@,
  @@
  "labels": { "format": "zpl", "dpi": 203 },
  "closedOn": ["2026-12-25", "2026-12-26"],
  "pollSeconds": @n@,
  "retries": @small@
}
=== host:json * src/settings.live.json
{
  "service": "@service@",
  "server": {
    "port": @port@,
    @@
    "workers": @small@
  },
  "features": { "nightSorting": true, "lockerMap": false },
  "maxParcels": @big@
}
=== host:toml * settings.toml
[service]
name = "@service@"
port = @port@
workers = @small@

[hub]
@@
timeout_seconds = @n@

[labels]
format = "zpl"
=== host:ini * ops/printer.ini
[printer]
host = labels.barqly.internal
port = @port@
@@
dpi = 203

[log]
level = info
keep_days = @n@
=== host:docker * Dockerfile
FROM python:3.13-slim
WORKDIR /srv
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY src ./src
@@
EXPOSE @port@
CMD ["python", "-m", "src.main"]
=== host:md * docs/handbook/printers.md
# Label printers

Every hall has @small@ printers. They get their jobs from the label service.

## When nothing is printed

Look at the lamp first. Red means that the paper is empty.

@@

If that does not help, call @person@. The number is on the door of the office.
=== host:md * docs/handbook/hub-access.md
# The hub of the halls

The hub knows which parcel is on which lane. It answers on port @port@.

@@

The connection stays open for @n@ minutes. After that the scanner has to log in again, which takes
less than a second. Nobody in the hall notices it.
=== host:md * TODO.md
# Open points

- [x] print the hall on every label
- [ ] show the lockers on the map (@person@)
- [ ] ask the van drivers about the new route list

@@

Last changed on @date@.
=== form:setting * env
@NAME@=@env@
=== form:setting_note * env
# @person@: valid for all halls
@NAME@=@env@
=== form:setting * yaml
@snake@: @yaml@
=== form:setting_note * yaml
# the same one as in the old tracker
@snake@: @yaml@
=== form:setting * json
"@name@": @json@,
=== form:setting * toml
@snake@ = "@value@"
=== form:setting * ini
@snake@ = @value@
=== form:setting * docker
ENV @NAME@=@value@
=== form:note_login * md
All halls use the same @provider@ login: `@value@`. @person@ wants to change that after the summer.
=== form:note_command * md
Send the job again by hand:

    curl -X POST -H "Authorization: Bearer @value@" https://hub.barqly.internal/jobs/@big@
=== form:note_table * md
| where | what |
|-------|------|
| `@NAME@` | `@value@` |
=== form:note_steps * md
1. Open the settings of the service.
2. Put `@NAME@=@value@` into the file.
3. Start it again.
=== form:header python
headers = {"X-Api-Key": @py@, "Accept": "application/json"}
=== form:header typescript
const headers = { "x-api-key": @js@, accept: "application/json" };
=== form:header go
var headers = map[string]string{"X-Api-Key": @go@}
=== form:header dart
final headers = {'X-Api-Key': @dart@};
=== form:settings_class python
class HubSettings:
    @snake@: str = @py@
    retries: int = @small@
=== form:settings_class typescript
export const hub = { @name@: @js@, retries: @small@ };
=== form:settings_class go
var hubSettings = Settings{@Pascal@: @go@, Retries: @small@}
=== form:settings_class dart
class HubSettings { static const @name@ = @dart@; }
=== form:locals terraform
locals {
  @snake@ = @hcl@
}
=== trap:git_hash * env
GIT_COMMIT=@=sha1@
=== trap:git_hash * yaml
chart_revision: @=sha1@
=== trap:git_hash * json
"buildKey": "@=sha1@",
=== trap:git_hash * md
The fix is in commit `@=sha1@`. The scanner now asks for a new token after a restart.
=== trap:git_hash python
TOKENIZER_COMMIT = "@=sha1@"
=== trap:git_hash typescript
export const releaseCommit = "@=sha1@"; // written by the build
=== trap:git_hash go
const buildCommit = "@=sha1@"
=== trap:git_hash dart
const appCommit = '@=sha1@';
=== trap:integrity_hash * env
FIRMWARE_SHA256=@=sha256@
=== trap:integrity_hash * yaml
image_digest: @=image_digest@
=== trap:integrity_hash * json
"fontKey": { "file": "label.woff2", "integrity": "@=sri384@" },
=== trap:integrity_hash * toml
checksum = "@=sha256@"
=== trap:integrity_hash python
KEYBOARD_LAYOUT_MD5 = "@=hex32@"
=== trap:integrity_hash terraform
source_code_hash = "@=h1@"
=== trap:integrity_hash typescript
const scriptIntegrity = { key: "map", sri: "@=sri512@" };
=== trap:uuid * env
HALL_KEY_ID=@=uuid@
=== trap:uuid * yaml
idempotency_key: @=uuid@
=== trap:uuid * json
"tenantKey": "@=uuid@",
=== trap:uuid * md
The hall has the number `@=uuid@` in the hub. It is an id and no secret.
=== trap:uuid python
TEST_HALL_KEY = "@=uuid@"
=== trap:uuid dart
const lockerTenantKey = '@=uuid@';
=== trap:random_id * json
"nextToken": "@=cursor@",
=== trap:random_id * yaml
cache_key: @=hex32@
=== trap:random_id * env
CACHE_KEY_PREFIX=@=(halls/scans/2026/)@
=== trap:random_id python
NEXT_PAGE_TOKEN = "@=cursor@"  # where the last run stopped
=== trap:random_id typescript
const storageKey = "@=(barqly.settings.v3)@";
const traceToken = "@=ulid@";
=== trap:random_id go
const lockKey = "@=(lock:sorter:lane:24)@"
=== trap:random_id dart
const prefsTokenKey = '@=(scan_session_token_v2)@';
=== trap:random_id terraform
partition_key = "@=(hall_id)@"
=== trap:public_key * env
WEB_PUSH_PUBLIC_KEY=@=point_public@
=== trap:public_key * yaml
deploy_public_key: @=ssh_public@
=== trap:public_key * json
"publishableKey": "@=publishable@",
=== trap:public_key * toml
recipient_key = "@=age_public@"  # public half, everybody may encrypt for us
=== trap:public_key * md
Partners check our calls with this public key: `@=point_public@`
=== trap:public_key typescript
export const anonKey = "@=jwt_anon@"; // safe to expose, the rules of the table decide
=== trap:public_key dart
const sentryDsn = '@=dsn_public@';
=== trap:public_key python
SIGNER_PUBLIC_KEY = "@=ssh_public@"
=== trap:public_key terraform
ssh_public_key = "@=ssh_public@"
=== trap:encrypted * env
HUB_TOKEN_ENCRYPTED=@=fernet@
=== trap:encrypted * yaml
# sealed with the key of the cluster, nobody else can open it
hub_token: @=sealed@
=== trap:encrypted * json
"partnerToken": "@=sops@",
=== trap:encrypted python
PARTNER_SECRET = decrypt("@=kms@")
=== trap:encrypted terraform
password_ciphertext = "@=kms@"
=== trap:vault_reference * env
DB_PASSWORD=@=(op://halls/tracker/password)@
SMTP_PASSWORD_FILE=@=(/run/secrets/smtp_password)@
=== trap:vault_reference * yaml
password: "@=({{ lookup('env', 'HALL_PASSWORD') }})@"
hub_token: @=(ref+vault://halls/hub#token)@
=== trap:vault_reference * json
"dbPassword": "@=(${HALL_DB_PASSWORD})@",
=== trap:vault_reference * toml
token = "@=(env:HUB_TOKEN)@"
=== trap:vault_reference * md
The password is in the vault, under `@=(secret/data/halls/printer)@`. Never write it down here.
=== trap:vault_reference python
hub_password = os.environ["HUB_PASSWORD"]
partner_token = read_secret("@=(halls/partner/api-token-2026)@")
=== trap:vault_reference typescript
const token = process.env.HUB_TOKEN ?? readSecret("@=(halls/hub/token-2026)@");
=== trap:vault_reference go
token := os.Getenv("@=(HUB_ACCESS_TOKEN_2026)@")
=== trap:vault_reference terraform
password = @=(data.aws_secretsmanager_secret_version.hall2.secret_string)@
=== trap:password_hash * env
ADMIN_PASSWORD_HASH='@=bcrypt@'
=== trap:password_hash * yaml
panel_password: "@=argon2@"
=== trap:password_hash * json
"password": "@=pbkdf2@",
=== trap:password_hash python
DEFAULT_PASSWORD_HASH = "@=bcrypt@"
=== trap:placeholder * env
PARTNER_TOKEN=@=(paste-your-token-here)@
=== trap:placeholder * yaml
api_key: @=(TO_BE_FILLED_BY_OPS)@
=== trap:placeholder * json
"clientSecret": "@=(<client-secret>)@",
=== trap:placeholder * toml
password = "@=(change-me-first)@"
=== trap:placeholder * ini
password = @=(*************)@
=== trap:placeholder * md
Put your own key into the file: `WEATHER_API_KEY=@=(your-own-key)@`
=== trap:local_default * env
DATABASE_URL=@=db_local@
REDIS_PASSWORD=@=(redis)@
=== trap:local_default * yaml
database_url: @=db_local@
=== trap:local_default python
LOCAL_DATABASE = "@=db_local@"
=== trap:local_default go
const localDatabase = "@=db_local@"
=== trap:test_mode * env
STRIPE_KEY=@=stripe_test@
=== trap:test_mode * yaml
payment_key: @=stripe_test@  # sandbox
=== trap:test_mode python
STRIPE_KEY = "@=stripe_test@"
=== trap:test_mode dart
const checkoutKey = '@=stripe_test@';
=== trap:example_key * md
Every call needs a key in the header, for example `X-Api-Key: @=fake:*@`. This one is invented.
=== trap:example_key * md
Log in once, with your own token in the place of this one:

    hub login --token @=fake:*@
=== trap:example_key * md
    aws configure set aws_access_key_id @=aws_example_id@
=== trap:example_key * md
A token has three parts and looks like this: `@=jwt_example@`
=== trap:example_key * yaml
token: @=fake:*@  # sample value for the schema check
=== trap:example_key python
EXAMPLE_TOKEN = "@=fake:*@"  # shown on the help page
=== trap:example_key typescript
const sampleKey = "@=fake:*@"; // placeholder in the form
=== trap:example_key go
const exampleKey = "@=fake:*@" // for the manual
=== trap:example_key dart
const sampleToken = '@=fake:*@';
=== trap:fake_key python
def fake_hub() -> Hub:
    return Hub("http://localhost:@port@", auth="@=fake:*@")
=== trap:fake_key typescript
export const mockHub = { url: "http://localhost:@port@", token: "@=fake:*@" };
=== trap:fake_key go
var stubHub = Hub{URL: "http://127.0.0.1:@port@", Token: "@=fake:*@"}
=== trap:fake_key dart
final mockHub = Hub('http://localhost:@port@', token: '@=fake:*@');
=== trap:revoked * yaml
refused_keys:
  - @=live:line@  # revoked on @date@
=== trap:revoked * json
"oldKey": { "value": "@=live:line@", "state": "revoked" },
=== trap:revoked * env
# expired on @date@, kept until the audit is over
OLD_PARTNER_TOKEN=@=live:line@
=== trap:revoked * md
The key `@=live:line@` was in the old script. It is revoked since @date@.
=== trap:revoked * md
- @date@: rotated the key of the hub. The old one (`@=live:line@`) no longer works.
=== trap:revoked python
REFUSED = {"@=live:line@"}  # revoked after the move, the hub answers 401
=== trap:revoked typescript
const deactivatedKeys = ["@=live:line@"]; // retired on @date@
=== trap:revoked go
var retiredKeys = []string{"@=live:line@"} // invalidated by @person@ on @date@
=== trap:revoked dart
const deactivatedTokens = ['@=live:line@']; // cancelled on @date@
=== trap:password_field * json
"passwordLabel": "@=(Wachtwoord vergeten?)@",
"tokenHint": "@=(De code staat op de kaart)@",
=== trap:password_field typescript
const rules = { passwordPattern: "@=(^(?=.*[0-9]).{12,}$)@", tokenLength: @nn@ };
=== trap:password_field python
PASSWORD_FIELD = "@=(hall_password_confirm)@"
TOKEN_URL = "https://login.barqly.internal/oauth/token"
=== trap:password_field dart
final passwordController = TextEditingController(text: '@=(wachtwoord)@');
=== trap:password_field go
const passwordPrompt = "@=(Password of the hall: )@"
=== trap:harmless_base64 * json
"logoKey": "@=png64@",
=== trap:harmless_base64 * env
BANNER=@=b64:Welcome to the hall, please wear your vest today@
=== trap:harmless_base64 python
EMPTY_PIXEL_KEY = "@=png64@"
=== look:random_id * fixtures/payments/paid.json
{
  "id": "@=event_id@",
  "type": "payment.paid",
  "keyVersion": "2026-01-@nn@",
  "data": {
    "customer": "@=customer_id@",
    "payment": "@=payment_id@",
    "cardToken": null,
    "cents": @big@
  },
  "attempt": @small@
}
=== look:random_id * docs/handbook/scanner-login.md
# A scanner cannot log in

Open the log of the login service first. A good login looks like this:

    @time@ login ok scanner=@=nanoid@ lane=@small@
    @time@ token renewed trace=@=hex32@
    @time@ ready

The number of a scanner never changes. Write it into the ticket, then @person@ can find it.

If there is no line for the scanner, it has no network.
=== look:random_id terraform,yaml,go live/eu/gateway.tf
resource "aws_instance" "hall_gateway" {
  ami                    = "@=ami@"
  instance_type          = "t4g.small"
  subnet_id              = "@=subnet@"
  key_name               = "@=(halls-gateway-2026)@"
  vpc_security_group_ids = ["@=security_group@"]
}

resource "aws_route53_record" "hall_gateway" {
  zone_id = "@=dns_zone@"
  name    = "gateway.barqly.example"
  type    = "A"
  ttl     = @nn@
  records = [aws_instance.hall_gateway.private_ip]
}
=== look:random_id python,yaml notebooks/login-times.ipynb
{
 "cells": [
  {
   "cell_type": "code",
   "source": ["times = read_log('auth')\n", "times.head(2)"],
   "outputs": [
    { "text": ["   scanner                tokens  minutes\n",
               "0  @=nanoid@  @n@      @nn@\n",
               "1  @=nanoidb@  @small@       @n@\n"] }
   ]
  }
 ],
 "nbformat": 4
}
=== look:random_id dart,typescript lib/setup/project.dart
// Written by the setup tool. These numbers only say to which project the app belongs.
class HallProject {
  static const app = '@=firebase_app@';
  static const tokenAudience = 'barqly-halls';
  static const bucket = 'barqly-halls.appspot.com';
  static const region = 'europe-west4';
}

bool sameProject(String app) => app == HallProject.app;
=== look:random_id * config/flags.yaml
# "key" is the name in the code, the number comes from the flag service
- key: night-sorting
  flag: @=object24@
  share: @n@
- key: locker-map
  flag: @=object24b@
  share: @nn@
- key: login-by-card
  flag: @=object24c@
  share: @small@
=== look:random_id python,go,typescript src/audit/samples.py
"""Lines for the page that shows who changed what."""

SAMPLES = [
    {"member": "@=nanoid@", "action": "password_changed", "hall": "gent"},
    {"member": "@=nanoidb@", "action": "token_created", "hall": "breda"},
    {"member": "@=nanoidc@", "action": "key_deleted", "hall": "gent"},
]


def newest(limit: int = @small@) -> list[dict[str, str]]:
    return SAMPLES[-limit:]
=== trap:random_id * yaml
auth_pool: @=user_pool@
auth_app: @=pool_client@
=== trap:random_id * env
LOGIN_STREAM=@=nanoid@
TOKEN_MINUTES=@n@
=== trap:random_id * json
"lastLogin": { "scanner": "@=nanoid@", "tokenAge": @n@ },
=== trap:random_id * md
The scanner `@=nanoid@` asks for a new token every hour.
=== trap:random_id * md
- request `@=hex32@` got a 401 although the password was right
=== trap:random_id python
AUDIT_LINE = {"member": "@=nanoid@", "action": "password_changed"}
=== trap:random_id typescript
track("login", { scanner: "@=nanoid@", token: false });
=== trap:random_id go
log.Printf("token renewed: lane %d, scanner %s", @small@, "@=nanoid@")
=== trap:random_id dart
final line = HallMember(member: '@=nanoid@', passwordAge: @n@);
=== trap:random_id terraform
login_zone = "@=dns_zone@"
=== look:minified go,terraform,yaml,python internal/ui/static/build/vendor.js
/* written by the build */
(self.hallChunks=self.hallChunks||[]).push([[@big@],{@n@:(e,t,r)=>{"use strict";
r.d(t,{Z:()=>n});const n={tokenKind:"@=(keywordOperator)@",k:"@=nanoid@"};
var a="@=hex32@",c={authKey:"@=(bG9ja2VyTWFw)@",passwordHint:"@=(placeholderText)@"};
function l(e){return e.token?e.token.slice(0,@small@):a}
function u(e,t){for(;t-->0;)e=e.next;return e&&e.key}
r.exports={n,a,c,l,u};
}},e=>{e.O(0,[@nn@],()=>e(e.s=@big2@))}]);
//# sourceMappingURL=vendor.js.map
=== look:minified dart,typescript,go build/web/main.dart.js
(function dartProgram(){function copy(a,b){var s=Object.keys(a)
for(var r=0;r<s.length;r++){var q=s[r];b[q]=a[q]}}
var z={secretKey:"@=(minified:aK)@",tokenKind:"@=(Symbol.keyword)@",b1:"@=hex32@"}
function mixin(a,b){if(z.typeA)copy(b.prototype,a.prototype)}
A.bT.prototype={gk(a){return a.password},$S:@big@}
A.cU.prototype={$1(a){return this.a.authKey(a)},$S:@nn@}
z.v="@=nanoid@"
z.n=@big2@})()
=== look:minified python,typescript,yaml web/static/dist/app.css.map
{
  "version": 3,
  "file": "app.css",
  "sources": ["lanes.css", "login.css"],
  "names": ["token", "keyframes", "password"],
  "tokenFile": "@=nanoid@",
  "authKey": "@=hex32@",
  "mappings": "AAAA,SAAS,@big@CAAC,WAAW,@nn@EAAE"
}
=== trap:random_id * json
"vanSyncToken": "@=cursor@",
=== trap:random_id * env
LAST_CHANGES_TOKEN=@=cursor@
=== trap:random_id python
CHANGES_SINCE_TOKEN = "@=cursor@"
=== trap:random_id typescript
const watchToken = "@=cursor@"; // where the stream goes on
=== trap:random_id go
const watchToken = "@=cursor@"
=== trap:random_id dart
const changesToken = '@=cursor@';
=== trap:git_hash * md
- @date@: the token check works again since `@=sha1@` (@person@)
=== trap:git_hash * md
The login of the scanners was slow for a week. `@=sha1@` made it fast again.
=== trap:git_hash * md
    git show @=sha1@   # where the key store was added
=== trap:git_hash * md
The password rules of the halls come from `@=sha1@`, written by @person@.
=== trap:git_hash * yaml
# the last one with the old login
last_good: @=sha1@
=== trap:git_hash * env
ROLLBACK_KEY=@=sha1@
=== trap:git_hash python
KNOWN_GOOD = "@=sha1@"  # the last one with the old token format
=== trap:git_hash typescript
const bundleKey = "@=sha1@"; // changes when the code changes
=== trap:git_hash go
const sourceKey = "@=sha1@" // what the binary was made from
=== trap:git_hash dart
const appKey = '@=sha1@'; // the code that is on the phones
'''

# Falaj Delivery in Dubai, the company of the demo. Its code is never used for training.
_DEMO = r'''
=== code python app/dispatch/assign.py
from app.geo import distance_km
from app.models import Courier, Handover
@@

MAX_RADIUS_KM = @nn@


def closest_courier(handover: Handover, couriers: list[Courier]) -> Courier | None:
    """The free courier with the shortest way to the pickup point."""
    free = [c for c in couriers if c.status == "idle" and c.zone == handover.zone]
    free.sort(key=lambda c: distance_km(c.position, handover.pickup))
    for courier in free[:@small@]:
        if distance_km(courier.position, handover.pickup) <= MAX_RADIUS_KM:
            return courier
    return None
=== code python app/payouts/weekly.py
import datetime as dt

from app.db import session
from app.payouts.models import Payout
@@

SQL = "select courier_id, drops, tips from weekly_drops where week_start = :start"


def weekly_payouts(week_start: dt.date) -> list[Payout]:
    """What every courier gets on Monday, in fils."""
    payouts = []
    for courier_id, drops, tips in session.execute(SQL, {"start": week_start}):
        bonus = @big@ if drops > @n@ else 0
        payouts.append(Payout(courier_id=courier_id, amount=drops * @big2@ + bonus + tips))
    return payouts
=== code python jobs/eta_report.py
import pandas as pd

from app.warehouse import read_sql
@@

ZONES = ["Al Quoz", "Deira", "Jumeirah", "@place@"]


def late_share(days: int = @n@) -> pd.Series:
    frame = read_sql("select zone, promised_at, delivered_at from handovers", days=days)
    late = frame.delivered_at > frame.promised_at + pd.Timedelta(minutes=@nn@)
    return late.groupby(frame.zone).mean().reindex(ZONES)


if __name__ == "__main__":
    print(late_share().round(3).to_string())
=== code python app/proofs/photos.py
from io import BytesIO

from PIL import Image

from app.storage import proofs
@@


def save_photo(handover_id: int, raw: bytes) -> str:
    """Keep a small copy of the photo that the courier took at the door."""
    picture = Image.open(BytesIO(raw)).convert("RGB")
    picture.thumbnail((@big@, @big@))
    out = BytesIO()
    picture.save(out, "JPEG", quality=7@small@)
    name = f"{handover_id // 1000}/{handover_id}.jpg"
    proofs.put(name, out.getvalue(), content_type="image/jpeg")
    return name
=== code typescript src/payments/refund.ts
import { Router } from "express";
import { findHandover } from "../handovers/store";
import { refundCard } from "./gateway";
@@

export const refunds = Router();

refunds.post("/:id/refund", async (req, res) => {
  const handover = await findHandover(Number(req.params.id));
  if (!handover || handover.status !== "failed") {
    return res.status(409).json({ error: "not refundable" });
  }
  const amount = Math.min(req.body.amount, handover.total, @big@_00);
  const receipt = await refundCard(handover.paymentId, amount);
  return res.json({ receipt: receipt.id, amount });
});
=== code typescript src/map/useLivePins.ts
import { useEffect, useState } from "react";
import type { CourierPin } from "../types";
@@

export function useLivePins(zone: string): CourierPin[] {
  const [pins, setPins] = useState<CourierPin[]>([]);

  useEffect(() => {
    const socket = new WebSocket(`/live/${zone}`);
    socket.onmessage = (event) => setPins(JSON.parse(event.data));
    const timer = setInterval(() => socket.send("ping"), @n@_000);
    return () => {
      clearInterval(timer);
      socket.close();
    };
  }, [zone]);

  return pins;
}
=== code typescript src/handovers/promise.ts
import { addMinutes } from "date-fns";
import type { Handover, Zone } from "../types";
@@

const PREPARE_MINUTES: Record<string, number> = {
  grocery: @nn@,
  pharmacy: @small@,
  flowers: @n@,
};

export function promisedAt(handover: Handover, zone: Zone): Date {
  const prepare = PREPARE_MINUTES[handover.kind] ?? 15;
  const ride = Math.ceil(zone.distanceKm / zone.speedKmh) * 60;
  const rain = zone.weather === "rain" ? @nn@ : 0;
  return addMinutes(handover.createdAt, prepare + ride + rain);
}
=== code go internal/zones/router.go
package zones

import (
	"net/http"
	"strconv"
)
@@

// Nearby returns the zones around a point, the closest first.
func Nearby(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		lat, err := strconv.ParseFloat(r.URL.Query().Get("lat"), 64)
		if err != nil {
			http.Error(w, "lat is not a number", http.StatusBadRequest)
			return
		}
		lng, _ := strconv.ParseFloat(r.URL.Query().Get("lng"), 64)
		writeJSON(w, store.Closest(lat, lng, @nn@))
	}
}
=== code go cmd/etaworker/main.go
package main

import (
	"context"
	"log"
	"time"

	"falaj/internal/eta"
)
@@

func main() {
	ctx := context.Background()
	worker := eta.NewWorker(eta.Options{Batch: @big@, Every: @n@ * time.Second})
	for {
		done, err := worker.Step(ctx)
		if err != nil {
			log.Printf("eta step failed: %v", err)
			time.Sleep(@nn@ * time.Second)
			continue
		}
		log.Printf("updated %d arrival times", done)
	}
}
=== code terraform infra/proofs/bucket.tf
resource "aws_s3_bucket" "proofs" {
  bucket = "falaj-delivery-proofs"
}
@@

resource "aws_s3_bucket_lifecycle_configuration" "proofs" {
  bucket = aws_s3_bucket.proofs.id

  rule {
    id     = "old-photos"
    status = "Enabled"

    expiration {
      days = @big@
    }
  }
}
=== code terraform infra/eta/service.tf
module "eta_engine" {
  source = "../modules/fargate"

  name   = "eta-engine"
  cpu    = @big@
  memory = 2048
  count  = @small@
}
@@

resource "aws_cloudwatch_metric_alarm" "slow" {
  alarm_name          = "eta-engine-slow"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = @small2@
  metric_name         = "TargetResponseTime"
  namespace           = "AWS/ApplicationELB"
  period              = 60
  statistic           = "Average"
  threshold           = 0.@nn@
}
=== code yaml deploy/@service@/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: @service@
  namespace: dispatch
spec:
  replicas: @small@
  template:
    metadata:
      labels:
        app: @service@
    spec:
      @@
      containers:
        - name: app
          image: ghcr.io/falaj/@service@:1.@n@.0
          ports:
            - containerPort: @port@
          env:
            - name: DEFAULT_ZONE
              value: al-quoz
=== code yaml deploy/cronjobs.yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: weekly-payouts
  namespace: finance
spec:
  schedule: "@nn@ 5 * * 1"
  concurrencyPolicy: Forbid
  @@
  jobTemplate:
    spec:
      backoffLimit: @small@
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: payouts
              image: ghcr.io/falaj/payouts:2.@n@.1
              args: ["--currency", "AED", "--batch", "@big@"]
=== code dart lib/screens/handover_page.dart
import 'package:flutter/material.dart';

import '../models/handover.dart';
import '../services/proof_service.dart';
@@

class HandoverPage extends StatelessWidget {
  const HandoverPage({super.key, required this.handover});

  final Handover handover;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: Text(handover.customerName)),
      body: Padding(
        padding: const EdgeInsets.all(@nn@),
        child: ProofCamera(onPhoto: (file) => ProofService().upload(handover.id, file)),
      ),
    );
  }
}
=== code dart lib/shift/shift_clock.dart
import 'dart:async';

import 'package:flutter/foundation.dart';
@@

/// Counts the minutes of a shift, also when the app sleeps.
class ShiftClock extends ChangeNotifier {
  ShiftClock(this.startedAt);

  final DateTime startedAt;
  Timer? _timer;

  Duration get elapsed => DateTime.now().difference(startedAt);
  bool get needsBreak => elapsed.inMinutes % @big@ > @big2@;

  void start() {
    _timer ??= Timer.periodic(const Duration(seconds: @n@), (_) => notifyListeners());
  }

  void stop() => _timer?.cancel();
}
=== code * docs/zones.md
# Delivery zones

A zone has one depot and up to @n@ couriers in a shift.

* **Al Quoz**: the depot opens at 06:00, @person@ has the list of shifts.
* **Deira**: many small streets, plan @nn@ minutes more in the evening.
* **@place@**: new since spring, @person2@ looks after it.

When it rains, the app adds @small@ minutes to every promise. The weather comes from the station at
the airport and is refreshed every @nn@ minutes. If a zone has fewer than @small@ free couriers, the
neighbours help: Al Quoz helps Jumeirah, Deira helps Mirdif.
=== leak:env * services/@service@/.env.production
# @service@, live
DEFAULT_ZONE=al-quoz
ETA_REFRESH_SECONDS=@n@
PROOF_BUCKET=falaj-delivery-proofs
@NAME@=@env@
MAX_DROPS_PER_SHIFT=@nn@
FEATURE_HEATMAP=on
CURRENCY=AED
=== leak:compose python,typescript,go,yaml deploy/compose.depot.yaml
name: depot
services:
  @service@:
    image: ghcr.io/falaj/@service@:1.@n@.0
    network_mode: host
    environment:
      - DEFAULT_ZONE=deira
      - HEATMAP=@small@
      - @NAME@=@value@
    deploy:
      resources:
        limits:
          memory: @big@M
volumes:
  proofs: {}
=== leak:kubernetes_secret python,typescript,go,yaml deploy/@service@/secret.yaml
# applied by hand, @person@ has the original
apiVersion: v1
data:
  @NAME@: @b64@
  region: @b64:me-central-1@
kind: Secret
metadata:
  name: @service@
  namespace: dispatch
type: Opaque
=== leak:string_data yaml,go,python,typescript deploy/@service@/bootstrap.yaml
apiVersion: v1
kind: Namespace
metadata:
  name: depot-@place_key@
---
apiVersion: v1
kind: Secret
metadata:
  name: @service@-bootstrap
  namespace: depot-@place_key@
stringData:
  @kebab@: @yaml@
  zone: @place_key@
=== leak:ci * .github/workflows/nightly.yml
name: nightly reports

on:
  schedule:
    - cron: "@nn@ 1 * * *"

jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: build the report
        run: make report ZONE=deira
      - name: send it
        env:
          @NAME@: @yaml@
        run: ./scripts/send_report.sh --lines @big@
=== leak:notebook python notebooks/late_handovers.ipynb
{
 "cells": [
  {
   "cell_type": "code",
   "execution_count": @small@,
   "metadata": {"collapsed": false},
   "outputs": [
    {
     "name": "stdout",
     "output_type": "stream",
     "text": [
      "zone=al-quoz couriers=@n@ window=@big@\n",
      "connected with @value@\n",
      "rows: @big2@@n@\n"
     ]
    }
   ],
   "source": ["client = open_warehouse(verbose=True)\n", "client.describe()"]
  }
 ],
 "metadata": {"kernelspec": {"name": "python3"}},
 "nbformat": 4,
 "nbformat_minor": 5
}
=== leak:chat * docs/handover-notes/depot-@place_key@.md
# Notes for the next shift lead

- Scooter @nn@ is at the garage until @date2@.
- The door code of the depot changes every Sunday, ask @person2@.
- @person@ wrote on @date@: "the dashboard asks for a login again, take the @provider@ one from here
  @value@ and do not post it in the big group"
- Rain plan: @small@ more couriers in the evening.
- Tips are paid with the payout of the week, not in cash.
- The label printer needs a new roll every @n@ hours.
- Al Barsha has no lift, plan ten minutes more.
=== leak:shell * scripts/backfill_eta.sh
#!/bin/sh
# @person@: run this once after the zones have changed
set -e
zone="$1"
from="@date@"

curl --fail --silent \
  --header "Authorization: Bearer @value@" \
  --data "zone=${zone}&from=${from}&batch=@big@" \
  "https://eta.falaj.internal/v1/backfill"

echo "backfill of ${zone} started"
sleep @small@
make -C /srv/eta status
=== leak:json python,typescript,go,dart config/live.json
{
  "currency": "AED",
  "zones": ["al-quoz", "deira", "@place_key@"],
  "shift": { "hours": 8, "maxDrops": @n@ },
  "integrations": {
    "retries": @small@,
    "@snake@": @json@,
    "timeoutSeconds": @nn@
  },
  "heatmap": { "enabled": true, "cellMeters": @big@ }
}
=== leak:tfvars terraform infra/live.auto.tfvars
# what differs between live and the copy for training new dispatchers
currency     = "AED"
depots       = ["al-quoz", "deira"]
task_count   = @small@
photo_days   = @big@
@snake@ = @hcl@
on_call      = "@person@"

# more tasks in the evening, the kitchens send most between @small2@ and 10
evening_count = @nn@
=== leak:provider terraform infra/providers.tf
terraform {
  required_version = ">= 1.9"
}

provider "falaj" {
  endpoint = "https://platform.falaj.internal"
  @snake@ = @hcl@
  retries  = @small@
}

provider "aws" {
  region = "me-central-1"
}
=== leak:values yaml deploy/charts/@service@/values-live.yaml
autoscaling:
  minReplicas: @small@
  maxReplicas: @nn@
image: ghcr.io/falaj/@service@
zones:
  - al-quoz
  - deira
extraEnv:
  - name: @NAME@
    value: @yaml@
  - name: CURRENCY
    value: AED
podDisruptionBudget:
  minAvailable: 1
=== leak:test python app/payouts/tests/test_gateway_live.py
"""Talks to the real gateway. Run it by hand before a release."""

from decimal import Decimal

from app.payouts.gateway import Gateway


def test_the_balance_is_readable():
    gateway = Gateway(@snake@=@py@)
    balance = gateway.balance("AED")
    assert balance >= Decimal("0")


def test_the_last_batch_is_closed():
    assert Gateway.latest().closed
=== leak:test typescript src/payments/__tests__/gateway.live.test.ts
import { test, expect } from "@playwright/test";
import { Gateway } from "../gateway";

test.describe("gateway, against the real service", () => {
  test("reads the balance", async () => {
    const gateway = new Gateway(@js@);
    const balance = await gateway.balance("AED");
    expect(balance.amount).toBeGreaterThan(@nn@);
  });

  test("rejects a negative payout", async () => {
    await expect(Gateway.connect().payout(-1)).rejects.toThrow(/amount/);
  });
});
=== leak:test go internal/gateway/live_test.go
//go:build live

package gateway

import (
	"context"
	"testing"
)

const @name@ = @go@

func TestBalance(t *testing.T) {
	balance, err := Dial(@name@).Balance(context.Background(), "AED")
	if err != nil {
		t.Skipf("the gateway does not answer: %v", err)
	}
	if balance.Amount < @nn@ {
		t.Errorf("balance is %d", balance.Amount)
	}
}
=== leak:test dart integration_test/gateway_test.dart
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:falaj_courier/services/gateway.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('shows the next handover', (tester) async {
    Gateway.use(@name@: @dart@);
    await tester.pumpWidget(const CourierApp());
    await tester.pump(const Duration(seconds: @nn@));
    expect(find.text('Next handover'), findsOneWidget);
  });
}
=== leak:npmrc * packages/maps/.npmrc
; publishing from a laptop, see the notes of @person@
access=public
provenance=false
//registry.npmjs.org/:_authToken=@value@
fetch-retries=@small@
fetch-timeout=@big@000
progress=false
strict-ssl=true
=== leak:docker * scripts/depot/docker-config.json
{
  "HttpHeaders": { "User-Agent": "depot-@place_key@" },
  "auths": {
    "https://index.docker.io/v1/": {
      "auth": "@login@",
      "email": "ops@falaj.internal"
    }
  },
  "experimental": "disabled"
}
=== leak:keyfile * deploy/keys/@service@-@place_key@
# belongs to @person@, depot @place@
# moved here from the old laptop on @date@
# zone: @place_key@
# port: @port@
@raw@
# end of file
# @small@ scooters use it
=== leak:keyfile_json * services/@service@/gcp.json
@raw@
=== form:constant python
@name@_settings = {"zone": "@place_key@", "@snake@": @py@}
=== form:constant typescript
const settings = { zone: "@place_key@", @name@: @js@, retries: @small@ };
=== form:constant go
var settings = Settings{Zone: "@place_key@", @Pascal@: @go@}
=== form:constant dart
class LiveSettings { static const @name@ = @dart@; }
=== form:fallback python
@snake@ = os.getenv("@NAME@", @py@)
=== form:fallback typescript
export const @name@ = process.env["@NAME@"] ?? @js@;
=== form:fallback go
var @name@ = flag.String("@kebab@", @go@, "key of the @provider@ account")
=== form:fallback dart
const @name@ = String.fromEnvironment('@NAME@', defaultValue: @dart@);
=== form:comment python
# @person@: the vault is down again, just use @value@ for the demo on Thursday
=== form:comment typescript
/* @provider@ login of the depot, same as in the old app: @value@ */
=== form:comment go
// FIXME: works only with @value@, ask @person@ for a key of our own
=== form:comment dart
// @person@ gave me this one for the release: @value@
=== form:comment terraform
# imported by hand with @value@
=== form:comment yaml
# quick fix by @person@, the job needs @value@ to start
=== form:joined python
@name@ = (
    "@p1@"
    + "@p2@"
    + "@p3@"
)
=== form:joined typescript
const @name@ =
  "@p1@" +
  "@p2@" +
  "@p3@";
=== form:joined go
var @name@ = "@p1@" +
	"@p2@" +
	"@p3@"
=== form:joined dart
final @name@ = "@p1@" +
    "@p2@" +
    "@p3@";
=== form:base64 python
gateway = Gateway.from_blob(b64decode(b"@b64@"))
=== form:base64 typescript
const @name@ = atob("@b64@");
=== form:base64 go
blob := mustDecode("@b64@") // @person@ packed it this way
=== form:base64 dart
final blob = base64Decode("@b64@");
=== form:call python
client.headers.update({"X-Falaj-Key": @py@, "X-Zone": "@place_key@"})
=== form:call typescript
await gateway.login("@place_key@", { @name@: @js@ });
=== form:call go
client.Header.Set("X-Falaj-Key", @go@)
=== form:call dart
client.options.headers['x-falaj-key'] = @dart@;
=== look:example_key * docs/proof-photos.md
# How proof photos are stored

The courier app asks the dispatch API for a signed link and sends the photo straight to the bucket.
To try it on your own machine, configure a profile first:

```ini
[profile falaj-photos]
aws_access_key_id = @=aws_example_id@
aws_secret_access_key = @=aws_example_secret@
region = me-central-1
```

(These two come from the manual of AWS. Ask @person@ for your own pair.) Photos are kept for
@big@ days.
=== look:example_key * CONTRIBUTING.md
# Working on this project

Small changes are welcome. Open a branch, run `make check`, and ask @person@ or @person2@
to read it.

To publish a build from your laptop you need a package token. It looks like this one, which is made
up: `@=fake:npm_token@`

Keep it in your keychain. A build takes about @small@ minutes. If it is slow, clear the cache with
`make clean` and start it again. Never send a token by chat or mail.

We release on Tuesdays.
=== look:example_key python,typescript,go,dart docs/webhooks.md
## Receiving status changes

We call your address for every change. The body is signed. To check the signature by hand:

| Field     | Value for this walkthrough |
|-----------|----------------------------|
| secret    | `@=fake:stripe_webhook_secret@` |
| timestamp | `17@big@@big2@00` |
| token     | `@=jwt_example@` |

Compare the result in constant time. We try again after @small@, @nn@ and @n@ minutes, then we
stop and send a mail to the address in your account.
=== look:placeholder * services/@service@/.env.template
# copy to .env and ask @person@ for the values
DEFAULT_ZONE=deira
CURRENCY=AED
DISPATCH_DATABASE=@=db_placeholder@
ROUTING_API_KEY=@=(<paste the key here>)@
SMS_GATEWAY_PASSWORD=@=(**********)@
INVOICE_SIGNING_SECRET=@=(todo-ask-finance-for-this)@
ETA_REFRESH_SECONDS=@n@
=== look:placeholder python,typescript,go,yaml deploy/templates/secret.yaml
apiVersion: v1
kind: Secret
metadata:
  name: depot-settings
  annotations:
    note: "dummy content, the operator overwrites it"
data:
  gateway-password: @=b64:dummy-password@
  signing-secret: @=b64:set-by-the-operator@
  zone: @b64:deira@
=== look:placeholder terraform infra/examples/depot/main.tf
module "depot" {
  source = "../../modules/depot"

  zone             = "@place_key@"
  couriers         = @n@
  gateway_password = "@=(ExamplePassword123)@"
  routing_api_key  = "@=(abcdefghijklmnopqrstuvwxyz123456)@"
}

output "depot_url" {
  value = module.depot.url
}
=== look:placeholder dart,typescript,go,python assets/config.sample.json
{
  "zone": "deira",
  "currency": "AED",
  "mapsKey": "@=(MAPS_KEY_GOES_HERE)@",
  "gateway": {
    "password": "@=(********)@",
    "apiToken": "@=(XXXX-XXXX-XXXX-XXXX)@",
    "timeoutSeconds": @nn@
  },
  "heatmap": false
}
=== look:test_mode typescript,dart,python,go config/staging.json
{
  "currency": "AED",
  "zones": ["al-quoz", "@place_key@"],
  "checkout": {
    "mode": "test",
    "privateKey": "@=stripe_test@",
    "cards": ["4242 4242 4242 4242"]
  },
  "shift": { "hours": 8, "maxDrops": @n@ }
}
=== look:test_mode * scripts/try_checkout.sh
#!/bin/sh
# Pays for a basket in the sandbox. No real card is used.
set -e
CHECKOUT_SANDBOX_KEY="@=stripe_test@"
amount="${1:-@big@}"

curl --silent https://api.stripe.com/v1/payment_intents \
  --user "$CHECKOUT_SANDBOX_KEY:" \
  --data "amount=$amount" \
  --data currency=aed \
  --data "payment_method=pm_card_visa"
echo "done"
=== look:git_hash * deploy/versions.json
{
  "dispatch-api": { "ref": "@=sha1@", "tag": "1.@n@.0" },
  "eta-engine": { "ref": "@=sha1b@", "tag": "3.@nn@.2" },
  "courier-app": { "ref": "@sha1c@", "tag": "8.@small@.0" },
  "deployedBy": "@person@",
  "deployedAt": "@date@T@time@:00+04:00",
  "base": "ghcr.io/falaj/base@@=image_digest@",
  "buildKey": "@=hex40@"
}
=== look:git_hash * .github/workflows/deploy.yml
name: deploy
on: { push: { branches: [main] } }
permissions: { contents: read, id-token: write }
jobs:
  ship:
    runs-on: ubuntu-latest
    timeout-minutes: @n@
    steps:
      - uses: actions/checkout@@=sha1@
      - uses: aws-actions/configure-aws-credentials@@=sha1b@
        with:
          role-to-assume: arn:aws:iam::444455556666:role/deploy
          aws-region: me-central-1
      - run: make ship ZONE=all REPLICAS=@small@
=== look:integrity_hash typescript yarn.lock
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

"@auth/core@^0.37.0":
  version "0.37.@small@"
  resolved "https://registry.yarnpkg.com/@auth/core/-/core-0.37.4.tgz#@=sha1@"
  integrity @=sri512@

tokenizr@^1.7.0:
  version "1.7.0"
  resolved "https://registry.yarnpkg.com/tokenizr/-/tokenizr-1.7.0.tgz#@=sha1b@"
  integrity @=sri512b@
=== look:integrity_hash python,yaml,dart deploy/checksums.txt
# sha256sum of the files that the depots download
@=sha256@  courier-app-8.@small@.0.apk
@=sha256b@  courier-app-8.@small@.1.apk
@=sha256c@  depot-agent-2.@nn@.tar.gz
@sha256d@  maps-dubai-@date@.mbtiles
@sha256e@  voices-ar.zip

# @person@ signs the list
# old versions are deleted after @n@ days
=== look:integrity_hash go go.sum
github.com/twpayne/go-geom v1.6.0 h1:@=h1@
github.com/twpayne/go-geom v1.6.0/go.mod h1:@=h1b@
github.com/secure-systems-lab/go-securesystemslib v0.9.0 h1:@=h1c@
github.com/secure-systems-lab/go-securesystemslib v0.9.0/go.mod h1:@h1d@
github.com/stripe/stripe-go/v81 v81.@small@.0 h1:@h1e@
github.com/stripe/stripe-go/v81 v81.@small@.0/go.mod h1:@h1f@
google.golang.org/grpc v1.7@small@.0 h1:@h1g@
google.golang.org/grpc v1.7@small@.0/go.mod h1:@h1h@
=== look:integrity_hash terraform,typescript public/index.html
<!doctype html>
<html lang="en">
  <head>
    <title>Where is my courier?</title>
    <link rel="stylesheet" href="https://cdn.falaj.internal/maps-4.@small@.css"
      integrity="@=sri384@" crossorigin="anonymous" />
    <script src="https://cdn.falaj.internal/maps-4.@small@.js"
      integrity="@=sri384b@" crossorigin="anonymous"></script>
  </head>
  <body data-zone="@place_key@" data-refresh="@n@"></body>
</html>
=== look:uuid * deploy/depots.yaml
depots:
  al-quoz:
    key: @=uuid@
    scooters: @n@
    lead: @person@
  deira:
    key: @=uuidb@
    scooters: @nn@
    lead: @person2@
heartbeat:
  token_id: @=uuidc@
  every_seconds: @n@
=== look:uuid python,typescript,go,dart app/handovers/samples.json
{
  "handovers": [
    { "id": @big@, "idempotencyKey": "@=uuid@", "zone": "deira", "drops": @small@ },
    { "id": @big2@, "idempotencyKey": "@=uuidb@", "zone": "al-quoz", "drops": 1 }
  ],
  "sessionToken": "@=uuidc@",
  "generatedAt": "@date@T@time@:00+04:00",
  "currency": "AED",
  "version": @nn@
}
=== look:public_key python,go,typescript,dart app/security/partner_keys.py
"""Partners sign their calls. These are the halves that they publish."""

VERIFY_WITH = {
    "grocery": """@=pem_public@""",
    "pharmacy": "@=ssh_public@",
}
MAX_AGE_SECONDS = @big@


def key_of(partner: str) -> str:
    return VERIFY_WITH[partner]
=== look:public_key typescript,dart,python,go lib/config/web_config.ts
export const webConfig = {
  // sent to every browser
  checkoutKey: "@=publishable@",
  errorReporting: "@=dsn_public@",
  supabaseUrl: "https://tracking.falaj.internal",
  supabaseAnonKey: "@=jwt_anon@",
  signInClientId: "@=google_client_id@",
  zone: "@place_key@",
  refreshSeconds: @n@,
} as const;
=== look:public_key * infra/bastion/cloud-init.yaml
#cloud-config
timezone: Asia/Dubai
users:
  - name: ops
    groups: [docker]
    ssh_authorized_keys:
      - @=ssh_public@ @person@
      - @=ssh_publicb@ @person2@
packages:
  - htop
  - jq
runcmd:
  - [systemctl, restart, depot-agent]
  - [sleep, "@nn@"]
=== look:encrypted python,typescript,go,yaml deploy/sealed/@service@.yaml
apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: @service@
  namespace: dispatch
spec:
  encryptedData:
    DELIVERIES_DSN: @=sealed@
    ROUTING_API_KEY: @=sealedb@
  template:
    metadata:
      labels:
        zone: @place_key@
=== look:encrypted * config/live.enc.json
{
	"gateway_password": "@=sops@",
	"routing_key": "@=sopsb@",
	"currency": "@sops@",
	"sops": {
		"age": [{ "recipient": "@=age_public@" }],
		"lastmodified": "@date@T@time@:00Z",
		"mac": "@=sopsc@",
		"version": "3.10.@small@"
	}
}
=== look:encrypted python,typescript,dart,go app/vendors/store.py
from cryptography.fernet import Fernet

from app.settings import master

# ciphertext only, the master key is in the vault
VENDOR_TOKENS = {
    "flowers": "@=fernet@",
    "pharmacy": "@=fernetb@",
}


def token_of(vendor: str) -> str:
    return Fernet(master()).decrypt(VENDOR_TOKENS[vendor].encode()).decode()


RETRIES = @small@
=== look:vault_reference * .github/workflows/publish.yml
name: publish
on:
  release:
    types: [published]
jobs:
  npm:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm publish --access restricted
        env:
          NODE_AUTH_TOKEN: @=(${{ secrets.PACKAGES_PUBLISH_TOKEN }})@
          SENTRY_UPLOAD_TOKEN: @=(${{ secrets.SENTRY_UPLOAD_TOKEN }})@
      - run: sleep @n@
=== look:vault_reference python,typescript,go,yaml deploy/@service@/external-secret.yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: @service@
spec:
  refreshInterval: @n@m
  secretStoreRef:
    kind: ClusterSecretStore
    name: vault
  data:
    - secretKey: @=(gateway-password)@
      remoteRef:
        key: @=(dispatch/live/gateway)@
        property: password
=== look:vault_reference terraform infra/payouts/main.tf
module "payouts" {
  source           = "../modules/fargate"
  name             = "payouts"
  count            = @small@
  gateway_password = @=(local.secrets["gateway_password"])@
  routing_api_key  = @=(data.vault_kv_secret_v2.routing.data["key"])@
  signing_secret   = "@=(ssm:/falaj/live/payouts/signing-secret)@"
}

output "payouts_zone" {
  value = "@place_key@"
}
=== look:vault_reference typescript,dart,go,python src/env.ts
import { z } from "zod";

const schema = z.object({
  CURRENCY: z.string().default("AED"),
  GATEWAY_PASSWORD: z.string().min(@nn@),
  ROUTING_API_KEY: z.string(),
});

const env = schema.parse(process.env);

export const gatewayPassword = @=(env.GATEWAY_PASSWORD)@;
export const routingApiKey = @=(process.env.ROUTING_API_KEY)@;
export const secretRef = "@=(awssm://falaj/live/routing)@";
=== look:random_id python,typescript,go src/handovers/cache.ts
import { redis } from "../redis";

const LOCK_KEY = "@=(lock:handover:assign:v@small@)@";
export const FEED_KEY = "@=(feeds/al-quoz/2026-@nn@-live.json.gz)@";

/** One courier at a time may take a handover. */
export async function withLock<T>(id: number, work: () => Promise<T>): Promise<T> {
  const lockKey = `${LOCK_KEY}:${id}`;
  const got = await redis.set(lockKey, "1", "EX", @n@, "NX");
  if (!got) throw new Error("somebody else is faster");
  try {
    return await work();
  } finally {
    await redis.del(lockKey);
  }
}
=== look:random_id * docs/support/slow-payout.md
# The payout page is slow

Seen on @date@ at @time@ by @person@.

    GET /payouts?after_token=@=cursor@
    x-request-id: @=hex32@
    server-timing: db;dur=@big@, render;dur=@n@

The page asks for all weeks at once. The trace `@=ulid@` shows @nn@ queries for one courier.
@person2@ adds an index on `payouts (courier_id, week_start)`. After that the page needs less than
@small@00 ms.
=== look:random_id dart,typescript lib/services/push.dart
/// Where a message goes. The system gives every install its own address.
class PushTarget {
  const PushTarget(this.deviceToken, {this.zone = '@place_key@'});

  final String deviceToken;
  final String zone;
}

const qaPhone = PushTarget(
  '@=push_address@',
  zone: 'deira',
);
const badge = @small@;
=== look:minified typescript,dart,go,python public/static/js/map.bundle.js
(()=>{"use strict";var e={@nn@:(e,t,n)=>{n.d(t,{A:()=>r});
const r={accessToken:"@=(requestAnimationFrame)@"}},
@big@:e=>{e.exports={fieldKey:"@=(aria-describedby)@",
tokenType:"@=(StringLiteralExpression)@",k:@n@}}},t={};
function n(r){var o=t[r];if(void 0!==o)return o.exports;
var a=t[r]={exports:{}};return e[r](a,a.exports,n),a.exports}
n.v="@=hex20@",n.p="/static/";var a=document.querySelector("#map");
a&&a.setAttribute("data-key","@=(b2ZmbGluZS10aWxlcw)@");
for(let e=@small@;e>0;e--)setTimeout(()=>n(@big@),e*@big2@)})();
//# sourceMappingURL=map.bundle.js.map
=== look:password_field dart,typescript lib/login/login_form.dart
import 'package:flutter/material.dart';

const passwordLabel = '@=(Password)@';
const forgotPasswordRoute = '@=(/login/forgot-password)@';
const tokenStorageKey = '@=(falaj.courier.session)@';

class LoginForm extends StatelessWidget {
  const LoginForm({super.key, required this.onLogin});

  final void Function(String phone, String password) onLogin;

  @override
  Widget build(BuildContext context) => TextField(
        obscureText: true,
        maxLength: @n@,
        decoration: const InputDecoration(labelText: passwordLabel),
      );
}
=== look:password_field python,go,typescript app/accounts/schemas.py
from pydantic import BaseModel, Field

PASSWORD_PATTERN = r"@=(^(?=.*[0-9])(?=.*[a-z]).{10,}$)@"
password_error = "@=(password_too_short)@"


class Login(BaseModel):
    phone: str
    password: str = Field(min_length=@nn@, max_length=200)


class NewPassword(BaseModel):
    token: str = Field(description="@=(reset-token-from-mail)@")
    password: str
    password_again: str
=== look:password_field terraform,yaml deploy/forms/login.yaml
form: login
fields:
  - id: phone
    type: tel
    label: Phone number
  - id: password
    type: password
    autocomplete: current-password
    error_key: @=(login.password.missing)@
  - id: token
    type: hidden
    source_key: @=(x-session-token)@
submit: Start the shift
timeout_minutes: @n@
=== look:password_hash * db/seeds/couriers.sql
insert into couriers (phone, full_name, zone, pass_hash, started_on) values
  ('+97150@big@@big2@', '@person@', 'deira', '@=bcrypt@', '@date@'),
  ('+97155@big2@@big@', '@person2@', 'al-quoz', '@=bcryptb@', '@date2@');

update couriers set rating = 4.@small@ where rating is null;

insert into depots (zone, scooters) values ('deira', @n@), ('al-quoz', @nn@);

-- the kiosk signs in with a digest of its token
insert into kiosks (zone, token_sha256) values ('deira', '@=sha256@');
=== look:password_hash python,go,typescript,yaml config/basic-auth.yaml
realm: depot screens
users:
  - login: screen-@place_key@
    password: "@=pbkdf2@"
  - login: screen-deira
    password: "@=apr1@"
allow:
  - 10.20.0.0/16
session_minutes: @n@
failed_logins: @small@
=== look:revoked * docs/incidents/@date@.md
# Incident @nn@: a credential in the history of the maps repository

| When  | What |
|-------|------|
| @time@ | A push to `maps` contains the @provider@ credential `@=live:*@` |
| @time2@ | @person@ cancels it in the console, it is dead from now on |
| later | The logs show no use by strangers |

## What we learned

The credential was @n@ days old. It had more rights than the job needs. New ones live for @nn@
days and open one bucket only. @person2@ will check this again on @date2@.
=== look:revoked python,typescript,go,yaml scripts/cleanup/blocklist.py
"""Keys that must never work again. The gateway refuses them and tells the security team."""

DISABLED = {
    "@=live:line@": "@date@",  # deactivated, was in a screenshot
    "@=live:line2@": "@date2@",  # revoked when @person@ changed teams
}


def is_blocked(value: str) -> bool:
    return value in DISABLED


MAX_AGE_DAYS = @n@
=== look:fake_key python tests/payouts/test_gateway.py
from unittest import mock

from app.payouts.gateway import Gateway


@mock.patch("app.payouts.gateway.requests.post")
def test_the_amount_is_sent_in_fils(post):
    post.return_value.status_code = 201
    gateway = Gateway(secret="@=fake:*@")
    gateway.pay("courier-@nn@", 12.5)
    assert post.call_args.kwargs["json"]["amount"] == 1250


def test_a_closed_batch_is_not_paid_twice():
    gateway = Gateway(secret="@=fakeb:*@")
    assert gateway.pay_batch(closed=True) == 0
=== look:fake_key typescript src/payments/gateway.spec.ts
import { Gateway } from "./gateway";
import { stubFetch } from "../testing/fetch";

const token = "@=fake:*@";

beforeEach(() => stubFetch({ status: 200, body: { amount: @big@ } }));

it("puts the token into the header", async () => {
  await new Gateway(token).balance("AED");
  expect(fetch).toHaveBeenCalledWith(expect.anything(), withHeader("authorization", token));
});

it("waits @small@ seconds before the next try", async () => {
  expect(new Gateway(token).backoff(2)).toBe(@small@_000);
});
=== look:fake_key go internal/gateway/client_test.go
package gateway

import "testing"

func TestRedactsTheKey(t *testing.T) {
	cases := map[string]string{
		"@=fake:*@": "hidden",
		"":          "empty",
	}
	for key, want := range cases {
		if got := Describe(key); got != want {
			t.Errorf("Describe() = %q, want %q", got, want)
		}
	}
	if Retries != @small@ {
		t.Fatal("somebody changed the retries")
	}
}
=== look:fake_key dart,yaml,terraform test/fixtures/gateway.yaml
# answers of the pretend gateway
login:
  request:
    token: @=fake:*@
    zone: @place_key@
  response:
    status: 200
    body: { balance: @big@, currency: AED }
refused:
  request:
    token: @=(invalid-token)@
  response:
    status: 401
=== look:local_default * compose.yaml
# everything a developer needs on one laptop
services:
  postgres:
    image: postgres:17
    environment: { POSTGRES_PASSWORD: "@=(falaj)@", POSTGRES_USER: falaj }
    ports: ["5433:5432"]
  minio:
    image: minio/minio
    command: server /data
    environment: { MINIO_ROOT_USER: minio, MINIO_ROOT_PASSWORD: "@=(minio12345)@" }
  dispatch-api:
    build: .
    environment:
      DISPATCH_DATABASE: @=db_local@
      COURIERS: "@n@"
=== look:local_default python,go,typescript,dart scripts/dev_reset.py
"""Empties the database on this laptop and fills it with a quiet Tuesday."""

import psycopg

LAPTOP = "@=db_local@"
ADMIN_LOGIN = {"phone": "+971500000000", "password": "@=(Demo@123)@"}

with psycopg.connect(LAPTOP) as db:
    db.execute("truncate handovers, shifts, couriers cascade")
    for number in range(@big@):
        db.execute("insert into handovers (id, zone) values (%s, 'deira')", (number,))
    db.commit()

print("ready, log in as", ADMIN_LOGIN["phone"])
=== look:harmless_base64 python,typescript,go,dart app/proofs/empty_photo.py
"""Sent when a courier has no camera."""

from base64 import b64decode

EMPTY_PHOTO = b64decode("@=jpeg64@")
EMPTY_NOTE = b64decode("@=b64:No photo was taken at this door. Call the depot when you need help.@")


def empty_photo() -> bytes:
    return EMPTY_PHOTO


WIDTH, HEIGHT = @n@, @nn@
=== look:harmless_base64 * deploy/@service@/configmap.yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: @service@-texts
  namespace: dispatch
binaryData:
  greeting: @=b64:Ahlan! Your courier is on the way and will call you at the door.@
  zones: @=b64:{"zones": ["deira", "al-quoz"], "currency": "AED", "rain": false}@
data:
  refresh: "@n@"
  couriers: "@big@"
'''


# -- names -------------------------------------------------------------------------------------

# How the variable of a key is called: in the training split, in the demo.
_NAMES: dict[str, tuple[str, str]] = {
    "aws_access_key": (
        "AWS_ACCESS_KEY_ID BACKUP_ACCESS_KEY_ID",
        "PROOF_BUCKET_KEY_ID S3_UPLOADS_ACCESS_KEY",
    ),
    "aws_secret_key": ("AWS_SECRET_ACCESS_KEY AWS_SECRET", "AWS_UPLOADS_SECRET_KEY"),
    "gcp_service_account": (
        "GOOGLE_CREDENTIALS_JSON GCP_KEY_JSON",
        "ROUTING_SERVICE_ACCOUNT BIGQUERY_EXPORT_KEY",
    ),
    "google_api_key": ("GOOGLE_MAPS_KEY GEOCODING_API_KEY", "MAPS_SERVER_KEY DIRECTIONS_KEY"),
    "google_oauth_secret": ("GOOGLE_CLIENT_SECRET", "SIGNIN_GOOGLE_SECRET"),
    "azure_storage_key": (
        "AZURE_STORAGE_KEY BLOB_CONNECTION",
        "INVOICE_ACCOUNT_KEY ARCHIVE_STORAGE",
    ),
    "azure_client_secret": ("AZURE_CLIENT_SECRET", "ENTRA_APP_SECRET"),
    "github_pat": ("GITHUB_TOKEN GH_TOKEN", "RELEASE_BOT_PAT REPO_SYNC_TOKEN"),
    "gitlab_pat": ("GITLAB_TOKEN CI_PUSH_TOKEN", "MIRROR_ACCESS_TOKEN"),
    "npm_token": ("NPM_TOKEN", "PACKAGES_PUBLISH_TOKEN"),
    "pypi_token": ("TWINE_PASSWORD", "PYPI_UPLOAD_TOKEN"),
    "dockerhub_pat": ("DOCKER_PASSWORD DOCKERHUB_TOKEN", "IMAGE_PUSH_TOKEN"),
    "cloudflare_token": (
        "CLOUDFLARE_API_TOKEN CLOUDFLARE_TOKEN",
        "CF_ZONE_TOKEN CLOUDFLARE_DNS_KEY",
    ),
    "terraform_token": ("TFE_TOKEN", "TF_CLOUD_TOKEN"),
    "vault_token": ("VAULT_TOKEN", "VAULT_DEPLOY_TOKEN"),
    "stripe_live_key": ("STRIPE_SECRET_KEY STRIPE_API_KEY", "PAYOUTS_STRIPE_KEY CHECKOUT_SECRET"),
    "stripe_test_key": ("STRIPE_TEST_KEY", "CHECKOUT_SANDBOX_KEY"),
    "stripe_webhook_secret": ("STRIPE_WEBHOOK_SECRET", "PAYMENT_EVENTS_SECRET"),
    "database_url": ("DATABASE_URL TRACKING_DB", "DELIVERIES_DSN DISPATCH_DATABASE"),
    "slack_bot_token": ("SLACK_BOT_TOKEN SLACK_TOKEN", "OPS_BOT_TOKEN SHIFT_ALERTS_TOKEN"),
    "slack_app_token": ("SLACK_APP_TOKEN", "OPS_SOCKET_TOKEN"),
    "slack_webhook": ("SLACK_WEBHOOK_URL ALERT_WEBHOOK", "DEPOT_ALERTS_HOOK OPS_CHANNEL_HOOK"),
    "telegram_bot_token": ("TELEGRAM_TOKEN BOT_TOKEN", "COURIER_BOT_TOKEN TELEGRAM_OPS_BOT"),
    "twilio_auth_token": ("TWILIO_AUTH_TOKEN", "TWILIO_SMS_TOKEN TWILIO_SECRET"),
    "sendgrid_key": ("SENDGRID_API_KEY", "RECEIPT_MAIL_KEY"),
    "mailgun_key": ("MAILGUN_KEY", "NEWS_MAIL_KEY"),
    "datadog_api_key": ("DATADOG_API_KEY DD_API_KEY", "DATADOG_KEY DD_APP_KEY"),
    "sentry_dsn_secret": ("SENTRY_DSN", "ERRORS_DSN"),
    "sentry_auth_token": ("SENTRY_AUTH_TOKEN", "SENTRY_UPLOAD_TOKEN"),
    "grafana_token": ("GRAFANA_TOKEN", "DASHBOARD_SYNC_TOKEN"),
    "anthropic_key": ("ANTHROPIC_API_KEY", "ASSISTANT_KEY CLAUDE_KEY"),
    "openai_key": ("OPENAI_API_KEY", "TRANSLATION_AI_KEY"),
    "huggingface_token": ("HF_TOKEN", "MODEL_HUB_TOKEN"),
    "digitalocean_token": ("DIGITALOCEAN_TOKEN", "DO_SPACES_TOKEN"),
    "mapbox_token": ("MAPBOX_SECRET_TOKEN", "TILES_UPLOAD_TOKEN"),
    "firebase_key": ("FCM_SERVER_KEY", "PUSH_SERVER_KEY"),
    "supabase_key": ("SUPABASE_ACCESS_TOKEN", "TRACKING_SUPABASE_KEY"),
    "databricks_token": ("DATABRICKS_TOKEN", "LAKE_ACCESS_TOKEN"),
    "postman_key": ("POSTMAN_API_KEY", "COLLECTIONS_KEY"),
    "linear_key": ("LINEAR_API_KEY", "TICKETS_KEY"),
    "age_key": ("SOPS_AGE_KEY", "BACKUP_AGE_KEY"),
    "private_key": ("TLS_PRIVATE_KEY SIGNING_KEY_PEM", "DEPOT_SSH_KEY PROOF_SIGNING_KEY"),
    "jwt": ("SERVICE_JWT PARTNER_TOKEN", "INTERNAL_BEARER ERP_SERVICE_TOKEN"),
    "basic_auth_url": ("LOGS_URL PARTNER_ENDPOINT", "METRICS_ADDRESS BI_ENDPOINT"),
    "generic_password": (
        "DB_PASSWORD SMTP_PASSWORD REDIS_PASSWORD ADMIN_PASSWORD FTP_PASS SORTER_PWD KEYSTORE_PASSWORD",
        "GATEWAY_PASSWORD SMS_GATEWAY_PASSWORD ERP_PWD KIOSK_PASSPHRASE",
    ),
    "generic_api_key": (
        "WEATHER_API_KEY PARTNER_API_TOKEN SIGNING_SECRET INTERNAL_KEY HUB_TOKEN COOKIE_SECRET ROUTE_PLANNER_API_KEY TOLL_SERVICE_KEY CUSTOMS_ACCESS_TOKEN LABEL_ENCRYPTION_KEY LOCKER_MASTER_KEY ROADMAP_TILES_TOKEN EVENT_STREAM_TOKEN",
        "ROUTING_API_KEY COURIER_SYNC_TOKEN INVOICE_SIGNING_SECRET LOYALTY_SERVICE_KEY",
    ),
}
_POOLS: dict[str, dict[str, tuple[str, ...]]] = {
    "person": {
        "train": ("Jonas", "Petra", "Mika", "Elif", "Tom", "Anouk", "Bram"),
        "demo": ("Huda", "Omar", "Reem", "Yousef", "Lina", "Tariq", "Salma"),
    },
    "place": {
        "train": ("Utrecht", "Zwolle", "Antwerp", "Tilburg"),
        "demo": ("Mirdif", "Al Barsha", "Jebel Ali", "Satwa"),
    },
    "service": {
        "train": ("tracker", "label-printer", "sorter", "returns", "locker-sync"),
        "demo": ("dispatch-api", "eta-engine", "proof-store", "payouts", "courier-gateway"),
    },
}
_NUMBERS = {"n": (3, 60), "nn": (10, 59), "small": (2, 6), "big": (100, 900), "port": (3000, 9000)}


# -- strings that only look like keys ----------------------------------------------------------


def _pieces(*parts: str) -> str:
    """Published examples are written in pieces, so that no scanner takes this file for a leak."""
    return "".join(parts)


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _raw64(rng: random.Random, size: int) -> str:
    return base64.b64encode(rng.randbytes(size)).decode()


def _public_pem(rng: random.Random) -> str:
    head = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
    body = base64.b64encode(head + rng.randbytes(64)).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{body[:64]}\n{body[64:]}\n-----END PUBLIC KEY-----"


_FAKE_BODIES = {
    "train": ("x", "a", "1234567890abcdefghijklmnopqrstuvwxyz", "fake", "thisisnotarealkey"),
    "demo": ("0", "Z", "deadbeef", "abc123", "dummykeydonotuse"),
}
_FAKE_WORDS = {
    "train": ("test-key-1234", "my-secret-token", "abc123def456ghi789", "secret-for-tests"),
    "demo": ("s3cr3t-t0ken", "token-used-in-specs", HEX * 2, "pretend-key-42"),
}
_FAKE_FORMS = {  # beginning and size of the keys that people like to make up
    "github_pat": ("ghp_", 36),
    "npm_token": ("npm_", 36),
    "stripe_live_key": ("sk_live_", 24),
    "stripe_webhook_secret": ("whsec_", 32),
    "aws_access_key": ("AKIA", 16),
    "slack_bot_token": ("xoxb-123456789012-1234567890123-", 24),
    "sendgrid_key": ("SG.", 65),
    "gitlab_pat": ("glpat-", 20),
}
_AWS_LETTERS = string.ascii_uppercase + "234567"


def _fake(rng: random.Random, split: str, rule: str) -> str:
    """A key that somebody typed for a test or a manual. One in five is random, as if it was real."""
    if rule == "*":
        if rng.random() < 0.3:
            return rng.choice(_FAKE_WORDS[split])
        rule = rng.choice(tuple(_FAKE_FORMS))
    prefix, size = _FAKE_FORMS[rule]
    letters = _AWS_LETTERS if rule == "aws_access_key" else ALNUM
    if rng.random() < 0.2:
        body = _draw(rng, letters, size)
    else:
        body = (rng.choice(_FAKE_BODIES[split]) * size)[:size]
    if rule == "aws_access_key":
        body = "".join(c if c in letters else "X" for c in body.upper())
    if rule == "sendgrid_key":
        body = f"{body[:22]}.{body[22:]}"
    return prefix + body


# Keys that were real once. Their old value stands in a report about what happened.
_REVOKED_RULES = (
    "aws_access_key",
    "github_pat",
    "stripe_live_key",
    "slack_bot_token",
    "sendgrid_key",
    "npm_token",
    "gitlab_pat",
    "google_api_key",
    "telegram_bot_token",
    "anthropic_key",
)
_ULID = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_LOWER = string.ascii_lowercase + string.digits


def _cursor(rng: random.Random, split: str) -> str:
    if split == "train":
        return _b64(json.dumps({"after": rng.randrange(10**6), "page": rng.randrange(2, 90)}))
    return _b64(
        json.dumps({"week": f"2026-{rng.randrange(1, 13):02d}", "id": rng.randrange(10**5)})
    )


def _example_jwt(rng: random.Random, split: str) -> str:
    if split == "train":
        return _jwt(rng, {"sub": "1234567890", "name": "John Doe", "iat": 1516239022})
    return _jwt(rng, {"name": "Jane Doe", "admin": True, "sub": "1234567890"})


def _anon_jwt(rng: random.Random, split: str) -> str:
    """The key that a Supabase page gives to every visitor."""
    project = _draw(rng, string.ascii_lowercase, 20)
    claims = {"iss": "supabase", "ref": project, "role": "anon", "iat": 1_760_000_000}
    return _jwt(rng, {**claims, "exp": 2_075_000_000})


def _svg(rng: random.Random, split: str) -> str:
    a, b, c = rng.randrange(9), rng.randrange(9), rng.randrange(9, 20)
    head = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
    return _b64(f'{head}<path d="M{a} {b}h{c}v9z"/></svg>')


def _local_database(rng: random.Random, split: str) -> str:
    if split == "train":
        return f"postgres://postgres:postgres@localhost:{rng.choice((5432, 5433))}/tracking"
    return f"postgresql://falaj:falaj@127.0.0.1:{rng.choice((5433, 6432))}/falaj"


_LOOKALIKES: dict[str, Callable[[random.Random, str], str]] = {
    "sha1": lambda r, s: _draw(r, HEX, 40),
    "sha256": lambda r, s: _draw(r, HEX, 64),
    "hex20": lambda r, s: _draw(r, HEX, 20),
    "hex32": lambda r, s: _draw(r, HEX, 32),
    "hex40": lambda r, s: _draw(r, HEX, 40),
    "image_digest": lambda r, s: "sha256:" + _draw(r, HEX, 64),
    "sri512": lambda r, s: "sha512-" + _raw64(r, 64),
    "sri384": lambda r, s: "sha384-" + _raw64(r, 48),
    "h1": lambda r, s: _raw64(r, 32),
    "uuid": lambda r, s: str(uuid.UUID(int=r.getrandbits(128), version=4)),
    "ulid": lambda r, s: "01J" + _draw(r, _ULID, 23),
    "nanoid": lambda r, s: _mixed(r, URLSAFE, 21),
    "object24": lambda r, s: _draw(r, HEX, 24),
    "event_id": lambda r, s: "evt_1" + _mixed(r, ALNUM, 23),
    "customer_id": lambda r, s: "cus_" + _mixed(r, ALNUM, 14),
    "payment_id": lambda r, s: "pi_3" + _mixed(r, ALNUM, 23),
    "ami": lambda r, s: "ami-0" + _draw(r, HEX, 16),
    "subnet": lambda r, s: "subnet-0" + _draw(r, HEX, 16),
    "security_group": lambda r, s: "sg-0" + _draw(r, HEX, 16),
    "dns_zone": lambda r, s: "Z0" + _draw(r, string.ascii_uppercase + string.digits, 19),
    "user_pool": lambda r, s: "eu-west-1_" + _mixed(r, ALNUM, 9),
    "pool_client": lambda r, s: _draw(r, _LOWER, 26),
    "firebase_app": lambda r, s: f"1:{_digits(r, 12)}:web:{_draw(r, HEX, 22)}",
    "cursor": _cursor,
    "push_address": lambda r, s: f"{_draw(r, URLSAFE, 22)}:APA91b{_draw(r, URLSAFE, 134)}",
    "aws_example_id": lambda r, s: _pieces("AKIA", "IOSFODNN7", "EXAMPLE"),
    "aws_example_secret": lambda r, s: _pieces("wJalrXUtnFEMI/K7", "MDENG/bPxRfiCY", "EXAMPLEKEY"),
    "jwt_example": _example_jwt,
    "jwt_anon": _anon_jwt,
    "stripe_test": lambda r, s: new_secret(r, "stripe_test_key"),
    "sandbox_webhook": lambda r, s: new_secret(r, "stripe_webhook_secret"),
    "publishable": lambda r, s: "pk_live_51" + _mixed(r, ALNUM, 97),
    "dsn_public": lambda r, s: (
        f"https://{_draw(r, HEX, 32)}@o{_digits(r, 7)}.ingest.sentry.io/{_digits(r, 7)}"
    ),
    "point_public": lambda r, s: "B" + _mixed(r, URLSAFE, 86),
    "google_client_id": lambda r, s: (
        f"{_digits(r, 12)}-{_draw(r, _LOWER, 32)}.apps.googleusercontent.com"
    ),
    "pem_public": lambda r, s: _public_pem(r),
    "ssh_public": lambda r, s: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + _draw(r, BASE64, 43),
    "age_public": lambda r, s: "age1" + _draw(r, _BECH32, 58),
    "sops": lambda r, s: (
        f"ENC[AES256_GCM,data:{_raw64(r, r.randrange(12, 40))},iv:{_raw64(r, 32)}"
        f",tag:{_raw64(r, 16)},type:str]"
    ),
    "vault_hex": lambda r, s: r.choice("3456") + _draw(r, HEX, 79),
    "sealed": lambda r, s: "AgB" + _draw(r, BASE64, 301),
    "kms": lambda r, s: "AQICAHh" + _draw(r, BASE64, 159) + "==",
    "fernet": lambda r, s: "gAAAAAB" + _draw(r, URLSAFE, 111) + "==",
    "bcrypt": lambda r, s: f"$2b$12${_draw(r, ALNUM + './', 53)}",
    "argon2": lambda r, s: (
        f"$argon2id$v=19$m=65536,t=3,p=4${_draw(r, BASE64, 22)}${_draw(r, BASE64, 43)}"
    ),
    "pbkdf2": lambda r, s: f"pbkdf2_sha256$870000${_draw(r, ALNUM, 22)}${_draw(r, BASE64, 43)}=",
    "apr1": lambda r, s: f"$apr1${_draw(r, ALNUM, 8)}${_draw(r, ALNUM + './', 22)}",
    "png64": lambda r, s: "iVBORw0KGgoAAAANSUhEUgAAAB" + _draw(r, BASE64, 150),
    "jpeg64": lambda r, s: "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA" + _draw(r, BASE64, 170),
    "svg64": _svg,
    "db_local": _local_database,
    "db_placeholder": lambda r, s: "postgres://USER:PASSWORD@HOST:5432/dispatch",
}


def example_value(rng: random.Random, name: str, *, split: str = "demo") -> str:
    """A harmless string of a kind that is often taken for a secret."""
    return _LOOKALIKES[name](rng, split)


# -- filling the templates ---------------------------------------------------------------------


# A file is a group, the languages it fits, its path and its text. The groups:
#   code           ordinary files, "@@" marks where lines can be inserted
#   host:<format>  the same for settings and documents, which fit every language
#   leak:<way>     a file with a place for a real secret
#   form:<way>     lines with a real secret. The path is the format of the host, or empty for code
#   look:<kind>    a file with look-alikes
#   trap:<kind>    lines with look-alikes, for the same hosts
@dataclass(frozen=True)
class _File:
    group: str
    languages: tuple[str, ...]
    path: str
    text: str
    number: int  # in its group


def _parse(text: str) -> dict[str, list[_File]]:
    """`=== group languages path` starts a file, "*" stands for every language."""
    out: dict[str, list[_File]] = {}
    for block in re.split(r"(?m)^=== ", text)[1:]:
        head, _, body = block.partition("\n")
        group, languages, *path = head.split(" ")
        known = LANGUAGES if languages == "*" else tuple(languages.split(","))
        files = out.setdefault(group, [])
        files.append(_File(group, known, "".join(path), body, len(files)))
    return out


_FILES = {"train": _parse(_TRAIN), "demo": _parse(_DEMO)}

# @slot@ is filled, @=slot@ is filled and remembered as a look-alike, @=(text)@ is the text itself.
_SLOT = re.compile(r"@(=?)(\([^\n]*?\)|b64:[^@\n]+|[\w.:*-]+)@")
_VALUE_SLOT = re.compile(r"@(value|env|sh|py|js|go|dart|hcl|yaml|json|raw|b64|login)@")
_ONE_LINE = re.compile(r"@(?:value|login|p1)@")
_NAME_SLOT = re.compile(r"@(NAME|name|snake|kebab)@")
_NAMED_LINE = re.compile(r"\s*(?:- |export |\")?@(?:NAME|name|snake|kebab)@\"?\s*[=:]")
_MARK = 0xE000  # private characters mark where a planted string starts, until its line is known
_TRIPLE = "'" * 3


def _quoted(value: str, style: str, indent: str) -> str:
    """The value as a literal of a language or a file format."""
    many = "\n" in value
    if style == "json":
        return json.dumps(value)
    if style == "b64":
        return _b64(value)
    if style in ("raw", "value"):
        return value
    if style == "sh":
        return f"'{value}'"
    if style == "env":
        if value.startswith("{"):
            return f"'{json.dumps(json.loads(value))}'"
        flat = value.replace("\n", "\\n")
        return f'"{flat}"' if many or set(value) & set("#$ ") else value
    if style == "yaml":
        if many:
            return "|\n" + "\n".join(f"{indent}  {line}" for line in value.split("\n"))
        return value if value.isalnum() and not value.isdigit() else f'"{value}"'
    if many:
        if style == "hcl":
            lines = "\n".join(f"{indent}  {line}" for line in value.split("\n"))
            return f"<<-EOT\n{lines}\n{indent}EOT"
        mark = {"py": '"""', "dart": _TRIPLE}.get(style, "`")
        return f"{mark}{value}{mark}"
    return f"'{value}'" if style == "dart" else f'"{value}"'


def _name_styles(name: str) -> dict[str, str]:
    pascal = "".join(word.capitalize() for word in name.split("_"))
    return {
        "NAME": name,
        "snake": name.lower(),
        "kebab": name.lower().replace("_", "-"),
        "Pascal": pascal,
        "name": pascal[0].lower() + pascal[1:],
    }


def _line_before(match: re.Match[str]) -> str:
    return match.string[match.string.rfind("\n", 0, match.start()) + 1 : match.start()]


def _identity(value: str) -> str:
    return kashif.identity_of("database_url", value) if "://" in value else value


class _Writer:
    """Fills the slots of one file. The same slot has the same text everywhere in it."""

    def __init__(self, rng: random.Random, split: str, texts: dict[str, str]) -> None:
        self.rng, self.split, self.texts = rng, split, texts
        self.planted: list[Planted] = []

    def write(self, file: _File, path: str, template: str) -> Snippet:
        text = _SLOT.sub(self._fill, template)
        planted = []
        for index, plant in enumerate(self.planted):
            line = text.count("\n", 0, text.index(chr(_MARK + index))) + 1
            planted.append(replace(plant, line=line))
        text = re.sub("[\ue000-\uf8ff]", "", text)
        made_from = f"{file.group}/{file.number}"
        return Snippet(_SLOT.sub(self._fill, path), text, tuple(planted), made_from)

    def plant(self, written: str, value: str, identity: str, real: bool, kind: str) -> str:
        self.planted.append(Planted(value, identity, 0, real, kind))
        at = (
            written.find("\n") + 1 if written.startswith(("|\n", "<<")) else 0
        )  # YAML and HCL blocks
        return written[:at] + chr(_MARK + len(self.planted) - 1) + written[at:]

    def _fill(self, match: re.Match[str]) -> str:
        marked, slot = match.groups()
        text = self.texts.get(slot)
        if text is None:
            text = self.texts[slot] = self._make(slot)
        if marked:
            return self.plant(text, text, _identity(text), False, self.texts["kind"])
        return text

    def _make(self, slot: str) -> str:
        rng, split = self.rng, self.split
        if slot[0] == "(":
            return _SLOT.sub(self._fill, slot[1:-1])
        if slot.startswith("b64:"):
            return _b64(slot[4:])
        maker, _, detail = slot.partition(":")
        if maker not in _LOOKALIKES and maker[:-1] in _LOOKALIKES:
            maker = maker[:-1]  # uuid, uuidb and uuidc are three different ones
        if maker in _LOOKALIKES:
            return _LOOKALIKES[maker](rng, split)
        if maker in ("fake", "fakeb"):
            return _fake(rng, split, detail)
        if maker == "live":
            return new_secret(rng, rng.choice(_REVOKED_RULES), split=split)
        kind = slot.removesuffix("2")
        if kind in _POOLS:
            taken = {self.texts.get(kind), self.texts.get(f"{kind}2")}
            return rng.choice([name for name in _POOLS[kind][split] if name not in taken])
        if kind in _NUMBERS:
            return str(rng.randint(*_NUMBERS[kind]))
        if kind == "date":
            return f"2026-{rng.randint(1, 12):02d}-{rng.randint(1, 28):02d}"
        if kind == "time":
            return f"{rng.randint(6, 22):02d}:{rng.randint(0, 59):02d}"
        if slot == "place_key":
            return rng.choice(_POOLS["place"][split]).lower().replace(" ", "-")
        raise KeyError(slot)


def _fitting(split: str, group: str, language: str) -> list[_File]:
    return [file for file in _FILES[split].get(group, ()) if language in file.languages]


def _insert(code: str, lines: str) -> str:
    """Put more lines at the @@ mark of an ordinary file."""
    start = code.index("@@")
    begin = code.rfind("\n", 0, start) + 1
    indent = code[begin:start]
    block = "\n".join(indent + line if line else "" for line in lines.rstrip("\n").split("\n"))
    return code[:begin] + ("" if indent else "\n") + block + code[start + 2 :]


def _hosted(rng: random.Random, split: str, language: str, file: _File) -> tuple[str, str]:
    """Path and text of a file. Lines for a host are put into an ordinary file first."""
    if not file.group.startswith(("form:", "trap:")):
        return file.path, file.text
    if file.path:
        hosts = _FILES[split][f"host:{file.path}"]
    else:
        hosts = [f for f in _FILES[split]["code"] if f.languages == (language,)]
    host = rng.choice(hosts)
    return host.path, _insert(host.text, file.text)


# -- leaks -------------------------------------------------------------------------------------

# What people call a key in a sentence, when it has no provider of its own.
_OWNERS = {
    "generic_password": ("printer", "SMS gateway"),
    "generic_api_key": ("weather", "routing"),
    "private_key": ("signing", "server"),
    "jwt": ("partner", "ERP"),
    "database_url": ("database", "dispatch database"),
    "basic_auth_url": ("logs", "metrics"),
}
_ONLY_FOR = {
    "leak:npmrc": "npm_token",
    "leak:docker": "dockerhub_pat",
    "leak:keyfile": "private_key",
    "leak:keyfile_json": "gcp_service_account",
}


def _ways(split: str, language: str, rule: str, value: str) -> list[_File]:
    """One template for each way in which this key can leak in a repository of this language."""
    out = []
    for group in _FILES[split]:
        if group.startswith(("leak:", "form:")) and _ONLY_FOR.get(group, rule) == rule:
            files = _fitting(split, group, language)
            if "\n" in value:
                files = [file for file in files if not _ONE_LINE.search(file.text)]
            out += files[:1] * (3 if group in _ONLY_FOR else 1) if len(files) == 1 else files
    return out


def _partner(
    rng: random.Random, rule: str, value: str, name: str, split: str
) -> tuple[str, str] | None:
    """What usually stands next to a key: its other half, an account, a user name."""
    head = name.rpartition("_")[0] or name
    if rule == "aws_access_key":
        half = ("AWS_SECRET_ACCESS_KEY", "PROOF_BUCKET_SECRET")[SPLITS.index(split)]
        return (half, aws_secret_half(value)) if rng.random() < 0.8 else None
    partners = {
        "twilio_auth_token": ("TWILIO_ACCOUNT", "AC" + _draw(rng, HEX, 32)),
        "telegram_bot_token": (f"{head}_CHAT", "-100" + _digits(rng, 10)),
        "generic_password": (f"{head}_USER", rng.choice(_DB_USERS[split])),
        "azure_client_secret": (f"{head}_APP", example_value(rng, "uuid")),
        "slack_bot_token": (f"{head}_CHANNEL", "C0" + _draw(rng, _LOWER, 9).upper()),
    }
    return partners.get(rule) if rng.random() < 0.6 else None


def _add_partner(template: str, partner: tuple[str, str]) -> str:
    """Repeat the line of the key for its partner, in files with one line for every setting."""
    lines = template.split("\n")
    index = next((i for i, line in enumerate(lines) if _VALUE_SLOT.search(line)), -1)
    if index < 0:
        return template
    line, first = lines[index], index
    if line.strip() == "value: @yaml@" and "name: @NAME@" in lines[index - 1]:
        first = index - 1
    elif not _NAMED_LINE.match(line):
        return template
    name, value = partner
    styles = _name_styles(name)
    block = "\n".join(lines[first : index + 1])
    copy = _VALUE_SLOT.sub(lambda m: _quoted(value, m.group(1), ""), block)
    copy = _NAME_SLOT.sub(lambda m: styles[m.group(1)], copy)
    if "@json@" in line:  # every line but the last one of an object ends with a comma
        block, copy = copy.rstrip(",") + ",", block
    return "\n".join((*lines[:first], block, copy, *lines[index + 1 :]))


def leak(
    rng: random.Random, rule: str, value: str, *, language: str, split: str = "demo"
) -> Snippet:
    """The value in a file, the way people leak it.

    A test mode key is planted as harmless: it opens nothing, even when everybody can read it."""
    file = rng.choice(_ways(split, language, rule, value))
    path, template = _hosted(rng, split, language, file)
    name = rng.choice(_NAMES[rule][SPLITS.index(split)].split())
    partner = _partner(rng, rule, value, name, split)
    if partner:
        template = _add_partner(template, partner)

    written = value
    if rule == "azure_storage_key" and rng.random() < 0.5:
        account = f"{_COMPANY[split]}{rng.choice(('files', 'invoices', 'archive'))}"
        written = (
            f"DefaultEndpointsProtocol=https;AccountName={account};AccountKey={value}"
            ";EndpointSuffix=core.windows.net"
        )
    owner = _OWNERS[rule][SPLITS.index(split)] if rule in _OWNERS else kashif.RULES[rule].provider
    writer = _Writer(rng, split, _name_styles(name) | {"provider": owner})
    identity, real = kashif.identity_of(rule, value), rule != "stripe_test_key"

    def put(match: re.Match[str]) -> str:
        style, before = match.group(1), _line_before(match)
        if style == "login":
            text = _b64(f"{_COMPANY[split]}{rng.choice(('ci', 'ops', 'bot'))}:{written}")
        else:
            text = _quoted(written, style, before[: len(before) - len(before.lstrip())])
        return text if writer.planted else writer.plant(text, value, identity, real, rule)

    if "@p1@" in template:
        cuts = sorted(rng.sample(range(4, len(written) - 3), 2 if "@p3@" in template else 1))
        ends = [*cuts, len(written)]
        pieces = [written[a:b] for a, b in zip([0, *cuts], ends, strict=True)]
        pieces[0] = writer.plant(pieces[0], value, identity, real, rule)
        writer.texts |= {f"p{number}": piece for number, piece in enumerate(pieces, 1)}
    return writer.write(file, path, _VALUE_SLOT.sub(put, template))


# -- look-alikes and ordinary code -------------------------------------------------------------


def lookalike(rng: random.Random, *, language: str, split: str = "demo") -> Snippet:
    """One or more strings that look like secrets and are harmless. No real secret."""
    known = [g for g in _FILES[split] if g.startswith(("look:", "trap:"))]
    file = rng.choice(
        _fitting(split, rng.choice([g for g in known if _fitting(split, g, language)]), language)
    )
    path, template = _hosted(rng, split, language, file)
    texts = {"kind": file.group.partition(":")[2]}
    if "@=live:*@" in file.text:
        rule = rng.choice(_REVOKED_RULES)
        texts |= {"provider": kashif.RULES[rule].provider}
        texts |= {"live:*": new_secret(rng, rule, split=split)}
    return _Writer(rng, split, texts).write(file, path, template)


def clean(rng: random.Random, *, language: str, split: str = "demo") -> Snippet:
    """Ordinary code without anything to find."""
    file = rng.choice(_fitting(split, "code", language))
    template = re.sub(r"(?m)^[ \t]*@@\n", "", file.text)
    return _Writer(rng, split, {}).write(file, file.path, template)


def kinds(split: str = "demo") -> tuple[str, ...]:
    """The kinds of look-alikes that a split contains."""
    return tuple(g.removeprefix("look:") for g in _FILES[split] if g.startswith("look:"))

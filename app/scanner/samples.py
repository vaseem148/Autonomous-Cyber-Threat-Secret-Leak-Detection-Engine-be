"""Three files to try the scanner with. Their keys are made when the program starts, so none of them
is written in this repository and none of them opens anything."""

import base64
import json
import random
from dataclasses import dataclass

from app.scanner.corpus import example_value, new_secret


@dataclass(frozen=True)
class Sample:
    key: str
    title_en: str
    title_ar: str
    path: str
    text: str


def _encoded(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _config(rng: random.Random) -> str:
    return f"""# Falaj Delivery, production
APP_ENV=production
PORT=8080
LOG_LEVEL=info
ETA_REFRESH_SECONDS=30

# payments
PAYOUTS_STRIPE_KEY={new_secret(rng, "stripe_live_key")}
CHECKOUT_PUBLIC_KEY={example_value(rng, "publishable")}

# data
DELIVERIES_DSN={new_secret(rng, "database_url")}
RELEASE_COMMIT={example_value(rng, "sha1")}

# Huda: move this to the vault next sprint
RELEASE_BOT_PAT={new_secret(rng, "github_pat")}
PROOF_BUCKET=falaj-delivery-proofs
"""


def _lookalikes(rng: random.Random) -> str:
    return f"""# Nothing in this file opens a door.
import os

BUILD_COMMIT = "{example_value(rng, "sha1")}"
REQUEST_KEY = "{example_value(rng, "uuid")}"
PLAYER_INTEGRITY = "{example_value(rng, "sri512")}"

STRIPE_KEY = "{new_secret(rng, "stripe_test_key")}"
ROUTING_API_KEY = "your-api-key-here"
SMS_PASSWORD = os.environ["SMS_PASSWORD"]

# The example from the AWS documentation
AWS_ACCESS_KEY_ID = "{example_value(rng, "aws_example_id")}"

ADMIN_PASSWORD_HASH = "{example_value(rng, "bcrypt")}"
CHECKOUT_PUBLIC_KEY = "{example_value(rng, "publishable")}"
"""


def _hidden(rng: random.Random) -> str:
    token = new_secret(rng, "github_pat")
    settings = json.dumps({"mail": {"key": new_secret(rng, "sendgrid_key")}})
    return f"""apiVersion: v1
kind: Secret
metadata:
  name: dispatch-api
type: Opaque
data:
  DELIVERIES_DSN: {_encoded(new_secret(rng, "database_url"))}
  username: {_encoded("falaj_app")}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: release-script
data:
  release.js: |
    const token = "{token[:9]}" + "{token[9:26]}" +
      "{token[26:]}";
    const settings = JSON.parse(atob("{_encoded(settings)}"));
    publishRelease(token, settings.mail.key);
"""


def samples() -> list[Sample]:
    rng = random.Random(20)
    return [
        Sample(
            "config",
            "A settings file with three secrets",
            "ملف إعدادات فيه ثلاثة أسرار",
            "services/dispatch-api/.env.production",
            _config(rng),
        ),
        Sample(
            "lookalikes",
            "Eight strings that only look like secrets",
            "ثمانية نصوص تشبه الأسرار وليست أسرارًا",
            "app/settings.py",
            _lookalikes(rng),
        ),
        Sample(
            "hidden",
            "Secrets that are encoded or cut into pieces",
            "أسرار مرمّزة أو مقسّمة إلى أجزاء",
            "deploy/dispatch-api/secret.yaml",
            _hidden(rng),
        ),
    ]

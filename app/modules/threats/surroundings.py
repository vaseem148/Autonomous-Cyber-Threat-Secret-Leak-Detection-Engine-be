"""What lies around a key: the doors it opens, what the places behind them are worth, and what an
hour without the key costs.

The demo company has a full description. For a real workspace Kashif knows the provider and who uses
the key, so it falls back to cautious round numbers; the website says that they are estimates."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from app.core.schemas import Text
from app.engine.blast import Door, Reach, reach
from app.engine.decision import downtime_cost
from app.modules.threats.models import Credential
from app.modules.threats.schemas import GraphEdge, GraphNode, OpensOut
from app.modules.workspaces.models import Workspace
from app.sim import company as co
from app.sim.world import downtime as demo_downtime

SERVICE_HOUR = 600.0  # AED, for a service of a real company that we know nothing about
DEFAULT_PLACES: dict[str, tuple[str, str, float]] = {
    "data": ("Data behind the key", "البيانات خلف المفتاح", 250_000),
    "cloud": ("Cloud account", "حساب السحابة", 400_000),
    "code": ("Source code", "الشيفرة المصدرية", 200_000),
    "money": ("Payment account", "حساب المدفوعات", 400_000),
    "messages": ("Messages in the company's name", "رسائل باسم الشركة", 60_000),
    "quota": ("Paid requests", "طلبات مدفوعة", 30_000),
}
DEFAULT_OPENS: dict[str, str] = {
    "aws_access_key": "cloud", "gcp_service_account": "cloud", "terraform_token": "cloud",
    "cloudflare_token": "cloud", "azure_storage_key": "data", "database_url": "data",
    "github_pat": "code", "gitlab_pat": "code", "npm_token": "code", "pypi_token": "code",
    "dockerhub_pat": "code", "stripe_live_key": "money", "stripe_webhook_secret": "money",
    "slack_bot_token": "messages", "slack_webhook": "messages", "twilio_auth_token": "messages",
    "sendgrid_key": "messages", "telegram_bot_token": "messages", "google_api_key": "quota",
    "openai_key": "quota", "anthropic_key": "quota", "huggingface_token": "quota",
}  # fmt: skip


@dataclass(frozen=True)
class Surroundings:
    reach: Reach
    names: Mapping[str, tuple[Text, str, float]]  # place -> name, kind, value
    how: Mapping[str, Text]
    downtime_at: Callable[[float], float]  # cost of sudden death, by hours from now


def week_hour(ws: Workspace, at: datetime) -> float:
    """Hours since Monday 00:00, local time of the company."""
    local = at + timedelta(minutes=ws.utc_offset_minutes)
    return local.weekday() * 24 + local.hour + local.minute / 60


def _demo(key: str, start: float) -> Surroundings:
    spec = co.KEY_BY_NAME[key]
    worth = {name: place.value for name, place in co.PLACES.items()}
    return Surroundings(
        reach=reach(spec.doors, co.LINKS, worth),
        names={k: (Text(en=p.en, ar=p.ar), p.kind, p.value) for k, p in co.PLACES.items()},
        how={k: Text(en=en, ar=ar) for k, (en, ar) in co.HOW.items()},
        downtime_at=lambda hours: demo_downtime(key, start + hours),
    )


def surroundings(
    ws: Workspace, credential: Credential, now: datetime, services: Sequence[str]
) -> Surroundings:
    start = week_hour(ws, now)
    if ws.is_simulated and credential.key in co.KEY_BY_NAME:
        return _demo(credential.key, start)
    place = DEFAULT_OPENS.get(credential.rule, "data")
    en, ar, value = DEFAULT_PLACES[place]
    if credential.environment != "production":
        value /= 20
    week = [SERVICE_HOUR * len(services) * co.DAY_SHAPE["office"][h % 24] for h in range(168)]
    return Surroundings(
        reach=reach([Door(place, 0.9, "direct")], {}, {place: value}),
        names={place: (Text(en=en, ar=ar), "data", value)},
        how={"direct": Text(en=co.HOW["direct"][0], ar=co.HOW["direct"][1])},
        downtime_at=lambda hours: downtime_cost(week, (start + hours) % 168),
    )


def opens_out(around: Surroundings, name: str) -> OpensOut:
    nodes = [
        GraphNode(
            key="key", name=Text(en=name, ar=name), kind="key", value=0, probability=1, depth=0
        )
    ]
    edges = []
    for place in around.reach.places:
        text, kind, value = around.names[place.key]
        nodes.append(
            GraphNode(
                key=place.key,
                name=text,
                kind="system" if kind == "system" else "data",
                value=value,
                probability=round(place.probability, 4),
                depth=place.depth,
            )
        )
        before = next((p.probability for p in around.reach.places if p.key == place.via), 1.0)
        edges.append(
            GraphEdge(
                source=place.via or "key",
                target=place.key,
                probability=round(place.probability / before, 4),
                how=around.how[place.how],
            )
        )
    return OpensOut(total=round(around.reach.total), nodes=nodes, edges=edges)

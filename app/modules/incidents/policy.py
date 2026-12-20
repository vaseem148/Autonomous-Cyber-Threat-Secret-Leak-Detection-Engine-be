"""What Kashif may do without asking. People set these limits; no model ever does."""

from pydantic import Field

from app.core.schemas import ApiModel
from app.modules.workspaces.models import Workspace


class Policy(ApiModel):
    rotate_alone: bool = Field(
        default=True, description="Replace a key by itself when no service loses a minute"
    )
    revoke_alone: bool = Field(
        default=True, description="Switch a key off by itself while a stranger is using it"
    )
    max_downtime_cost: float = Field(
        default=3000, ge=0, le=10_000_000, description="Above this it always asks, AED"
    )
    false_alarms_per_month: float = Field(
        default=1.0, ge=0.1, le=10, description="How often it may be wrong about strangers"
    )
    leak_threshold: float = Field(
        default=0.5, ge=0.2, le=0.95, description="Probability from which a finding opens a case"
    )


def policy_of(workspace: Workspace) -> Policy:
    return Policy.model_validate(workspace.policy or {})

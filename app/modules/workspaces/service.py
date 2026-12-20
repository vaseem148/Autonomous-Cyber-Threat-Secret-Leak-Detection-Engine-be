"""Creating a workspace, its key for fingerprints, and the lock that keeps its cases in order."""

import secrets

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.crypto import decrypt_secret, encrypt_secret
from app.core.timeutil import utcnow
from app.modules.workspaces.models import Workspace


async def create_workspace(
    session: AsyncSession, settings: Settings, *, name: str, **values: object
) -> Workspace:
    values.setdefault("installed_at", utcnow())
    workspace = Workspace(
        name=name,
        fingerprint_key_encrypted=encrypt_secret(secrets.token_hex(32), settings.secrets_key),
        policy={},
        **values,
    )
    session.add(workspace)
    await session.flush()
    return workspace


def fingerprint_key(ws: Workspace, settings: Settings) -> bytes:
    return bytes.fromhex(decrypt_secret(ws.fingerprint_key_encrypted, settings.secrets_key))


async def lock_workspace(session: AsyncSession, ws: Workspace) -> None:
    """Everything that opens, decides or closes cases of one workspace goes one after the other."""
    await session.refresh(ws, with_for_update=True)

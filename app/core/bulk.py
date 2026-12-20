"""Writing many rows with one statement."""

from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession


async def insert_rows(
    session: AsyncSession,
    table: str,
    columns: Mapping[str, tuple[str, Sequence[Any]]],
    tail: str = "",
) -> None:
    """INSERT any number of rows at once. `columns`: name -> (SQL type, values).

    Table and column names come from the code, never from a request."""
    names = list(columns)
    if not columns[names[0]][1]:
        return
    arrays = ", ".join(f"CAST(:{n} AS {columns[n][0]}[])" for n in names)
    listed = ", ".join(f'"{n}"' for n in names)
    statement = f"INSERT INTO {table} ({listed}) SELECT * FROM unnest({arrays}) {tail}"  # noqa: S608
    await session.execute(text(statement), {n: list(columns[n][1]) for n in names})

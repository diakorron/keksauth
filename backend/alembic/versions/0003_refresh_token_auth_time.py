"""Add auth_time column to refresh_tokens to preserve interactive login freshness.

Revision ID: 0003_refresh_token_auth_time
Revises: 0002_drop_post_logout_uris
Create Date: 2026-12-26
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_refresh_token_auth_time"
down_revision: str | None = "0002_drop_post_logout_uris"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "refresh_tokens",
        sa.Column(
            "auth_time",
            sa.DateTime(timezone=True),
            nullable=True,
            server_default=sa.text("now()"),
        ),
    )
    op.execute("UPDATE refresh_tokens SET auth_time = created_at WHERE auth_time IS NULL")
    op.alter_column("refresh_tokens", "auth_time", nullable=False)


def downgrade() -> None:
    op.drop_column("refresh_tokens", "auth_time")

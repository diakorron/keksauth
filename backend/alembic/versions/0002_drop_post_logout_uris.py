"""Drop unused post_logout_redirect_uris column from oauth_clients.

Revision ID: 0002_drop_post_logout_uris
Revises: 0001_initial
Create Date: 2026-12-24
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_drop_post_logout_uris"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_column("oauth_clients", "post_logout_redirect_uris")


def downgrade() -> None:
    op.add_column(
        "oauth_clients",
        sa.Column(
            "post_logout_redirect_uris",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
    )

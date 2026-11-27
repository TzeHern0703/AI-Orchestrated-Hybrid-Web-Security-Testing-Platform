"""scans.bridge_comparison: the A-vs-C bridge comparison for a scan

A JSONB blob (like tool_runs) holding each bridge's confirmed set, agreements/
disagreements, and timing. Correlations themselves stay single-bridge (the primary).

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-24
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scans",
        sa.Column("bridge_comparison", postgresql.JSONB(), server_default="{}", nullable=False),
    )


def downgrade() -> None:
    op.drop_column("scans", "bridge_comparison")

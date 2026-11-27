"""scans.mode + scans.decision_log: AI orchestration (Phase 5a)

`mode` records whether the scan used the fixed pipeline or the AI orchestrator;
`decision_log` is the per-step record of the AI's chosen actions, reasons and outcomes.

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-24
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("mode", sa.String(length=8), server_default="fixed", nullable=False))
    op.add_column(
        "scans",
        sa.Column("decision_log", postgresql.JSONB(), server_default="[]", nullable=False),
    )
    op.create_check_constraint(op.f("ck_scans_mode"), "scans", "mode IN ('fixed', 'ai')")


def downgrade() -> None:
    op.drop_constraint(op.f("ck_scans_mode"), "scans", type_="check")
    op.drop_column("scans", "decision_log")
    op.drop_column("scans", "mode")

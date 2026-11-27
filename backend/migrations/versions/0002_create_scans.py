"""create scans table; findings.scan_id becomes a FK

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-23

Note: adding the FK fails if `findings` already holds rows whose scan_id has no
scan. That is intended: orphaned findings are a bug to look at, not to drop silently.
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target", sa.String(255), nullable=False),
        sa.Column("status", sa.String(16), server_default="queued", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'done', 'failed')", name=op.f("ck_scans_status")
        ),
    )
    op.create_foreign_key(
        op.f("fk_findings_scan_id_scans"),
        "findings",
        "scans",
        ["scan_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("fk_findings_scan_id_scans"), "findings", type_="foreignkey")
    op.drop_table("scans")

"""create findings table

Revision ID: 0001
Revises:
Create Date: 2026-11-20
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("tool", sa.String(64), nullable=False),
        # black-box locators
        sa.Column("endpoint", sa.Text(), nullable=True),
        sa.Column("http_param", sa.String(255), nullable=True),
        # white-box locators
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("line_no", sa.Integer(), nullable=True),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("evidence", sa.Text(), server_default="", nullable=False),
        sa.Column("raw", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name="pk_findings"),
        sa.CheckConstraint("source IN ('blackbox', 'whitebox')", name=op.f("ck_findings_source")),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name=op.f("ck_findings_severity"),
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name=op.f("ck_findings_confidence_range")
        ),
        sa.CheckConstraint("line_no IS NULL OR line_no >= 1", name=op.f("ck_findings_line_no_positive")),
        sa.CheckConstraint(
            "(source = 'blackbox' AND endpoint IS NOT NULL"
            " AND file_path IS NULL AND line_no IS NULL)"
            " OR (source = 'whitebox' AND file_path IS NOT NULL"
            " AND endpoint IS NULL AND http_param IS NULL)",
            name=op.f("ck_findings_locators_match_source"),
        ),
    )
    op.create_index("ix_findings_scan_id_type", "findings", ["scan_id", "type"])


def downgrade() -> None:
    op.drop_index("ix_findings_scan_id_type", table_name="findings")
    op.drop_table("findings")

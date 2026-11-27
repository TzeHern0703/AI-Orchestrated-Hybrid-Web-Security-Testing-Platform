"""correlations + correlation_findings: the correlation engine's output

One `correlations` row per correlated vulnerability (confirmed | blackbox_only |
whitebox_only) with a confidence and rationale; `correlation_findings` links each
correlation to the >=1 Findings it groups. Both cascade from their parents.

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-24
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "correlations",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("rationale", sa.Text(), server_default="", nullable=False),
        sa.Column("endpoint", sa.Text(), nullable=True),
        sa.Column("http_param", sa.String(length=255), nullable=True),
        sa.Column("file_path", sa.Text(), nullable=True),
        sa.Column("line_no", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_correlations")),
        sa.ForeignKeyConstraint(
            ["scan_id"], ["scans.id"], name=op.f("fk_correlations_scan_id_scans"), ondelete="CASCADE"
        ),
        sa.CheckConstraint(
            "status IN ('confirmed', 'blackbox_only', 'whitebox_only')",
            name=op.f("ck_correlations_status"),
        ),
        sa.CheckConstraint("confidence >= 0 AND confidence <= 1", name=op.f("ck_correlations_confidence_range")),
        sa.CheckConstraint("line_no IS NULL OR line_no >= 1", name=op.f("ck_correlations_line_no_positive")),
    )
    op.create_index(op.f("ix_correlations_scan_id"), "correlations", ["scan_id"])

    op.create_table(
        "correlation_findings",
        sa.Column("correlation_id", sa.Uuid(), nullable=False),
        sa.Column("finding_id", sa.Uuid(), nullable=False),
        sa.PrimaryKeyConstraint("correlation_id", "finding_id", name=op.f("pk_correlation_findings")),
        sa.ForeignKeyConstraint(
            ["correlation_id"], ["correlations.id"],
            name=op.f("fk_correlation_findings_correlation_id_correlations"), ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"], ["findings.id"],
            name=op.f("fk_correlation_findings_finding_id_findings"), ondelete="CASCADE",
        ),
    )


def downgrade() -> None:
    op.drop_table("correlation_findings")
    op.drop_index(op.f("ix_correlations_scan_id"), table_name="correlations")
    op.drop_table("correlations")

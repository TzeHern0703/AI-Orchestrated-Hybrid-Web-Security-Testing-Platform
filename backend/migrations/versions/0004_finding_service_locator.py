"""findings.service: a host:port recon locator for nmap (not an HTTP endpoint)

A black-box finding is now located by EITHER `endpoint` (HTTP) OR `service` (recon),
never both. The locators_match_source CHECK is rewritten to enforce that, so nmap can
store host-level recon as a first-class Finding without abusing the endpoint field.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-23
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_CK = (
    "(source = 'blackbox' AND endpoint IS NOT NULL"
    " AND file_path IS NULL AND line_no IS NULL)"
    " OR (source = 'whitebox' AND file_path IS NOT NULL"
    " AND endpoint IS NULL AND http_param IS NULL)"
)
_NEW_CK = (
    "(source = 'blackbox' AND file_path IS NULL AND line_no IS NULL"
    " AND ((endpoint IS NOT NULL AND service IS NULL)"
    "      OR (service IS NOT NULL AND endpoint IS NULL AND http_param IS NULL)))"
    " OR (source = 'whitebox' AND file_path IS NOT NULL"
    " AND endpoint IS NULL AND http_param IS NULL AND service IS NULL)"
)


def upgrade() -> None:
    op.add_column("findings", sa.Column("service", sa.Text(), nullable=True))
    # op.f(): the name is already final; without it the naming convention doubles it.
    op.drop_constraint(op.f("ck_findings_locators_match_source"), "findings", type_="check")
    op.create_check_constraint(op.f("ck_findings_locators_match_source"), "findings", _NEW_CK)


def downgrade() -> None:
    op.drop_constraint(op.f("ck_findings_locators_match_source"), "findings", type_="check")
    op.drop_column("findings", "service")
    op.create_check_constraint(op.f("ck_findings_locators_match_source"), "findings", _OLD_CK)

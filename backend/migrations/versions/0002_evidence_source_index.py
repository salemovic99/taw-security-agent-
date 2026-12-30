"""Index for finding the latest evidence of a source record.

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_evidence_source", "evidence", ["integration_id", "source_record_reference", "collected_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_evidence_source", table_name="evidence")

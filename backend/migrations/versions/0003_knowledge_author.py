"""Who wrote a knowledge document, so that somebody else approves it.

Revision ID: 0003
Revises: 0002
"""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE knowledge_documents ADD COLUMN created_by uuid REFERENCES users (id)")
    op.execute(
        "ALTER TABLE knowledge_documents ADD CONSTRAINT ck_knowledge_documents_separate_approver "
        "CHECK (approved_by <> created_by)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE knowledge_documents DROP COLUMN created_by")

"""encrypt result_json column at rest (NFR-05)

Changes query_history.result_json from JSON to Text: the application now
stores an AES-256-GCM ciphertext token there (see app/core/crypto.py)
instead of a plain JSON document. Existing rows are cast to their JSON
text representation as-is (still readable, since decrypt_str() passes
through any value without the "enc:" prefix unchanged) - they simply
weren't encrypted before this migration; every row written after it is.

Revision ID: 0002
Revises: 0001
Create Date: 2026-09-30

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column(
        "query_history",
        "result_json",
        type_=sa.Text(),
        existing_type=sa.JSON(),
        postgresql_using="result_json::text",
    )


def downgrade() -> None:
    op.alter_column(
        "query_history",
        "result_json",
        type_=sa.JSON(),
        existing_type=sa.Text(),
        postgresql_using="result_json::json",
    )

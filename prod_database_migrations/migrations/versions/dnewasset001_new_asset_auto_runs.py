"""D-NEWASSET: scan new assets automatically (the team's policy, one signal per new asset, what started a run)

Revision ID: dnewasset001
Revises: r6f3repo001
Create Date: 2026-11-16 18:00:00.000000

* ``cbomnewassetpolicy``: one row per team (unique ``team_id``): on / off, the kinds of new asset that start a run
  (``inventory_host``, ``cmdb_source``, ``host_agent``), the per-source coalescing window, the daily run and credit caps
  with their counters for the team's day, the SOC agreement for network ranges, the owner whose runs they are.
* ``cbomnewassetsignal``: one row per new asset (unique per team, kind and asset key), waiting, queued in a run,
  covered by another run, or skipped with its reason code.
* ``cbomcollectionrun.trigger``: ``manual`` | ``schedule`` | ``new_asset``, NOT NULL with server default ``manual``;
  the runs a schedule started (``schedule_id`` set) are backfilled to ``schedule``.

PostgreSQL: both directions run with ``lock_timeout`` 5 s (as cb38ticket001), so a long transaction on
``cbomcollectionrun`` makes the migration fail fast instead of queueing every reader behind its ACCESS EXCLUSIVE lock.
SQLite: the downgrade drops the column through batch mode.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


# revision identifiers, used by Alembic.
revision: str = 'dnewasset001'
down_revision: Union[str, Sequence[str], None] = 'r6f3repo001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

LOCK_TIMEOUT = "5s"
RUN = "cbomcollectionrun"
POLICY = "cbomnewassetpolicy"
SIGNAL = "cbomnewassetsignal"
S = sqlmodel.sql.sqltypes.AutoString


def _pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _lock_timeout(value: str) -> str:
    """Set this transaction's lock_timeout (PostgreSQL); returns the value it had."""
    bind = op.get_bind()
    before = bind.execute(sa.select(sa.func.current_setting("lock_timeout"))).scalar()
    bind.execute(sa.select(sa.func.set_config("lock_timeout", value, True)))
    return str(before)


def upgrade() -> None:
    """Upgrade schema."""
    before = _lock_timeout(LOCK_TIMEOUT) if _pg() else None
    op.create_table(POLICY,
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('team_id', sa.Integer(), nullable=False),
    sa.Column('owner_user_id', sa.Integer(), nullable=False),
    sa.Column('updated_by_user_id', sa.Integer(), nullable=True),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('kinds', sa.JSON(), nullable=True),
    sa.Column('coalesce_minutes', sa.Integer(), nullable=False),
    sa.Column('daily_run_cap', sa.Integer(), nullable=False),
    sa.Column('daily_credit_cap_c', sa.Integer(), nullable=False),
    sa.Column('soc_ack_by', sa.Integer(), nullable=True),
    sa.Column('soc_ack_at', sa.DateTime(), nullable=True),
    sa.Column('cap_day', S(length=10), nullable=True),
    sa.Column('day_runs', sa.Integer(), nullable=False),
    sa.Column('day_credits_c', sa.Integer(), nullable=False),
    sa.Column('row_version', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(), nullable=True),
    sa.Column('last_updated', sa.DateTime(), nullable=True),
    sa.ForeignKeyConstraint(['team_id'], ['team.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_cbomnewassetpolicy_team_id'), POLICY, ['team_id'], unique=True)

    op.create_table(SIGNAL,
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('team_id', sa.Integer(), nullable=False),
    sa.Column('kind', S(length=16), nullable=False),
    sa.Column('asset_key', S(length=64), nullable=False),
    sa.Column('asset_label', S(length=255), nullable=True),
    sa.Column('target_id', sa.Integer(), nullable=True),
    sa.Column('source_id', sa.Integer(), nullable=True),
    sa.Column('status', S(length=12), nullable=False),
    sa.Column('reason_code', S(length=32), nullable=True),
    sa.Column('reason', S(length=400), nullable=True),
    sa.Column('run_id', sa.Integer(), nullable=True),
    sa.Column('window_start', sa.DateTime(), nullable=True),
    sa.Column('detected_at', sa.DateTime(), nullable=True),
    sa.Column('ready_at', sa.DateTime(), nullable=True),
    sa.Column('decided_at', sa.DateTime(), nullable=True),
    sa.ForeignKeyConstraint(['team_id'], ['team.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('team_id', 'kind', 'asset_key', name='uq_cbomnewassetsignal_team_kind_key')
    )
    op.create_index('ix_cbomnewassetsignal_team_status', SIGNAL, ['team_id', 'status'], unique=False)
    op.create_index(op.f('ix_cbomnewassetsignal_source_id'), SIGNAL, ['source_id'], unique=False)
    op.create_index(op.f('ix_cbomnewassetsignal_run_id'), SIGNAL, ['run_id'], unique=False)

    op.add_column(RUN, sa.Column('trigger', sa.String(length=16), nullable=False, server_default='manual'))
    run = sa.table(RUN, sa.column('trigger', sa.String()), sa.column('schedule_id', sa.Integer()))
    op.execute(sa.update(run).where(run.c.schedule_id.is_not(None)).values(trigger='schedule'))
    if before is not None:
        _lock_timeout(before)


def downgrade() -> None:
    """Downgrade schema."""
    before = _lock_timeout(LOCK_TIMEOUT) if _pg() else None
    with op.batch_alter_table(RUN) as batch:
        batch.drop_column('trigger')
    op.drop_index(op.f('ix_cbomnewassetsignal_run_id'), table_name=SIGNAL)
    op.drop_index(op.f('ix_cbomnewassetsignal_source_id'), table_name=SIGNAL)
    op.drop_index('ix_cbomnewassetsignal_team_status', table_name=SIGNAL)
    op.drop_table(SIGNAL)
    op.drop_index(op.f('ix_cbomnewassetpolicy_team_id'), table_name=POLICY)
    op.drop_table(POLICY)
    if before is not None:
        _lock_timeout(before)

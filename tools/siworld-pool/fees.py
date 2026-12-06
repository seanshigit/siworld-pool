"""Append-only fee revisions anchored to the accepted-share sequence."""
import time


BASIS_POINTS = 10_000


class FeeConflict(ValueError):
    """The supplied revision is no longer current."""


def ensure_fee_schema(db):
    # Execute statements individually so a caller's open transaction stays intact.
    db.execute("""
        CREATE TABLE IF NOT EXISTS pool_fee_schedule (
            revision INTEGER PRIMARY KEY CHECK (revision > 0),
            bps INTEGER NOT NULL CHECK (typeof(bps) = 'integer' AND bps BETWEEN 0 AND 10000),
            effective_after_sequence INTEGER NOT NULL CHECK (effective_after_sequence >= 0),
            updated_at INTEGER NOT NULL CHECK (updated_at >= 0)
        )
    """)
    db.execute("""
        CREATE INDEX IF NOT EXISTS pool_fee_sequence ON pool_fee_schedule (effective_after_sequence, revision)
    """)


def current_fee(db):
    current = db.execute("""
        SELECT bps, revision, effective_after_sequence, updated_at
        FROM pool_fee_schedule ORDER BY revision DESC LIMIT 1
    """).fetchone()
    bps, revision, after, updated_at = current if current is not None else (0, 0, 0, None)
    return {"bps": bps, "revision": revision, "effective_after_sequence": after, "updated_at": updated_at}


def change_fee(db, bps, expected_revision):
    if type(bps) is not int or not 0 <= bps <= BASIS_POINTS:
        raise ValueError("fee_bps_must_be_integer_0_to_10000")
    if type(expected_revision) is not int or expected_revision < 0:
        raise ValueError("invalid_fee_revision")
    if db.in_transaction:
        raise ValueError("fee change requires its own transaction")

    with db:
        db.execute("BEGIN IMMEDIATE")
        ensure_fee_schema(db)
        current = current_fee(db)
        if current["revision"] != expected_revision:
            raise FeeConflict("fee_revision_conflict")
        if current["bps"] == bps:
            return current
        after = db.execute("SELECT COALESCE(MAX(seq), 0) FROM shares").fetchone()[0]
        updated_at = int(time.time())
        db.execute("""
            INSERT INTO pool_fee_schedule (revision, bps, effective_after_sequence, updated_at)
            VALUES (?, ?, ?, ?)
        """, (expected_revision + 1, bps, after, updated_at))
        return current_fee(db)


def rated_shares(db, after, through):
    return db.execute("""
        SELECT shares.address, shares.target, COALESCE(fee.bps, 0),
               COALESCE(fee.revision, 0), COALESCE(fee.effective_after_sequence, 0)
        FROM shares
        LEFT JOIN pool_fee_schedule AS fee ON fee.revision = (
            SELECT revision FROM pool_fee_schedule
            WHERE effective_after_sequence < shares.seq
            ORDER BY effective_after_sequence DESC, revision DESC LIMIT 1
        )
        WHERE shares.seq > ? AND shares.seq <= ?
    """, (after, through))

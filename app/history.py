"""One shared workspace per database. Store derived results only."""

from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Column,
    Integer,
    MetaData,
    String,
    Table,
    create_engine,
    delete,
    select,
    update,
)
from sqlalchemy.engine import make_url

meta = MetaData()
runs = Table(
    "assessments",
    meta,
    Column("id", Integer, primary_key=True),
    Column("created", String(32), nullable=False),
    Column("asset", String(420), index=True, nullable=False),
    Column("report", JSON, nullable=False),
    Column("state", String(16), nullable=False, default="open"),
    Column("actor", String(100), nullable=False),
    sqlite_autoincrement=True,
)


class History:
    def __init__(self, url):
        if make_url(url).drivername not in {"sqlite", "postgresql+psycopg"}:
            raise ValueError("Use sqlite or postgresql+psycopg")
        self.engine = create_engine(url, pool_pre_ping=True)
        meta.create_all(self.engine)

    def save(self, report, actor):
        key = " • ".join(
            [report["mode"], report["origin"], report.get("label", "root")]
        )
        with self.engine.begin() as db:
            return db.execute(
                runs.insert().values(
                    asset=key,
                    report=report,
                    actor=actor,
                    created=datetime.now(UTC).isoformat(timespec="seconds"),
                )
            ).inserted_primary_key[0]

    def recent(self, asset=None):
        query = select(runs)
        if asset:
            query = query.where(runs.c.asset == asset)
        with self.engine.connect() as db:
            rows = [
                dict(r)
                for r in db.execute(
                    query.order_by(runs.c.id.desc()).limit(100)
                ).mappings()
            ]
        previous = {}
        for row in reversed(rows):
            result = row["report"]
            last = previous.get(row["asset"])
            same_rules = last and [
                (f["check"], f["weight"]) for f in last["findings"]
            ] == [(f["check"], f["weight"]) for f in result["findings"]]
            row["delta"] = result["score"] - last["score"] if same_rules else None
            previous[row["asset"]] = result
        return rows

    def get(self, number):
        with self.engine.connect() as db:
            return (
                db.execute(select(runs).where(runs.c.id == number)).mappings().first()
            )

    def change(self, number, state, actor):
        if state == "delete":
            stmt = delete(runs)
        elif state in {"open", "in progress", "resolved", "accepted"}:
            stmt = update(runs).values(state=state, actor=actor)
        else:
            raise ValueError("Unknown state")
        with self.engine.begin() as db:
            return db.execute(stmt.where(runs.c.id == number)).rowcount

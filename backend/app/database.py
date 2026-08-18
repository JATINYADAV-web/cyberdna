"""
Database bootstrap for CyberDNA.

Defaults to a local SQLite file so the whole system runs with zero external
infra (good for a viva demo, a laptop, or a single small VM). Point
DATABASE_URL at Postgres (e.g. `postgresql+psycopg2://user:pass@host/db`)
for a real production deployment with concurrent writers.
"""
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./cyberdna.db")

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    # Import models so they register on Base.metadata before create_all
    from . import models  # noqa: F401
    Base.metadata.create_all(bind=engine)

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base
from dotenv import load_dotenv
from pathlib import Path
import os

load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")

DATABASE_URL = os.getenv("DATABASE_URL")
TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")

engine = create_engine(DATABASE_URL)

SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)

Base = declarative_base()


def get_test_engine():
    if not TEST_DATABASE_URL:
        raise RuntimeError("TEST_DATABASE_URL is not configured")

    test_engine = create_engine(TEST_DATABASE_URL)

    if (
        test_engine.url.database != "agentxray_test"
        or test_engine.url == engine.url
    ):
        test_engine.dispose()
        raise RuntimeError("Unsafe test database configuration")

    return test_engine 
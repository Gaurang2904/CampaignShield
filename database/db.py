import os
from sqlalchemy import (
    create_engine, Column, BigInteger, Integer, Float, String,
    DateTime, Enum, Text, SmallInteger
)
from sqlalchemy.orm import declarative_base, sessionmaker
from dotenv import load_dotenv

load_dotenv()

_url = (
    f"mysql+pymysql://{os.getenv('DB_USER','campaignshield')}:"
    f"{os.getenv('DB_PASSWORD','changeme')}@"
    f"{os.getenv('DB_HOST','localhost')}:{os.getenv('DB_PORT','3306')}/"
    f"{os.getenv('DB_NAME','campaignshield')}?charset=utf8mb4"
)

engine = create_engine(_url, pool_pre_ping=True, pool_recycle=3600)
Session = sessionmaker(bind=engine)
Base = declarative_base()


class Job(Base):
    __tablename__ = "jobs"
    id         = Column(String(36), primary_key=True)
    source     = Column(String(512))
    status     = Column(Enum("pending", "running", "done", "failed"), default="pending")
    phase      = Column(Integer, default=0)
    created_at = Column(DateTime)
    updated_at = Column(DateTime)


class Flow(Base):
    __tablename__ = "flows"
    id        = Column(BigInteger, primary_key=True, autoincrement=True)
    job_id    = Column(String(36), index=True)
    ts        = Column(DateTime, index=True)
    src_ip    = Column(String(45), index=True)
    dst_ip    = Column(String(45))
    src_port  = Column(Integer)
    dst_port  = Column(Integer)
    proto     = Column(String(16))
    src_bytes = Column(BigInteger)
    dst_bytes = Column(BigInteger)
    duration  = Column(Float)
    label     = Column(String(128))


class Fingerprint(Base):
    __tablename__ = "fingerprints"
    id          = Column(BigInteger, primary_key=True, autoincrement=True)
    job_id      = Column(String(36), index=True)
    src_ip      = Column(String(45), index=True)
    hour_window = Column(DateTime)
    f01 = Column(Float); f02 = Column(Float); f03 = Column(Float)
    f04 = Column(Float); f05 = Column(Float); f06 = Column(Float)
    f07 = Column(Float); f08 = Column(Float); f09 = Column(Float)
    f10 = Column(Float); f11 = Column(Float); f12 = Column(Float)
    f13 = Column(Float); f14 = Column(Float); f15 = Column(Float)
    f16 = Column(Float); f17 = Column(Float); f18 = Column(Float)
    f19 = Column(Float)
    label       = Column(String(128))
    created_at  = Column(DateTime)


class Campaign(Base):
    __tablename__ = "campaigns"
    id            = Column(BigInteger, primary_key=True, autoincrement=True)
    job_id        = Column(String(36), index=True)
    cluster_id    = Column(Integer)
    ip_count      = Column(Integer)
    cohesion      = Column(Float)
    infra_overlap = Column(Float)
    timing_corr   = Column(Float)
    threat_match  = Column(Float)
    confidence    = Column(Float)
    drift_flagged = Column(SmallInteger, default=0)
    created_at    = Column(DateTime)


class CampaignIP(Base):
    __tablename__ = "campaign_ips"
    id          = Column(BigInteger, primary_key=True, autoincrement=True)
    campaign_id = Column(BigInteger, index=True)
    ip          = Column(String(45))
    asn         = Column(String(32))
    abuse_score = Column(Integer, default=0)
    vt_score    = Column(Integer, default=0)


class DriftEvent(Base):
    __tablename__ = "drift_events"
    id           = Column(BigInteger, primary_key=True, autoincrement=True)
    campaign_id  = Column(BigInteger, index=True)
    window_start = Column(DateTime)
    window_end   = Column(DateTime)
    drift_score  = Column(Float)


class Report(Base):
    __tablename__ = "reports"
    id          = Column(BigInteger, primary_key=True, autoincrement=True)
    campaign_id = Column(BigInteger)
    format      = Column(Enum("json", "pdf"))
    path        = Column(Text)
    created_at  = Column(DateTime)


def get_session():
    return Session()

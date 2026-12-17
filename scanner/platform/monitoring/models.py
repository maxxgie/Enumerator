from __future__ import annotations

from typing import Any

from sqlalchemy import JSON, Boolean, Column, Float, Index, Integer, String, Text
from sqlalchemy.orm import declarative_base

Base: Any = declarative_base()


class ScanScheduleModel(Base):
    __tablename__ = "scan_schedules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    schedule_id = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    schedule_type = Column(String(32), nullable=False)
    cron_expression = Column(String(255), nullable=True)
    interval_seconds = Column(Integer, nullable=True)
    target_url = Column(Text, nullable=False)
    scan_config = Column(JSON, nullable=True)
    enabled = Column(Boolean, default=True)
    last_run = Column(Float, nullable=True)
    next_run = Column(Float, nullable=True)
    run_count = Column(Integer, default=0)
    meta_data = Column("metadata", JSON, nullable=True)
    created_at = Column(Float, default=0)
    updated_at = Column(Float, default=0)

    __table_args__ = (
        Index("ix_scan_schedules_enabled_next", "enabled", "next_run"),
    )


class FindingRegressionModel(Base):
    __tablename__ = "finding_regressions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(String(64), nullable=False, index=True)
    finding_hash = Column(String(64), nullable=False, index=True)
    finding_type = Column(String(128), nullable=True)
    endpoint = Column(Text, nullable=True)
    parameter = Column(String(255), nullable=True)
    severity = Column(String(32), nullable=True)
    first_seen = Column(Float, nullable=False)
    last_seen = Column(Float, nullable=False, index=True)
    occurrences = Column(Integer, default=1)
    status = Column(String(32), default="open")
    evidence = Column(JSON, nullable=True)
    scan_ids = Column(JSON, nullable=True)

    __table_args__ = (
        Index("ix_finding_regressions_hash_seen", "finding_hash", "last_seen"),
    )


class NotificationRecordModel(Base):
    __tablename__ = "notification_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    notification_id = Column(String(64), unique=True, nullable=False, index=True)
    channel = Column(String(32), nullable=False)
    title = Column(String(512), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(32), nullable=False)
    recipients = Column(JSON, nullable=True)
    status = Column(String(32), default="pending")
    response = Column(JSON, nullable=True)
    error = Column(Text, nullable=True)
    sent_at = Column(Float, nullable=True)
    created_at = Column(Float, default=0)

    __table_args__ = (
        Index("ix_notification_records_channel_status", "channel", "status"),
        Index("ix_notification_records_created", "created_at"),
    )
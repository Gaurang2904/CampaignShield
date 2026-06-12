CREATE DATABASE IF NOT EXISTS campaignshield CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE campaignshield;

CREATE TABLE IF NOT EXISTS jobs (
    id          VARCHAR(36) PRIMARY KEY,
    source      VARCHAR(512),
    status      ENUM('pending','running','done','failed') DEFAULT 'pending',
    phase       INT DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS flows (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    job_id      VARCHAR(36) NOT NULL,
    ts          DATETIME,
    src_ip      VARCHAR(45),
    dst_ip      VARCHAR(45),
    src_port    INT,
    dst_port    INT,
    proto       VARCHAR(16),
    src_bytes   BIGINT,
    dst_bytes   BIGINT,
    duration    FLOAT,
    label       VARCHAR(128),
    INDEX idx_job (job_id),
    INDEX idx_src (src_ip),
    INDEX idx_ts  (ts)
);

CREATE TABLE IF NOT EXISTS fingerprints (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    job_id      VARCHAR(36) NOT NULL,
    src_ip      VARCHAR(45),
    hour_window DATETIME,
    f01 FLOAT, f02 FLOAT, f03 FLOAT, f04 FLOAT, f05 FLOAT,
    f06 FLOAT, f07 FLOAT, f08 FLOAT, f09 FLOAT, f10 FLOAT,
    f11 FLOAT, f12 FLOAT, f13 FLOAT, f14 FLOAT, f15 FLOAT,
    f16 FLOAT, f17 FLOAT, f18 FLOAT, f19 FLOAT,
    label       VARCHAR(128),
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_job (job_id),
    INDEX idx_ip  (src_ip)
);

CREATE TABLE IF NOT EXISTS campaigns (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    job_id          VARCHAR(36) NOT NULL,
    cluster_id      INT,
    ip_count        INT,
    cohesion        FLOAT COMMENT 'B(k)',
    infra_overlap   FLOAT COMMENT 'I(k)',
    timing_corr     FLOAT COMMENT 'T(k)',
    threat_match    FLOAT COMMENT 'M(k)',
    confidence      FLOAT COMMENT 'C(k)',
    drift_flagged   TINYINT(1) DEFAULT 0,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_job (job_id)
);

CREATE TABLE IF NOT EXISTS campaign_ips (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    campaign_id BIGINT NOT NULL,
    ip          VARCHAR(45),
    asn         VARCHAR(32),
    abuse_score INT DEFAULT 0,
    vt_score    INT DEFAULT 0,
    INDEX idx_campaign (campaign_id)
);

CREATE TABLE IF NOT EXISTS drift_events (
    id           BIGINT AUTO_INCREMENT PRIMARY KEY,
    campaign_id  BIGINT NOT NULL,
    window_start DATETIME,
    window_end   DATETIME,
    drift_score  FLOAT,
    INDEX idx_campaign (campaign_id)
);

CREATE TABLE IF NOT EXISTS reports (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    campaign_id BIGINT NOT NULL,
    format      ENUM('json','pdf'),
    path        TEXT,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP
);

from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from flask_bcrypt import Bcrypt
from datetime import datetime

import sqlalchemy as sa

# These two objects will be attached to your Flask app later
db = SQLAlchemy()
bcrypt = Bcrypt()


# ─────────────────────────────────────────
# TABLE 1: users
# Stores dashboard login accounts
# ─────────────────────────────────────────
class User(UserMixin,db.Model):
    __tablename__ = 'users'

    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    # Patch 15: sa.false() compiles to DEFAULT 0 on SQLite and DEFAULT false
    # on PostgreSQL, so create_all() works unchanged on both databases.
    is_admin      = db.Column(db.Boolean, nullable=False, default=False,
                              server_default=sa.false())

    def set_password(self, plain_password):
        self.password_hash = bcrypt.generate_password_hash(plain_password).decode('utf-8')

    def check_password(self, plain_password):
        # Patch 16a: use the same guarded comparison as login so a bad hash
        # or an over-long candidate can never raise out of this helper.
        from shared.throttling import compare_password
        return compare_password(self.password_hash, plain_password)

    def __repr__(self):
        return f'<User {self.username}>'


# ─────────────────────────────────────────
# TABLE 1b: login_attempts (Patch 16)
# One row per failed/successful login or sign-up attempt. Stored in the same
# database as users so throttling works across worker processes.
# ─────────────────────────────────────────
class LoginAttempt(db.Model):
    __tablename__ = 'login_attempts'
    __table_args__ = (
        db.Index('ix_login_attempts_username_created', 'username_key',
                 'created_at'),
        db.Index('ix_login_attempts_ip_created', 'ip', 'created_at'),
    )

    id           = db.Column(db.Integer, primary_key=True)
    # Always lower-cased. Sign-up throttling rows use a 'signup:' prefix so
    # they count toward the IP limit without clearing a login lock.
    username_key = db.Column(db.String(80), nullable=False)
    ip           = db.Column(db.String(64), nullable=False)
    created_at   = db.Column(db.DateTime, nullable=False,
                             default=datetime.utcnow)
    succeeded    = db.Column(db.Boolean, nullable=False, default=False,
                             server_default=sa.false())

    def __repr__(self):
        return f'<LoginAttempt key={self.username_key} ip={self.ip}>'


# ─────────────────────────────────────────
# TABLE 1c: groups (Patch 17)
# A group is owned by exactly one user.  Membership roles are stored on
# group_members; the owner is always a manager and is marked with is_owner.
# `name_key` holds the trimmed lower-case name so per-owner uniqueness is a
# simple, dialect-safe unique index on SQLite and PostgreSQL alike.
# ─────────────────────────────────────────
class Group(db.Model):
    __tablename__ = 'groups'
    __table_args__ = (
        db.Index('uq_groups_owner_name', 'owner_id', 'name_key', unique=True),
    )

    id         = db.Column(db.Integer, primary_key=True)
    owner_id   = db.Column(db.Integer, db.ForeignKey('users.id'),
                           nullable=False)
    name       = db.Column(db.String(40), nullable=False)
    name_key   = db.Column(db.String(40), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    owner       = db.relationship('User', backref='owned_groups')
    members     = db.relationship('GroupMember', backref='group',
                                  lazy=True)
    invitations = db.relationship('GroupInvitation', backref='group',
                                  lazy=True)

    def __repr__(self):
        return f'<Group {self.name}>'


class GroupMember(db.Model):
    __tablename__ = 'group_members'
    __table_args__ = (
        db.Index('uq_group_members_group_user', 'group_id', 'user_id',
                 unique=True),
        db.Index('ix_group_members_user', 'user_id'),
    )

    id         = db.Column(db.Integer, primary_key=True)
    group_id   = db.Column(db.Integer, db.ForeignKey('groups.id'),
                           nullable=False)
    user_id    = db.Column(db.Integer, db.ForeignKey('users.id'),
                           nullable=False)
    role       = db.Column(db.String(20), nullable=False)
    is_owner   = db.Column(db.Boolean, nullable=False, default=False,
                           server_default=sa.false())
    joined_at  = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship('User', backref='group_memberships')

    def __repr__(self):
        return f'<GroupMember group={self.group_id} user={self.user_id} ' \
               f'role={self.role}>'


class GroupInvitation(db.Model):
    __tablename__ = 'group_invitations'
    __table_args__ = (
        # SQL treats NULLs as distinct, so finished invitations can accumulate
        # while only one pending invitation per (group, user) can exist.
        db.Index('uq_group_invitations_pending', 'group_id',
                 'invited_user_id', 'pending_flag', unique=True),
        db.Index('ix_group_invitations_invited', 'invited_user_id'),
    )

    id               = db.Column(db.Integer, primary_key=True)
    group_id         = db.Column(db.Integer, db.ForeignKey('groups.id'),
                                 nullable=False)
    invited_user_id  = db.Column(db.Integer, db.ForeignKey('users.id'),
                                 nullable=False)
    invited_by_user_id = db.Column(db.Integer, db.ForeignKey('users.id'),
                                   nullable=False)
    status           = db.Column(db.String(20), nullable=False,
                                 default='pending')
    # Role the invited user receives on acceptance (read/write/manager).
    role             = db.Column(db.String(20), nullable=False,
                                 default='read')
    pending_flag     = db.Column(db.String(10), nullable=True)
    created_at       = db.Column(db.DateTime, nullable=False,
                                 default=datetime.utcnow)
    responded_at     = db.Column(db.DateTime, nullable=True)

    invited_by = db.relationship(
        'User', foreign_keys=[invited_by_user_id],
        backref='sent_invitations')
    invited_user = db.relationship(
        'User', foreign_keys=[invited_user_id],
        backref='received_invitations')

    def __repr__(self):
        return (f'<GroupInvitation group={self.group_id} '
                f'user={self.invited_user_id} status={self.status}>')


# ─────────────────────────────────────────
# TABLE 2: repos
# Stores each GitHub repository DevGuard monitors
# ─────────────────────────────────────────
class Repo(db.Model):
    __tablename__ = 'repos'
    # One row per owner per GitHub URL. NULL owners are exempt on both
    # SQLite and PostgreSQL by SQL unique-index semantics.
    __table_args__ = (
        db.Index('uq_repos_owner_url', 'owner_id', 'github_url', unique=True),
    )

    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(200), nullable=False)
    github_url = db.Column(db.String(500), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    blocked_pushes = db.Column(db.Integer, default=0)
    owner_id   = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    # Patch 17: NULL means a personal repository. A non-NULL value assigns
    # this repository to a group whose members get role-based access.
    group_id   = db.Column(db.Integer, db.ForeignKey('groups.id'), nullable=True)

    # Links to other tables
    owner          = db.relationship('User', backref='repos')
    group          = db.relationship('Group', backref='group_repos')
    config         = db.relationship('RepoConfig', backref='repo', uselist=False)
    scans          = db.relationship('Scan', backref='repo', lazy=True)
    posture_scores = db.relationship('PostureScore', backref='repo', lazy=True)

    def __repr__(self):
        return f'<Repo {self.name}>'


# ─────────────────────────────────────────
# TABLE 3: repo_configs
# Stores which scanners are on/off per repo
# ─────────────────────────────────────────
class RepoConfig(db.Model):
    __tablename__ = 'repo_configs'

    id                  = db.Column(db.Integer, primary_key=True)
    repo_id             = db.Column(db.Integer, db.ForeignKey('repos.id'), nullable=False)
    run_semgrep         = db.Column(db.Boolean, default=True)
    run_trivy           = db.Column(db.Boolean, default=True)
    run_gitleaks        = db.Column(db.Boolean, default=True)
    run_bandit          = db.Column(db.Boolean, nullable=False, default=True,
                                     server_default=sa.true())
    # Patch 25a: OSV-Scanner is appended after Bandit and enabled by default.
    run_osv             = db.Column(db.Boolean, nullable=False, default=True,
                                     server_default=sa.true())
    # Patch 25b: Grype is appended after OSV and enabled by default.
    run_grype           = db.Column(db.Boolean, nullable=False, default=True,
                                     server_default=sa.true())
    severity_threshold  = db.Column(db.Float, default=0.0)  # minimum severity to store
    # JSON object: {"<tool_id>": ["option_id", ...]}. NULL means no options saved.
    scanner_options     = db.Column(db.Text, nullable=True)
    updated_at          = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<RepoConfig repo_id={self.repo_id}>'


# ─────────────────────────────────────────
# TABLE 4: scans
# One row per scan triggered by a git push
# ─────────────────────────────────────────
class Scan(db.Model):
    __tablename__ = 'scans'

    id           = db.Column(db.Integer, primary_key=True)
    repo_id      = db.Column(db.Integer, db.ForeignKey('repos.id'), nullable=False)
    commit_hash  = db.Column(db.String(40), nullable=True)
    status       = db.Column(db.String(20), default='pending')
    # status values: pending / running / completed / partial / failed
    started_at   = db.Column(db.DateTime, default=datetime.utcnow)
    completed_at = db.Column(db.DateTime, nullable=True)
    # Patch 15: who triggered the scan and how. NULL = unknown/legacy.
    triggered_by_user_id = db.Column(db.Integer, db.ForeignKey('users.id'),
                                     nullable=True)
    trigger_source       = db.Column(db.String(20), nullable=True)
    # trigger_source: 'manual' / 'webhook' / NULL (legacy, unknown)

    # Links to other tables
    triggered_by  = db.relationship('User', backref='triggered_scans')
    findings      = db.relationship('Finding', backref='scan', lazy=True)
    posture_score = db.relationship('PostureScore', backref='scan', uselist=False)
    scanner_runs  = db.relationship('ScanScannerRun', backref='scan',
                                    lazy=True, order_by='ScanScannerRun.id')

    def __repr__(self):
        return f'<Scan id={self.id} status={self.status}>'


# ─────────────────────────────────────────
# One row per scanner per scan (DG-C01 / DG-M07).
# New table only: db.create_all() adds it to an existing database
# without touching existing tables (no ALTER, PostgreSQL-safe).
# ─────────────────────────────────────────
class ScanScannerRun(db.Model):
    __tablename__ = 'scan_scanner_runs'

    id               = db.Column(db.Integer, primary_key=True)
    scan_id          = db.Column(db.Integer, db.ForeignKey('scans.id'),
                                 nullable=False, index=True)
    scanner          = db.Column(db.String(20), nullable=False)
    # success / failed / timeout / not_installed / skipped / parse_failed
    status           = db.Column(db.String(20), nullable=False)
    error_message    = db.Column(db.Text, nullable=True)
    exit_code        = db.Column(db.Integer, nullable=True)
    duration_seconds = db.Column(db.Float, nullable=True)
    # finding_count     = findings RETAINED (stored for the scan) after the
    #                     confidence filter and severity threshold.
    # raw_finding_count = normalized findings the scanner reported BEFORE
    #                     those filters. Never mix the two.
    finding_count     = db.Column(db.Integer, nullable=False, default=0)
    # NULL = UNKNOWN: scanner did not succeed, or the row predates this
    # column (never silently 0). New successful runs always store the count.
    raw_finding_count = db.Column(db.Integer, nullable=True)
    # JSON list of option ids actually applied for this scanner run. NULL for
    # legacy rows or runs where no option was applied.
    options_used      = db.Column(db.Text, nullable=True)

    def __repr__(self):
        return f'<ScanScannerRun scan={self.scan_id} {self.scanner}={self.status}>'


# ─────────────────────────────────────────
# TABLE 5: findings
# Every vulnerability found goes here
# ─────────────────────────────────────────
class Finding(db.Model):
    __tablename__ = 'findings'

    id                  = db.Column(db.Integer, primary_key=True)
    scan_id             = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    tool                = db.Column(db.String(20), nullable=False)
    # tool values: semgrep / trivy / gitleaks / bandit / osv / grype
    rule_id             = db.Column(db.String(200), nullable=True)
    file_path           = db.Column(db.String(500), nullable=True)
    line_number         = db.Column(db.Integer, nullable=True)
    message             = db.Column(db.Text, nullable=False)
    raw_severity        = db.Column(db.String(50), nullable=True)
    # raw_severity: the original label from the tool e.g. "ERROR", "HIGH", "CRITICAL"
    normalized_severity = db.Column(db.Float, nullable=True)
    # normalized_severity: your 0-10 score after mapping
    confidence_label    = db.Column(db.String(20), nullable=True)
    # confidence_label values: Confirmed / Review Needed / Low Confidence
    confidence_score    = db.Column(db.Float, nullable=True)
    # confidence_score: 1-10 number from your heuristic filter
    duplicate_of_id     = db.Column(db.Integer, db.ForeignKey('findings.id'),
                                    nullable=True, index=True)
    cwe                 = db.Column(db.String(100), nullable=True)
    created_at          = db.Column(db.DateTime, default=datetime.utcnow)

    # Links to other tables
    ai_analysis = db.relationship('AIAnalysis', backref='finding', uselist=False)

    def __repr__(self):
        return f'<Finding tool={self.tool} severity={self.normalized_severity}>'


# ─────────────────────────────────────────
# TABLE 6: ai_analyses
# Stores the AI explanation for each finding
# ─────────────────────────────────────────
class AIAnalysis(db.Model):
    __tablename__ = 'ai_analyses'

    id            = db.Column(db.Integer, primary_key=True)
    finding_id    = db.Column(db.Integer, db.ForeignKey('findings.id'), nullable=False)
    root_cause    = db.Column(db.Text, nullable=True)
    attack_impact = db.Column(db.Text, nullable=True)
    fixed_code    = db.Column(db.Text, nullable=True)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<AIAnalysis finding_id={self.finding_id}>'


# ─────────────────────────────────────────
# TABLE 7: posture_scores
# Stores the 0-10 security health score per scan
# ─────────────────────────────────────────
class PostureScore(db.Model):
    __tablename__ = 'posture_scores'

    id             = db.Column(db.Integer, primary_key=True)
    scan_id        = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    repo_id        = db.Column(db.Integer, db.ForeignKey('repos.id'), nullable=False)
    score          = db.Column(db.Float, nullable=False)
    previous_score = db.Column(db.Float, nullable=True)
    created_at     = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<PostureScore score={self.score}>'
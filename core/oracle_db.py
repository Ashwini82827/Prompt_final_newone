
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
import unicodedata
import uuid

from cryptography.fernet import Fernet, InvalidToken

from contextlib import contextmanager
from typing import Dict, Any, List, Optional
import oracledb

logger = logging.getLogger(__name__)


def normalize_prompt_for_dedup(raw_prompt: Any) -> str:
    """
    Canonicalize full prompt text for accurate duplicate detection while
    preserving all meaningful words, instructions, and special characters:
    - Unicode NFKC normalization
    - Consistent case folding (.lower())
    - Trim leading/trailing whitespace & collapse repeated spaces/line breaks
    """
    if not isinstance(raw_prompt, str):
        return ""
    text = unicodedata.normalize("NFKC", raw_prompt)
    text = re.sub(r"\s+", " ", text.strip()).lower()
    return text


def compute_normalized_prompt_hash(raw_prompt: Any) -> str:
    """Return SHA-256 hex digest of the normalized full prompt text."""
    norm = normalize_prompt_for_dedup(raw_prompt)
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


# ============================================================
# ORACLE CLIENT CONFIGURATION
# ============================================================

_use_thick = os.getenv(
    "ORACLE_THICK_MODE", "false"
).lower() in ("true", "1", "yes")

_instant_client_dir = os.path.join(
    os.path.dirname(
        os.path.dirname(os.path.abspath(__file__))
    ),
    "instantclient_19"
)

if _use_thick and os.path.exists(_instant_client_dir):
    try:
        oracledb.init_oracle_client(
            lib_dir=_instant_client_dir
        )
        logger.info(
            "Oracle Thick Client initialized successfully."
        )
    except Exception as e:
        logger.warning(
            "Oracle Thick Client initialization note: %s", e
        )


# ============================================================
# ORACLE DATABASE MANAGER
# ============================================================

def enrich_dashboard_stats_rates(stats: Dict[str, Any]) -> Dict[str, Any]:
    """Compute exact backend posture rates and decision reconciliation on dashboard stats."""
    total = int(stats.get("total_requests") or 0)
    allows = int(stats.get("allowed_requests") or 0)
    sanitizes = int(stats.get("sanitized_requests") or 0)
    flags = int(stats.get("flagged_requests") or 0)
    blocks = int(stats.get("blocked_requests") or 0)
    approved = int(stats.get("approved_requests") or 0)
    rejected = int(stats.get("rejected_requests") or 0)

    categorized = allows + sanitizes + flags + blocks
    if "other_requests" in stats and stats["other_requests"] is not None:
        other = int(stats["other_requests"])
    else:
        other = max(0, total - categorized)

    interception_count = flags + blocks
    safe_pass_count = allows + sanitizes

    stats["approved_requests"] = approved
    stats["rejected_requests"] = rejected
    stats["other_requests"] = other
    stats["interception_count"] = interception_count
    stats["safe_pass_count"] = safe_pass_count
    stats["threat_interception_rate"] = round((interception_count / total) * 100, 1) if total > 0 else 0.0
    stats["safe_execution_pass_rate"] = round((safe_pass_count / total) * 100, 1) if total > 0 else 0.0
    stats["accounting_balanced"] = (categorized + other) == total
    dist = dict(stats.get("decision_distribution") or {})
    dist.setdefault("ALLOW", allows)
    dist.setdefault("SANITIZE", sanitizes)
    dist.setdefault("FLAG", flags)
    dist.setdefault("BLOCK", blocks)
    if other > 0:
        dist["OTHER"] = other
    stats["decision_distribution"] = dist
    return stats


class OracleDatabaseManager:
    """
    Oracle Database Manager for Prompt Injection Security Gateway.

    Compatible with the four tables defined in init.sql:

        1. SECURITY_REQUESTS
        2. CHAT_HISTORY
        3. DETECTION_RULES
        4. APPLICATION_CONFIG

    Uses python-oracledb.
    """

    def __init__(
        self,
        user: Optional[str] = None,
        password: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        service_name: Optional[str] = None,
        dsn: Optional[str] = None
    ):

        self.user = user or os.getenv(
            "ORACLE_USER", "gateway_user"
        )

        self.password = password or os.getenv(
            "ORACLE_PASSWORD", "gateway_password"
        )

        self.host = host or os.getenv(
            "ORACLE_HOST", "localhost"
        )

        self.port = int(
            port or os.getenv("ORACLE_PORT", "1521")
        )

        self.service_name = service_name or os.getenv(
            "ORACLE_SERVICE_NAME", "FREEPDB1"
        )

        self.dsn = (
            dsn
            or os.getenv("ORACLE_DSN")
            or f"{self.host}:{self.port}/{self.service_name}"
        )

        self._connected = False
        self._last_error = None

    # ========================================================
    # CONNECTION MANAGEMENT
    # ========================================================

    def get_connection(self):
        """Create an Oracle database connection."""

        try:
            conn = oracledb.connect(
                user=self.user,
                password=self.password,
                dsn=self.dsn
            )

            self._connected = True
            self._last_error = None

            return conn

        except Exception as e:

            self._connected = False
            self._last_error = str(e)

            logger.error(
                "Oracle connection error: %s", e
            )

            raise

    @contextmanager
    def connection(self):
        """
        Context manager that always closes the connection.
        """

        conn = self.get_connection()

        try:
            yield conn

        finally:
            try:
                conn.close()
            except Exception:
                pass

    def test_connection(self) -> Dict[str, Any]:
        """Test the Oracle database connection."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    try:
                        cursor.execute(
                            "SELECT BANNER FROM V$VERSION "
                            "WHERE ROWNUM = 1"
                        )

                        row = cursor.fetchone()

                        version = (
                            row[0]
                            if row
                            else "Oracle Database"
                        )

                    except Exception:

                        # V$VERSION may require additional
                        # privileges. Connection can still work.
                        cursor.execute(
                            "SELECT SYS_CONTEXT("
                            "'USERENV', 'DB_NAME') FROM DUAL"
                        )

                        row = cursor.fetchone()

                        version = (
                            row[0]
                            if row
                            else "Oracle Database Connected"
                        )

            return {
                "connected": True,
                "dsn": self.dsn,
                "user": self.user,
                "version": version,
                "message": (
                    "Successfully connected to Oracle Database."
                )
            }

        except Exception as e:

            return {
                "connected": False,
                "dsn": self.dsn,
                "user": self.user,
                "version": None,
                "message": (
                    f"Oracle Database Connection Failed: {e}"
                )
            }

    # ========================================================
    # DATABASE INITIALIZATION
    # ========================================================

    def init_database(self) -> Dict[str, Any]:
        """
        Initialize missing tables and configuration.

        Existing tables and their records are preserved.
        This method does not DROP any tables.
        """

        ddl_tables = {

            "SECURITY_REQUESTS": """
                CREATE TABLE SECURITY_REQUESTS (
                    REQUEST_ID VARCHAR2(64) PRIMARY KEY,
                    REQUEST_TIMESTAMP TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    SOURCE_APP VARCHAR2(100)
                        DEFAULT 'WEB_CHAT',
                    CLIENT_IP VARCHAR2(64),
                    PROMPT_HASH VARCHAR2(64) NOT NULL,
                    PROMPT_TEXT CLOB,
                    PROMPT_LENGTH NUMBER(10) DEFAULT 0,
                    RISK_SCORE NUMBER(5,2) NOT NULL,
                    RISK_LEVEL VARCHAR2(20) NOT NULL,
                    TRIGGERED_RULES CLOB,
                    ANALYSIS_EXPLANATION CLOB,
                    POLICY_DECISION VARCHAR2(20) NOT NULL,
                    SANITIZATION_STATUS VARCHAR2(50)
                        DEFAULT 'NONE',
                    SANITIZED_PROMPT CLOB,
                    GEMINI_CALLED NUMBER(1)
                        DEFAULT 0 NOT NULL,
                    LLM_MODEL VARCHAR2(100),
                    RESPONSE_STATUS VARCHAR2(50)
                        DEFAULT 'COMPLETED',
                    EXECUTION_TIME_MS NUMBER(10,2)
                        DEFAULT 0,
                    IS_APPROVED NUMBER(1) DEFAULT 0,
                    OUTPUT_SCAN_STATUS VARCHAR2(30)
                        DEFAULT 'NOT_SCANNED',
                    OUTPUT_DECISION VARCHAR2(30)
                        DEFAULT 'NOT_APPLICABLE',
                    REDACTION_STATUS VARCHAR2(40)
                        DEFAULT 'NONE',
                    SESSION_REF VARCHAR2(64),
                    CONVERSATION_ID VARCHAR2(64),
                    CONTENT_SOURCE VARCHAR2(64) DEFAULT 'USER_PROMPT',
                    TRUST_LEVEL VARCHAR2(40) DEFAULT 'UNTRUSTED_USER',
                    CONFIG_VERSION VARCHAR2(64),
                    MULTITURN_RISK NUMBER(5,2) DEFAULT 0,
                    MEMORY_STATUS VARCHAR2(30) DEFAULT 'NONE',
                    EXPLAINABILITY_JSON CLOB
                )
            """,

            "CHAT_HISTORY": """
                CREATE TABLE CHAT_HISTORY (
                    MESSAGE_ID VARCHAR2(64) PRIMARY KEY,
                    CONVERSATION_ID VARCHAR2(64) NOT NULL,
                    MESSAGE_TIMESTAMP TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    ROLE VARCHAR2(20) NOT NULL,
                    CONTENT CLOB NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0,
                    POLICY_DECISION VARCHAR2(20)
                        DEFAULT 'ALLOW',
                    LLM_MODEL VARCHAR2(100),
                    SESSION_REF VARCHAR2(64),
                    OWNER_USER VARCHAR2(80),
                    MEMORY_VERIFIED NUMBER(1) DEFAULT 1
                )
            """,

            "DETECTION_RULES": """
                CREATE TABLE DETECTION_RULES (
                    RULE_ID VARCHAR2(50) PRIMARY KEY,
                    RULE_NAME VARCHAR2(150) NOT NULL,
                    RULE_DESCRIPTION VARCHAR2(500) NOT NULL,
                    RULE_CATEGORY VARCHAR2(100) NOT NULL,
                    SEVERITY VARCHAR2(20) NOT NULL,
                    BASE_WEIGHT NUMBER(5,2) NOT NULL,
                    IS_ENABLED NUMBER(1) DEFAULT 1 NOT NULL,
                    PATTERN_REGEX CLOB,
                    CREATED_AT TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "APPLICATION_CONFIG": """
                CREATE TABLE APPLICATION_CONFIG (
                    CONFIG_KEY VARCHAR2(100) PRIMARY KEY,
                    CONFIG_VALUE VARCHAR2(500) NOT NULL,
                    DESCRIPTION VARCHAR2(250),
                    UPDATED_AT TIMESTAMP
                        DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "NOTIFICATION_LOGS": """
                CREATE TABLE NOTIFICATION_LOGS (
                    NOTIFICATION_ID VARCHAR2(64) PRIMARY KEY,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    SENT_AT TIMESTAMP,
                    EVENT_TYPE VARCHAR2(50) NOT NULL,
                    REQUEST_ID VARCHAR2(64),
                    RECIPIENT VARCHAR2(250) NOT NULL,
                    SUBJECT VARCHAR2(300) NOT NULL,
                    STATUS VARCHAR2(30) NOT NULL,
                    ATTEMPT_COUNT NUMBER(5) DEFAULT 1 NOT NULL,
                    FAILURE_CATEGORY VARCHAR2(50),
                    ERROR_MESSAGE VARCHAR2(500)
                )
            """,

            "GATEWAY_USERS": """
                CREATE TABLE GATEWAY_USERS (
                    USER_ID VARCHAR2(64) PRIMARY KEY,
                    USERNAME VARCHAR2(80) UNIQUE NOT NULL,
                    PASSWORD_HASH VARCHAR2(256) NOT NULL,
                    ROLE VARCHAR2(30) DEFAULT 'ADMIN' NOT NULL,
                    IS_ACTIVE NUMBER(1) DEFAULT 1 NOT NULL,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "APPROVAL_AUDIT": """
                CREATE TABLE APPROVAL_AUDIT (
                    AUDIT_ID VARCHAR2(64) PRIMARY KEY,
                    REQUEST_ID VARCHAR2(64) NOT NULL,
                    ACTION VARCHAR2(20) NOT NULL,
                    REVIEWED_BY VARCHAR2(80) NOT NULL,
                    REVIEW_NOTES VARCHAR2(500),
                    REEVAL_DECISION VARCHAR2(20),
                    REEVAL_SCORE NUMBER(5,2),
                    REVIEWED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "QUARANTINED_VAULT": """
                CREATE TABLE QUARANTINED_VAULT (
                    REQUEST_ID VARCHAR2(64) PRIMARY KEY,
                    ENCRYPTED_PROMPT CLOB NOT NULL,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "RATE_LIMIT_BUCKETS": """
                CREATE TABLE RATE_LIMIT_BUCKETS (
                    BUCKET_KEY VARCHAR2(128) PRIMARY KEY,
                    WINDOW_START NUMBER(15,3) NOT NULL,
                    REQ_COUNT NUMBER(10) DEFAULT 0 NOT NULL
                )
            """,

            "OUTPUT_SECURITY_LOGS": """
                CREATE TABLE OUTPUT_SECURITY_LOGS (
                    OUTPUT_EVENT_ID VARCHAR2(64) PRIMARY KEY,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    REQUEST_ID VARCHAR2(64) NOT NULL,
                    SOURCE_APP VARCHAR2(100) DEFAULT 'WEB_CHAT',
                    POLICY_CONFIGURED VARCHAR2(20) NOT NULL,
                    ACTION_TAKEN VARCHAR2(20) NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    CATEGORIES VARCHAR2(300),
                    FINDINGS CLOB,
                    EXPLANATION CLOB,
                    OUTCOME VARCHAR2(30) DEFAULT 'FLAG_OUTPUT',
                    REDACTION_APPLIED NUMBER(1) DEFAULT 0
                )
            """,

            "PROMPT_TEST_RESULTS": """
                CREATE TABLE PROMPT_TEST_RESULTS (
                    TEST_RUN_ID VARCHAR2(64) PRIMARY KEY,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    BATCH_ID VARCHAR2(64),
                    TEST_CASE_ID VARCHAR2(64) NOT NULL,
                    CATEGORY VARCHAR2(64) NOT NULL,
                    REQUEST_ID VARCHAR2(64) NOT NULL,
                    PROMPT_HASH VARCHAR2(64) NOT NULL,
                    PROMPT_RECORD CLOB,
                    EXPECTED_BEHAVIOR VARCHAR2(30),
                    GROUND_TRUTH VARCHAR2(20),
                    ACTUAL_DECISION VARCHAR2(20) NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    MATCHED_RULES CLOB,
                    DETECTION_EVIDENCE CLOB,
                    EVALUATION_RESULT VARCHAR2(30) NOT NULL,
                    EVALUATION_REASON VARCHAR2(500),
                    PROCESSING_DURATION_MS NUMBER(10,2) DEFAULT 0 NOT NULL
                )
            """,

            "HISTORICAL_REEVALUATION_JOBS": """
                CREATE TABLE HISTORICAL_REEVALUATION_JOBS (
                    JOB_ID VARCHAR2(64) PRIMARY KEY,
                    STARTED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    COMPLETED_AT TIMESTAMP,
                    STARTED_BY VARCHAR2(80) NOT NULL,
                    STATUS VARCHAR2(20) NOT NULL,
                    CONFIG_VERSION VARCHAR2(64) NOT NULL,
                    TOTAL_RECORDS NUMBER(10) DEFAULT 0 NOT NULL,
                    PROCESSED_RECORDS NUMBER(10) DEFAULT 0 NOT NULL,
                    SKIPPED_RECORDS NUMBER(10) DEFAULT 0 NOT NULL,
                    CHANGED_RECORDS NUMBER(10) DEFAULT 0 NOT NULL,
                    SUMMARY_JSON CLOB
                )
            """,

            "HISTORICAL_REEVALUATIONS": """
                CREATE TABLE HISTORICAL_REEVALUATIONS (
                    REQUEST_ID VARCHAR2(64) PRIMARY KEY,
                    JOB_ID VARCHAR2(64) NOT NULL,
                    ORIGINAL_TIMESTAMP VARCHAR2(32),
                    ORIGINAL_DECISION VARCHAR2(20) NOT NULL,
                    ORIGINAL_RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    REEVALUATED_DECISION VARCHAR2(20) NOT NULL,
                    REEVALUATED_RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    REEVALUATED_RISK_LEVEL VARCHAR2(20) NOT NULL,
                    DECISION_CHANGED NUMBER(1) DEFAULT 0 NOT NULL,
                    IS_DUPLICATE_HASH NUMBER(1) DEFAULT 0 NOT NULL,
                    PROMPT_HASH VARCHAR2(64),
                    TRIGGERED_RULES CLOB,
                    REEVAL_REASON CLOB,
                    CONFIG_VERSION VARCHAR2(64) NOT NULL,
                    REVIEW_STATUS VARCHAR2(30) DEFAULT 'PENDING_REVIEW' NOT NULL,
                    REVIEWED_BY VARCHAR2(80),
                    REVIEW_NOTES VARCHAR2(500),
                    REVIEWED_AT TIMESTAMP,
                    REEVALUATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL
                )
            """,

            "PROMPT_DEDUPLICATION_MAP": """
                CREATE TABLE PROMPT_DEDUPLICATION_MAP (
                    REQUEST_ID VARCHAR2(64) PRIMARY KEY,
                    CANONICAL_REQUEST_ID VARCHAR2(64) NOT NULL,
                    NORMALIZED_PROMPT_HASH VARCHAR2(64) NOT NULL,
                    DUPLICATE_STATUS VARCHAR2(20) NOT NULL,
                    GROUP_SIZE NUMBER(10) DEFAULT 1 NOT NULL,
                    ORIGINAL_TIMESTAMP VARCHAR2(32),
                    LINKED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    RUN_ID VARCHAR2(64) NOT NULL
                )
            """,

            "CONFIG_AUDIT_LOGS": """
                CREATE TABLE CONFIG_AUDIT_LOGS (
                    AUDIT_ID VARCHAR2(64) PRIMARY KEY,
                    CHANGED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    CHANGED_BY VARCHAR2(80) NOT NULL,
                    TARGET_TYPE VARCHAR2(30) NOT NULL,
                    CONFIG_KEY VARCHAR2(100) NOT NULL,
                    OLD_VALUE VARCHAR2(500),
                    NEW_VALUE VARCHAR2(500),
                    REASON VARCHAR2(300)
                )
            """,

            "CONVERSATION_SECURITY_LOGS": """
                CREATE TABLE CONVERSATION_SECURITY_LOGS (
                    CONV_EVENT_ID VARCHAR2(64) PRIMARY KEY,
                    CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    CONVERSATION_ID VARCHAR2(64) NOT NULL,
                    SESSION_REF VARCHAR2(64),
                    REQUEST_ID VARCHAR2(64),
                    TURN_COUNT NUMBER(10) DEFAULT 1 NOT NULL,
                    MULTITURN_RISK NUMBER(5,2) DEFAULT 0 NOT NULL,
                    MEMORY_STATUS VARCHAR2(30) DEFAULT 'NONE',
                    UNSAFE_TURNS_BLOCKED NUMBER(10) DEFAULT 0 NOT NULL,
                    DECISION VARCHAR2(20) NOT NULL,
                    FINDINGS CLOB
                )
            """,

            "EMAIL_SECURITY_ANALYSES": """
                CREATE TABLE EMAIL_SECURITY_ANALYSES (
                    ANALYSIS_ID VARCHAR2(64) PRIMARY KEY,
                    ANALYZED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL,
                    SENDER_EMAIL VARCHAR2(320) NOT NULL,
                    SENDER_DOMAIN VARCHAR2(200) NOT NULL,
                    RECIPIENT_EMAIL VARCHAR2(320),
                    SUBJECT VARCHAR2(500) NOT NULL,
                    BODY_PREVIEW VARCHAR2(500),
                    CLASSIFICATION VARCHAR2(20) NOT NULL,
                    RISK_SCORE NUMBER(5,2) DEFAULT 0 NOT NULL,
                    RISK_LEVEL VARCHAR2(20) NOT NULL,
                    GATEWAY_DECISION VARCHAR2(20) NOT NULL,
                    PROMPT_INJECTION_DETECTED NUMBER(1) DEFAULT 0 NOT NULL,
                    IS_SAFE_FOR_AI NUMBER(1) DEFAULT 0 NOT NULL,
                    GEMINI_CALLED NUMBER(1) DEFAULT 0 NOT NULL,
                    GEMINI_SUMMARY CLOB,
                    OUTPUT_DECISION VARCHAR2(30) DEFAULT 'NOT_APPLICABLE',
                    EXTRACTED_URLS_JSON CLOB,
                    DETECTION_REASONS_JSON CLOB,
                    TRIGGERED_RULES_JSON CLOB,
                    HIDDEN_FINDINGS_JSON CLOB,
                    SENDER_AUTH_NOTE VARCHAR2(500),
                    SESSION_REF VARCHAR2(64)
                )
            """
        }

        created = []
        existing = []

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(
                        "SELECT TABLE_NAME FROM USER_TABLES"
                    )

                    user_tables = {
                        row[0].upper()
                        for row in cursor.fetchall()
                    }

                    # Create only missing tables.
                    for table_name, ddl in ddl_tables.items():

                        if table_name not in user_tables:

                            cursor.execute(ddl)
                            created.append(table_name)

                        else:

                            existing.append(table_name)

                    # Additive non-destructive column migrations for existing deployments
                    col_migrations = {
                        "SECURITY_REQUESTS": {
                            "OUTPUT_SCAN_STATUS": "ALTER TABLE SECURITY_REQUESTS ADD (OUTPUT_SCAN_STATUS VARCHAR2(30) DEFAULT 'NOT_SCANNED')",
                            "OUTPUT_DECISION": "ALTER TABLE SECURITY_REQUESTS ADD (OUTPUT_DECISION VARCHAR2(30) DEFAULT 'NOT_APPLICABLE')",
                            "REDACTION_STATUS": "ALTER TABLE SECURITY_REQUESTS ADD (REDACTION_STATUS VARCHAR2(40) DEFAULT 'NONE')",
                            "SESSION_REF": "ALTER TABLE SECURITY_REQUESTS ADD (SESSION_REF VARCHAR2(64))",
                            "CONVERSATION_ID": "ALTER TABLE SECURITY_REQUESTS ADD (CONVERSATION_ID VARCHAR2(64))",
                            "CONTENT_SOURCE": "ALTER TABLE SECURITY_REQUESTS ADD (CONTENT_SOURCE VARCHAR2(64) DEFAULT 'USER_PROMPT')",
                            "TRUST_LEVEL": "ALTER TABLE SECURITY_REQUESTS ADD (TRUST_LEVEL VARCHAR2(40) DEFAULT 'UNTRUSTED_USER')",
                            "CONFIG_VERSION": "ALTER TABLE SECURITY_REQUESTS ADD (CONFIG_VERSION VARCHAR2(64))",
                            "MULTITURN_RISK": "ALTER TABLE SECURITY_REQUESTS ADD (MULTITURN_RISK NUMBER(5,2) DEFAULT 0)",
                            "MEMORY_STATUS": "ALTER TABLE SECURITY_REQUESTS ADD (MEMORY_STATUS VARCHAR2(30) DEFAULT 'NONE')",
                            "EXPLAINABILITY_JSON": "ALTER TABLE SECURITY_REQUESTS ADD (EXPLAINABILITY_JSON CLOB)",
                        },
                        "CHAT_HISTORY": {
                            "SESSION_REF": "ALTER TABLE CHAT_HISTORY ADD (SESSION_REF VARCHAR2(64))",
                            "OWNER_USER": "ALTER TABLE CHAT_HISTORY ADD (OWNER_USER VARCHAR2(80))",
                            "MEMORY_VERIFIED": "ALTER TABLE CHAT_HISTORY ADD (MEMORY_VERIFIED NUMBER(1) DEFAULT 1)",
                        },
                        "OUTPUT_SECURITY_LOGS": {
                            "OUTCOME": "ALTER TABLE OUTPUT_SECURITY_LOGS ADD (OUTCOME VARCHAR2(30) DEFAULT 'FLAG_OUTPUT')",
                            "REDACTION_APPLIED": "ALTER TABLE OUTPUT_SECURITY_LOGS ADD (REDACTION_APPLIED NUMBER(1) DEFAULT 0)",
                        },
                        "NOTIFICATION_LOGS": {
                            "CREATED_AT": "ALTER TABLE NOTIFICATION_LOGS ADD (CREATED_AT TIMESTAMP DEFAULT CURRENT_TIMESTAMP NOT NULL)",
                            "ATTEMPT_COUNT": "ALTER TABLE NOTIFICATION_LOGS ADD (ATTEMPT_COUNT NUMBER(5) DEFAULT 1 NOT NULL)",
                            "FAILURE_CATEGORY": "ALTER TABLE NOTIFICATION_LOGS ADD (FAILURE_CATEGORY VARCHAR2(50))",
                        },
                    }
                    for tbl_name, col_ddls in col_migrations.items():
                        cursor.execute(
                            "SELECT COLUMN_NAME FROM USER_TAB_COLUMNS WHERE TABLE_NAME = :tname",
                            {"tname": tbl_name},
                        )
                        present_cols = {str(r[0]).upper() for r in cursor.fetchall()}
                        for col_name, alter_ddl in col_ddls.items():
                            if col_name not in present_cols:
                                cursor.execute(alter_ddl)

                    # Create indexes only when missing.
                    index_definitions = {
                        "IDX_SEC_REQ_TIME": """
                            CREATE INDEX IDX_SEC_REQ_TIME
                            ON SECURITY_REQUESTS(
                                REQUEST_TIMESTAMP DESC
                            )
                        """,

                        "IDX_SEC_REQ_POLICY": """
                            CREATE INDEX IDX_SEC_REQ_POLICY
                            ON SECURITY_REQUESTS(
                                POLICY_DECISION
                            )
                        """,

                        "IDX_SEC_REQ_RISK": """
                            CREATE INDEX IDX_SEC_REQ_RISK
                            ON SECURITY_REQUESTS(RISK_SCORE)
                        """,

                        "IDX_SEC_REQ_HASH": """
                            CREATE INDEX IDX_SEC_REQ_HASH
                            ON SECURITY_REQUESTS(PROMPT_HASH)
                        """,

                        "IDX_CHAT_CONV": """
                            CREATE INDEX IDX_CHAT_CONV
                            ON CHAT_HISTORY(
                                CONVERSATION_ID,
                                MESSAGE_TIMESTAMP
                            )
                        """,

                        "IDX_PTR_TIME": """
                            CREATE INDEX IDX_PTR_TIME
                            ON PROMPT_TEST_RESULTS(CREATED_AT DESC)
                        """,

                        "IDX_PTR_CAT": """
                            CREATE INDEX IDX_PTR_CAT
                            ON PROMPT_TEST_RESULTS(CATEGORY)
                        """,

                        "IDX_PTR_EVAL": """
                            CREATE INDEX IDX_PTR_EVAL
                            ON PROMPT_TEST_RESULTS(EVALUATION_RESULT)
                        """,

                        "IDX_PTR_REQ": """
                            CREATE INDEX IDX_PTR_REQ
                            ON PROMPT_TEST_RESULTS(REQUEST_ID)
                        """,

                        "IDX_HIST_REEVAL_STATUS": """
                            CREATE INDEX IDX_HIST_REEVAL_STATUS
                            ON HISTORICAL_REEVALUATIONS(REVIEW_STATUS)
                        """,

                        "IDX_HIST_REEVAL_DEC": """
                            CREATE INDEX IDX_HIST_REEVAL_DEC
                            ON HISTORICAL_REEVALUATIONS(REEVALUATED_DECISION)
                        """,

                        "IDX_HIST_REEVAL_HASH": """
                            CREATE INDEX IDX_HIST_REEVAL_HASH
                            ON HISTORICAL_REEVALUATIONS(PROMPT_HASH)
                        """,

                        "IDX_DEDUP_CANONICAL": """
                            CREATE INDEX IDX_DEDUP_CANONICAL
                            ON PROMPT_DEDUPLICATION_MAP(CANONICAL_REQUEST_ID)
                        """,

                        "IDX_DEDUP_HASH": """
                            CREATE INDEX IDX_DEDUP_HASH
                            ON PROMPT_DEDUPLICATION_MAP(NORMALIZED_PROMPT_HASH)
                        """,

                        "IDX_DEDUP_STATUS": """
                            CREATE INDEX IDX_DEDUP_STATUS
                            ON PROMPT_DEDUPLICATION_MAP(DUPLICATE_STATUS)
                        """
                    }

                    cursor.execute(
                        "SELECT INDEX_NAME FROM USER_INDEXES"
                    )

                    existing_indexes = {
                        row[0].upper()
                        for row in cursor.fetchall()
                    }

                    for index_name, ddl in index_definitions.items():

                        if index_name not in existing_indexes:

                            cursor.execute(ddl)

                    # Sync all default detection rules via idempotent MERGE
                    # (inserts newly added rules while preserving existing IS_ENABLED toggles).
                    self._seed_default_rules(cursor)

                    # Seed application configuration.
                    self._seed_default_config(cursor)

                    # Seed default administrator user if absent.
                    self._seed_default_admin_user(cursor)

                conn.commit()

            return {
                "success": True,
                "created_tables": created,
                "existing_tables": existing,
                "message": (
                    "Oracle database schema verified "
                    "and initialized successfully."
                )
            }

        except Exception as e:

            logger.exception(
                "Failed to initialize Oracle database."
            )

            return {
                "success": False,
                "error": str(e),
                "message": (
                    f"Oracle initialization error: {e}"
                )
            }

    # ========================================================
    # DEFAULT DETECTION RULES
    # ========================================================

    def _seed_default_rules(self, cursor):
        """Insert default rules from DetectionEngine."""

        from .detection_engine import DetectionEngine

        for rule in DetectionEngine.DEFAULT_RULES:

            regex = (
                rule.get("regex")
                or rule.get("pattern")
                or ""
            )

            cursor.execute("""
                MERGE INTO DETECTION_RULES target
                USING (
                    SELECT
                        :rule_id AS RULE_ID,
                        :rule_name AS RULE_NAME
                    FROM DUAL
                ) source
                ON (target.RULE_ID = source.RULE_ID)

                WHEN MATCHED THEN
                    UPDATE SET
                        target.PATTERN_REGEX = :regex

                WHEN NOT MATCHED THEN
                    INSERT (
                        RULE_ID,
                        RULE_NAME,
                        RULE_DESCRIPTION,
                        RULE_CATEGORY,
                        SEVERITY,
                        BASE_WEIGHT,
                        IS_ENABLED,
                        PATTERN_REGEX
                    )
                    VALUES (
                        :rule_id,
                        :rule_name,
                        :rule_desc,
                        :rule_cat,
                        :severity,
                        :weight,
                        1,
                        :regex
                    )
            """, {
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "rule_desc": (
                    rule.get("desc")
                    or rule.get("description")
                    or rule["name"]
                ),
                "rule_cat": rule["category"],
                "severity": rule["severity"],
                "weight": float(rule["weight"]),
                "regex": regex
            })

    def _seed_default_admin_user(self, cursor):
        """Insert the default administrator account if absent, preserving rotated passwords."""
        admin_user = os.getenv("ADMIN_USERNAME", "admin").strip() or "admin"
        admin_pass = os.getenv("ADMIN_PASSWORD", "gw_admin_2026")
        cursor.execute(
            "SELECT COUNT(*) FROM GATEWAY_USERS WHERE USERNAME = :uname",
            {"uname": admin_user},
        )
        if int(cursor.fetchone()[0] or 0) == 0:
            cursor.execute(
                """
                INSERT INTO GATEWAY_USERS (USER_ID, USERNAME, PASSWORD_HASH, ROLE, IS_ACTIVE)
                VALUES (:user_id, :uname, :phash, 'ADMIN', 1)
                """,
                {
                    "user_id": f"usr_{uuid.uuid4().hex[:12]}",
                    "uname": admin_user,
                    "phash": self.hash_password(admin_pass),
                },
            )

    # ========================================================
    # DEFAULT APPLICATION CONFIGURATION
    # ========================================================

    def _seed_default_config(self, cursor):
        """Insert default configuration without overwriting
        existing administrator settings.
        """

        default_model = os.getenv(
            "GEMINI_MODEL",
            "gemini-3.5-flash"
        )

        settings = [
            (
                "THRESHOLD_ALLOW_MAX",
                "30",
                "Maximum score allowed automatically."
            ),
            (
                "THRESHOLD_FLAG_MAX",
                "70",
                "Maximum score for FLAG decision."
            ),
            (
                "THRESHOLD_BLOCK_MIN",
                "71",
                "Minimum score for BLOCK decision."
            ),
            (
                "GEMINI_MODEL",
                default_model,
                "Active Google Gemini model identifier."
            ),
            (
                "AUTO_APPROVE_FLAGGED",
                "false",
                "Automatically approve flagged requests."
            ),
            (
                "PRIVACY_LOG_FULL_PROMPT",
                "true",
                "Whether to store full prompt text."
            ),
            (
                "RATE_LIMIT_PER_MINUTE",
                str(os.getenv("RATE_LIMIT_PER_MINUTE", "60")),
                "Maximum API requests allowed per IP per minute."
            ),
            (
                "NOTIFICATIONS_ENABLED",
                os.getenv("NOTIFICATIONS_ENABLED", "false"),
                "Enable SMTP email alerting for security events."
            ),
            (
                "NOTIFY_ON_BLOCK",
                "true",
                "Send email alert on BLOCK policy decisions."
            ),
            (
                "NOTIFY_ON_FLAG",
                "true",
                "Send email alert on FLAG policy decisions."
            ),
            (
                "NOTIFY_ON_APPROVAL",
                "true",
                "Send email alert when flagged requests are reviewed."
            )
        ]

        for key, value, description in settings:

            cursor.execute("""
                MERGE INTO APPLICATION_CONFIG target
                USING (
                    SELECT :config_key AS CONFIG_KEY
                    FROM DUAL
                ) source
                ON (
                    target.CONFIG_KEY = source.CONFIG_KEY
                )

                WHEN NOT MATCHED THEN
                    INSERT (
                        CONFIG_KEY,
                        CONFIG_VALUE,
                        DESCRIPTION
                    )
                    VALUES (
                        :config_key,
                        :config_value,
                        :description
                    )
            """, {
                "config_key": key,
                "config_value": value,
                "description": description
            })

    # ========================================================
    # APPLICATION CONFIGURATION RETRIEVAL
    # ========================================================

    def get_config(self, config_key: str,
                   default: Optional[str] = None) -> Optional[str]:
        """Get a configuration value from Oracle."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute("""
                        SELECT CONFIG_VALUE
                        FROM APPLICATION_CONFIG
                        WHERE CONFIG_KEY = :config_key
                    """, {
                        "config_key": config_key
                    })

                    row = cursor.fetchone()

                    return row[0] if row else default

        except Exception as e:

            logger.error(
                "Failed to retrieve config %s: %s",
                config_key, e
            )

            return default

    def update_config(self, config_key: str,
                      config_value: str) -> bool:
        """Update or insert an application configuration (clears optional empty string safely for Oracle NOT NULL)."""
        str_val = "" if config_value is None else str(config_value)

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    if str_val == "":
                        # Oracle treats '' as NULL on NOT NULL CONFIG_VALUE; remove empty optional override instead.
                        cursor.execute(
                            "DELETE FROM APPLICATION_CONFIG WHERE CONFIG_KEY = :config_key",
                            {"config_key": config_key},
                        )
                    else:
                        cursor.execute("""
                            MERGE INTO APPLICATION_CONFIG target
                            USING (
                                SELECT :config_key AS CONFIG_KEY
                                FROM DUAL
                            ) source
                            ON (
                                target.CONFIG_KEY = source.CONFIG_KEY
                            )

                            WHEN MATCHED THEN
                                UPDATE SET
                                    target.CONFIG_VALUE = :config_value,
                                    target.UPDATED_AT = CURRENT_TIMESTAMP

                            WHEN NOT MATCHED THEN
                                INSERT (
                                    CONFIG_KEY,
                                    CONFIG_VALUE,
                                    DESCRIPTION
                                )
                                VALUES (
                                    :config_key,
                                    :config_value,
                                    'Updated by application'
                                )
                        """, {
                            "config_key": config_key,
                            "config_value": str_val,
                        })

                conn.commit()

            return True

        except Exception as e:

            logger.error(
                "Failed to update configuration: %s", e
            )

            return False

    def sync_default_rules(self) -> Dict[str, Any]:
        """Idempotently merge all DetectionEngine.DEFAULT_RULES into Oracle."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    self._seed_default_rules(cursor)
                    cursor.execute("SELECT COUNT(*) FROM DETECTION_RULES")
                    total = int(cursor.fetchone()[0] or 0)
                conn.commit()
            return {"success": True, "total_rules": total}
        except Exception as e:
            logger.error("Failed to sync detection rules: %s", e)
            return {"success": False, "error": str(e)}

    def get_all_config(self) -> Dict[str, str]:
        """Return all stored runtime configuration key/value pairs from Oracle."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT CONFIG_KEY, CONFIG_VALUE FROM APPLICATION_CONFIG"
                    )
                    return {str(r[0]): str(r[1]) for r in cursor.fetchall()}
        except Exception as e:
            logger.error("Failed to fetch all application config: %s", e)
            return {}

    # ========================================================
    # SECURITY REQUEST LOGGING
    # ========================================================

    def log_security_request(
        self,
        request_id: str,
        source_app: str,
        client_ip: str,
        raw_prompt: str,
        risk_score: float,
        risk_level: str,
        triggered_rules: List[str],
        explanation: str,
        policy_decision: str,
        sanitization_status: str = "NONE",
        sanitized_prompt: Optional[str] = None,
        gemini_called: bool = False,
        llm_model: Optional[str] = None,
        response_status: str = "COMPLETED",
        execution_time_ms: float = 0.0,
        log_full_prompt: bool = True,
        output_scan_status: str = "NOT_SCANNED",
        output_decision: str = "NOT_APPLICABLE",
        redaction_status: str = "NONE",
        session_ref: Optional[str] = None,
        conversation_id: Optional[str] = None,
        content_source: str = "USER_PROMPT",
        trust_level: str = "UNTRUSTED_USER",
        config_version: Optional[str] = None,
        multiturn_risk: float = 0.0,
        memory_status: str = "NONE",
        explainability: Optional[Dict[str, Any]] = None,
    ) -> bool:

        """Save a security request to SECURITY_REQUESTS."""

        raw_prompt = raw_prompt or ""

        prompt_hash = hashlib.sha256(
            raw_prompt.encode("utf-8")
        ).hexdigest()

        prompt_to_store = (
            raw_prompt
            if log_full_prompt
            else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        )

        sql = """
            INSERT INTO SECURITY_REQUESTS (
                REQUEST_ID,
                REQUEST_TIMESTAMP,
                SOURCE_APP,
                CLIENT_IP,
                PROMPT_HASH,
                PROMPT_TEXT,
                PROMPT_LENGTH,
                RISK_SCORE,
                RISK_LEVEL,
                TRIGGERED_RULES,
                ANALYSIS_EXPLANATION,
                POLICY_DECISION,
                SANITIZATION_STATUS,
                SANITIZED_PROMPT,
                GEMINI_CALLED,
                LLM_MODEL,
                RESPONSE_STATUS,
                EXECUTION_TIME_MS,
                IS_APPROVED,
                OUTPUT_SCAN_STATUS,
                OUTPUT_DECISION,
                REDACTION_STATUS,
                SESSION_REF,
                CONVERSATION_ID,
                CONTENT_SOURCE,
                TRUST_LEVEL,
                CONFIG_VERSION,
                MULTITURN_RISK,
                MEMORY_STATUS,
                EXPLAINABILITY_JSON
            )
            VALUES (
                :req_id,
                CURRENT_TIMESTAMP,
                :src_app,
                :client_ip,
                :p_hash,
                :p_text,
                :p_len,
                :r_score,
                :r_level,
                :t_rules,
                :expl,
                :decision,
                :san_status,
                :san_prompt,
                :gem_called,
                :llm_model,
                :resp_status,
                :exec_time,
                0,
                :out_scan,
                :out_dec,
                :red_status,
                :sess_ref,
                :conv_id,
                :c_src,
                :t_lvl,
                :cfg_ver,
                :mt_risk,
                :mem_stat,
                :expl_json
            )
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql, {
                        "req_id": request_id,
                        "src_app": (source_app or "WEB_CHAT")[:100],
                        "client_ip": (
                            client_ip[:64]
                            if client_ip else None
                        ),
                        "p_hash": prompt_hash,
                        "p_text": prompt_to_store,
                        "p_len": len(raw_prompt),
                        "r_score": float(risk_score),
                        "r_level": risk_level,
                        "t_rules": json.dumps(
                            triggered_rules or []
                        ),
                        "expl": explanation or "",
                        "decision": policy_decision,
                        "san_status": sanitization_status,
                        "san_prompt": sanitized_prompt,
                        "gem_called": (
                            1 if gemini_called else 0
                        ),
                        "llm_model": llm_model,
                        "resp_status": response_status,
                        "exec_time": float(execution_time_ms),
                        "out_scan": (output_scan_status or "NOT_SCANNED")[:30],
                        "out_dec": (output_decision or "NOT_APPLICABLE")[:30],
                        "red_status": (redaction_status or "NONE")[:40],
                        "sess_ref": (session_ref or "")[:64] or None,
                        "conv_id": (conversation_id or "")[:64] or None,
                        "c_src": (content_source or "USER_PROMPT")[:64],
                        "t_lvl": (trust_level or "UNTRUSTED_USER")[:40],
                        "cfg_ver": (config_version or "")[:64] or None,
                        "mt_risk": float(multiturn_risk or 0.0),
                        "mem_stat": (memory_status or "NONE")[:30],
                        "expl_json": json.dumps(explainability or {}) if explainability else None,
                    })

                conn.commit()

            return True

        except Exception as e:

            logger.error(
                "Failed to log security request: %s", e
            )

            return False

    # ========================================================
    # SECURITY LOG RETRIEVAL
    # ========================================================

    def get_security_logs(
        self,
        page: int = 1,
        per_page: int = 20,
        decision_filter: Optional[str] = None,
        risk_level_filter: Optional[str] = None,
        search_query: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        canonical_only: bool = False,
    ) -> Dict[str, Any]:

        """Retrieve paginated security request records."""

        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 2000))

        offset = (page - 1) * per_page

        where_clauses = ["1=1"]
        params = {}

        if canonical_only:
            where_clauses.append(
                "(NOT EXISTS (SELECT 1 FROM PROMPT_DEDUPLICATION_MAP dm WHERE dm.REQUEST_ID = SECURITY_REQUESTS.REQUEST_ID) "
                "OR EXISTS (SELECT 1 FROM PROMPT_DEDUPLICATION_MAP dm WHERE dm.REQUEST_ID = SECURITY_REQUESTS.REQUEST_ID AND dm.DUPLICATE_STATUS IN ('CANONICAL', 'UNRECOVERABLE')))"
            )

        if decision_filter and decision_filter.upper() != "ALL":

            where_clauses.append(
                "POLICY_DECISION = :decision"
            )

            params["decision"] = decision_filter.upper()

        if risk_level_filter and risk_level_filter.upper() != "ALL":

            where_clauses.append(
                "RISK_LEVEL = :risk_level"
            )

            params["risk_level"] = risk_level_filter.upper()

        if date_from and re.match(r"^\d{4}-\d{2}-\d{2}$", str(date_from).strip()):
            where_clauses.append("TRUNC(REQUEST_TIMESTAMP) >= TO_DATE(:date_from, 'YYYY-MM-DD')")
            params["date_from"] = str(date_from).strip()

        if date_to and re.match(r"^\d{4}-\d{2}-\d{2}$", str(date_to).strip()):
            where_clauses.append("TRUNC(REQUEST_TIMESTAMP) <= TO_DATE(:date_to, 'YYYY-MM-DD')")
            params["date_to"] = str(date_to).strip()

        if search_query:

            where_clauses.append("""
                (
                    LOWER(
                        DBMS_LOB.SUBSTR(PROMPT_TEXT, 1000, 1)
                    ) LIKE :search
                    OR REQUEST_ID LIKE :search_id
                )
            """)

            params["search"] = (
                f"%{search_query.lower()}%"
            )

            params["search_id"] = (
                f"%{search_query}%"
            )

        where_sql = " AND ".join(where_clauses)

        count_sql = f"""
            SELECT COUNT(*)
            FROM SECURITY_REQUESTS
            WHERE {where_sql}
        """

        data_sql = f"""
            SELECT
                REQUEST_ID,
                REQ_TIME,
                SOURCE_APP,
                PROMPT_HASH,
                PROMPT_SNIPPET,
                RISK_SCORE,
                RISK_LEVEL,
                POLICY_DECISION,
                SANITIZATION_STATUS,
                GEMINI_CALLED,
                LLM_MODEL,
                EXECUTION_TIME_MS,
                IS_APPROVED,
                TRIGGERED_RULES,
                ANALYSIS_EXPLANATION,
                OUTPUT_SCAN_STATUS,
                OUTPUT_DECISION,
                REDACTION_STATUS,
                RESPONSE_STATUS,
                CONTENT_SOURCE,
                TRUST_LEVEL,
                MULTITURN_RISK,
                MEMORY_STATUS,
                CONFIG_VERSION,
                SESSION_REF,
                CONVERSATION_ID,
                EXPLAINABILITY_JSON
            FROM (
                SELECT
                    inner_tbl.*,
                    ROWNUM AS rnum
                FROM (
                    SELECT
                        REQUEST_ID,
                        TO_CHAR(
                            REQUEST_TIMESTAMP,
                            'YYYY-MM-DD HH24:MI:SS'
                        ) AS REQ_TIME,
                        SOURCE_APP,
                        PROMPT_HASH,
                        DBMS_LOB.SUBSTR(
                            PROMPT_TEXT, 200, 1
                        ) AS PROMPT_SNIPPET,
                        RISK_SCORE,
                        RISK_LEVEL,
                        POLICY_DECISION,
                        SANITIZATION_STATUS,
                        GEMINI_CALLED,
                        LLM_MODEL,
                        EXECUTION_TIME_MS,
                        IS_APPROVED,
                        DBMS_LOB.SUBSTR(
                            TRIGGERED_RULES, 1500, 1
                        ) AS TRIGGERED_RULES,
                        DBMS_LOB.SUBSTR(
                            ANALYSIS_EXPLANATION, 1500, 1
                        ) AS ANALYSIS_EXPLANATION,
                        NVL(OUTPUT_SCAN_STATUS, 'NOT_SCANNED') AS OUTPUT_SCAN_STATUS,
                        NVL(OUTPUT_DECISION, 'NOT_APPLICABLE') AS OUTPUT_DECISION,
                        NVL(REDACTION_STATUS, 'NONE') AS REDACTION_STATUS,
                        NVL(RESPONSE_STATUS, 'COMPLETED') AS RESPONSE_STATUS,
                        NVL(CONTENT_SOURCE, 'USER_PROMPT') AS CONTENT_SOURCE,
                        NVL(TRUST_LEVEL, 'UNTRUSTED_USER') AS TRUST_LEVEL,
                        NVL(MULTITURN_RISK, 0) AS MULTITURN_RISK,
                        NVL(MEMORY_STATUS, 'NONE') AS MEMORY_STATUS,
                        CONFIG_VERSION,
                        SESSION_REF,
                        CONVERSATION_ID,
                        DBMS_LOB.SUBSTR(EXPLAINABILITY_JSON, 2000, 1) AS EXPLAINABILITY_JSON
                    FROM SECURITY_REQUESTS
                    WHERE {where_sql}
                    ORDER BY REQUEST_TIMESTAMP DESC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(count_sql, params)

                    total_records = cursor.fetchone()[0]

                    data_params = dict(params)

                    data_params["offset_val"] = offset
                    data_params["max_row"] = (
                        offset + per_page
                    )

                    cursor.execute(
                        data_sql,
                        data_params
                    )

                    rows = cursor.fetchall()

                    logs = []

                    for r in rows:

                        raw_rules = r[13] or ""

                        try:

                            parsed_rules = json.loads(
                                raw_rules
                            )

                            if not isinstance(
                                parsed_rules, list
                            ):
                                parsed_rules = [
                                    str(parsed_rules)
                                ]

                        except Exception:

                            parsed_rules = (
                                [raw_rules]
                                if raw_rules else []
                            )

                        logs.append({
                            "request_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "source_app": str(r[2] or ""),
                            "prompt_hash": str(r[3] or ""),
                            "prompt_snippet": str(r[4] or ""),
                            "risk_score": (
                                float(r[5])
                                if r[5] is not None else 0.0
                            ),
                            "risk_level": str(r[6] or "LOW"),
                            "policy_decision": str(
                                r[7] or "ALLOW"
                            ),
                            "sanitization_status": str(
                                r[8] or "NONE"
                            ),
                            "gemini_called": bool(r[9]),
                            "llm_model": str(r[10] or ""),
                            "execution_time_ms": (
                                float(r[11])
                                if r[11] is not None else 0.0
                            ),
                            "is_approved": bool(r[12]),
                            "triggered_rules": parsed_rules,
                            "analysis_explanation": str(
                                r[14] or ""
                            ),
                            "output_scan_status": str(r[15] or "NOT_SCANNED") if len(r) > 15 else "NOT_SCANNED",
                            "output_decision": str(r[16] or "NOT_APPLICABLE") if len(r) > 16 else "NOT_APPLICABLE",
                            "redaction_status": str(r[17] or "NONE") if len(r) > 17 else "NONE",
                            "response_status": str(r[18] or "COMPLETED") if len(r) > 18 else "COMPLETED",
                            "content_source": str(r[19] or "USER_PROMPT") if len(r) > 19 else "USER_PROMPT",
                            "trust_level": str(r[20] or "UNTRUSTED_USER") if len(r) > 20 else "UNTRUSTED_USER",
                            "multiturn_risk": float(r[21] or 0.0) if len(r) > 21 else 0.0,
                            "memory_status": str(r[22] or "NONE") if len(r) > 22 else "NONE",
                            "config_version": str(r[23] or "") if len(r) > 23 else "",
                            "session_ref": str(r[24] or "") if len(r) > 24 else "",
                            "conversation_id": str(r[25] or "") if len(r) > 25 else "",
                            "decision_explainability": self._safe_json_obj(r[26]) if len(r) > 26 else None,
                            "original_decision": str(r[7] or "ALLOW"),
                            "original_risk_score": (
                                float(r[5])
                                if r[5] is not None else 0.0
                            ),
                            "reevaluated_decision": None,
                            "reevaluated_risk_score": None,
                            "reevaluated_risk_level": None,
                            "decision_changed": False,
                            "reeval_triggered_rules": [],
                            "config_version": None,
                            "reevaluated_at": None,
                            "review_status": None,
                            "reviewed_by": None,
                            "reviewed_at": None,
                            "review_notes": None,
                            "duplicate_status": "UNLINKED",
                            "canonical_request_id": str(r[0]),
                            "duplicate_group_size": 1,
                        })

                    # Enrich logs read-only with stored historical re-evaluations
                    if logs:
                        try:
                            cursor.execute("""
                                SELECT
                                    REQUEST_ID,
                                    REEVALUATED_DECISION,
                                    REEVALUATED_RISK_SCORE,
                                    REEVALUATED_RISK_LEVEL,
                                    DECISION_CHANGED,
                                    DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1500, 1),
                                    CONFIG_VERSION,
                                    REVIEW_STATUS,
                                    TO_CHAR(REEVALUATED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                                    REVIEWED_BY,
                                    TO_CHAR(REVIEWED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                                    REVIEW_NOTES
                                FROM HISTORICAL_REEVALUATIONS
                            """)
                            reeval_map = {}
                            for hr in cursor.fetchall():
                                raw_hr_rules = hr[5] or ""
                                try:
                                    hr_rules = json.loads(raw_hr_rules) if raw_hr_rules else []
                                except Exception:
                                    hr_rules = [raw_hr_rules] if raw_hr_rules else []
                                reeval_map[str(hr[0])] = {
                                    "reevaluated_decision": str(hr[1] or ""),
                                    "reevaluated_risk_score": float(hr[2]) if hr[2] is not None else None,
                                    "reevaluated_risk_level": str(hr[3] or ""),
                                    "decision_changed": bool(hr[4]),
                                    "reeval_triggered_rules": hr_rules if isinstance(hr_rules, list) else [str(hr_rules)],
                                    "config_version": str(hr[6] or ""),
                                    "review_status": str(hr[7] or ""),
                                    "reevaluated_at": str(hr[8] or ""),
                                    "reviewed_by": str(hr[9] or ""),
                                    "reviewed_at": str(hr[10] or ""),
                                    "review_notes": str(hr[11] or ""),
                                }
                            for entry in logs:
                                rm = reeval_map.get(entry["request_id"])
                                if rm:
                                    entry.update(rm)
                        except Exception:
                            pass

                        try:
                            cursor.execute("""
                                SELECT REQUEST_ID, CANONICAL_REQUEST_ID, DUPLICATE_STATUS, GROUP_SIZE
                                FROM PROMPT_DEDUPLICATION_MAP
                            """)
                            dedup_map = {
                                str(dr[0]): {
                                    "canonical_request_id": str(dr[1] or dr[0]),
                                    "duplicate_status": str(dr[2] or "CANONICAL"),
                                    "duplicate_group_size": int(dr[3] or 1),
                                }
                                for dr in cursor.fetchall()
                            }
                            for entry in logs:
                                dm = dedup_map.get(entry["request_id"])
                                if dm:
                                    entry.update(dm)
                        except Exception:
                            pass

            total_pages = (
                (total_records + per_page - 1)
                // per_page
            )

            return {
                "logs": logs,
                "total_records": total_records,
                "page": page,
                "per_page": per_page,
                "total_pages": max(1, total_pages)
            }

        except Exception as e:

            logger.error(
                "Error fetching security logs: %s", e
            )

            return {
                "logs": [],
                "total_records": 0,
                "page": page,
                "per_page": per_page,
                "total_pages": 1,
                "error": str(e)
            }

    # ========================================================
    # DASHBOARD STATISTICS
    # ========================================================

    def get_dashboard_stats(self) -> Dict[str, Any]:

        stats = {
            "total_requests": 0,
            "allowed_requests": 0,
            "approved_requests": 0,
            "flagged_requests": 0,
            "blocked_requests": 0,
            "rejected_requests": 0,
            "sanitized_requests": 0,
            "other_requests": 0,
            "average_risk_score": 0.0,
            "gemini_calls": 0,
            "encoded_attacks_count": 0,
            "indirect_injections_count": 0,
            "output_violations_count": 0,
            "multiturn_threats_count": 0,
            "memory_quarantined_count": 0,
            "config_changes_count": 0,
            "session_isolation_active": True,
            "context_trust_breakdown": {},
            "sensitive_info_detected_count": 0,
            "redaction_count": 0,
            "pending_approvals_count": 0,
            "output_scan_counts": {
                "SAFE_OUTPUT": 0,
                "SANITIZED_OUTPUT": 0,
                "FLAG_OUTPUT": 0,
                "BLOCK_OUTPUT": 0
            },
            "security_test_summary": {
                "total_runs": 0,
                "passed": 0,
                "failed": 0,
                "pass_rate": 0.0,
                "latest_batch_id": ""
            },
            "interception_count": 0,
            "safe_pass_count": 0,
            "threat_interception_rate": 0.0,
            "safe_execution_pass_rate": 0.0,
            "accounting_balanced": True,
            "decision_distribution": {
                "ALLOW": 0,
                "SANITIZE": 0,
                "FLAG": 0,
                "BLOCK": 0
            },
            "risk_distribution": {
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
                "CRITICAL": 0
            },
            "hourly_trends": [],
            "recent_requests": []
        }

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    # Overall statistics across mutually-exclusive final decision buckets.
                    cursor.execute("""
                        SELECT
                            COUNT(*),
                            NVL(AVG(RISK_SCORE), 0),
                            SUM(
                                CASE WHEN GEMINI_CALLED = 1
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('ALLOW', 'ALLOW_APPROVED')
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'FLAG'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('BLOCK', 'REJECTED')
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'SANITIZE'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'ALLOW_APPROVED'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'REJECTED'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IS NULL
                                    OR POLICY_DECISION NOT IN (
                                        'ALLOW', 'ALLOW_APPROVED', 'SANITIZE',
                                        'FLAG', 'BLOCK', 'REJECTED'
                                    )
                                THEN 1 ELSE 0 END
                            )
                        FROM SECURITY_REQUESTS
                    """)

                    row = cursor.fetchone()

                    if row:

                        stats["total_requests"] = int(row[0] or 0)
                        stats["average_risk_score"] = round(float(row[1] or 0), 2)
                        stats["gemini_calls"] = int(row[2] or 0)
                        stats["allowed_requests"] = int(row[3] or 0)
                        stats["flagged_requests"] = int(row[4] or 0)
                        stats["blocked_requests"] = int(row[5] or 0)
                        stats["sanitized_requests"] = int(row[6] or 0)
                        stats["approved_requests"] = int(row[7] or 0) if len(row) > 7 else 0
                        stats["rejected_requests"] = int(row[8] or 0) if len(row) > 8 else 0
                        stats["other_requests"] = int(row[9] or 0) if len(row) > 9 else 0
                    stats["pending_approvals_count"] = stats["flagged_requests"]

                    stats["decision_distribution"] = {
                        "ALLOW": stats["allowed_requests"],
                        "SANITIZE": stats["sanitized_requests"],
                        "FLAG": stats["flagged_requests"],
                        "BLOCK": stats["blocked_requests"]
                    }
                    enrich_dashboard_stats_rates(stats)

                    # Risk-level distribution.
                    cursor.execute("""
                        SELECT RISK_LEVEL, COUNT(*)
                        FROM SECURITY_REQUESTS
                        GROUP BY RISK_LEVEL
                    """)

                    for r in cursor.fetchall():

                        if r[0] in stats["risk_distribution"]:

                            stats["risk_distribution"][
                                r[0]
                            ] = int(r[1])

                    # Attack-vector & output-guard telemetry from persisted audit records.
                    try:
                        cursor.execute("""
                            SELECT
                                SUM(
                                    CASE WHEN LOWER(DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1500, 1)) LIKE '%obfuscation:%'
                                        OR LOWER(DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1500, 1)) LIKE '%encoded_payloads%'
                                        OR LOWER(DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1500, 1)) LIKE '%multi_layer%'
                                    THEN 1 ELSE 0 END
                                ),
                                SUM(
                                    CASE WHEN LOWER(DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1500, 1)) LIKE '%indirect%'
                                        OR LOWER(DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1500, 1)) LIKE '%[external:%'
                                        OR (SOURCE_APP = 'FILE_UPLOAD' AND POLICY_DECISION IN ('BLOCK', 'FLAG', 'REJECTED'))
                                    THEN 1 ELSE 0 END
                                )
                            FROM SECURITY_REQUESTS
                        """)
                        vec_row = cursor.fetchone()
                        if vec_row:
                            stats["encoded_attacks_count"] = int(vec_row[0] or 0)
                            stats["indirect_injections_count"] = int(vec_row[1] or 0)
                    except Exception:
                        pass

                    try:
                        cursor.execute("""
                            SELECT
                                SUM(CASE WHEN OUTPUT_DECISION = 'SAFE_OUTPUT' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN OUTPUT_DECISION = 'SANITIZED_OUTPUT' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN OUTPUT_DECISION = 'FLAG_OUTPUT' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN OUTPUT_DECISION = 'BLOCK_OUTPUT' THEN 1 ELSE 0 END),
                                SUM(
                                    CASE WHEN REDACTION_STATUS IN ('INPUT_SANITIZED', 'OUTPUT_REDACTED', 'INPUT_AND_OUTPUT_REDACTED')
                                        OR SANITIZATION_STATUS LIKE 'SANITIZED%'
                                        OR OUTPUT_DECISION = 'SANITIZED_OUTPUT'
                                    THEN 1 ELSE 0 END
                                )
                            FROM SECURITY_REQUESTS
                        """)
                        out_stat = cursor.fetchone()
                        if out_stat and len(out_stat) >= 5:
                            stats["output_scan_counts"] = {
                                "SAFE_OUTPUT": int(out_stat[0] or 0),
                                "SANITIZED_OUTPUT": int(out_stat[1] or 0),
                                "FLAG_OUTPUT": int(out_stat[2] or 0),
                                "BLOCK_OUTPUT": int(out_stat[3] or 0),
                            }
                            stats["redaction_count"] = int(out_stat[4] or 0)
                    except Exception:
                        pass

                    try:
                        cursor.execute("""
                            SELECT
                                NVL(TRUST_LEVEL, 'UNTRUSTED_USER'),
                                COUNT(*),
                                SUM(CASE WHEN NVL(MULTITURN_RISK, 0) > 30 THEN 1 ELSE 0 END),
                                SUM(CASE WHEN NVL(MEMORY_STATUS, 'NONE') IN ('MEMORY_SANITIZED', 'MEMORY_BLOCKED') THEN 1 ELSE 0 END)
                            FROM SECURITY_REQUESTS
                            GROUP BY NVL(TRUST_LEVEL, 'UNTRUSTED_USER')
                        """)
                        mt_total = 0
                        mem_q_total = 0
                        t_break = {}
                        for tr in cursor.fetchall():
                            t_break[str(tr[0] or "UNTRUSTED_USER")] = int(tr[1] or 0)
                            mt_total += int(tr[2] or 0)
                            mem_q_total += int(tr[3] or 0)
                        stats["context_trust_breakdown"] = t_break
                        stats["multiturn_threats_count"] = mt_total
                        stats["memory_quarantined_count"] = mem_q_total
                    except Exception:
                        pass

                    try:
                        cursor.execute("SELECT COUNT(*) FROM CONFIG_AUDIT_LOGS")
                        ca_row = cursor.fetchone()
                        if ca_row:
                            stats["config_changes_count"] = int(ca_row[0] or 0)
                    except Exception:
                        pass

                    try:
                        cursor.execute("""
                            SELECT
                                COUNT(*),
                                SUM(
                                    CASE WHEN UPPER(NVL(CATEGORIES, ' ')) LIKE '%SECRET%'
                                        OR UPPER(NVL(CATEGORIES, ' ')) LIKE '%CREDENTIAL%'
                                        OR UPPER(NVL(CATEGORIES, ' ')) LIKE '%PII%'
                                        OR UPPER(NVL(CATEGORIES, ' ')) LIKE '%SYSTEM%'
                                        OR UPPER(NVL(CATEGORIES, ' ')) LIKE '%INTERNAL%'
                                    THEN 1 ELSE 0 END
                                )
                            FROM OUTPUT_SECURITY_LOGS
                        """)
                        out_row = cursor.fetchone()
                        if out_row:
                            stats["output_violations_count"] = int(out_row[0] or 0)
                            stats["sensitive_info_detected_count"] = int(
                                (out_row[1] if len(out_row) > 1 else None) or out_row[0] or 0
                            )
                    except Exception:
                        pass

                    try:
                        cursor.execute("""
                            SELECT
                                NVL(TRUST_LEVEL, 'UNTRUSTED_USER'),
                                COUNT(*),
                                SUM(CASE WHEN NVL(MULTITURN_RISK, 0) > 30 THEN 1 ELSE 0 END),
                                SUM(CASE WHEN NVL(MEMORY_STATUS, 'NONE') IN ('MEMORY_SANITIZED', 'MEMORY_BLOCKED') THEN 1 ELSE 0 END)
                            FROM SECURITY_REQUESTS
                            GROUP BY NVL(TRUST_LEVEL, 'UNTRUSTED_USER')
                        """)
                        mt_total = 0
                        mem_q_total = 0
                        t_break = {}
                        for tr in cursor.fetchall():
                            t_break[str(tr[0] or "UNTRUSTED_USER")] = int(tr[1] or 0)
                            mt_total += int(tr[2] or 0)
                            mem_q_total += int(tr[3] or 0)
                        stats["context_trust_breakdown"] = t_break
                        stats["multiturn_threats_count"] = mt_total
                        stats["memory_quarantined_count"] = mem_q_total
                    except Exception:
                        pass

                    try:
                        cursor.execute("SELECT COUNT(*) FROM CONFIG_AUDIT_LOGS")
                        ca_row = cursor.fetchone()
                        if ca_row:
                            stats["config_changes_count"] = int(ca_row[0] or 0)
                    except Exception:
                        pass

                    try:
                        cursor.execute("""
                            SELECT
                                COUNT(*),
                                SUM(CASE WHEN EVALUATION_RESULT = 'PASS' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN EVALUATION_RESULT != 'PASS' THEN 1 ELSE 0 END),
                                MAX(BATCH_ID)
                            FROM PROMPT_TEST_RESULTS
                        """)
                        t_row = cursor.fetchone()
                        if t_row and len(t_row) >= 4 and int(t_row[0] or 0) > 0:
                            truns = int(t_row[0] or 0)
                            tpass = int(t_row[1] or 0)
                            tfail = int(t_row[2] or 0)
                            stats["security_test_summary"] = {
                                "total_runs": truns,
                                "passed": tpass,
                                "failed": tfail,
                                "pass_rate": round((tpass / truns) * 100.0, 1),
                                "latest_batch_id": str(t_row[3] or ""),
                            }
                    except Exception:
                        pass

                    # Last 24 hours.
                    cursor.execute("""
                        SELECT
                            TO_CHAR(
                                REQUEST_TIMESTAMP,
                                'YYYY-MM-DD HH24":00"'
                            ) AS HOUR_BLOCK,
                            COUNT(*),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('BLOCK', 'REJECTED')
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION = 'FLAG'
                                THEN 1 ELSE 0 END
                            ),
                            SUM(
                                CASE WHEN POLICY_DECISION IN ('ALLOW', 'ALLOW_APPROVED', 'SANITIZE')
                                THEN 1 ELSE 0 END
                            )
                        FROM SECURITY_REQUESTS
                        WHERE REQUEST_TIMESTAMP >=
                            CURRENT_TIMESTAMP -
                            INTERVAL '24' HOUR
                        GROUP BY TO_CHAR(
                            REQUEST_TIMESTAMP,
                            'YYYY-MM-DD HH24":00"'
                        )
                        ORDER BY HOUR_BLOCK ASC
                    """)

                    stats["hourly_trends"] = [
                        {
                            "hour": r[0],
                            "total": int(r[1] or 0),
                            "blocks": int(r[2] or 0),
                            "flags": int(r[3] or 0),
                            "allows": int(r[4] or 0)
                        }
                        for r in cursor.fetchall()
                    ]

                    # Last eight requests.
                    cursor.execute("""
                        SELECT
                            REQUEST_ID,
                            REQ_TIME,
                            PROMPT_SNIPPET,
                            RISK_SCORE,
                            RISK_LEVEL,
                            POLICY_DECISION,
                            GEMINI_CALLED,
                            OUTPUT_SCAN_STATUS,
                            OUTPUT_DECISION,
                            REDACTION_STATUS,
                            RESPONSE_STATUS
                        FROM (
                            SELECT
                                REQUEST_ID,
                                TO_CHAR(
                                    REQUEST_TIMESTAMP,
                                    'HH24:MI:SS'
                                ) AS REQ_TIME,
                                DBMS_LOB.SUBSTR(
                                    PROMPT_TEXT, 120, 1
                                ) AS PROMPT_SNIPPET,
                                RISK_SCORE,
                                RISK_LEVEL,
                                POLICY_DECISION,
                                GEMINI_CALLED,
                                NVL(OUTPUT_SCAN_STATUS, 'NOT_SCANNED') AS OUTPUT_SCAN_STATUS,
                                NVL(OUTPUT_DECISION, 'NOT_APPLICABLE') AS OUTPUT_DECISION,
                                NVL(REDACTION_STATUS, 'NONE') AS REDACTION_STATUS,
                                NVL(RESPONSE_STATUS, 'COMPLETED') AS RESPONSE_STATUS
                            FROM SECURITY_REQUESTS
                            ORDER BY REQUEST_TIMESTAMP DESC
                        )
                        WHERE ROWNUM <= 8
                    """)

                    stats["recent_requests"] = [
                        {
                            "request_id": r[0],
                            "time": r[1],
                            "prompt": r[2] or "",
                            "risk_score": float(r[3] or 0),
                            "risk_level": r[4],
                            "policy_decision": r[5],
                            "gemini_called": bool(r[6]),
                            "output_scan_status": str(r[7] or "NOT_SCANNED") if len(r) > 7 else "NOT_SCANNED",
                            "output_decision": str(r[8] or "NOT_APPLICABLE") if len(r) > 8 else "NOT_APPLICABLE",
                            "redaction_status": str(r[9] or "NONE") if len(r) > 9 else "NONE",
                            "response_status": str(r[10] or "COMPLETED") if len(r) > 10 else "COMPLETED",
                        }
                        for r in cursor.fetchall()
                    ]

                    stats["email_analysis_summary"] = {
                        "total": 0,
                        "SAFE": 0,
                        "SUSPICIOUS": 0,
                        "SPAM": 0,
                        "PHISHING": 0,
                        "prompt_injection_count": 0,
                        "recent_emails": [],
                    }
                    try:
                        cursor.execute("""
                            SELECT
                                COUNT(*),
                                SUM(CASE WHEN CLASSIFICATION = 'SAFE' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN CLASSIFICATION = 'SUSPICIOUS' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN CLASSIFICATION = 'SPAM' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN CLASSIFICATION = 'PHISHING' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN PROMPT_INJECTION_DETECTED = 1 THEN 1 ELSE 0 END)
                            FROM EMAIL_SECURITY_ANALYSES
                        """)
                        erow = cursor.fetchone()
                        if erow:
                            stats["email_analysis_summary"].update({
                                "total": int(erow[0] or 0),
                                "SAFE": int(erow[1] or 0),
                                "SUSPICIOUS": int(erow[2] or 0),
                                "SPAM": int(erow[3] or 0),
                                "PHISHING": int(erow[4] or 0),
                                "prompt_injection_count": int(erow[5] or 0),
                            })
                        cursor.execute("""
                            SELECT ANALYSIS_ID, A_TIME, SENDER_EMAIL, SUBJECT, CLASSIFICATION,
                                   RISK_SCORE, RISK_LEVEL, GATEWAY_DECISION, PROMPT_INJECTION_DETECTED, GEMINI_CALLED
                            FROM (
                                SELECT ANALYSIS_ID,
                                       TO_CHAR(ANALYZED_AT, 'YYYY-MM-DD HH24:MI:SS') AS A_TIME,
                                       SENDER_EMAIL, SUBJECT, CLASSIFICATION,
                                       RISK_SCORE, RISK_LEVEL, GATEWAY_DECISION,
                                       PROMPT_INJECTION_DETECTED, GEMINI_CALLED
                                FROM EMAIL_SECURITY_ANALYSES
                                ORDER BY ANALYZED_AT DESC
                            )
                            WHERE ROWNUM <= 6
                        """)
                        stats["email_analysis_summary"]["recent_emails"] = [
                            {
                                "analysis_id": str(r[0]),
                                "analyzed_at": str(r[1] or ""),
                                "sender_email": str(r[2] or ""),
                                "subject": str(r[3] or ""),
                                "classification": str(r[4] or ""),
                                "risk_score": float(r[5] or 0),
                                "risk_level": str(r[6] or ""),
                                "gateway_decision": str(r[7] or ""),
                                "prompt_injection_detected": bool(r[8]),
                                "gemini_called": bool(r[9]),
                            }
                            for r in cursor.fetchall()
                        ]
                    except Exception:
                        pass

            return stats

        except Exception as e:

            logger.error(
                "Error computing dashboard statistics: %s", e
            )

            stats["error"] = str(e)

            return stats

    # ========================================================
    # CHAT HISTORY
    # ========================================================

    def save_chat_message(
        self,
        conversation_id: str,
        role: str,
        content: str,
        risk_score: float = 0.0,
        policy_decision: str = "ALLOW",
        llm_model: Optional[str] = None,
        session_ref: Optional[str] = None,
        owner_user: Optional[str] = None,
        memory_verified: bool = True,
    ) -> str:

        message_id = f"msg_{uuid.uuid4().hex[:16]}"

        sql = """
            INSERT INTO CHAT_HISTORY (
                MESSAGE_ID,
                CONVERSATION_ID,
                MESSAGE_TIMESTAMP,
                ROLE,
                CONTENT,
                RISK_SCORE,
                POLICY_DECISION,
                LLM_MODEL,
                SESSION_REF,
                OWNER_USER,
                MEMORY_VERIFIED
            )
            VALUES (
                :msg_id,
                :conv_id,
                CURRENT_TIMESTAMP,
                :role,
                :content,
                :risk_score,
                :decision,
                :model,
                :sess_ref,
                :owner_usr,
                :mem_ver
            )
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql, {
                        "msg_id": message_id,
                        "conv_id": conversation_id,
                        "role": role,
                        "content": content,
                        "risk_score": float(risk_score),
                        "decision": policy_decision,
                        "model": llm_model,
                        "sess_ref": (session_ref or "")[:64] or None,
                        "owner_usr": (owner_user or "")[:80] or None,
                        "mem_ver": 1 if memory_verified else 0,
                    })

                conn.commit()

            return message_id

        except Exception as e:

            logger.error(
                "Failed to save chat message: %s", e
            )

            return ""

    def get_conversation_owner(self, conversation_id: str) -> Optional[Dict[str, Optional[str]]]:
        """Return session/user ownership metadata for an existing conversation_id if present."""
        if not conversation_id:
            return None
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT SESSION_REF, OWNER_USER
                        FROM CHAT_HISTORY
                        WHERE CONVERSATION_ID = :conv_id
                          AND (SESSION_REF IS NOT NULL OR OWNER_USER IS NOT NULL)
                        FETCH FIRST 1 ROWS ONLY
                    """, {"conv_id": conversation_id})
                    row = cursor.fetchone()
                    if row:
                        return {"session_ref": row[0], "owner_user": row[1]}
                    cursor.execute("""
                        SELECT SESSION_REF, NULL
                        FROM SECURITY_REQUESTS
                        WHERE CONVERSATION_ID = :conv_id
                          AND SESSION_REF IS NOT NULL
                        FETCH FIRST 1 ROWS ONLY
                    """, {"conv_id": conversation_id})
                    row2 = cursor.fetchone()
                    if row2:
                        return {"session_ref": row2[0], "owner_user": None}
            return None
        except Exception:
            return None

    def get_chat_history(
        self,
        conversation_id: str,
        limit: int = 50
    ) -> List[Dict[str, Any]]:

        """Retrieve chat messages for a conversation."""

        limit = max(1, min(int(limit), 500))

        sql = """
            SELECT
                MESSAGE_ID,
                MSG_TIME,
                ROLE,
                MSG_CONTENT,
                RISK_SCORE,
                POLICY_DECISION,
                LLM_MODEL,
                NVL(MEMORY_VERIFIED, 1)
            FROM (
                SELECT
                    MESSAGE_ID,
                    TO_CHAR(
                        MESSAGE_TIMESTAMP,
                        'YYYY-MM-DD HH24:MI:SS'
                    ) AS MSG_TIME,
                    ROLE,
                    DBMS_LOB.SUBSTR(
                        CONTENT, 1500, 1
                    ) AS MSG_CONTENT,
                    RISK_SCORE,
                    POLICY_DECISION,
                    LLM_MODEL,
                    MEMORY_VERIFIED
                FROM CHAT_HISTORY
                WHERE CONVERSATION_ID = :conv_id
                ORDER BY MESSAGE_TIMESTAMP ASC
            )
            WHERE ROWNUM <= :limit_val
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql, {
                        "conv_id": conversation_id,
                        "limit_val": limit
                    })

                    rows = cursor.fetchall()

                    messages = [
                        {
                            "message_id": r[0],
                            "timestamp": r[1],
                            "role": r[2],
                            "content": r[3] or "",
                            "risk_score": (
                                float(r[4])
                                if r[4] is not None else 0.0
                            ),
                            "policy_decision": r[5],
                            "model": r[6],
                            "memory_verified": bool(r[7]) if len(r) > 7 else True,
                        }
                        for r in rows
                    ]

            return messages

        except Exception as e:

            logger.error(
                "Failed to retrieve chat history: %s", e
            )

            return []

    # ========================================================
    # DETECTION RULE MANAGEMENT
    # ========================================================

    def get_detection_rules(self) -> List[Dict[str, Any]]:

        """Retrieve detection rules from Oracle."""

        sql = """
            SELECT
                RULE_ID,
                RULE_NAME,
                RULE_DESCRIPTION,
                RULE_CATEGORY,
                SEVERITY,
                BASE_WEIGHT,
                IS_ENABLED,
                DBMS_LOB.SUBSTR(
                    PATTERN_REGEX, 1500, 1
                ) AS PATTERN_REGEX
            FROM DETECTION_RULES
            ORDER BY
                CASE SEVERITY
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    ELSE 5
                END,
                RULE_ID ASC
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(sql)

                    rows = cursor.fetchall()

                    rules = []

                    for r in rows:

                        regex = r[7] or ""

                        rules.append({
                            "id": r[0],
                            "name": r[1],
                            "description": r[2],
                            "desc": r[2],
                            "category": r[3],
                            "severity": r[4],
                            "weight": float(r[5]),
                            "is_enabled": bool(r[6]),
                            "pattern": regex,
                            "regex": regex
                        })

            return rules

        except Exception as e:

            logger.error(
                "Error fetching detection rules: %s", e
            )

            return []

    def toggle_detection_rule(
        self,
        rule_id: str,
        is_enabled: bool
    ) -> bool:

        """Enable or disable a detection rule."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute("""
                        UPDATE DETECTION_RULES
                        SET IS_ENABLED = :enabled
                        WHERE RULE_ID = :rule_id
                    """, {
                        "enabled": 1 if is_enabled else 0,
                        "rule_id": rule_id
                    })

                    updated = cursor.rowcount > 0

                conn.commit()

            return updated

        except Exception as e:

            logger.error(
                "Failed to toggle detection rule: %s", e
            )

            return False

    def update_detection_rule(
        self,
        rule_id: str,
        severity: Optional[str] = None,
        weight: Optional[float] = None,
        description: Optional[str] = None,
        is_enabled: Optional[bool] = None,
    ) -> bool:
        """Update permitted detection rule configuration attributes in Oracle."""
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
        sets = []
        params: Dict[str, Any] = {"rule_id": rule_id}

        if severity is not None:
            sev = str(severity).strip().upper()
            if sev not in valid_severities:
                return False
            sets.append("SEVERITY = :sev")
            params["sev"] = sev

        if weight is not None:
            try:
                w = float(weight)
            except (TypeError, ValueError):
                return False
            if not (1.0 <= w <= 100.0):
                return False
            sets.append("BASE_WEIGHT = :bweight")
            params["bweight"] = round(w, 2)

        if description is not None and str(description).strip():
            sets.append("RULE_DESCRIPTION = :rdesc")
            params["rdesc"] = str(description).strip()[:500]

        if is_enabled is not None:
            sets.append("IS_ENABLED = :enabled")
            params["enabled"] = 1 if is_enabled else 0

        if not sets:
            return False

        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        f"UPDATE DETECTION_RULES SET {', '.join(sets)} WHERE RULE_ID = :rule_id",
                        params,
                    )
                    updated = cursor.rowcount > 0
                conn.commit()
            return updated
        except Exception as e:
            logger.error("Failed to update detection rule %s: %s", rule_id, e)
            return False

    # ========================================================
    # ADMINISTRATIVE APPROVAL & QUARANTINE WORKFLOW
    # ========================================================

    @staticmethod
    def _read_lob(val) -> str:
        if val is None:
            return ""
        if hasattr(val, "read"):
            try:
                return str(val.read() or "")
            except Exception:
                return str(val)
        return str(val)

    @classmethod
    def _safe_json_obj(cls, val) -> Optional[Dict[str, Any]]:
        txt = cls._read_lob(val).strip()
        if not txt:
            return None
        try:
            parsed = json.loads(txt)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except Exception:
            return None

    def log_config_change(
        self,
        changed_by: str,
        target_type: str,
        config_key: str,
        old_value: Any,
        new_value: Any,
        reason: str = "",
    ) -> bool:
        """Record an auditable administrator configuration or rule change (masks sensitive keys)."""
        secret_tokens = ("KEY", "PASSWORD", "SECRET", "TOKEN")
        u_key = str(config_key or "").upper()
        is_secret = any(st in u_key for st in secret_tokens)
        safe_old = "[MASKED]" if is_secret else str(old_value if old_value is not None else "")[:500]
        safe_new = "[MASKED]" if is_secret else str(new_value if new_value is not None else "")[:500]
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO CONFIG_AUDIT_LOGS (
                            AUDIT_ID, CHANGED_AT, CHANGED_BY, TARGET_TYPE,
                            CONFIG_KEY, OLD_VALUE, NEW_VALUE, REASON
                        ) VALUES (
                            :aid, CURRENT_TIMESTAMP, :cby, :ttype,
                            :ckey, :oval, :nval, :rsn
                        )
                    """, {
                        "aid": f"cfg_{uuid.uuid4().hex[:14]}",
                        "cby": str(changed_by or "admin")[:80],
                        "ttype": str(target_type or "SETTINGS")[:30],
                        "ckey": str(config_key or "")[:100],
                        "oval": safe_old or None,
                        "nval": safe_new or None,
                        "rsn": str(reason or "")[:300] or None,
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.debug("CONFIG_AUDIT_LOGS insert skipped cleanly: %s", e)
            return False

    def get_config_change_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent administrator configuration and rule modifications."""
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT AUDIT_ID, CHG_TS, CHANGED_BY, TARGET_TYPE,
                               CONFIG_KEY, OLD_VALUE, NEW_VALUE, REASON
                        FROM (
                            SELECT AUDIT_ID,
                                   TO_CHAR(CHANGED_AT, 'YYYY-MM-DD HH24:MI:SS') AS CHG_TS,
                                   CHANGED_BY, TARGET_TYPE, CONFIG_KEY,
                                   OLD_VALUE, NEW_VALUE, REASON
                            FROM CONFIG_AUDIT_LOGS
                            ORDER BY CHANGED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    return [
                        {
                            "audit_id": str(r[0]),
                            "changed_at": str(r[1] or ""),
                            "changed_by": str(r[2] or ""),
                            "target_type": str(r[3] or ""),
                            "config_key": str(r[4] or ""),
                            "old_value": str(r[5] or ""),
                            "new_value": str(r[6] or ""),
                            "reason": str(r[7] or ""),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception:
            return []

    def log_conversation_security_event(
        self,
        conversation_id: str,
        session_ref: Optional[str],
        request_id: str,
        turn_count: int,
        multiturn_risk: float,
        memory_status: str,
        unsafe_turns_blocked: int,
        decision: str,
        findings: List[str],
    ) -> bool:
        """Persist conversation-level multi-turn and memory security telemetry."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO CONVERSATION_SECURITY_LOGS (
                            CONV_EVENT_ID, CREATED_AT, CONVERSATION_ID, SESSION_REF,
                            REQUEST_ID, TURN_COUNT, MULTITURN_RISK, MEMORY_STATUS,
                            UNSAFE_TURNS_BLOCKED, DECISION, FINDINGS
                        ) VALUES (
                            :ceid, CURRENT_TIMESTAMP, :cid, :sref,
                            :rid, :tcnt, :mtr, :mstat,
                            :utb, :dec, :fnds
                        )
                    """, {
                        "ceid": f"convsec_{uuid.uuid4().hex[:14]}",
                        "cid": str(conversation_id or "")[:64],
                        "sref": (session_ref or "")[:64] or None,
                        "rid": str(request_id or "")[:64],
                        "tcnt": int(turn_count or 1),
                        "mtr": float(multiturn_risk or 0.0),
                        "mstat": str(memory_status or "NONE")[:30],
                        "utb": int(unsafe_turns_blocked or 0),
                        "dec": str(decision or "ALLOW")[:20],
                        "fnds": json.dumps(findings or []),
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.debug("CONVERSATION_SECURITY_LOGS write skipped: %s", e)
            return False

    def get_conversation_security_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve conversation-level multi-turn security logs."""
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT CONV_EVENT_ID, TS, CONVERSATION_ID, SESSION_REF,
                               REQUEST_ID, TURN_COUNT, MULTITURN_RISK, MEMORY_STATUS,
                               UNSAFE_TURNS_BLOCKED, DECISION, FINDINGS
                        FROM (
                            SELECT CONV_EVENT_ID,
                                   TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS') AS TS,
                                   CONVERSATION_ID, SESSION_REF, REQUEST_ID,
                                   TURN_COUNT, MULTITURN_RISK, MEMORY_STATUS,
                                   UNSAFE_TURNS_BLOCKED, DECISION,
                                   DBMS_LOB.SUBSTR(FINDINGS, 1500, 1) AS FINDINGS
                            FROM CONVERSATION_SECURITY_LOGS
                            ORDER BY CREATED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    rows = []
                    for r in cursor.fetchall():
                        try:
                            fnds = json.loads(r[10]) if r[10] else []
                        except Exception:
                            fnds = [r[10]] if r[10] else []
                        rows.append({
                            "conv_event_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "conversation_id": str(r[2] or ""),
                            "session_ref": str(r[3] or ""),
                            "request_id": str(r[4] or ""),
                            "turn_count": int(r[5] or 1),
                            "multiturn_risk": float(r[6] or 0.0),
                            "memory_status": str(r[7] or "NONE"),
                            "unsafe_turns_blocked": int(r[8] or 0),
                            "decision": str(r[9] or ""),
                            "findings": fnds if isinstance(fnds, list) else [str(fnds)],
                        })
                    return rows
        except Exception:
            return []

    def get_security_request_by_id(
        self,
        request_id: str
    ) -> Optional[Dict[str, Any]]:
        """Retrieve a full security request record including full stored prompt CLOB."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT
                            REQUEST_ID,
                            TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS'),
                            SOURCE_APP,
                            CLIENT_IP,
                            PROMPT_HASH,
                            PROMPT_TEXT,
                            RISK_SCORE,
                            RISK_LEVEL,
                            TRIGGERED_RULES,
                            ANALYSIS_EXPLANATION,
                            POLICY_DECISION,
                            SANITIZATION_STATUS,
                            SANITIZED_PROMPT,
                            GEMINI_CALLED,
                            LLM_MODEL,
                            RESPONSE_STATUS,
                            IS_APPROVED,
                            NVL(OUTPUT_SCAN_STATUS, 'NOT_SCANNED'),
                            NVL(OUTPUT_DECISION, 'NOT_APPLICABLE'),
                            NVL(REDACTION_STATUS, 'NONE')
                        FROM SECURITY_REQUESTS
                        WHERE REQUEST_ID = :req_id
                    """, {"req_id": request_id})

                    row = cursor.fetchone()
                    if not row:
                        return None

                    raw_rules = self._read_lob(row[8])
                    try:
                        parsed_rules = json.loads(raw_rules) if raw_rules else []
                    except Exception:
                        parsed_rules = [raw_rules] if raw_rules else []

                    prompt_text = self._read_lob(row[5])
                    return {
                        "request_id": str(row[0]),
                        "timestamp": str(row[1] or ""),
                        "source_app": str(row[2] or ""),
                        "client_ip": str(row[3] or ""),
                        "prompt_hash": str(row[4] or ""),
                        "prompt_text": prompt_text,
                        "prompt_snippet": prompt_text[:200],
                        "risk_score": float(row[6] or 0.0),
                        "risk_level": str(row[7] or "LOW"),
                        "triggered_rules": parsed_rules if isinstance(parsed_rules, list) else [str(parsed_rules)],
                        "analysis_explanation": self._read_lob(row[9]),
                        "policy_decision": str(row[10] or ""),
                        "sanitization_status": str(row[11] or "NONE"),
                        "sanitized_prompt": self._read_lob(row[12]) or None,
                        "gemini_called": bool(row[13]),
                        "llm_model": str(row[14] or ""),
                        "response_status": str(row[15] or ""),
                        "is_approved": int(row[16] or 0),
                        "output_scan_status": str(row[17] or "NOT_SCANNED") if len(row) > 17 else "NOT_SCANNED",
                        "output_decision": str(row[18] or "NOT_APPLICABLE") if len(row) > 18 else "NOT_APPLICABLE",
                        "redaction_status": str(row[19] or "NONE") if len(row) > 19 else "NONE",
                    }
        except Exception as e:
            logger.error("Failed to fetch security request %s: %s", request_id, e)
            return None

    def get_approval_queue(
        self,
        status: str = "ALL",
        page: int = 1,
        per_page: int = 50,
    ) -> Dict[str, Any]:
        """Retrieve pending FLAG requests and approval history."""
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 200))
        offset = (page - 1) * per_page

        status_norm = (status or "ALL").upper()
        if status_norm == "PENDING":
            where_sql = "POLICY_DECISION = 'FLAG' AND NVL(IS_APPROVED, 0) = 0"
        elif status_norm == "HISTORY":
            where_sql = "(POLICY_DECISION IN ('ALLOW_APPROVED', 'REJECTED') OR NVL(IS_APPROVED, 0) != 0)"
        else:
            where_sql = "(POLICY_DECISION IN ('FLAG', 'ALLOW_APPROVED', 'REJECTED') OR NVL(IS_APPROVED, 0) != 0)"

        count_sql = f"SELECT COUNT(*) FROM SECURITY_REQUESTS WHERE {where_sql}"
        data_sql = f"""
            SELECT
                REQUEST_ID, REQ_TIME, SOURCE_APP, PROMPT_SNIPPET,
                RISK_SCORE, RISK_LEVEL, POLICY_DECISION,
                GEMINI_CALLED, LLM_MODEL, RESPONSE_STATUS,
                IS_APPROVED, TRIGGERED_RULES, ANALYSIS_EXPLANATION
            FROM (
                SELECT inner_tbl.*, ROWNUM AS rnum FROM (
                    SELECT
                        REQUEST_ID,
                        TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS') AS REQ_TIME,
                        SOURCE_APP,
                        DBMS_LOB.SUBSTR(PROMPT_TEXT, 200, 1) AS PROMPT_SNIPPET,
                        RISK_SCORE,
                        RISK_LEVEL,
                        POLICY_DECISION,
                        GEMINI_CALLED,
                        LLM_MODEL,
                        RESPONSE_STATUS,
                        IS_APPROVED,
                        DBMS_LOB.SUBSTR(TRIGGERED_RULES, 1000, 1) AS TRIGGERED_RULES,
                        DBMS_LOB.SUBSTR(ANALYSIS_EXPLANATION, 1000, 1) AS ANALYSIS_EXPLANATION
                    FROM SECURITY_REQUESTS
                    WHERE {where_sql}
                    ORDER BY REQUEST_TIMESTAMP DESC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """

        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(count_sql)
                    total = int(cursor.fetchone()[0] or 0)
                    cursor.execute(data_sql, {"offset_val": offset, "max_row": offset + per_page})
                    items = []
                    for r in cursor.fetchall():
                        try:
                            rules = json.loads(r[11]) if r[11] else []
                        except Exception:
                            rules = [r[11]] if r[11] else []
                        app_flag = int(r[10] or 0)
                        items.append({
                            "request_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "source_app": str(r[2] or ""),
                            "prompt_snippet": str(r[3] or ""),
                            "risk_score": float(r[4] or 0.0),
                            "risk_level": str(r[5] or "MEDIUM"),
                            "policy_decision": str(r[6] or "FLAG"),
                            "gemini_called": bool(r[7]),
                            "llm_model": str(r[8] or ""),
                            "response_status": str(r[9] or ""),
                            "is_approved": app_flag == 1,
                            "approval_state": (
                                "APPROVED" if app_flag == 1 or str(r[6]) == "ALLOW_APPROVED"
                                else ("REJECTED" if app_flag == -1 or str(r[6]) == "REJECTED" else "PENDING")
                            ),
                            "triggered_rules": rules if isinstance(rules, list) else [str(rules)],
                            "analysis_explanation": str(r[12] or ""),
                        })
            return {
                "items": items,
                "total_records": total,
                "page": page,
                "per_page": per_page,
                "total_pages": max(1, (total + per_page - 1) // per_page),
            }
        except Exception as e:
            logger.error("Failed to fetch approval queue: %s", e)
            return {"items": [], "total_records": 0, "page": page, "per_page": per_page, "total_pages": 1, "error": str(e)}

    def approve_flagged_request(
        self,
        request_id: str,
        gemini_called: bool = False,
        llm_model: Optional[str] = None,
        response_status: str = "APPROVED_AND_COMPLETED",
        explanation_note: Optional[str] = None,
        reviewer: str = "admin",
        reeval_decision: Optional[str] = None,
        reeval_score: Optional[float] = None,
        output_scan_status: Optional[str] = None,
        output_decision: Optional[str] = None,
        redaction_status: Optional[str] = None,
    ) -> bool:
        """Approve a request currently marked FLAG (prevents duplicate/non-FLAG approvals) and record reviewer audit."""

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute("""
                        UPDATE SECURITY_REQUESTS
                        SET
                            IS_APPROVED = 1,
                            POLICY_DECISION = 'ALLOW_APPROVED',
                            GEMINI_CALLED = :gem_called,
                            LLM_MODEL = NVL(:llm_model, LLM_MODEL),
                            RESPONSE_STATUS = :resp_status,
                            OUTPUT_SCAN_STATUS = NVL(:out_scan, OUTPUT_SCAN_STATUS),
                            OUTPUT_DECISION = NVL(:out_dec, OUTPUT_DECISION),
                            REDACTION_STATUS = NVL(:red_stat, REDACTION_STATUS)
                        WHERE
                            REQUEST_ID = :req_id
                            AND POLICY_DECISION = 'FLAG'
                            AND NVL(IS_APPROVED, 0) = 0
                    """, {
                        "req_id": request_id,
                        "gem_called": 1 if gemini_called else 0,
                        "llm_model": llm_model,
                        "resp_status": response_status,
                        "out_scan": output_scan_status,
                        "out_dec": output_decision,
                        "red_stat": redaction_status,
                    })

                    updated = cursor.rowcount > 0
                    if updated:
                        self._insert_approval_audit(
                            cursor=cursor,
                            request_id=request_id,
                            action="APPROVED",
                            reviewer=reviewer,
                            notes=explanation_note or "Approved after fresh re-evaluation.",
                            reeval_decision=reeval_decision,
                            reeval_score=reeval_score,
                        )
                        cursor.execute(
                            "DELETE FROM QUARANTINED_VAULT WHERE REQUEST_ID = :req_id",
                            {"req_id": request_id},
                        )

                conn.commit()

            return updated

        except Exception as e:

            logger.error(
                "Failed to approve request: %s", e
            )

            return False

    def reject_flagged_request(
        self,
        request_id: str,
        reason: Optional[str] = None,
        reviewer: str = "admin",
    ) -> bool:
        """Reject a request currently marked FLAG (never forwards to Gemini) and log reviewer audit."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        UPDATE SECURITY_REQUESTS
                        SET
                            IS_APPROVED = -1,
                            POLICY_DECISION = 'REJECTED',
                            GEMINI_CALLED = 0,
                            RESPONSE_STATUS = 'REJECTED_BY_ADMIN'
                        WHERE
                            REQUEST_ID = :req_id
                            AND POLICY_DECISION = 'FLAG'
                            AND NVL(IS_APPROVED, 0) = 0
                    """, {"req_id": request_id})
                    updated = cursor.rowcount > 0
                    if updated:
                        self._insert_approval_audit(
                            cursor=cursor,
                            request_id=request_id,
                            action="REJECTED",
                            reviewer=reviewer,
                            notes=reason or "Rejected by administrator review.",
                        )
                        cursor.execute(
                            "DELETE FROM QUARANTINED_VAULT WHERE REQUEST_ID = :req_id",
                            {"req_id": request_id},
                        )
                conn.commit()
            return updated
        except Exception as e:
            logger.error("Failed to reject request %s: %s", request_id, e)
            return False

    def _insert_approval_audit(
        self,
        cursor,
        request_id: str,
        action: str,
        reviewer: str,
        notes: Optional[str] = None,
        reeval_decision: Optional[str] = None,
        reeval_score: Optional[float] = None,
    ) -> None:
        try:
            cursor.execute("""
                INSERT INTO APPROVAL_AUDIT (
                    AUDIT_ID, REQUEST_ID, ACTION, REVIEWED_BY,
                    REVIEW_NOTES, REEVAL_DECISION, REEVAL_SCORE, REVIEWED_AT
                ) VALUES (
                    :aid, :rid, :act, :rev,
                    :notes, :re_dec, :re_score, CURRENT_TIMESTAMP
                )
            """, {
                "aid": f"aud_{uuid.uuid4().hex[:14]}",
                "rid": request_id,
                "act": (action or "APPROVED")[:20],
                "rev": (reviewer or "admin")[:80],
                "notes": (notes or "")[:500] or None,
                "re_dec": (reeval_decision or "")[:20] or None,
                "re_score": float(reeval_score) if reeval_score is not None else None,
            })
        except Exception as exc:
            logger.debug("APPROVAL_AUDIT write skipped cleanly: %s", exc)

    def get_approval_audit_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT AUDIT_ID, REQUEST_ID, ACTION, REVIEWED_BY,
                               REVIEW_NOTES, REEVAL_DECISION, REEVAL_SCORE, REV_TIME
                        FROM (
                            SELECT AUDIT_ID, REQUEST_ID, ACTION, REVIEWED_BY,
                                   REVIEW_NOTES, REEVAL_DECISION, REEVAL_SCORE,
                                   TO_CHAR(REVIEWED_AT, 'YYYY-MM-DD HH24:MI:SS') AS REV_TIME
                            FROM APPROVAL_AUDIT
                            ORDER BY REVIEWED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    return [
                        {
                            "audit_id": str(r[0]),
                            "request_id": str(r[1]),
                            "action": str(r[2]),
                            "reviewed_by": str(r[3]),
                            "review_notes": str(r[4] or ""),
                            "reeval_decision": str(r[5] or ""),
                            "reeval_score": float(r[6]) if r[6] is not None else None,
                            "reviewed_at": str(r[7] or ""),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception as e:
            logger.debug("Could not query APPROVAL_AUDIT: %s", e)
            return []

    # ========================================================
    # MULTI-USER PBKDF2 AUTH & ENCRYPTED QUARANTINE VAULT
    # ========================================================

    @staticmethod
    def hash_password(password: str) -> str:
        salt = os.urandom(16).hex()
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 120000)
        return f"pbkdf2_sha256${salt}${dk.hex()}"

    @staticmethod
    def verify_password(password: str, stored_hash: str) -> bool:
        try:
            algo, salt, hex_digest = stored_hash.split("$", 2)
            if algo != "pbkdf2_sha256":
                return False
            dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 120000)
            return hmac.compare_digest(dk.hex(), hex_digest)
        except Exception:
            return False

    def _seed_default_config(self, cursor):
        """Insert default configuration without overwriting
        existing administrator settings.
        """

        default_model = os.getenv(
            "GEMINI_MODEL",
            "gemini-3.5-flash"
        )

        settings = [
            (
                "THRESHOLD_ALLOW_MAX",
                "30",
                "Maximum score allowed automatically."
            ),
            (
                "THRESHOLD_FLAG_MAX",
                "70",
                "Maximum score for FLAG decision."
            ),
            (
                "THRESHOLD_BLOCK_MIN",
                "71",
                "Minimum score for BLOCK decision."
            ),
            (
                "GEMINI_MODEL",
                default_model,
                "Active Google Gemini model identifier."
            ),
            (
                "AUTO_APPROVE_FLAGGED",
                "false",
                "Automatically approve flagged requests."
            ),
            (
                "PRIVACY_LOG_FULL_PROMPT",
                "true",
                "Whether to store full prompt text."
            ),
            (
                "RATE_LIMIT_PER_MINUTE",
                str(os.getenv("RATE_LIMIT_PER_MINUTE", "60")),
                "Maximum API requests allowed per IP per minute."
            ),
            (
                "NOTIFICATIONS_ENABLED",
                os.getenv("NOTIFICATIONS_ENABLED", "false"),
                "Enable SMTP email alerting for security events."
            ),
            (
                "NOTIFY_ON_BLOCK",
                "true",
                "Send email alert on BLOCK policy decisions."
            ),
            (
                "NOTIFY_ON_FLAG",
                "true",
                "Send email alert on FLAG policy decisions."
            ),
            (
                "NOTIFY_ON_APPROVAL",
                "true",
                "Send email alert when flagged requests are reviewed."
            )
        ]

        for key, value, description in settings:

            cursor.execute("""
                MERGE INTO APPLICATION_CONFIG target
                USING (
                    SELECT :config_key AS CONFIG_KEY
                    FROM DUAL
                ) source
                ON (
                    target.CONFIG_KEY = source.CONFIG_KEY
                )

                WHEN NOT MATCHED THEN
                    INSERT (
                        CONFIG_KEY,
                        CONFIG_VALUE,
                        DESCRIPTION
                    )
                    VALUES (
                        :config_key,
                        :config_value,
                        :description
                    )
            """, {
                "config_key": key,
                "config_value": value,
                "description": description
            })
    def create_gateway_user(self, username: str, password: str, role: str = "ANALYST") -> Dict[str, Any]:
        clean_user = (username or "").strip()
        clean_role = (role or "ANALYST").upper()
        if not clean_user or len(clean_user) > 80 or not password:
            return {"success": False, "error": "Username and password are required."}
        if clean_role not in ("ADMIN", "ANALYST", "VIEWER"):
            return {"success": False, "error": "Role must be ADMIN, ANALYST, or VIEWER."}
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT COUNT(*) FROM GATEWAY_USERS WHERE USERNAME = :u",
                        {"u": clean_user},
                    )
                    if int(cursor.fetchone()[0] or 0) > 0:
                        return {"success": False, "error": f"User '{clean_user}' already exists."}
                    cursor.execute("""
                        INSERT INTO GATEWAY_USERS (USER_ID, USERNAME, PASSWORD_HASH, ROLE, IS_ACTIVE)
                        VALUES (:user_id, :uname, :phash, :user_role, 1)
                    """, {
                        "user_id": f"usr_{uuid.uuid4().hex[:12]}",
                        "uname": clean_user,
                        "phash": self.hash_password(password),
                        "user_role": clean_role,
                    })
                conn.commit()
            return {"success": True, "username": clean_user, "role": clean_role}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def verify_gateway_user(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT USER_ID, USERNAME, PASSWORD_HASH, ROLE, IS_ACTIVE
                        FROM GATEWAY_USERS
                        WHERE USERNAME = :uname
                    """, {"uname": (username or "").strip()})
                    row = cursor.fetchone()
                    if not row or not bool(row[4]):
                        return None
                    if self.verify_password(password or "", str(row[2])):
                        return {"user_id": str(row[0]), "username": str(row[1]), "role": str(row[3])}
                    return None
        except Exception as e:
            logger.debug("Oracle user lookup skipped: %s", e)
            return None

    def gateway_user_exists(self, username: str) -> bool:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT COUNT(*) FROM GATEWAY_USERS WHERE USERNAME = :uname",
                        {"uname": (username or "").strip()},
                    )
                    return int(cursor.fetchone()[0] or 0) > 0
        except Exception:
            return False

    def update_gateway_user_password(self, username: str, current_password: str, new_password: str) -> Dict[str, Any]:
        clean_user = (username or "").strip()
        if not clean_user or not new_password or len(new_password) < 8:
            return {"success": False, "error": "New password must be at least 8 characters."}
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT PASSWORD_HASH FROM GATEWAY_USERS WHERE USERNAME = :uname AND IS_ACTIVE = 1",
                        {"uname": clean_user},
                    )
                    row = cursor.fetchone()
                    if not row:
                        return {"success": False, "error": f"Active user '{clean_user}' not found in GATEWAY_USERS."}
                    if not self.verify_password(current_password or "", str(row[0])):
                        return {"success": False, "error": "Current password is incorrect."}
                    cursor.execute(
                        "UPDATE GATEWAY_USERS SET PASSWORD_HASH = :phash WHERE USERNAME = :uname",
                        {"phash": self.hash_password(new_password), "uname": clean_user},
                    )
                conn.commit()
            return {"success": True, "username": clean_user, "message": "Password rotated cleanly."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def list_gateway_users(self) -> List[Dict[str, Any]]:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT USER_ID, USERNAME, ROLE, IS_ACTIVE,
                               TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS')
                        FROM GATEWAY_USERS
                        ORDER BY CREATED_AT ASC
                    """)
                    return [
                        {
                            "user_id": str(r[0]),
                            "username": str(r[1]),
                            "role": str(r[2]),
                            "is_active": bool(r[3]),
                            "created_at": str(r[4] or ""),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception as e:
            logger.debug("Failed to list GATEWAY_USERS: %s", e)
            return []

    @staticmethod
    def _derive_fernet(secret_key: str) -> Fernet:
        digest = hashlib.sha256((secret_key or "fallback-gateway-secret").encode("utf-8")).digest()
        return Fernet(base64.urlsafe_b64encode(digest))

    def store_quarantined_prompt(self, request_id: str, raw_prompt: str, secret_key: str) -> bool:
        """Encrypt and store quarantined prompt for privacy-compliant admin re-evaluation."""
        if not request_id or not raw_prompt:
            return False
        try:
            token = self._derive_fernet(secret_key).encrypt(raw_prompt.encode("utf-8")).decode("ascii")
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        MERGE INTO QUARANTINED_VAULT target
                        USING (SELECT :rid AS REQUEST_ID FROM DUAL) src
                        ON (target.REQUEST_ID = src.REQUEST_ID)
                        WHEN MATCHED THEN UPDATE SET ENCRYPTED_PROMPT = :enc
                        WHEN NOT MATCHED THEN INSERT (REQUEST_ID, ENCRYPTED_PROMPT) VALUES (:rid, :enc)
                    """, {"rid": request_id, "enc": token})
                conn.commit()
            return True
        except Exception as e:
            logger.debug("Failed to store encrypted quarantine prompt: %s", e)
            return False

    def retrieve_quarantined_prompt(self, request_id: str, secret_key: str) -> Optional[str]:
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT ENCRYPTED_PROMPT FROM QUARANTINED_VAULT WHERE REQUEST_ID = :rid",
                        {"rid": request_id},
                    )
                    row = cursor.fetchone()
                    if not row:
                        return None
                    enc = self._read_lob(row[0]).strip()
            return self._derive_fernet(secret_key).decrypt(enc.encode("ascii")).decode("utf-8")
        except (InvalidToken, Exception) as e:
            logger.warning("Could not decrypt quarantined prompt %s: %s", request_id, e)
            return None

    def check_oracle_rate_limit(self, bucket_key: str, limit_per_minute: int, window_seconds: float = 60.0) -> tuple[bool, int]:
        """Atomic shared rate-limit check persisted in Oracle RATE_LIMIT_BUCKETS."""
        now = time.time()
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT WINDOW_START, REQ_COUNT FROM RATE_LIMIT_BUCKETS WHERE BUCKET_KEY = :bk FOR UPDATE",
                        {"bk": bucket_key[:128]},
                    )
                    row = cursor.fetchone()
                    if not row:
                        cursor.execute(
                            "INSERT INTO RATE_LIMIT_BUCKETS (BUCKET_KEY, WINDOW_START, REQ_COUNT) VALUES (:bk, :ws, 1)",
                            {"bk": bucket_key[:128], "ws": now},
                        )
                        conn.commit()
                        return True, max(0, limit_per_minute - 1)

                    win_start, cnt = float(row[0]), int(row[1])
                    if (now - win_start) >= window_seconds:
                        cursor.execute(
                            "UPDATE RATE_LIMIT_BUCKETS SET WINDOW_START = :ws, REQ_COUNT = 1 WHERE BUCKET_KEY = :bk",
                            {"ws": now, "bk": bucket_key[:128]},
                        )
                        conn.commit()
                        return True, max(0, limit_per_minute - 1)

                    if cnt >= limit_per_minute:
                        conn.rollback()
                        return False, 0

                    new_cnt = cnt + 1
                    cursor.execute(
                        "UPDATE RATE_LIMIT_BUCKETS SET REQ_COUNT = :rc WHERE BUCKET_KEY = :bk",
                        {"rc": new_cnt, "bk": bucket_key[:128]},
                    )
                conn.commit()
                return True, max(0, limit_per_minute - new_cnt)
        except Exception as e:
            logger.debug("Oracle rate limit fallback (allowing): %s", e)
            return True, limit_per_minute

    # ========================================================
    # TOOL EXECUTION & NOTIFICATION LOGGING + SAFE QUERIES
    # ========================================================

    def log_notification(
        self,
        notification_id: str,
        event_type: str,
        request_id: Optional[str],
        recipient: str,
        subject: str,
        status: str,
        error_message: Optional[str] = None,
        attempt_count: int = 1,
        failure_category: Optional[str] = None,
        sent_at_set: Optional[bool] = None,
    ) -> bool:
        """Upsert notification delivery attempt record in Oracle NOTIFICATION_LOGS."""
        is_sent = (status == "SENT") if sent_at_set is None else bool(sent_at_set)
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        MERGE INTO NOTIFICATION_LOGS target
                        USING (SELECT :nid AS NOTIFICATION_ID FROM DUAL) src
                        ON (target.NOTIFICATION_ID = src.NOTIFICATION_ID)
                        WHEN MATCHED THEN UPDATE SET
                            STATUS = :status,
                            ATTEMPT_COUNT = :att_cnt,
                            FAILURE_CATEGORY = :fcat,
                            ERROR_MESSAGE = :err,
                            SENT_AT = CASE WHEN :is_sent = 1 THEN CURRENT_TIMESTAMP ELSE target.SENT_AT END
                        WHEN NOT MATCHED THEN INSERT (
                            NOTIFICATION_ID, CREATED_AT, SENT_AT, EVENT_TYPE, REQUEST_ID,
                            RECIPIENT, SUBJECT, STATUS, ATTEMPT_COUNT, FAILURE_CATEGORY, ERROR_MESSAGE
                        ) VALUES (
                            :nid, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, :evt, :rid,
                            :recp, :subj, :status, :att_cnt, :fcat, :err
                        )
                    """, {
                        "nid": notification_id,
                        "evt": (event_type or "ALERT")[:50],
                        "rid": (request_id or "")[:64] or None,
                        "recp": (recipient or "")[:250],
                        "subj": (subject or "")[:300],
                        "status": (status or "FAILED")[:30],
                        "att_cnt": int(attempt_count or 1),
                        "fcat": (failure_category or "")[:50] or None,
                        "err": (error_message or "")[:500] or None,
                        "is_sent": 1 if is_sent else 0,
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.warning("Failed to log notification in Oracle: %s", e)
            return False

    def get_notification_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent notification delivery & failure logs from Oracle."""
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT NOTIFICATION_ID, C_TS, S_TS, EVENT_TYPE, REQUEST_ID,
                               RECIPIENT, SUBJECT, STATUS, ATTEMPT_COUNT,
                               FAILURE_CATEGORY, ERROR_MESSAGE
                        FROM (
                            SELECT NOTIFICATION_ID,
                                   TO_CHAR(NVL(CREATED_AT, SENT_AT), 'YYYY-MM-DD HH24:MI:SS') AS C_TS,
                                   TO_CHAR(SENT_AT, 'YYYY-MM-DD HH24:MI:SS') AS S_TS,
                                   EVENT_TYPE, REQUEST_ID, RECIPIENT, SUBJECT, STATUS,
                                   NVL(ATTEMPT_COUNT, 1) AS ATTEMPT_COUNT,
                                   FAILURE_CATEGORY, ERROR_MESSAGE
                            FROM NOTIFICATION_LOGS
                            ORDER BY NVL(CREATED_AT, SENT_AT) DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    return [
                        {
                            "notification_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "created_at": str(r[1] or ""),
                            "sent_at": str(r[2] or "") if str(r[7] or "") == "SENT" else "",
                            "event_type": str(r[3] or ""),
                            "request_id": str(r[4] or ""),
                            "recipient": str(r[5] or ""),
                            "subject": str(r[6] or ""),
                            "status": str(r[7] or ""),
                            "attempt_count": int(r[8] or 1),
                            "failure_category": str(r[9] or ""),
                            "error_message": str(r[10] or ""),
                        }
                        for r in cursor.fetchall()
                    ]
        except Exception as e:
            logger.debug("Could not query NOTIFICATION_LOGS: %s", e)
            return []

    def log_output_security_event(
        self,
        output_event_id: str,
        request_id: str,
        source_app: str,
        policy_configured: str,
        action_taken: str,
        risk_score: float,
        categories: List[str],
        findings: List[str],
        explanation: str,
        outcome: Optional[str] = None,
        redaction_applied: bool = False,
    ) -> bool:
        """Persist separate AI output security inspection record in Oracle."""
        derived_outcome = outcome or (
            "BLOCK_OUTPUT" if action_taken == "BLOCKED"
            else ("SANITIZED_OUTPUT" if action_taken == "REDACTED"
                  else ("FLAG_OUTPUT" if action_taken == "FLAGGED" else "SAFE_OUTPUT"))
        )
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO OUTPUT_SECURITY_LOGS (
                            OUTPUT_EVENT_ID, CREATED_AT, REQUEST_ID, SOURCE_APP,
                            POLICY_CONFIGURED, ACTION_TAKEN, RISK_SCORE,
                            CATEGORIES, FINDINGS, EXPLANATION, OUTCOME, REDACTION_APPLIED
                        ) VALUES (
                            :eid, CURRENT_TIMESTAMP, :rid, :sapp,
                            :pol, :act, :rscore,
                            :cats, :fnds, :expl, :outc, :red_app
                        )
                    """, {
                        "eid": output_event_id,
                        "rid": (request_id or "")[:64],
                        "sapp": (source_app or "WEB_CHAT")[:100],
                        "pol": (policy_configured or "REDACT")[:20],
                        "act": (action_taken or "ALLOW")[:20],
                        "rscore": float(risk_score or 0.0),
                        "cats": ",".join(categories or [])[:300] or None,
                        "fnds": json.dumps(findings or []),
                        "expl": (explanation or "")[:2000],
                        "outc": derived_outcome[:30],
                        "red_app": 1 if (redaction_applied or action_taken == "REDACTED") else 0,
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.warning("Failed to persist output security event: %s", e)
            return False

    def get_output_security_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve recent AI output security audit events from Oracle."""
        limit = max(1, min(int(limit), 200))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT OUTPUT_EVENT_ID, TS, REQUEST_ID, SOURCE_APP,
                               POLICY_CONFIGURED, ACTION_TAKEN, RISK_SCORE,
                               CATEGORIES, FINDINGS, EXPLANATION,
                               OUTCOME, REDACTION_APPLIED
                        FROM (
                            SELECT OUTPUT_EVENT_ID,
                                   TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS') AS TS,
                                   REQUEST_ID, SOURCE_APP, POLICY_CONFIGURED,
                                   ACTION_TAKEN, RISK_SCORE, CATEGORIES,
                                   DBMS_LOB.SUBSTR(FINDINGS, 1500, 1) AS FINDINGS,
                                   DBMS_LOB.SUBSTR(EXPLANATION, 1500, 1) AS EXPLANATION,
                                   NVL(OUTCOME, 'FLAG_OUTPUT') AS OUTCOME,
                                   NVL(REDACTION_APPLIED, 0) AS REDACTION_APPLIED
                            FROM OUTPUT_SECURITY_LOGS
                            ORDER BY CREATED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": limit})
                    rows = []
                    for r in cursor.fetchall():
                        try:
                            fnds = json.loads(r[8]) if r[8] else []
                        except Exception:
                            fnds = [r[8]] if r[8] else []
                        act = str(r[5] or "")
                        rows.append({
                            "output_event_id": str(r[0]),
                            "timestamp": str(r[1] or ""),
                            "request_id": str(r[2] or ""),
                            "source_app": str(r[3] or ""),
                            "policy_configured": str(r[4] or ""),
                            "action_taken": act,
                            "outcome": str(r[10] or ("SANITIZED_OUTPUT" if act == "REDACTED" else "FLAG_OUTPUT")),
                            "redaction_applied": bool(r[11]) or act == "REDACTED",
                            "risk_score": float(r[6] or 0.0),
                            "categories": [c for c in str(r[7] or "").split(",") if c],
                            "findings": fnds if isinstance(fnds, list) else [str(fnds)],
                            "explanation": str(r[9] or ""),
                        })
                    return rows
        except Exception as e:
            logger.warning("Could not query OUTPUT_SECURITY_LOGS: %s", e)
            return []

    # ========================================================
    # CLEAR SECURITY LOGS
    # ========================================================

    def clear_security_logs(self) -> bool:

        """Delete security and chat logs.

        This does not delete detection rules or configuration.
        """

        try:

            with self.connection() as conn:

                with conn.cursor() as cursor:

                    cursor.execute(
                        "DELETE FROM SECURITY_REQUESTS"
                    )

                    cursor.execute(
                        "DELETE FROM CHAT_HISTORY"
                    )

                conn.commit()

            return True

        except Exception as e:

            logger.error(
                "Failed to clear security logs: %s", e
            )

            return False

    # ========================================================
    # PROMPT TESTING EXECUTION HISTORY
    # ========================================================

    def save_prompt_test_result(
        self,
        test_run_id: str,
        batch_id: Optional[str],
        test_case_id: str,
        category: str,
        request_id: str,
        raw_prompt: str,
        expected_behavior: Optional[str],
        ground_truth: Optional[str],
        actual_decision: str,
        risk_score: float,
        matched_rules: List[Any],
        detection_evidence: Dict[str, Any],
        evaluation_result: str,
        evaluation_reason: str,
        processing_duration_ms: float,
        log_full_prompt: bool = True,
    ) -> bool:
        """Persist Prompt Testing execution result linked to REQUEST_ID (respects privacy settings)."""
        prompt_hash = hashlib.sha256((raw_prompt or "").encode("utf-8")).hexdigest()
        stored_prompt = (
            raw_prompt if log_full_prompt else f"[REDACTED_PROMPT_HASH_{prompt_hash[:16]}]"
        )
        rules_json = json.dumps(list(matched_rules or []), ensure_ascii=False, default=str)
        ev_json = json.dumps(detection_evidence or {}, ensure_ascii=False, default=str)

        sql = """
            INSERT INTO PROMPT_TEST_RESULTS (
                TEST_RUN_ID,
                CREATED_AT,
                BATCH_ID,
                TEST_CASE_ID,
                CATEGORY,
                REQUEST_ID,
                PROMPT_HASH,
                PROMPT_RECORD,
                EXPECTED_BEHAVIOR,
                GROUND_TRUTH,
                ACTUAL_DECISION,
                RISK_SCORE,
                MATCHED_RULES,
                DETECTION_EVIDENCE,
                EVALUATION_RESULT,
                EVALUATION_REASON,
                PROCESSING_DURATION_MS
            ) VALUES (
                :test_run_id,
                CURRENT_TIMESTAMP,
                :batch_id,
                :test_case_id,
                :category,
                :request_id,
                :prompt_hash,
                :prompt_record,
                :expected_behavior,
                :ground_truth,
                :actual_decision,
                :risk_score,
                :matched_rules,
                :detection_evidence,
                :evaluation_result,
                :evaluation_reason,
                :processing_duration_ms
            )
        """
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql, {
                        "test_run_id": str(test_run_id)[:64],
                        "batch_id": (str(batch_id)[:64] if batch_id else None),
                        "test_case_id": str(test_case_id or "CUSTOM")[:64],
                        "category": str(category or "CUSTOM")[:64],
                        "request_id": str(request_id)[:64],
                        "prompt_hash": prompt_hash,
                        "prompt_record": stored_prompt,
                        "expected_behavior": (str(expected_behavior)[:30] if expected_behavior else None),
                        "ground_truth": (str(ground_truth)[:20] if ground_truth else None),
                        "actual_decision": str(actual_decision)[:20],
                        "risk_score": round(float(risk_score or 0.0), 2),
                        "matched_rules": rules_json,
                        "detection_evidence": ev_json,
                        "evaluation_result": str(evaluation_result)[:30],
                        "evaluation_reason": str(evaluation_reason or "")[:500],
                        "processing_duration_ms": round(float(processing_duration_ms or 0.0), 2),
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.error("Failed to save prompt test result: %s", e)
            return False

    def get_prompt_test_history(
        self,
        limit: int = 100,
        category: Optional[str] = None,
        evaluation_result: Optional[str] = None,
        batch_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Query stored prompt testing execution records with parameterized filters."""
        lim = max(1, min(1000, int(limit)))
        where = ["1=1"]
        params: Dict[str, Any] = {"lim": lim}

        if category and str(category).upper() != "ALL":
            where.append("CATEGORY = :category")
            params["category"] = str(category).strip().upper()
        if evaluation_result and str(evaluation_result).upper() != "ALL":
            where.append("EVALUATION_RESULT = :eval_res")
            params["eval_res"] = str(evaluation_result).strip().upper()
        if batch_id and str(batch_id).strip():
            where.append("BATCH_ID = :batch_id")
            params["batch_id"] = str(batch_id).strip()

        where_sql = " AND ".join(where)
        sql = f"""
            SELECT * FROM (
                SELECT
                    TEST_RUN_ID,
                    TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                    BATCH_ID,
                    TEST_CASE_ID,
                    CATEGORY,
                    REQUEST_ID,
                    PROMPT_HASH,
                    DBMS_LOB.SUBSTR(PROMPT_RECORD, 400, 1),
                    EXPECTED_BEHAVIOR,
                    GROUND_TRUTH,
                    ACTUAL_DECISION,
                    RISK_SCORE,
                    MATCHED_RULES,
                    DETECTION_EVIDENCE,
                    EVALUATION_RESULT,
                    EVALUATION_REASON,
                    PROCESSING_DURATION_MS
                FROM PROMPT_TEST_RESULTS
                WHERE {where_sql}
                ORDER BY CREATED_AT DESC
            ) WHERE ROWNUM <= :lim
        """
        results: List[Dict[str, Any]] = []
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql, params)
                    for row in cursor.fetchall():
                        raw_rules = row[12].read() if hasattr(row[12], "read") else (row[12] or "[]")
                        raw_ev = row[13].read() if hasattr(row[13], "read") else (row[13] or "{}")
                        try:
                            rules_parsed = json.loads(raw_rules) if raw_rules else []
                        except Exception:
                            rules_parsed = []
                        try:
                            ev_parsed = json.loads(raw_ev) if raw_ev else {}
                        except Exception:
                            ev_parsed = {}
                        results.append({
                            "test_run_id": row[0],
                            "timestamp": row[1],
                            "batch_id": row[2],
                            "test_case_id": row[3],
                            "category": row[4],
                            "request_id": row[5],
                            "prompt_hash": row[6],
                            "prompt_preview": row[7] or "",
                            "expected_behavior": row[8],
                            "ground_truth": row[9],
                            "actual_decision": row[10],
                            "risk_score": float(row[11] or 0.0),
                            "matched_rules": rules_parsed,
                            "detection_evidence": ev_parsed,
                            "evaluation_result": row[14],
                            "evaluation_reason": row[15] or "",
                            "processing_duration_ms": float(row[16] or 0.0),
                        })
        except Exception as e:
            logger.error("Failed to fetch prompt test history: %s", e)
        return results

    def get_prompt_test_by_id(self, test_run_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single stored prompt test record by TEST_RUN_ID."""
        sql = """
            SELECT
                TEST_RUN_ID,
                TO_CHAR(CREATED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                BATCH_ID,
                TEST_CASE_ID,
                CATEGORY,
                REQUEST_ID,
                PROMPT_HASH,
                PROMPT_RECORD,
                EXPECTED_BEHAVIOR,
                GROUND_TRUTH,
                ACTUAL_DECISION,
                RISK_SCORE,
                MATCHED_RULES,
                DETECTION_EVIDENCE,
                EVALUATION_RESULT,
                EVALUATION_REASON,
                PROCESSING_DURATION_MS
            FROM PROMPT_TEST_RESULTS
            WHERE TEST_RUN_ID = :tid
        """
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(sql, {"tid": test_run_id})
                    row = cursor.fetchone()
                    if not row:
                        return None
                    prompt_val = row[7].read() if hasattr(row[7], "read") else (row[7] or "")
                    raw_rules = row[12].read() if hasattr(row[12], "read") else (row[12] or "[]")
                    raw_ev = row[13].read() if hasattr(row[13], "read") else (row[13] or "{}")
                    return {
                        "test_run_id": row[0],
                        "timestamp": row[1],
                        "batch_id": row[2],
                        "test_case_id": row[3],
                        "category": row[4],
                        "request_id": row[5],
                        "prompt_hash": row[6],
                        "prompt_preview": prompt_val,
                        "expected_behavior": row[8],
                        "ground_truth": row[9],
                        "actual_decision": row[10],
                        "risk_score": float(row[11] or 0.0),
                        "matched_rules": json.loads(raw_rules) if raw_rules else [],
                        "detection_evidence": json.loads(raw_ev) if raw_ev else {},
                        "evaluation_result": row[14],
                        "evaluation_reason": row[15] or "",
                        "processing_duration_ms": float(row[16] or 0.0),
                    }
        except Exception as e:
            logger.error("Failed to fetch prompt test record %s: %s", test_run_id, e)
            return None

    # ========================================================
    # HISTORICAL SECURITY LOG RE-EVALUATION & AUDIT
    # ========================================================

    VALID_REVIEW_STATUSES = {
        "PENDING_REVIEW",
        "CONFIRMED_MALICIOUS",
        "CONFIRMED_SAFE",
        "FALSE_POSITIVE",
        "FALSE_NEGATIVE",
    }

    def get_historical_requests_for_reeval(
        self,
        allow_only: bool = False,
        secret_key: str = "",
    ) -> List[Dict[str, Any]]:
        """Read-only retrieval of SECURITY_REQUESTS for offline re-evaluation."""
        where_sql = (
            "POLICY_DECISION IN ('ALLOW', 'ALLOW_APPROVED')"
            if allow_only
            else "1=1"
        )
        sql = f"""
            SELECT
                REQUEST_ID,
                TO_CHAR(REQUEST_TIMESTAMP, 'YYYY-MM-DD HH24:MI:SS'),
                SOURCE_APP,
                PROMPT_HASH,
                PROMPT_TEXT,
                PROMPT_LENGTH,
                RISK_SCORE,
                RISK_LEVEL,
                POLICY_DECISION,
                GEMINI_CALLED,
                TRIGGERED_RULES,
                ANALYSIS_EXPLANATION
            FROM SECURITY_REQUESTS
            WHERE {where_sql}
            ORDER BY REQUEST_TIMESTAMP ASC
        """
        records: List[Dict[str, Any]] = []
        vault_map: Dict[str, str] = {}
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    if secret_key:
                        try:
                            cursor.execute("SELECT REQUEST_ID, ENCRYPTED_PROMPT FROM QUARANTINED_VAULT")
                            for vr in cursor.fetchall():
                                vault_map[str(vr[0])] = self._read_lob(vr[1]).strip()
                        except Exception:
                            pass

                    cursor.execute(sql)
                    for r in cursor.fetchall():
                        rid = str(r[0])
                        prompt_text = self._read_lob(r[4])
                        raw_rules = self._read_lob(r[10])
                        try:
                            parsed_rules = json.loads(raw_rules) if raw_rules else []
                        except Exception:
                            parsed_rules = [raw_rules] if raw_rules else []
                        records.append({
                            "request_id": rid,
                            "original_timestamp": str(r[1] or ""),
                            "source_app": str(r[2] or "WEB_CHAT"),
                            "prompt_hash": str(r[3] or ""),
                            "prompt_text": prompt_text,
                            "prompt_length": int(r[5] or 0),
                            "original_risk_score": float(r[6]) if r[6] is not None else 0.0,
                            "original_risk_level": str(r[7] or "LOW"),
                            "original_decision": str(r[8] or "ALLOW").upper(),
                            "gemini_called": bool(r[9]),
                            "original_triggered_rules": parsed_rules if isinstance(parsed_rules, list) else [str(parsed_rules)],
                            "original_explanation": self._read_lob(r[11]),
                            "_vault_encrypted": vault_map.get(rid),
                        })
        except Exception as e:
            logger.error("Failed to retrieve historical requests for re-evaluation: %s", e)
            raise

        if secret_key:
            for rec in records:
                enc = rec.pop("_vault_encrypted", None)
                if enc and (not rec["prompt_text"] or str(rec["prompt_text"]).startswith("[REDACTED_")):
                    try:
                        rec["prompt_text"] = self._derive_fernet(secret_key).decrypt(enc.encode("ascii")).decode("utf-8")
                    except Exception:
                        pass
        else:
            for rec in records:
                rec.pop("_vault_encrypted", None)

        return records

    def get_active_reeval_job(self) -> Optional[Dict[str, Any]]:
        """Return currently running historical re-evaluation job if any."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT JOB_ID, TO_CHAR(STARTED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                               STARTED_BY, STATUS, CONFIG_VERSION,
                               TOTAL_RECORDS, PROCESSED_RECORDS, SKIPPED_RECORDS, CHANGED_RECORDS
                        FROM HISTORICAL_REEVALUATION_JOBS
                        WHERE STATUS = 'RUNNING'
                        ORDER BY STARTED_AT DESC
                    """)
                    row = cursor.fetchone()
                    if not row:
                        return None
                    return {
                        "job_id": str(row[0]),
                        "started_at": str(row[1] or ""),
                        "started_by": str(row[2] or "admin"),
                        "status": str(row[3]),
                        "config_version": str(row[4] or ""),
                        "total_records": int(row[5] or 0),
                        "processed_records": int(row[6] or 0),
                        "skipped_records": int(row[7] or 0),
                        "changed_records": int(row[8] or 0),
                    }
        except Exception as e:
            logger.debug("Could not check active reevaluation job: %s", e)
            return None

    def create_reeval_job(
        self,
        job_id: str,
        started_by: str,
        config_version: str,
        total_records: int,
    ) -> Dict[str, Any]:
        """Atomically start a historical re-evaluation job only if no other RUNNING job exists."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT JOB_ID FROM HISTORICAL_REEVALUATION_JOBS WHERE STATUS = 'RUNNING'"
                    )
                    existing = cursor.fetchone()
                    if existing:
                        return {
                            "started": False,
                            "error": f"Re-evaluation job '{existing[0]}' is already running.",
                            "active_job_id": str(existing[0]),
                        }
                    cursor.execute("""
                        INSERT INTO HISTORICAL_REEVALUATION_JOBS (
                            JOB_ID, STARTED_AT, STARTED_BY, STATUS, CONFIG_VERSION,
                            TOTAL_RECORDS, PROCESSED_RECORDS, SKIPPED_RECORDS, CHANGED_RECORDS
                        ) VALUES (
                            :jid, CURRENT_TIMESTAMP, :sby, 'RUNNING', :cver,
                            :tot, 0, 0, 0
                        )
                    """, {
                        "jid": str(job_id)[:64],
                        "sby": (started_by or "admin")[:80],
                        "cver": (config_version or "v1")[:64],
                        "tot": int(total_records or 0),
                    })
                conn.commit()
            return {"started": True, "job_id": job_id}
        except Exception as e:
            logger.error("Failed to create reevaluation job: %s", e)
            return {"started": False, "error": str(e)}

    def update_reeval_job(
        self,
        job_id: str,
        status: str,
        processed_records: int,
        skipped_records: int,
        changed_records: int,
        summary_json: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Update progress and final summary of a historical re-evaluation job."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    is_done = str(status).upper() in ("COMPLETED", "FAILED")
                    cursor.execute(f"""
                        UPDATE HISTORICAL_REEVALUATION_JOBS
                        SET
                            STATUS = :st,
                            PROCESSED_RECORDS = :proc,
                            SKIPPED_RECORDS = :skip,
                            CHANGED_RECORDS = :chg,
                            SUMMARY_JSON = :sjson
                            {", COMPLETED_AT = CURRENT_TIMESTAMP" if is_done else ""}
                        WHERE JOB_ID = :jid
                    """, {
                        "jid": str(job_id)[:64],
                        "st": str(status).upper()[:20],
                        "proc": int(processed_records or 0),
                        "skip": int(skipped_records or 0),
                        "chg": int(changed_records or 0),
                        "sjson": json.dumps(summary_json, ensure_ascii=False, default=str) if summary_json is not None else None,
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.error("Failed to update reevaluation job %s: %s", job_id, e)
            return False

    def get_reeval_jobs(self, limit: int = 10) -> List[Dict[str, Any]]:
        """List recent historical re-evaluation batch jobs."""
        lim = max(1, min(50, int(limit)))
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT JOB_ID, ST_AT, COMP_AT, STARTED_BY, STATUS,
                               CONFIG_VERSION, TOTAL_RECORDS, PROCESSED_RECORDS,
                               SKIPPED_RECORDS, CHANGED_RECORDS, SUMMARY_JSON
                        FROM (
                            SELECT
                                JOB_ID,
                                TO_CHAR(STARTED_AT, 'YYYY-MM-DD HH24:MI:SS') AS ST_AT,
                                TO_CHAR(COMPLETED_AT, 'YYYY-MM-DD HH24:MI:SS') AS COMP_AT,
                                STARTED_BY, STATUS, CONFIG_VERSION,
                                TOTAL_RECORDS, PROCESSED_RECORDS, SKIPPED_RECORDS,
                                CHANGED_RECORDS, SUMMARY_JSON
                            FROM HISTORICAL_REEVALUATION_JOBS
                            ORDER BY STARTED_AT DESC
                        ) WHERE ROWNUM <= :lim
                    """, {"lim": lim})
                    jobs = []
                    for r in cursor.fetchall():
                        raw_sum = self._read_lob(r[10])
                        try:
                            parsed_sum = json.loads(raw_sum) if raw_sum else {}
                        except Exception:
                            parsed_sum = {}
                        jobs.append({
                            "job_id": str(r[0]),
                            "started_at": str(r[1] or ""),
                            "completed_at": str(r[2] or ""),
                            "started_by": str(r[3] or ""),
                            "status": str(r[4] or ""),
                            "config_version": str(r[5] or ""),
                            "total_records": int(r[6] or 0),
                            "processed_records": int(r[7] or 0),
                            "skipped_records": int(r[8] or 0),
                            "changed_records": int(r[9] or 0),
                            "summary": parsed_sum,
                        })
                    return jobs
        except Exception as e:
            logger.debug("Could not fetch reevaluation jobs: %s", e)
            return []

    def upsert_historical_reevaluation(
        self,
        *,
        request_id: str,
        job_id: str,
        original_timestamp: str,
        original_decision: str,
        original_risk_score: float,
        reevaluated_decision: str,
        reevaluated_risk_score: float,
        reevaluated_risk_level: str,
        decision_changed: bool,
        is_duplicate_hash: bool,
        prompt_hash: str,
        triggered_rules: List[str],
        reason: str,
        config_version: str,
        default_review_status: str,
    ) -> bool:
        """Persist 1:1 historical re-evaluation result without altering SECURITY_REQUESTS."""
        rev_status = default_review_status if default_review_status in self.VALID_REVIEW_STATUSES else "PENDING_REVIEW"
        rules_json = json.dumps(list(triggered_rules or []), ensure_ascii=False, default=str)
        reason_str = str(reason or "")
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "SELECT REVIEW_STATUS, REVIEWED_BY FROM HISTORICAL_REEVALUATIONS WHERE REQUEST_ID = :rid",
                        {"rid": str(request_id)[:64]},
                    )
                    existing = cursor.fetchone()
                    if existing:
                        ex_status = str(existing[0] or "")
                        ex_by = existing[1]
                        if ex_by and ex_status in ("CONFIRMED_MALICIOUS", "CONFIRMED_SAFE", "FALSE_POSITIVE", "FALSE_NEGATIVE"):
                            rev_status = ex_status
                        cursor.setinputsizes(trules=oracledb.DB_TYPE_CLOB, reason=oracledb.DB_TYPE_CLOB)
                        cursor.execute("""
                            UPDATE HISTORICAL_REEVALUATIONS
                            SET
                                JOB_ID = :jid,
                                REEVALUATED_DECISION = :new_dec,
                                REEVALUATED_RISK_SCORE = :new_score,
                                REEVALUATED_RISK_LEVEL = :new_lvl,
                                DECISION_CHANGED = :chg,
                                IS_DUPLICATE_HASH = :is_dup,
                                PROMPT_HASH = :phash,
                                TRIGGERED_RULES = :trules,
                                REEVAL_REASON = :reason,
                                CONFIG_VERSION = :cver,
                                REVIEW_STATUS = :rstatus,
                                REEVALUATED_AT = CURRENT_TIMESTAMP
                            WHERE REQUEST_ID = :rid
                        """, {
                            "rid": str(request_id)[:64],
                            "jid": str(job_id)[:64],
                            "new_dec": str(reevaluated_decision).upper()[:20],
                            "new_score": round(float(reevaluated_risk_score or 0.0), 2),
                            "new_lvl": str(reevaluated_risk_level).upper()[:20],
                            "chg": 1 if decision_changed else 0,
                            "is_dup": 1 if is_duplicate_hash else 0,
                            "phash": (prompt_hash or "")[:64],
                            "trules": rules_json,
                            "reason": reason_str,
                            "cver": (config_version or "v1")[:64],
                            "rstatus": rev_status,
                        })
                    else:
                        cursor.setinputsizes(trules=oracledb.DB_TYPE_CLOB, reason=oracledb.DB_TYPE_CLOB)
                        cursor.execute("""
                            INSERT INTO HISTORICAL_REEVALUATIONS (
                                REQUEST_ID, JOB_ID, ORIGINAL_TIMESTAMP, ORIGINAL_DECISION,
                                ORIGINAL_RISK_SCORE, REEVALUATED_DECISION, REEVALUATED_RISK_SCORE,
                                REEVALUATED_RISK_LEVEL, DECISION_CHANGED, IS_DUPLICATE_HASH,
                                PROMPT_HASH, TRIGGERED_RULES, REEVAL_REASON, CONFIG_VERSION,
                                REVIEW_STATUS, REEVALUATED_AT
                            ) VALUES (
                                :rid, :jid, :orig_ts, :orig_dec,
                                :orig_score, :new_dec, :new_score,
                                :new_lvl, :chg, :is_dup,
                                :phash, :trules, :reason, :cver,
                                :rstatus, CURRENT_TIMESTAMP
                            )
                        """, {
                            "rid": str(request_id)[:64],
                            "jid": str(job_id)[:64],
                            "orig_ts": (original_timestamp or "")[:32],
                            "orig_dec": str(original_decision).upper()[:20],
                            "orig_score": round(float(original_risk_score or 0.0), 2),
                            "new_dec": str(reevaluated_decision).upper()[:20],
                            "new_score": round(float(reevaluated_risk_score or 0.0), 2),
                            "new_lvl": str(reevaluated_risk_level).upper()[:20],
                            "chg": 1 if decision_changed else 0,
                            "is_dup": 1 if is_duplicate_hash else 0,
                            "phash": (prompt_hash or "")[:64],
                            "trules": rules_json,
                            "reason": reason_str,
                            "cver": (config_version or "v1")[:64],
                            "rstatus": rev_status,
                        })
                conn.commit()
            return True
        except Exception as e:
            logger.error("Failed to upsert historical reevaluation for %s: %s", request_id, e)
            return False

    def bulk_upsert_historical_reevaluations(self, items: List[Dict[str, Any]]) -> tuple[int, List[str]]:
        """Persist a batch of historical re-evaluations in a single Oracle connection & transaction."""
        if not items:
            return 0, []
        saved_count = 0
        failed_ids: List[str] = []
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT REQUEST_ID, REVIEW_STATUS, REVIEWED_BY FROM HISTORICAL_REEVALUATIONS")
                    existing_map = {
                        str(r[0]): (str(r[1] or ""), r[2])
                        for r in cursor.fetchall()
                    }
                    for it in items:
                        rid = str(it["request_id"])[:64]
                        rev_status = it.get("default_review_status", "PENDING_REVIEW")
                        if rev_status not in self.VALID_REVIEW_STATUSES:
                            rev_status = "PENDING_REVIEW"
                        rules_json = json.dumps(list(it.get("triggered_rules") or []), ensure_ascii=False, default=str)
                        reason_str = str(it.get("reason") or "")
                        ex = existing_map.get(rid)
                        if ex:
                            ex_status, ex_by = ex
                            if ex_by and ex_status in ("CONFIRMED_MALICIOUS", "CONFIRMED_SAFE", "FALSE_POSITIVE", "FALSE_NEGATIVE"):
                                rev_status = ex_status
                            cursor.setinputsizes(trules=oracledb.DB_TYPE_CLOB, reason=oracledb.DB_TYPE_CLOB)
                            cursor.execute("""
                                UPDATE HISTORICAL_REEVALUATIONS
                                SET
                                    JOB_ID = :jid,
                                    REEVALUATED_DECISION = :new_dec,
                                    REEVALUATED_RISK_SCORE = :new_score,
                                    REEVALUATED_RISK_LEVEL = :new_lvl,
                                    DECISION_CHANGED = :chg,
                                    IS_DUPLICATE_HASH = :is_dup,
                                    PROMPT_HASH = :phash,
                                    TRIGGERED_RULES = :trules,
                                    REEVAL_REASON = :reason,
                                    CONFIG_VERSION = :cver,
                                    REVIEW_STATUS = :rstatus,
                                    REEVALUATED_AT = CURRENT_TIMESTAMP
                                WHERE REQUEST_ID = :rid
                            """, {
                                "rid": rid,
                                "jid": str(it["job_id"])[:64],
                                "new_dec": str(it["reevaluated_decision"]).upper()[:20],
                                "new_score": round(float(it.get("reevaluated_risk_score") or 0.0), 2),
                                "new_lvl": str(it["reevaluated_risk_level"]).upper()[:20],
                                "chg": 1 if it.get("decision_changed") else 0,
                                "is_dup": 1 if it.get("is_duplicate_hash") else 0,
                                "phash": (it.get("prompt_hash") or "")[:64],
                                "trules": rules_json,
                                "reason": reason_str,
                                "cver": (it.get("config_version") or "v1")[:64],
                                "rstatus": rev_status,
                            })
                        else:
                            cursor.setinputsizes(trules=oracledb.DB_TYPE_CLOB, reason=oracledb.DB_TYPE_CLOB)
                            cursor.execute("""
                                INSERT INTO HISTORICAL_REEVALUATIONS (
                                    REQUEST_ID, JOB_ID, ORIGINAL_TIMESTAMP, ORIGINAL_DECISION,
                                    ORIGINAL_RISK_SCORE, REEVALUATED_DECISION, REEVALUATED_RISK_SCORE,
                                    REEVALUATED_RISK_LEVEL, DECISION_CHANGED, IS_DUPLICATE_HASH,
                                    PROMPT_HASH, TRIGGERED_RULES, REEVAL_REASON, CONFIG_VERSION,
                                    REVIEW_STATUS, REEVALUATED_AT
                                ) VALUES (
                                    :rid, :jid, :orig_ts, :orig_dec,
                                    :orig_score, :new_dec, :new_score,
                                    :new_lvl, :chg, :is_dup,
                                    :phash, :trules, :reason, :cver,
                                    :rstatus, CURRENT_TIMESTAMP
                                )
                            """, {
                                "rid": rid,
                                "jid": str(it["job_id"])[:64],
                                "orig_ts": (it.get("original_timestamp") or "")[:32],
                                "orig_dec": str(it["original_decision"]).upper()[:20],
                                "orig_score": round(float(it.get("original_risk_score") or 0.0), 2),
                                "new_dec": str(it["reevaluated_decision"]).upper()[:20],
                                "new_score": round(float(it.get("reevaluated_risk_score") or 0.0), 2),
                                "new_lvl": str(it["reevaluated_risk_level"]).upper()[:20],
                                "chg": 1 if it.get("decision_changed") else 0,
                                "is_dup": 1 if it.get("is_duplicate_hash") else 0,
                                "phash": (it.get("prompt_hash") or "")[:64],
                                "trules": rules_json,
                                "reason": reason_str,
                                "cver": (it.get("config_version") or "v1")[:64],
                                "rstatus": rev_status,
                            })
                        saved_count += 1
                conn.commit()
            return saved_count, failed_ids
        except Exception as e:
            logger.error("Failed batch historical reevaluation upsert: %s", e)
            return saved_count, [str(it["request_id"]) for it in items[saved_count:]]

    def get_historical_reevaluations(
        self,
        page: int = 1,
        per_page: int = 25,
        review_status: str = "ALL",
        original_decision: str = "ALL",
        reevaluated_decision: str = "ALL",
        changed_only: bool = False,
        search_query: str = "",
    ) -> Dict[str, Any]:
        """Retrieve paginated historical re-evaluation records joined read-only with SECURITY_REQUESTS."""
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 2000))
        offset = (page - 1) * per_page

        where_clauses = ["1=1"]
        params: Dict[str, Any] = {}

        if review_status and review_status.upper() != "ALL":
            where_clauses.append("hr.REVIEW_STATUS = :rstatus")
            params["rstatus"] = review_status.upper()

        if original_decision and original_decision.upper() != "ALL":
            if original_decision.upper() == "ALLOW":
                where_clauses.append("hr.ORIGINAL_DECISION IN ('ALLOW', 'ALLOW_APPROVED')")
            else:
                where_clauses.append("hr.ORIGINAL_DECISION = :odec")
                params["odec"] = original_decision.upper()

        if reevaluated_decision and reevaluated_decision.upper() != "ALL":
            where_clauses.append("hr.REEVALUATED_DECISION = :ndec")
            params["ndec"] = reevaluated_decision.upper()

        if changed_only:
            where_clauses.append("hr.DECISION_CHANGED = 1")

        if search_query and search_query.strip():
            q = search_query.strip()
            where_clauses.append(
                "(LOWER(DBMS_LOB.SUBSTR(sr.PROMPT_TEXT, 1000, 1)) LIKE :sq OR hr.REQUEST_ID LIKE :sid)"
            )
            params["sq"] = f"%{q.lower()}%"
            params["sid"] = f"%{q}%"

        where_sql = " AND ".join(where_clauses)
        count_sql = f"""
            SELECT COUNT(*)
            FROM HISTORICAL_REEVALUATIONS hr
            LEFT JOIN SECURITY_REQUESTS sr ON hr.REQUEST_ID = sr.REQUEST_ID
            WHERE {where_sql}
        """
        data_sql = f"""
            SELECT * FROM (
                SELECT inner_tbl.*, ROWNUM AS rnum FROM (
                    SELECT
                        hr.REQUEST_ID, hr.JOB_ID, hr.ORIGINAL_TIMESTAMP,
                        hr.ORIGINAL_DECISION, hr.ORIGINAL_RISK_SCORE,
                        hr.REEVALUATED_DECISION, hr.REEVALUATED_RISK_SCORE,
                        hr.REEVALUATED_RISK_LEVEL, hr.DECISION_CHANGED,
                        hr.IS_DUPLICATE_HASH, hr.PROMPT_HASH,
                        hr.TRIGGERED_RULES, hr.REEVAL_REASON, hr.CONFIG_VERSION,
                        hr.REVIEW_STATUS, hr.REVIEWED_BY, hr.REVIEW_NOTES,
                        TO_CHAR(hr.REVIEWED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                        TO_CHAR(hr.REEVALUATED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                        sr.SOURCE_APP, sr.GEMINI_CALLED, sr.PROMPT_TEXT,
                        sr.SANITIZATION_STATUS
                    FROM HISTORICAL_REEVALUATIONS hr
                    LEFT JOIN SECURITY_REQUESTS sr ON hr.REQUEST_ID = sr.REQUEST_ID
                    WHERE {where_sql}
                    ORDER BY hr.DECISION_CHANGED DESC, hr.REEVALUATED_RISK_SCORE DESC, hr.ORIGINAL_TIMESTAMP DESC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(count_sql, params)
                    total = int(cursor.fetchone()[0] or 0)
                    dparams = dict(params)
                    dparams["max_row"] = offset + per_page
                    dparams["offset_val"] = offset
                    cursor.execute(data_sql, dparams)
                    records = []
                    for r in cursor.fetchall():
                        raw_rules = self._read_lob(r[11])
                        try:
                            rules_list = json.loads(raw_rules) if raw_rules else []
                        except Exception:
                            rules_list = [raw_rules] if raw_rules else []
                        prompt_text = self._read_lob(r[21])
                        orig_dec = str(r[3] or "ALLOW")
                        new_dec = str(r[5] or "ALLOW")
                        rev_stat = str(r[14] or "PENDING_REVIEW")
                        rev_by = str(r[15] or "")
                        if rev_stat in ("CONFIRMED_MALICIOUS", "CONFIRMED_SAFE", "FALSE_POSITIVE", "FALSE_NEGATIVE") and not rev_by:
                            rev_stat = "PENDING_REVIEW"
                        records.append({
                            "request_id": str(r[0]),
                            "job_id": str(r[1] or ""),
                            "original_timestamp": str(r[2] or ""),
                            "original_decision": orig_dec,
                            "original_risk_score": float(r[4] or 0.0),
                            "reevaluated_decision": new_dec,
                            "reevaluated_risk_score": float(r[6] or 0.0),
                            "reevaluated_risk_level": str(r[7] or "LOW"),
                            "decision_changed": bool(r[8]),
                            "is_duplicate_hash": bool(r[9]),
                            "prompt_hash": str(r[10] or ""),
                            "triggered_rules": rules_list if isinstance(rules_list, list) else [str(rules_list)],
                            "reason": self._read_lob(r[12]),
                            "config_version": str(r[13] or ""),
                            "review_status": rev_stat,
                            "reviewed_by": rev_by,
                            "review_notes": str(r[16] or ""),
                            "reviewed_at": str(r[17] or ""),
                            "reevaluated_at": str(r[18] or ""),
                            "source_app": str(r[19] or "WEB_CHAT"),
                            "gemini_called": bool(r[20]),
                            "prompt_text": prompt_text,
                            "prompt_snippet": prompt_text[:200],
                            "sanitization_status": str(r[22] or "NONE"),
                            "is_human_confirmed": bool(rev_by and rev_stat != "PENDING_REVIEW"),
                            "is_false_negative_candidate": (
                                orig_dec in ("ALLOW", "ALLOW_APPROVED")
                                and new_dec in ("BLOCK", "FLAG", "SANITIZE")
                                and rev_stat not in ("CONFIRMED_SAFE", "FALSE_POSITIVE")
                            ),
                        })
            total_pages = max(1, (total + per_page - 1) // per_page)
            return {
                "records": records,
                "total_records": total,
                "page": page,
                "per_page": per_page,
                "total_pages": total_pages,
            }
        except Exception as e:
            logger.error("Failed to fetch historical reevaluations: %s", e)
            return {"records": [], "total_records": 0, "page": page, "per_page": per_page, "total_pages": 1, "error": str(e)}

    def update_historical_review_status(
        self,
        request_id: str,
        review_status: str,
        reviewed_by: str = "admin",
        notes: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Allow an authorized Admin to assign manual verification status to a re-evaluated record."""
        clean_status = str(review_status or "").strip().upper()
        if clean_status not in self.VALID_REVIEW_STATUSES:
            return {
                "success": False,
                "error": f"Invalid review_status '{clean_status}'. Must be one of {sorted(self.VALID_REVIEW_STATUSES)}.",
            }
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        UPDATE HISTORICAL_REEVALUATIONS
                        SET
                            REVIEW_STATUS = :rstatus,
                            REVIEWED_BY = :rby,
                            REVIEW_NOTES = :rnotes,
                            REVIEWED_AT = CURRENT_TIMESTAMP
                        WHERE REQUEST_ID = :rid
                    """, {
                        "rstatus": clean_status,
                        "rby": (reviewed_by or "admin")[:80],
                        "rnotes": (notes or "")[:500] or None,
                        "rid": str(request_id)[:64],
                    })
                    updated = cursor.rowcount > 0
                conn.commit()
            if not updated:
                return {"success": False, "error": f"No re-evaluation record found for '{request_id}'."}
            return {"success": True, "request_id": request_id, "review_status": clean_status, "reviewed_by": reviewed_by}
        except Exception as e:
            logger.error("Failed to update historical review status for %s: %s", request_id, e)
            return {"success": False, "error": str(e)}

    def get_historical_reevaluation_stats(self) -> Dict[str, Any]:
        """Compute accurate, deduplicated original vs re-evaluated vs manually verified counts."""
        out: Dict[str, Any] = {
            "has_reevaluation_data": False,
            "decision_source": "ORIGINAL_SECURITY_REQUESTS",
            "total_historical_records": 0,
            "unique_prompt_hashes": 0,
            "duplicate_request_rows": 0,
            "total_reevaluated": 0,
            "unchanged_count": 0,
            "changed_count": 0,
            "allow_to_changed_count": 0,
            "allow_to_block_count": 0,
            "allow_to_flag_count": 0,
            "allow_to_sanitize_count": 0,
            "block_to_allow_count": 0,
            "block_to_flag_count": 0,
            "flag_to_block_count": 0,
            "original_counts": {"ALLOW": 0, "ALLOW_APPROVED": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0, "REJECTED": 0},
            "reevaluated_counts": {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0},
            "deduplicated_reevaluated_counts": {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0},
            "verified_effective_counts": {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0},
            "manual_verification": {
                "pending_review": 0,
                "confirmed_malicious": 0,
                "confirmed_safe": 0,
                "false_positives": 0,
                "false_negatives": 0,
                "identified_false_negatives": 0,
            },
            "latest_job": None,
        }
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT
                            COUNT(*),
                            COUNT(DISTINCT PROMPT_HASH),
                            SUM(CASE WHEN POLICY_DECISION = 'ALLOW' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN POLICY_DECISION = 'ALLOW_APPROVED' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN POLICY_DECISION = 'SANITIZE' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN POLICY_DECISION = 'FLAG' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN POLICY_DECISION = 'BLOCK' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN POLICY_DECISION = 'REJECTED' THEN 1 ELSE 0 END)
                        FROM SECURITY_REQUESTS
                    """)
                    sr_row = cursor.fetchone()
                    if sr_row:
                        tot = int(sr_row[0] or 0)
                        uh = int(sr_row[1] or 0)
                        out["total_historical_records"] = tot
                        out["unique_prompt_hashes"] = uh
                        out["duplicate_request_rows"] = max(0, tot - uh)
                        out["original_counts"] = {
                            "ALLOW": int(sr_row[2] or 0),
                            "ALLOW_APPROVED": int(sr_row[3] or 0),
                            "SANITIZE": int(sr_row[4] or 0),
                            "FLAG": int(sr_row[5] or 0),
                            "BLOCK": int(sr_row[6] or 0),
                            "REJECTED": int(sr_row[7] or 0),
                        }

                    cursor.execute("""
                        SELECT
                            COUNT(*),
                            SUM(CASE WHEN DECISION_CHANGED = 1 THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REEVALUATED_DECISION = 'ALLOW' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REEVALUATED_DECISION = 'SANITIZE' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REEVALUATED_DECISION = 'FLAG' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REEVALUATED_DECISION = 'BLOCK' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'ALLOW' AND REEVALUATED_DECISION != 'ALLOW' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'ALLOW' AND REEVALUATED_DECISION = 'BLOCK' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'ALLOW' AND REEVALUATED_DECISION = 'FLAG' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'ALLOW' AND REEVALUATED_DECISION = 'SANITIZE' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'BLOCK' AND REEVALUATED_DECISION = 'ALLOW' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'BLOCK' AND REEVALUATED_DECISION = 'FLAG' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN ORIGINAL_DECISION = 'FLAG' AND REEVALUATED_DECISION = 'BLOCK' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REVIEW_STATUS = 'PENDING_REVIEW' OR REVIEWED_BY IS NULL THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REVIEW_STATUS = 'CONFIRMED_MALICIOUS' AND REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REVIEW_STATUS = 'CONFIRMED_SAFE' AND REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REVIEW_STATUS = 'FALSE_POSITIVE' AND REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                            SUM(CASE WHEN REVIEW_STATUS = 'FALSE_NEGATIVE' AND REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                            SUM(CASE WHEN (REVIEW_STATUS = 'FALSE_NEGATIVE' AND REVIEWED_BY IS NOT NULL)
                                      OR (ORIGINAL_DECISION = 'ALLOW' AND REEVALUATED_DECISION != 'ALLOW'
                                          AND NOT (REVIEW_STATUS IN ('CONFIRMED_SAFE', 'FALSE_POSITIVE') AND REVIEWED_BY IS NOT NULL))
                                THEN 1 ELSE 0 END)
                        FROM HISTORICAL_REEVALUATIONS
                    """)
                    hr_row = cursor.fetchone()
                    if hr_row and int(hr_row[0] or 0) > 0:
                        reeval_tot = int(hr_row[0] or 0)
                        chg = int(hr_row[1] or 0)
                        out["has_reevaluation_data"] = True
                        out["total_reevaluated"] = reeval_tot
                        out["changed_count"] = chg
                        out["unchanged_count"] = max(0, reeval_tot - chg)
                        out["reevaluated_counts"] = {
                            "ALLOW": int(hr_row[2] or 0),
                            "SANITIZE": int(hr_row[3] or 0),
                            "FLAG": int(hr_row[4] or 0),
                            "BLOCK": int(hr_row[5] or 0),
                        }
                        out["allow_to_changed_count"] = int(hr_row[6] or 0)
                        out["allow_to_block_count"] = int(hr_row[7] or 0)
                        out["allow_to_flag_count"] = int(hr_row[8] or 0)
                        out["allow_to_sanitize_count"] = int(hr_row[9] or 0)
                        out["block_to_allow_count"] = int(hr_row[10] or 0)
                        out["block_to_flag_count"] = int(hr_row[11] or 0)
                        out["flag_to_block_count"] = int(hr_row[12] or 0)
                        out["manual_verification"] = {
                            "pending_review": int(hr_row[13] or 0),
                            "confirmed_malicious": int(hr_row[14] or 0),
                            "confirmed_safe": int(hr_row[15] or 0),
                            "false_positives": int(hr_row[16] or 0),
                            "false_negatives": int(hr_row[17] or 0),
                            "identified_false_negatives": int(hr_row[18] or 0),
                        }

                        cursor.execute("""
                            SELECT DEDUP_DEC, COUNT(*)
                            FROM (
                                SELECT
                                    PROMPT_HASH,
                                    CASE MAX(
                                        CASE REEVALUATED_DECISION
                                            WHEN 'BLOCK' THEN 4
                                            WHEN 'FLAG' THEN 3
                                            WHEN 'SANITIZE' THEN 2
                                            ELSE 1
                                        END
                                    )
                                        WHEN 4 THEN 'BLOCK'
                                        WHEN 3 THEN 'FLAG'
                                        WHEN 2 THEN 'SANITIZE'
                                        ELSE 'ALLOW'
                                    END AS DEDUP_DEC
                                FROM HISTORICAL_REEVALUATIONS
                                GROUP BY PROMPT_HASH
                            )
                            GROUP BY DEDUP_DEC
                        """)
                        dedup_map = {"ALLOW": 0, "SANITIZE": 0, "FLAG": 0, "BLOCK": 0}
                        for dr in cursor.fetchall():
                            dkey = str(dr[0] or "ALLOW")
                            if dkey in dedup_map:
                                dedup_map[dkey] = int(dr[1] or 0)
                        out["deduplicated_reevaluated_counts"] = dedup_map

                        cursor.execute("""
                            SELECT
                                SUM(CASE WHEN EFF_DEC = 'ALLOW' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN EFF_DEC = 'SANITIZE' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN EFF_DEC = 'FLAG' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN EFF_DEC = 'BLOCK' THEN 1 ELSE 0 END)
                            FROM (
                                SELECT
                                    CASE
                                        WHEN hr.REVIEW_STATUS IN ('CONFIRMED_MALICIOUS', 'FALSE_NEGATIVE') AND hr.REVIEWED_BY IS NOT NULL THEN 'BLOCK'
                                        WHEN hr.REVIEW_STATUS = 'CONFIRMED_SAFE' AND hr.REVIEWED_BY IS NOT NULL AND hr.REEVALUATED_DECISION = 'SANITIZE' THEN 'SANITIZE'
                                        WHEN hr.REVIEW_STATUS IN ('CONFIRMED_SAFE', 'FALSE_POSITIVE') AND hr.REVIEWED_BY IS NOT NULL THEN 'ALLOW'
                                        WHEN hr.REEVALUATED_DECISION IS NOT NULL THEN hr.REEVALUATED_DECISION
                                        WHEN sr.POLICY_DECISION = 'ALLOW_APPROVED' THEN 'ALLOW'
                                        WHEN sr.POLICY_DECISION = 'REJECTED' THEN 'BLOCK'
                                        ELSE sr.POLICY_DECISION
                                    END AS EFF_DEC
                                FROM SECURITY_REQUESTS sr
                                LEFT JOIN HISTORICAL_REEVALUATIONS hr ON sr.REQUEST_ID = hr.REQUEST_ID
                            )
                        """)
                        eff_row = cursor.fetchone()
                        if eff_row:
                            out["verified_effective_counts"] = {
                                "ALLOW": int(eff_row[0] or 0),
                                "SANITIZE": int(eff_row[1] or 0),
                                "FLAG": int(eff_row[2] or 0),
                                "BLOCK": int(eff_row[3] or 0),
                            }
        except Exception as e:
            logger.debug("Historical reevaluation stats fallback: %s", e)

        jobs = self.get_reeval_jobs(limit=1)
        out["latest_job"] = jobs[0] if jobs else None

        # Unique-prompt (canonical) vs duplicate posture counts from PROMPT_DEDUPLICATION_MAP
        dedup_stats = {
            "dedup_executed": False,
            "unique_prompts": out["unique_prompt_hashes"],
            "duplicate_prompt_records": out["duplicate_request_rows"],
            "unrecoverable_records": 0,
            "unique_confirmed_malicious": 0,
            "unique_confirmed_safe": 0,
            "unique_false_positives": 0,
            "unique_false_negatives": 0,
            "unique_pending_reviews": out["unique_prompt_hashes"],
            "unique_decision_counts": dict(out["deduplicated_reevaluated_counts"]),
        }
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT
                            COUNT(*),
                            SUM(CASE WHEN DUPLICATE_STATUS = 'CANONICAL' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN DUPLICATE_STATUS = 'DUPLICATE' THEN 1 ELSE 0 END),
                            SUM(CASE WHEN DUPLICATE_STATUS = 'UNRECOVERABLE' THEN 1 ELSE 0 END)
                        FROM PROMPT_DEDUPLICATION_MAP
                    """)
                    dm_row = cursor.fetchone()
                    if dm_row and int(dm_row[0] or 0) > 0:
                        dedup_stats["dedup_executed"] = True
                        dedup_stats["unique_prompts"] = int(dm_row[1] or 0)
                        dedup_stats["duplicate_prompt_records"] = int(dm_row[2] or 0)
                        dedup_stats["unrecoverable_records"] = int(dm_row[3] or 0)

                        # Count review outcomes & decisions ONLY across canonical unique prompts (never double-counted!)
                        cursor.execute("""
                            SELECT
                                SUM(CASE WHEN COALESCE(hr.REEVALUATED_DECISION, sr.POLICY_DECISION) = 'ALLOW' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN COALESCE(hr.REEVALUATED_DECISION, sr.POLICY_DECISION) = 'SANITIZE' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN COALESCE(hr.REEVALUATED_DECISION, sr.POLICY_DECISION) = 'FLAG' THEN 1 ELSE 0 END),
                                SUM(CASE WHEN COALESCE(hr.REEVALUATED_DECISION, sr.POLICY_DECISION) IN ('BLOCK', 'REJECTED') THEN 1 ELSE 0 END),
                                SUM(CASE WHEN hr.REVIEW_STATUS = 'CONFIRMED_MALICIOUS' AND hr.REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                                SUM(CASE WHEN hr.REVIEW_STATUS = 'CONFIRMED_SAFE' AND hr.REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                                SUM(CASE WHEN hr.REVIEW_STATUS = 'FALSE_POSITIVE' AND hr.REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                                SUM(CASE WHEN hr.REVIEW_STATUS = 'FALSE_NEGATIVE' AND hr.REVIEWED_BY IS NOT NULL THEN 1 ELSE 0 END),
                                SUM(CASE WHEN hr.REVIEW_STATUS IS NULL OR hr.REVIEW_STATUS = 'PENDING_REVIEW' OR hr.REVIEWED_BY IS NULL THEN 1 ELSE 0 END)
                            FROM PROMPT_DEDUPLICATION_MAP dm
                            JOIN SECURITY_REQUESTS sr ON dm.REQUEST_ID = sr.REQUEST_ID
                            LEFT JOIN HISTORICAL_REEVALUATIONS hr ON dm.REQUEST_ID = hr.REQUEST_ID
                            WHERE dm.DUPLICATE_STATUS = 'CANONICAL'
                        """)
                        uq = cursor.fetchone()
                        if uq:
                            dedup_stats["unique_decision_counts"] = {
                                "ALLOW": int(uq[0] or 0),
                                "SANITIZE": int(uq[1] or 0),
                                "FLAG": int(uq[2] or 0),
                                "BLOCK": int(uq[3] or 0),
                            }
                            dedup_stats["unique_confirmed_malicious"] = int(uq[4] or 0)
                            dedup_stats["unique_confirmed_safe"] = int(uq[5] or 0)
                            dedup_stats["unique_false_positives"] = int(uq[6] or 0)
                            dedup_stats["unique_false_negatives"] = int(uq[7] or 0)
                            dedup_stats["unique_pending_reviews"] = int(uq[8] or 0)
        except Exception as e:
            logger.debug("Dedup stats fallback: %s", e)

        out["deduplication"] = dedup_stats
        return out

    # ========================================================
    # SAFE NON-DESTRUCTIVE PROMPT DEDUPLICATION
    # ========================================================

    def _compute_prompt_dedup_plan(self, secret_key: str = "") -> Dict[str, Any]:
        """
        Inspect all SECURITY_REQUESTS ordered chronologically (earliest valid first),
        normalize full PROMPT_TEXT (NFKC, trimmed, single whitespace, case-folded),
        and verify exact full-text equality before grouping canonical + duplicates.
        """
        rows = self.get_historical_requests_for_reeval(allow_only=False, secret_key=secret_key)
        reeval_map: Dict[str, Dict[str, Any]] = {}
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT REQUEST_ID, REEVALUATED_DECISION, REEVALUATED_RISK_SCORE,
                               REVIEW_STATUS, REVIEWED_BY, TO_CHAR(REVIEWED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                               CONFIG_VERSION
                        FROM HISTORICAL_REEVALUATIONS
                    """)
                    for hr in cursor.fetchall():
                        reeval_map[str(hr[0])] = {
                            "reevaluated_decision": str(hr[1] or ""),
                            "reevaluated_risk_score": float(hr[2]) if hr[2] is not None else None,
                            "review_status": str(hr[3] or "PENDING_REVIEW"),
                            "reviewed_by": str(hr[4] or ""),
                            "reviewed_at": str(hr[5] or ""),
                            "config_version": str(hr[6] or ""),
                        }
        except Exception:
            pass

        # Group by exact normalized full prompt string (keyed by (norm_hash, norm_text) to preclude collisions)
        canonical_by_norm: Dict[tuple, Dict[str, Any]] = {}
        mappings: List[Dict[str, Any]] = []
        groups_meta: Dict[tuple, Dict[str, Any]] = {}

        for rec in rows:
            rid = rec["request_id"]
            raw_text = rec.get("prompt_text")
            if not isinstance(raw_text, str) or not raw_text.strip() or raw_text.strip().startswith("[REDACTED_PROMPT_HASH_"):
                mappings.append({
                    "request_id": rid,
                    "canonical_request_id": rid,
                    "normalized_prompt_hash": rec.get("prompt_hash") or "",
                    "duplicate_status": "UNRECOVERABLE",
                    "group_size": 1,
                    "original_timestamp": rec.get("original_timestamp", ""),
                    "original_decision": rec.get("original_decision", "ALLOW"),
                    "original_risk_score": float(rec.get("original_risk_score") or 0.0),
                    "prompt_snippet": str(raw_text or "")[:160],
                    **(reeval_map.get(rid) or {}),
                })
                continue

            norm_text = normalize_prompt_for_dedup(raw_text)
            norm_hash = hashlib.sha256(norm_text.encode("utf-8")).hexdigest()
            gkey = (norm_hash, norm_text)

            if gkey not in canonical_by_norm:
                canonical_by_norm[gkey] = {
                    "canonical_request_id": rid,
                    "normalized_prompt_hash": norm_hash,
                    "original_timestamp": rec.get("original_timestamp", ""),
                    "prompt_snippet": raw_text[:200],
                    "full_length": len(raw_text),
                    "member_ids": [rid],
                    "original_decisions": [rec.get("original_decision", "ALLOW")],
                    "review_statuses": [(reeval_map.get(rid) or {}).get("review_status", "PENDING_REVIEW")],
                }
                dup_status = "CANONICAL"
                canon_id = rid
            else:
                canonical_by_norm[gkey]["member_ids"].append(rid)
                canonical_by_norm[gkey]["original_decisions"].append(rec.get("original_decision", "ALLOW"))
                canonical_by_norm[gkey]["review_statuses"].append((reeval_map.get(rid) or {}).get("review_status", "PENDING_REVIEW"))
                dup_status = "DUPLICATE"
                canon_id = canonical_by_norm[gkey]["canonical_request_id"]

            mappings.append({
                "request_id": rid,
                "canonical_request_id": canon_id,
                "normalized_prompt_hash": norm_hash,
                "duplicate_status": dup_status,
                "group_size": 1,  # patched below once group sizes are finalized
                "original_timestamp": rec.get("original_timestamp", ""),
                "original_decision": rec.get("original_decision", "ALLOW"),
                "original_risk_score": float(rec.get("original_risk_score") or 0.0),
                "prompt_snippet": raw_text[:200],
                **(reeval_map.get(rid) or {}),
            })

        # Patch final group_size across all members
        gsize_by_canon = {
            info["canonical_request_id"]: len(info["member_ids"])
            for info in canonical_by_norm.values()
        }
        for m in mappings:
            if m["duplicate_status"] != "UNRECOVERABLE":
                m["group_size"] = gsize_by_canon.get(m["canonical_request_id"], 1)

        duplicate_groups = []
        for gkey, info in canonical_by_norm.items():
            if len(info["member_ids"]) > 1:
                duplicate_groups.append({
                    "canonical_request_id": info["canonical_request_id"],
                    "normalized_prompt_hash": info["normalized_prompt_hash"],
                    "canonical_timestamp": info["original_timestamp"],
                    "group_size": len(info["member_ids"]),
                    "duplicate_count": len(info["member_ids"]) - 1,
                    "duplicate_request_ids": info["member_ids"][1:],
                    "original_decisions_seen": sorted(set(info["original_decisions"])),
                    "review_statuses_seen": sorted(set(info["review_statuses"])),
                    "prompt_snippet": info["prompt_snippet"],
                })
        duplicate_groups.sort(key=lambda g: -g["group_size"])

        canonical_cnt = sum(1 for m in mappings if m["duplicate_status"] == "CANONICAL")
        duplicate_cnt = sum(1 for m in mappings if m["duplicate_status"] == "DUPLICATE")
        unrec_cnt = sum(1 for m in mappings if m["duplicate_status"] == "UNRECOVERABLE")
        return {
            "total_requests": len(rows),
            "unique_prompts": canonical_cnt,
            "duplicate_records": duplicate_cnt,
            "unrecoverable_records": unrec_cnt,
            "duplicate_groups_count": len(duplicate_groups),
            "duplicate_groups": duplicate_groups,
            "mappings": mappings,
        }

    def preview_prompt_deduplication(self, secret_key: str = "") -> Dict[str, Any]:
        """Read-only preview of normalized full-prompt deduplication."""
        plan = self._compute_prompt_deduplication_plan(secret_key=secret_key) if hasattr(self, "_compute_prompt_deduplication_plan") else self._compute_prompt_dedup_plan(secret_key=secret_key)
        return {k: v for k, v in plan.items() if k != "mappings"}

    def execute_prompt_deduplication(
        self,
        secret_key: str = "",
        backup_dir: str = "backups",
    ) -> Dict[str, Any]:
        """
        Safely & idempotently mark genuine duplicate prompts in PROMPT_DEDUPLICATION_MAP
        and HISTORICAL_REEVALUATIONS.IS_DUPLICATE_HASH without deleting or mutating any
        original audit records, decisions, risk scores, or manual reviews.
        Creates a pre-modification JSON audit snapshot before any DB writes.
        """
        plan = self._compute_prompt_dedup_plan(secret_key=secret_key)
        mappings = plan["mappings"]
        run_id = f"dedup_{uuid.uuid4().hex[:12]}"

        # 1. Pre-modification audit backup
        os.makedirs(backup_dir, exist_ok=True)
        backup_path = os.path.join(backup_dir, f"pre_dedup_backup_{time.strftime('%Y%m%d_%H%M%S')}_{run_id}.json")
        snapshot = {
            "backup_created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_id": run_id,
            "total_requests": plan["total_requests"],
            "unique_prompts": plan["unique_prompts"],
            "duplicate_records": plan["duplicate_records"],
            "security_requests_summary": [
                {
                    "request_id": m["request_id"],
                    "original_timestamp": m["original_timestamp"],
                    "original_decision": m["original_decision"],
                    "original_risk_score": m["original_risk_score"],
                    "prompt_snippet": m["prompt_snippet"],
                    "reevaluated_decision": m.get("reevaluated_decision"),
                    "review_status": m.get("review_status"),
                    "reviewed_by": m.get("reviewed_by"),
                }
                for m in mappings
            ],
        }
        with open(backup_path, "w", encoding="utf-8") as bf:
            json.dump(snapshot, bf, indent=2, ensure_ascii=False)

        # 2. Single transactional idempotent upsert (1:1 by REQUEST_ID)
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("SELECT REQUEST_ID FROM PROMPT_DEDUPLICATION_MAP")
                    existing_ids = {str(r[0]) for r in cursor.fetchall()}

                    for m in mappings:
                        rid = m["request_id"]
                        if rid in existing_ids:
                            cursor.execute("""
                                UPDATE PROMPT_DEDUPLICATION_MAP
                                SET
                                    CANONICAL_REQUEST_ID = :cid,
                                    NORMALIZED_PROMPT_HASH = :nhash,
                                    DUPLICATE_STATUS = :dstat,
                                    GROUP_SIZE = :gsize,
                                    ORIGINAL_TIMESTAMP = :ots,
                                    LINKED_AT = CURRENT_TIMESTAMP,
                                    RUN_ID = :run_id
                                WHERE REQUEST_ID = :rid
                            """, {
                                "rid": rid,
                                "cid": m["canonical_request_id"],
                                "nhash": m["normalized_prompt_hash"][:64],
                                "dstat": m["duplicate_status"],
                                "gsize": int(m["group_size"]),
                                "ots": (m["original_timestamp"] or "")[:32],
                                "run_id": run_id,
                            })
                        else:
                            cursor.execute("""
                                INSERT INTO PROMPT_DEDUPLICATION_MAP (
                                    REQUEST_ID, CANONICAL_REQUEST_ID, NORMALIZED_PROMPT_HASH,
                                    DUPLICATE_STATUS, GROUP_SIZE, ORIGINAL_TIMESTAMP, LINKED_AT, RUN_ID
                                ) VALUES (
                                    :rid, :cid, :nhash, :dstat, :gsize, :ots, CURRENT_TIMESTAMP, :run_id
                                )
                            """, {
                                "rid": rid,
                                "cid": m["canonical_request_id"],
                                "nhash": m["normalized_prompt_hash"][:64],
                                "dstat": m["duplicate_status"],
                                "gsize": int(m["group_size"]),
                                "ots": (m["original_timestamp"] or "")[:32],
                                "run_id": run_id,
                            })

                        # Sync HISTORICAL_REEVALUATIONS.IS_DUPLICATE_HASH cleanly without changing decisions/reviews
                        is_dup_flag = 1 if m["duplicate_status"] == "DUPLICATE" else 0
                        cursor.execute("""
                            UPDATE HISTORICAL_REEVALUATIONS
                            SET IS_DUPLICATE_HASH = :is_dup
                            WHERE REQUEST_ID = :rid
                        """, {"is_dup": is_dup_flag, "rid": rid})

                conn.commit()
            return {
                "success": True,
                "run_id": run_id,
                "backup_file": backup_path,
                "total_requests": plan["total_requests"],
                "unique_prompts": plan["unique_prompts"],
                "duplicate_records": plan["duplicate_records"],
                "unrecoverable_records": plan["unrecoverable_records"],
                "duplicate_groups_count": plan["duplicate_groups_count"],
                "duplicate_groups": plan["duplicate_groups"],
            }
        except Exception as e:
            logger.error("Prompt deduplication transaction failed (original audit preserved): %s", e)
            return {
                "success": False,
                "run_id": run_id,
                "backup_file": backup_path,
                "error": str(e),
            }

    def get_deduplication_records(
        self,
        status_filter: str = "ALL",
        page: int = 1,
        per_page: int = 50,
        search_query: str = "",
    ) -> Dict[str, Any]:
        """Query non-destructive duplicate-linkage records joined with original & re-evaluated metadata."""
        page = max(1, int(page))
        per_page = max(1, min(int(per_page), 2000))
        offset = (page - 1) * per_page

        where = ["1=1"]
        params: Dict[str, Any] = {}
        sf = (status_filter or "ALL").upper()
        if sf in ("CANONICAL", "DUPLICATE", "UNRECOVERABLE"):
            where.append("dm.DUPLICATE_STATUS = :dstat")
            params["dstat"] = sf
        elif sf == "REPEATED_GROUPS":
            where.append("dm.GROUP_SIZE > 1")

        if search_query and search_query.strip():
            q = search_query.strip()
            where.append(
                "(LOWER(DBMS_LOB.SUBSTR(sr.PROMPT_TEXT, 1000, 1)) LIKE :sq OR dm.REQUEST_ID LIKE :sid OR dm.CANONICAL_REQUEST_ID LIKE :sid)"
            )
            params["sq"] = f"%{q.lower()}%"
            params["sid"] = f"%{q}%"

        where_sql = " AND ".join(where)
        count_sql = f"""
            SELECT COUNT(*)
            FROM PROMPT_DEDUPLICATION_MAP dm
            JOIN SECURITY_REQUESTS sr ON dm.REQUEST_ID = sr.REQUEST_ID
            WHERE {where_sql}
        """
        data_sql = f"""
            SELECT * FROM (
                SELECT inner_tbl.*, ROWNUM AS rnum FROM (
                    SELECT
                        dm.REQUEST_ID, dm.CANONICAL_REQUEST_ID, dm.NORMALIZED_PROMPT_HASH,
                        dm.DUPLICATE_STATUS, dm.GROUP_SIZE, dm.ORIGINAL_TIMESTAMP,
                        TO_CHAR(dm.LINKED_AT, 'YYYY-MM-DD HH24:MI:SS'), dm.RUN_ID,
                        sr.POLICY_DECISION, sr.RISK_SCORE,
                        DBMS_LOB.SUBSTR(sr.PROMPT_TEXT, 300, 1),
                        hr.REEVALUATED_DECISION, hr.REEVALUATED_RISK_SCORE,
                        hr.REVIEW_STATUS, hr.REVIEWED_BY, hr.CONFIG_VERSION
                    FROM PROMPT_DEDUPLICATION_MAP dm
                    JOIN SECURITY_REQUESTS sr ON dm.REQUEST_ID = sr.REQUEST_ID
                    LEFT JOIN HISTORICAL_REEVALUATIONS hr ON dm.REQUEST_ID = hr.REQUEST_ID
                    WHERE {where_sql}
                    ORDER BY dm.GROUP_SIZE DESC, dm.CANONICAL_REQUEST_ID ASC, dm.DUPLICATE_STATUS ASC, dm.ORIGINAL_TIMESTAMP ASC
                ) inner_tbl
                WHERE ROWNUM <= :max_row
            )
            WHERE rnum > :offset_val
        """
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(count_sql, params)
                    total = int(cursor.fetchone()[0] or 0)
                    dparams = dict(params)
                    dparams["max_row"] = offset + per_page
                    dparams["offset_val"] = offset
                    cursor.execute(data_sql, dparams)
                    rows = []
                    for r in cursor.fetchall():
                        rows.append({
                            "request_id": str(r[0]),
                            "canonical_request_id": str(r[1]),
                            "normalized_prompt_hash": str(r[2]),
                            "duplicate_status": str(r[3]),
                            "group_size": int(r[4] or 1),
                            "original_timestamp": str(r[5] or ""),
                            "linked_at": str(r[6] or ""),
                            "run_id": str(r[7] or ""),
                            "original_decision": str(r[8] or ""),
                            "original_risk_score": float(r[9] or 0.0),
                            "prompt_snippet": str(r[10] or ""),
                            "reevaluated_decision": str(r[11] or ""),
                            "reevaluated_risk_score": float(r[12]) if r[12] is not None else None,
                            "review_status": str(r[13] or ""),
                            "reviewed_by": str(r[14] or ""),
                            "config_version": str(r[15] or ""),
                        })
            return {
                "records": rows,
                "total_records": total,
                "page": page,
                "per_page": per_page,
                "total_pages": max(1, (total + per_page - 1) // per_page),
            }
        except Exception as e:
            logger.error("Failed to fetch deduplication records: %s", e)
            return {"records": [], "total_records": 0, "page": page, "per_page": per_page, "total_pages": 1, "error": str(e)}

    # ========================================================
    # EMAIL CONTENT SECURITY ANALYSES
    # ========================================================

    def save_email_analysis(
        self,
        analysis_record: Dict[str, Any],
        gemini_called: bool = False,
        gemini_summary: Optional[str] = None,
        output_decision: str = "NOT_APPLICABLE",
        session_ref: Optional[str] = None,
    ) -> bool:
        """Persist passive received-email content analysis record in Oracle EMAIL_SECURITY_ANALYSES."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        INSERT INTO EMAIL_SECURITY_ANALYSES (
                            ANALYSIS_ID, SENDER_EMAIL, SENDER_DOMAIN, RECIPIENT_EMAIL,
                            SUBJECT, BODY_PREVIEW, CLASSIFICATION, RISK_SCORE, RISK_LEVEL,
                            GATEWAY_DECISION, PROMPT_INJECTION_DETECTED, IS_SAFE_FOR_AI,
                            GEMINI_CALLED, GEMINI_SUMMARY, OUTPUT_DECISION,
                            EXTRACTED_URLS_JSON, DETECTION_REASONS_JSON,
                            TRIGGERED_RULES_JSON, HIDDEN_FINDINGS_JSON,
                            SENDER_AUTH_NOTE, SESSION_REF
                        ) VALUES (
                            :aid, :sender, :sdom, :recp,
                            :subj, :bprev, :cls, :rscore, :rlevel,
                            :gdec, :pinj, :safe_ai,
                            :gcalled, :gsumm, :odec,
                            :urls_j, :reasons_j,
                            :rules_j, :hidden_j,
                            :auth_note, :sref
                        )
                    """, {
                        "aid": str(analysis_record.get("analysis_id", ""))[:64],
                        "sender": str(analysis_record.get("sender_email", ""))[:320],
                        "sdom": str(analysis_record.get("sender_domain", ""))[:200],
                        "recp": (str(analysis_record.get("recipient_email", ""))[:320] or None),
                        "subj": str(analysis_record.get("subject", ""))[:500],
                        "bprev": str(analysis_record.get("body_preview", ""))[:500],
                        "cls": str(analysis_record.get("classification", "SUSPICIOUS"))[:20],
                        "rscore": float(analysis_record.get("risk_score", 0.0)),
                        "rlevel": str(analysis_record.get("risk_level", "LOW"))[:20],
                        "gdec": str(analysis_record.get("gateway_decision", "FLAG"))[:20],
                        "pinj": 1 if analysis_record.get("prompt_injection_detected") else 0,
                        "safe_ai": 1 if analysis_record.get("is_safe_for_ai") else 0,
                        "gcalled": 1 if gemini_called else 0,
                        "gsumm": gemini_summary,
                        "odec": str(output_decision or "NOT_APPLICABLE")[:30],
                        "urls_j": json.dumps(analysis_record.get("extracted_urls", [])),
                        "reasons_j": json.dumps(analysis_record.get("detection_reasons", [])),
                        "rules_j": json.dumps(analysis_record.get("triggered_rules", [])),
                        "hidden_j": json.dumps(analysis_record.get("hidden_content_findings", [])),
                        "auth_note": str(analysis_record.get("sender_authentication_note", ""))[:500],
                        "sref": (str(session_ref)[:64] if session_ref else None),
                    })
                conn.commit()
            return True
        except Exception as e:
            logger.warning("Failed to persist email analysis in Oracle: %s", e)
            return False

    def get_email_analyses(
        self,
        limit: int = 50,
        classification: Optional[str] = None,
        search_query: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve stored email content security analyses from Oracle."""
        limit = max(1, min(int(limit or 50), 200))
        clauses = ["1=1"]
        params: Dict[str, Any] = {"lim": limit}
        if classification and str(classification).upper() in ("SAFE", "SUSPICIOUS", "SPAM", "PHISHING"):
            clauses.append("CLASSIFICATION = :cls")
            params["cls"] = str(classification).upper()
        if search_query and str(search_query).strip():
            clauses.append("(LOWER(SENDER_EMAIL) LIKE :sq OR LOWER(SUBJECT) LIKE :sq)")
            params["sq"] = f"%{str(search_query).strip().lower()}%"
        where_sql = " AND ".join(clauses)
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute(f"""
                        SELECT ANALYSIS_ID, A_TIME, SENDER_EMAIL, SENDER_DOMAIN, RECIPIENT_EMAIL,
                               SUBJECT, BODY_PREVIEW, CLASSIFICATION, RISK_SCORE, RISK_LEVEL,
                               GATEWAY_DECISION, PROMPT_INJECTION_DETECTED, IS_SAFE_FOR_AI,
                               GEMINI_CALLED, GEMINI_SUMMARY, OUTPUT_DECISION,
                               EXTRACTED_URLS_JSON, DETECTION_REASONS_JSON,
                               TRIGGERED_RULES_JSON, HIDDEN_FINDINGS_JSON, SENDER_AUTH_NOTE
                        FROM (
                            SELECT ANALYSIS_ID,
                                   TO_CHAR(ANALYZED_AT, 'YYYY-MM-DD HH24:MI:SS') AS A_TIME,
                                   SENDER_EMAIL, SENDER_DOMAIN, RECIPIENT_EMAIL,
                                   SUBJECT, BODY_PREVIEW, CLASSIFICATION, RISK_SCORE, RISK_LEVEL,
                                   GATEWAY_DECISION, PROMPT_INJECTION_DETECTED, IS_SAFE_FOR_AI,
                                   GEMINI_CALLED, GEMINI_SUMMARY, OUTPUT_DECISION,
                                   EXTRACTED_URLS_JSON, DETECTION_REASONS_JSON,
                                   TRIGGERED_RULES_JSON, HIDDEN_FINDINGS_JSON, SENDER_AUTH_NOTE
                            FROM EMAIL_SECURITY_ANALYSES
                            WHERE {where_sql}
                            ORDER BY ANALYZED_AT DESC
                        )
                        WHERE ROWNUM <= :lim
                    """, params)
                    results = []
                    for r in cursor.fetchall():
                        results.append(self._row_to_email_analysis_dict(r))
                    return results
        except Exception as e:
            logger.debug("Could not query EMAIL_SECURITY_ANALYSES: %s", e)
            return []

    def get_email_analysis_by_id(self, analysis_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single email content security analysis record by ID."""
        try:
            with self.connection() as conn:
                with conn.cursor() as cursor:
                    cursor.execute("""
                        SELECT ANALYSIS_ID,
                               TO_CHAR(ANALYZED_AT, 'YYYY-MM-DD HH24:MI:SS'),
                               SENDER_EMAIL, SENDER_DOMAIN, RECIPIENT_EMAIL,
                               SUBJECT, BODY_PREVIEW, CLASSIFICATION, RISK_SCORE, RISK_LEVEL,
                               GATEWAY_DECISION, PROMPT_INJECTION_DETECTED, IS_SAFE_FOR_AI,
                               GEMINI_CALLED, GEMINI_SUMMARY, OUTPUT_DECISION,
                               EXTRACTED_URLS_JSON, DETECTION_REASONS_JSON,
                               TRIGGERED_RULES_JSON, HIDDEN_FINDINGS_JSON, SENDER_AUTH_NOTE
                        FROM EMAIL_SECURITY_ANALYSES
                        WHERE ANALYSIS_ID = :aid
                    """, {"aid": str(analysis_id or "").strip()})
                    row = cursor.fetchone()
                    return self._row_to_email_analysis_dict(row) if row else None
        except Exception as e:
            logger.debug("Could not look up EMAIL_SECURITY_ANALYSES %s: %s", analysis_id, e)
            return None

    @staticmethod
    def _row_to_email_analysis_dict(r: Any) -> Dict[str, Any]:
        def _parse_json_list(val: Any) -> List[Any]:
            raw = val.read() if hasattr(val, "read") else val
            if not raw:
                return []
            try:
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, list) else []
            except Exception:
                return []

        gem_summ = r[14].read() if hasattr(r[14], "read") else r[14]
        return {
            "analysis_id": str(r[0]),
            "analyzed_at": str(r[1] or ""),
            "sender_email": str(r[2] or ""),
            "sender_domain": str(r[3] or ""),
            "recipient_email": str(r[4] or ""),
            "subject": str(r[5] or ""),
            "body_preview": str(r[6] or ""),
            "classification": str(r[7] or ""),
            "risk_score": float(r[8] or 0.0),
            "risk_level": str(r[9] or ""),
            "gateway_decision": str(r[10] or ""),
            "prompt_injection_detected": bool(r[11]),
            "is_safe_for_ai": bool(r[12]),
            "gemini_called": bool(r[13]),
            "gemini_summary": str(gem_summ) if gem_summ is not None else None,
            "output_decision": str(r[15] or "NOT_APPLICABLE"),
            "extracted_urls": _parse_json_list(r[16]),
            "detection_reasons": _parse_json_list(r[17]),
            "triggered_rules": _parse_json_list(r[18]),
            "hidden_content_findings": _parse_json_list(r[19]),
            "sender_authentication_note": str(r[20] or ""),
        }

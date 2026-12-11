import os
import sqlite3
from pathlib import Path
from urllib.parse import urlparse


class Database:
    def __init__(self, database_url):
        self.database_url = database_url
        self.initialized = False
        if database_url.startswith("postgres://"):
            database_url = "postgresql://" + database_url[len("postgres://"):]
            self.database_url = database_url
        self.is_postgres = database_url.startswith(("postgres://", "postgresql://"))
        if database_url.startswith("sqlite"):
            raw = database_url.split("sqlite:///", 1)[-1]
            if raw.startswith("////"):
                raw = raw[1:]
            if raw and not raw.startswith(":"):
                self.sqlite_path = str(Path(raw).resolve())
            else:
                self.sqlite_path = ":memory:"

    def initialize(self):
        if self.initialized:
            return
        connection = self.connect()
        if self.is_postgres:
            cursor = connection.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    username TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS history (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id),
                    tool TEXT NOT NULL,
                    target TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER,
                    action TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS notifications (
                    id SERIAL PRIMARY KEY,
                    user_id INTEGER,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    is_read BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
            """)
            connection.commit()
            cursor.close()
            connection.close()
        else:
            connection.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                tool TEXT NOT NULL,
                target TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
        """)
            connection.commit()
            connection.close()
        self.initialized = True

    def connect(self):
        if self.is_postgres:
            import psycopg
            from psycopg.rows import dict_row
            connection = psycopg.connect(self.database_url, row_factory=dict_row)
        else:
            connection = sqlite3.connect(self.sqlite_path)
            connection.row_factory = sqlite3.Row
        return connection

    def execute(self, connection, sql, params=()):
        if self.is_postgres:
            sql = sql.replace("?", "%s")
        return connection.execute(sql, params)

    def fetch_scalar(self, connection, sql, params=()):
        row = self.execute(connection, sql, params).fetchone()
        if isinstance(row, dict):
            return next(iter(row.values()))
        return row[0]

    def get_user(self, user_id):
        with self.connect() as connection:
            return self.execute(connection, "SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

    def get_user_by_email(self, email):
        with self.connect() as connection:
            return self.execute(connection, "SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    def count_users(self):
        with self.connect() as connection:
            return self.fetch_scalar(connection, "SELECT COUNT(*) FROM users")

    def create_user(self, username, email, password_hash, role):
        with self.connect() as connection:
            if self.is_postgres:
                cursor = self.execute(connection,
                    "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?) RETURNING id",
                    (username, email, password_hash, role))
                return cursor.fetchone()["id"]
            cursor = self.execute(connection,
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
                (username, email, password_hash, role))
            return cursor.lastrowid

    def list_users(self):
        with self.connect() as connection:
            return self.execute(connection,
                "SELECT id, username, email, role, created_at FROM users ORDER BY id"
            ).fetchall()

    def update_user_role(self, user_id, role):
        with self.connect() as connection:
            self.execute(connection, "UPDATE users SET role = ? WHERE id = ?", (role, user_id))

    def record_history(self, user_id, tool, target, summary):
        with self.connect() as connection:
            self.execute(connection,
                "INSERT INTO history (user_id, tool, target, summary) VALUES (?, ?, ?, ?)",
                (user_id, tool, target, summary)
            )

    def list_history(self, user_id=None, limit=None):
        query = "SELECT * FROM history"
        params = []
        if user_id:
            query += " WHERE user_id = ?"
            params.append(user_id)
        query += " ORDER BY id DESC"
        if limit:
            query += " LIMIT ?"
            params.append(limit)
        with self.connect() as connection:
            return self.execute(connection, query, params).fetchall()

    def get_dashboard_stats(self, user_id):
        with self.connect() as connection:
            return {
                "scans": self.fetch_scalar(
                    connection, "SELECT COUNT(*) FROM history WHERE user_id = ?", (user_id,)
                ),
                "tools": self.fetch_scalar(
                    connection,
                    "SELECT COUNT(DISTINCT tool) FROM history WHERE user_id = ?",
                    (user_id,),
                ),
            }

    def add_audit_log(self, user_id, action, details):
        with self.connect() as connection:
            self.execute(connection,
                "INSERT INTO audit_logs (user_id, action, details) VALUES (?, ?, ?)",
                (user_id, action, details)
            )

    def list_audit_logs(self, limit=100):
        with self.connect() as connection:
            return self.execute(connection,
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()

    def add_notification(self, user_id, title, message):
        with self.connect() as connection:
            self.execute(connection,
                "INSERT INTO notifications (user_id, title, message) VALUES (?, ?, ?)",
                (user_id, title, message)
            )

    def list_notifications(self, user_id=None):
        query = "SELECT * FROM notifications"
        params = []
        if user_id:
            query += " WHERE user_id = ? OR user_id IS NULL"
            params.append(user_id)
        query += " ORDER BY id DESC LIMIT 100"
        with self.connect() as connection:
            return self.execute(connection, query, params).fetchall()

    def get_setting(self, key, default=""):
        with self.connect() as connection:
            row = self.execute(connection, "SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        if isinstance(row, dict):
            return row["value"]
        return row["value"]

    def set_setting(self, key, value):
        if self.is_postgres:
            sql = "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
        else:
            sql = "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
        with self.connect() as connection:
            self.execute(connection, sql, (key, value))

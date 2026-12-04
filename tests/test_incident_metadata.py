"""Tests for stored connection features, status timestamps and migrations."""

import sqlite3
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

import pandas as pd

import storage.db as database
from detection.engine import DetectionRule


class TestIncidentMetadata(unittest.TestCase):

    def setUp(self):
        self._temporary_directory = tempfile.TemporaryDirectory(
            prefix="csims_meta_"
        )
        self.database_path = Path(self._temporary_directory.name) / "test.db"
        self._patch = patch.object(
            database, "DATABASE_PATH", self.database_path
        )
        self._patch.start()
        database.initialize_database()

        self.rule = DetectionRule(
            rule_id="TEST-META-001",
            name="Test metadata rule",
            description="Rule for metadata testing.",
            severity="High",
            condition=lambda df: df["Sload"] > 1000,
            required_features=("Sload",),
            enabled=True,
            category="Dos / DDoS"
        )
        database.register_detection_rules([self.rule])
        self.rule_database_ids = database.get_detection_rule_database_ids(
            [self.rule]
        )

    def tearDown(self):
        self._patch.stop()
        self._temporary_directory.cleanup()

    def save_record(self, source_record_id, values):
        records = pd.DataFrame([values], index=[source_record_id])
        incidents = pd.DataFrame([{
            "source_record_id": source_record_id,
            "category": "Dos / DDoS",
            "severity": "High",
            "matched_rule_ids": [self.rule.rule_id]
        }])
        database.save_detection_results(
            incidents=incidents,
            records=records,
            rules=[self.rule],
            rule_database_ids=self.rule_database_ids
        )
        connection = database.get_connection()
        try:
            return connection.execute(
                "SELECT * FROM incidents WHERE source_record_id = ?",
                (source_record_id,)
            ).fetchone()
        finally:
            connection.close()

    def test_connection_features_are_stored_with_incident(self):
        row = self.save_record(101, {
            "proto": " TCP ",
            "service": "http",
            "state": "FIN",
            "sbytes": 1540,
            "dbytes": 0,
            "Sload": 150000000.5,
            "tcprtt": 0.0234,
        })

        self.assertEqual(row["proto"], "tcp")
        self.assertEqual(row["service"], "http")
        self.assertEqual(row["state"], "fin")
        self.assertEqual(row["sbytes"], 1540)
        self.assertEqual(row["dbytes"], 0)
        self.assertAlmostEqual(row["sload"], 150000000.5)
        self.assertAlmostEqual(row["tcprtt"], 0.0234)

    def test_missing_or_invalid_features_are_stored_as_null(self):
        row = self.save_record(102, {
            "proto": "udp",
            "service": "-",
            "sbytes": "not a number",
            "Sload": float("nan"),
        })

        self.assertEqual(row["proto"], "udp")
        self.assertIsNone(row["service"])
        self.assertIsNone(row["state"])
        self.assertIsNone(row["sbytes"])
        self.assertIsNone(row["sload"])
        self.assertIsNone(row["tcprtt"])

    def test_status_changes_record_their_time(self):
        row = self.save_record(103, {"Sload": 5000})
        incident_id = row["incident_id"]

        self.assertIsNone(row["in_progress_at"])

        database.update_incident_status(incident_id, "In Progress")
        database.update_incident_status(incident_id, "Resolved")
        database.update_incident_status(incident_id, "Closed")

        detail = database.get_incident_detail(incident_id)["incident"]

        self.assertIsNotNone(detail["in_progress_at"])
        self.assertIsNotNone(detail["resolved_at"])
        self.assertIsNotNone(detail["closed_at"])

    def test_rejected_status_change_records_no_time(self):
        row = self.save_record(104, {"Sload": 5000})

        with self.assertRaises(ValueError):
            database.update_incident_status(row["incident_id"], "Closed")

        detail = database.get_incident_detail(row["incident_id"])["incident"]
        self.assertIsNone(detail["closed_at"])


class TestMigrationOfOlderDatabase(unittest.TestCase):

    def test_older_database_gains_new_columns_without_data_loss(self):
        with tempfile.TemporaryDirectory(prefix="csims_old_") as folder:
            database_path = Path(folder) / "old.db"

            # Create tables in the previous schema version.
            connection = sqlite3.connect(database_path)
            connection.executescript(
                """
                CREATE TABLE users (
                    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username VARCHAR(50) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    role VARCHAR(20) NOT NULL,
                    is_active BOOLEAN NOT NULL DEFAULT 1,
                    must_change_password BOOLEAN NOT NULL DEFAULT 0,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE incidents (
                    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_record_id INTEGER NOT NULL UNIQUE,
                    category VARCHAR(50) NOT NULL,
                    severity VARCHAR(20) NOT NULL,
                    status VARCHAR(20) NOT NULL DEFAULT 'New',
                    description TEXT,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                INSERT INTO incidents (source_record_id, category, severity)
                VALUES (1, 'Exploitation', 'Critical');
                """
            )
            connection.commit()
            connection.close()

            with patch.object(database, "DATABASE_PATH", database_path):
                database.initialize_database()

                connection = database.get_connection()
                try:
                    incident_columns = {
                        row["name"] for row in connection.execute(
                            "PRAGMA table_info(incidents)"
                        )
                    }
                    user_columns = {
                        row["name"] for row in connection.execute(
                            "PRAGMA table_info(users)"
                        )
                    }
                    count = connection.execute(
                        "SELECT COUNT(*) FROM incidents"
                    ).fetchone()[0]
                finally:
                    connection.close()

        for column in database.INCIDENT_EXTRA_COLUMNS:
            self.assertIn(column, incident_columns)
        self.assertIn("recovery_code_hash", user_columns)
        self.assertEqual(count, 1)


if __name__ == "__main__":
    unittest.main()

"""Tests for filtering incidents by detection time."""

import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

import storage.db as database


class TestTimeFilter(unittest.TestCase):

    def setUp(self):
        self._temporary_directory = tempfile.TemporaryDirectory(
            prefix="csims_time_"
        )
        self._patch = patch.object(
            database,
            "DATABASE_PATH",
            Path(self._temporary_directory.name) / "test.db"
        )
        self._patch.start()
        database.initialize_database()

        connection = database.get_connection()
        try:
            for source_record_id, created_at in (
                (1, "2026-11-27 20:00:00"),
                (2, "2026-11-27 20:15:30"),
                (3, "2026-11-27 20:30:00"),
                (4, "2026-11-28 09:00:00"),
            ):
                connection.execute(
                    """
                    INSERT INTO incidents (
                        source_record_id, category, severity, created_at
                    )
                    VALUES (?, 'Exploitation', 'Critical', ?)
                    """,
                    (source_record_id, created_at)
                )
            connection.commit()
        finally:
            connection.close()

    def tearDown(self):
        self._patch.stop()
        self._temporary_directory.cleanup()

    def source_ids(self, **filters):
        result = database.get_incidents_page(**filters, limit=100)
        return sorted(row["source_record_id"] for row in result["incidents"])

    def test_without_time_filter_all_incidents_are_returned(self):
        self.assertEqual(self.source_ids(), [1, 2, 3, 4])

    def test_from_and_to_limit_the_period(self):
        ids = self.source_ids(
            date_from="2026-11-27T20:10", date_to="2026-11-27T20:30"
        )
        self.assertEqual(ids, [2, 3])

    def test_to_includes_the_whole_last_minute(self):
        ids = self.source_ids(date_to="2026-11-27T20:15")
        self.assertEqual(ids, [1, 2])

    def test_only_from_returns_later_incidents(self):
        self.assertEqual(self.source_ids(date_from="2026-11-28T00:00"), [4])

    def test_invalid_time_values_are_ignored(self):
        ids = self.source_ids(date_from="yesterday", date_to="31-12-2026")
        self.assertEqual(ids, [1, 2, 3, 4])

    def test_time_filter_combines_with_other_filters(self):
        ids = self.source_ids(
            date_from="2026-11-27T20:00",
            date_to="2026-11-27T23:59",
            severity="Critical",
        )
        self.assertEqual(ids, [1, 2, 3])

        ids = self.source_ids(date_from="2026-11-27T20:00", severity="Low")
        self.assertEqual(ids, [])

    def test_live_updates_use_the_same_time_filter(self):
        rows = database.get_incidents_after_id(
            after_id=0,
            date_from="2026-11-27T20:10",
            date_to="2026-11-27T20:20",
        )
        self.assertEqual([row["source_record_id"] for row in rows], [2])


if __name__ == "__main__":
    unittest.main()
"""Regression tests for safely rendering dashboard investigation evidence."""

import unittest

from dashboard.presentation import investigation_status


class InvestigationStatusPresentationTests(unittest.TestCase):
    def test_dictionary_result_displays_status_when_available(self):
        self.assertEqual(investigation_status({"status": "completed", "result": []}), "completed")

    def test_dictionary_without_status_displays_recorded(self):
        self.assertEqual(investigation_status({"result": [1, 2]}), "recorded")
        self.assertEqual(investigation_status({"status": ""}), "recorded")

    def test_list_result_displays_recorded_without_crashing(self):
        self.assertEqual(investigation_status([{"status": "completed"}]), "recorded")

    def test_none_empty_and_unexpected_results_display_recorded(self):
        for value in (None, [], {}, "unexpected", 42, True):
            with self.subTest(value=value):
                self.assertEqual(investigation_status(value), "recorded")


if __name__ == "__main__":
    unittest.main()

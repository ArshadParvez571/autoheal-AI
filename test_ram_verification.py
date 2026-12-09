"""RAM repair verification uses the median of several readings (no real system access)."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from healing import auto_repair


def _readings(*values):
    return patch.object(auto_repair.psutil, "virtual_memory",
                        side_effect=[SimpleNamespace(percent=value) for value in values])


@pytest.fixture(autouse=True)
def no_sleep():
    with patch.object(auto_repair.time, "sleep") as sleep:
        yield sleep


def test_median_of_three_readings_is_used(no_sleep):
    with _readings(80, 70, 75):
        result = auto_repair.verify_auto_repair(85)
    assert result["ram_after"] == 75 and result["ram_after_samples"] == [80, 70, 75]
    assert result["status"] == "verified" and result["improvement"] == 10
    assert no_sleep.call_count == auto_repair.RAM_VERIFY_SAMPLES - 1
    no_sleep.assert_called_with(auto_repair.RAM_VERIFY_INTERVAL_SECONDS)


def test_one_low_reading_cannot_fake_a_success():
    with _readings(84, 60, 85):            # a single dip, then back up
        result = auto_repair.verify_auto_repair(85)
    assert result["status"] == "not_verified" and result["ram_after"] == 84


def test_one_high_reading_cannot_hide_a_real_success():
    with _readings(70, 95, 71):            # a single spike after a real drop
        result = auto_repair.verify_auto_repair(85)
    assert result["status"] == "verified" and result["ram_after"] == 71


def test_result_keeps_its_existing_fields():
    with _readings(85, 85, 85):
        result = auto_repair.verify_auto_repair(85)
    assert {"status", "ram_before", "ram_after", "improvement", "message"} <= set(result)
    assert result["status"] == "not_verified"

import pytest
from pydantic import ValidationError

from dynamic_validation_schema import SimulationMetricsSchema


@pytest.mark.parametrize(
    "metrics",
    [
        {"planned_trials": 3, "completed_trials": 4},
        {"completed_trials": 2, "triggered_trials": 3},
        {"planned_trials": 0, "completed_trials": 1},
        {"completed_trials": 0, "triggered_trials": 1},
    ],
)
def test_invalid_trial_counts(metrics):
    with pytest.raises(ValidationError, match="cannot exceed"):
        SimulationMetricsSchema.model_validate(metrics)


@pytest.mark.parametrize(
    "metrics",
    [
        {"planned_trials": 3, "completed_trials": 3, "triggered_trials": 3},
        {"planned_trials": 3, "completed_trials": 2, "triggered_trials": 1},
        {"planned_trials": 3, "completed_trials": 3, "triggered_trials": 0},
        {"planned_trials": 0, "completed_trials": 0, "triggered_trials": 0},
        {"planned_trials": 3, "completed_trials": None},
        {"completed_trials": None, "triggered_trials": 1},
        {"planned_trials": None, "completed_trials": 2},
        {"planned_trials": None, "completed_trials": None, "triggered_trials": None},
        {"planned_trials": 3},
        {},
    ],
)
def test_valid_trial_counts(metrics):
    result = SimulationMetricsSchema.model_validate(metrics)
    assert result.model_dump(mode="json") == metrics

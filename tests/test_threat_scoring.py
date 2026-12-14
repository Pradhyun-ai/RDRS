import pytest

from app.detectors.threat_scoring import ThreatScoringEngine


@pytest.fixture
def engine():
    return ThreatScoringEngine()


def make_results(**signals):
    defaults = {
        "rapid_modification": False,
        "mass_rename": False,
        "extension_changes": False,
        "high_entropy": False,
    }
    defaults.update(signals)
    return {"signals": defaults}


def test_no_signals_produces_normal_score(engine):
    result = engine.calculate_score(make_results())

    assert result["score"] == 0
    assert result["threat_level"] == "Normal"
    assert result["triggered_signals"] == []


def test_rapid_encryption_requires_both_signals(engine):
    result = engine.calculate_score(
        make_results(rapid_modification=True)
    )

    assert result["signal_details"]["rapid_encryption"] is False
    assert result["score"] == 0


def test_rapid_encryption_weight(engine):
    result = engine.calculate_score(
        make_results(
            rapid_modification=True,
            extension_changes=True,
        )
    )

    assert result["score"] == 40
    assert result["threat_level"] == "Warning"
    assert "rapid_encryption" in result["triggered_signals"]


@pytest.mark.parametrize(
    ("signal", "expected_score"),
    [
        ("mass_rename", 30),
        ("high_entropy", 25),
    ],
)
def test_file_signal_weights(engine, signal, expected_score):
    result = engine.calculate_score(
        make_results(**{signal: True})
    )

    assert result["score"] == expected_score
    assert result["threat_level"] == "Normal"


@pytest.mark.parametrize(
    ("signal", "expected_score"),
    [
        ("cpu_spike", 15),
        ("unknown_program", 10),
    ],
)
def test_process_signal_weights(engine, signal, expected_score):
    result = engine.calculate_score(
        make_results(),
        process_signals={signal: True},
    )

    assert result["score"] == expected_score
    assert result["threat_level"] == "Normal"


def test_warning_threshold(engine):
    result = engine.calculate_score(
        make_results(
            rapid_modification=True,
            extension_changes=True,
        )
    )

    assert result["score"] == 40
    assert result["threat_level"] == "Warning"


def test_critical_threshold(engine):
    result = engine.calculate_score(
        make_results(
            rapid_modification=True,
            extension_changes=True,
            mass_rename=True,
        )
    )

    assert result["score"] == 70
    assert result["threat_level"] == "Critical"


def test_score_is_capped_at_100(engine):
    result = engine.calculate_score(
        make_results(
            rapid_modification=True,
            extension_changes=True,
            mass_rename=True,
            high_entropy=True,
        ),
        process_signals={
            "cpu_spike": True,
            "unknown_program": True,
        },
    )

    assert result["score"] == 100
    assert result["threat_level"] == "Critical"


def test_display_score(engine, capsys):
    result = engine.calculate_score(
        make_results(mass_rename=True)
    )

    engine.display_score(result)
    output = capsys.readouterr().out

    assert "Threat Score: 30 / 100" in output
    assert "mass_rename: +30 points" in output
    assert "TRIGGERED" in output


def test_display_score_with_no_signals(engine, capsys):
    result = engine.calculate_score(make_results())

    engine.display_score(result)
    output = capsys.readouterr().out

    assert "No suspicious signals detected." in output

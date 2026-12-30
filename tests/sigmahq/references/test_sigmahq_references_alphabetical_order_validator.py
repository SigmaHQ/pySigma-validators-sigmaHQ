from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

from sigma.validators.sigmahq.references import (
    SigmahqReferencesAlphabeticalOrderIssue,
    SigmahqReferencesAlphabeticalOrderValidator,
)


def _rule_with_references(references: list) -> SigmaRule:
    lines = "\n".join(f"        - {reference}" for reference in references)
    return SigmaRule.from_yaml(
        f"""
    title: Test
    description: Test
    status: stable
    references:
{lines}
    logsource:
        category: test
    detection:
        sel:
            candle|exists: true
        condition: sel
    """
    )


def test_validator_SigmahqReferencesAlphabeticalOrder():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    detection_rule = _rule_with_references(
        ["https://example.com/zebra", "https://example.com/apple"]
    )
    assert validator.validate(detection_rule) == [
        SigmahqReferencesAlphabeticalOrderIssue(
            [detection_rule],
            ["https://example.com/zebra", "https://example.com/apple"],
            ["https://example.com/apple", "https://example.com/zebra"],
        )
    ]


def test_validator_SigmahqReferencesAlphabeticalOrder_valid():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    detection_rule = _rule_with_references(
        ["https://example.com/apple", "https://example.com/zebra"]
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqReferencesAlphabeticalOrder_case_insensitive():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    # "apple" < "Zebra" under casefold but "Zebra" < "apple" under ASCII
    # case-sensitive comparison, so this only passes if casefold() is used.
    detection_rule = _rule_with_references(
        ["https://example.com/apple", "https://example.com/Zebra"]
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqReferencesAlphabeticalOrder_case_insensitive_unsorted():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    detection_rule = _rule_with_references(
        ["https://example.com/Zebra", "https://example.com/apple"]
    )
    assert validator.validate(detection_rule) == [
        SigmahqReferencesAlphabeticalOrderIssue(
            [detection_rule],
            ["https://example.com/Zebra", "https://example.com/apple"],
            ["https://example.com/apple", "https://example.com/Zebra"],
        )
    ]


def test_validator_SigmahqReferencesAlphabeticalOrder_absent_references():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    detection_rule = SigmaRule.from_yaml(
        """
    title: Test
    description: Test
    status: stable
    logsource:
        category: test
    detection:
        sel:
            candle|exists: true
        condition: sel
    """
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqReferencesAlphabeticalOrder_single_and_duplicate():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    assert validator.validate(_rule_with_references(["https://example.com/only"])) == []
    assert (
        validator.validate(
            _rule_with_references(["https://example.com/a", "https://example.com/a"])
        )
        == []
    )


def test_validator_SigmahqReferencesAlphabeticalOrder_case_only_tie():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    # Casefolded values are equal: any order is acceptable.
    assert (
        validator.validate(
            _rule_with_references(["https://example.com/a", "https://example.com/A"])
        )
        == []
    )


def test_validator_SigmahqReferencesAlphabeticalOrder_non_string_reference():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    detection_rule = _rule_with_references(["https://example.com/zebra", "123"])
    assert validator.validate(detection_rule) == [
        SigmahqReferencesAlphabeticalOrderIssue(
            [detection_rule],
            ["https://example.com/zebra", "123"],
            ["123", "https://example.com/zebra"],
        )
    ]


def test_validator_SigmahqReferencesAlphabeticalOrder_registered():
    from sigma.validators.sigmahq import validators

    assert (
        validators["sigmahq_references_alphabetical_order"]
        is SigmahqReferencesAlphabeticalOrderValidator
    )


def test_validator_SigmahqReferencesAlphabeticalOrder_correlation():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    correlation_rule = SigmaCorrelationRule.from_yaml(
        """
    title: Test Correlation
    id: 0e95725d-7320-415d-80f7-004da920fc11
    references:
        - https://example.com/zebra
        - https://example.com/apple
    correlation:
        type: event_count
        rules:
            - 5638f7c0-ac70-491d-8465-2a65075e0d86
        timespan: 1h
        group-by:
            - ComputerName
        condition:
            gte: 100
    """
    )
    assert validator.validate(correlation_rule) == [
        SigmahqReferencesAlphabeticalOrderIssue(
            [correlation_rule],
            ["https://example.com/zebra", "https://example.com/apple"],
            ["https://example.com/apple", "https://example.com/zebra"],
        )
    ]


def test_validator_SigmahqReferencesAlphabeticalOrder_correlation_valid():
    validator = SigmahqReferencesAlphabeticalOrderValidator()
    correlation_rule = SigmaCorrelationRule.from_yaml(
        """
    title: Test Correlation
    id: 0e95725d-7320-415d-80f7-004da920fc11
    references:
        - https://example.com/apple
        - https://example.com/zebra
    correlation:
        type: event_count
        rules:
            - 5638f7c0-ac70-491d-8465-2a65075e0d86
        timespan: 1h
        group-by:
            - ComputerName
        condition:
            gte: 100
    """
    )
    assert validator.validate(correlation_rule) == []

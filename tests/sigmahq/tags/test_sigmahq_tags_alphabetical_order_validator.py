from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

from sigma.validators.sigmahq.tags import (
    SigmahqTagsAlphabeticalOrderIssue,
    SigmahqTagsAlphabeticalOrderValidator,
)


def _rule_with_tags(tags: list) -> SigmaRule:
    lines = "\n".join(f"        - {tag}" for tag in tags)
    return SigmaRule.from_yaml(
        f"""
    title: Test
    status: stable
    tags:
{lines}
    logsource:
        category: test
    detection:
        sel:
            candle|exists: true
        condition: sel
    """
    )


def test_validator_SigmahqTagsAlphabeticalOrder_namespace_order():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    detection_rule = _rule_with_tags(["detection.threat-hunting", "attack.execution"])
    assert validator.validate(detection_rule) == [
        SigmahqTagsAlphabeticalOrderIssue(
            [detection_rule],
            ["detection.threat-hunting", "attack.execution"],
            ["attack.execution", "detection.threat-hunting"],
        )
    ]


def test_validator_SigmahqTagsAlphabeticalOrder_name_order():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    detection_rule = _rule_with_tags(["attack.t1059", "attack.execution"])
    assert validator.validate(detection_rule) == [
        SigmahqTagsAlphabeticalOrderIssue(
            [detection_rule],
            ["attack.t1059", "attack.execution"],
            ["attack.execution", "attack.t1059"],
        )
    ]


def test_validator_SigmahqTagsAlphabeticalOrder_valid():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    detection_rule = _rule_with_tags(
        ["attack.execution", "attack.t1059", "detection.threat-hunting"]
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqTagsAlphabeticalOrder_case_insensitive():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    # "apple" < "Zebra" under casefold but "Zebra" < "apple" under ASCII
    # case-sensitive comparison, so this only passes if casefold() is used.
    detection_rule = _rule_with_tags(["attack.apple", "attack.Zebra"])
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqTagsAlphabeticalOrder_case_insensitive_unsorted():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    detection_rule = _rule_with_tags(["attack.Zebra", "attack.apple"])
    assert validator.validate(detection_rule) == [
        SigmahqTagsAlphabeticalOrderIssue(
            [detection_rule],
            ["attack.Zebra", "attack.apple"],
            ["attack.apple", "attack.Zebra"],
        )
    ]


def test_validator_SigmahqTagsAlphabeticalOrder_absent_tags():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    detection_rule = SigmaRule.from_yaml(
        """
    title: Test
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


def test_validator_SigmahqTagsAlphabeticalOrder_single_and_duplicate():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    assert validator.validate(_rule_with_tags(["attack.execution"])) == []
    assert validator.validate(_rule_with_tags(["attack.execution", "attack.execution"])) == []


def test_validator_SigmahqTagsAlphabeticalOrder_multi_segment_name():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    assert validator.validate(_rule_with_tags(["attack.t1059", "attack.t1059.001"])) == []
    detection_rule = _rule_with_tags(["attack.t1059.001", "attack.t1059"])
    assert validator.validate(detection_rule) == [
        SigmahqTagsAlphabeticalOrderIssue(
            [detection_rule],
            ["attack.t1059.001", "attack.t1059"],
            ["attack.t1059", "attack.t1059.001"],
        )
    ]


def test_validator_SigmahqTagsAlphabeticalOrder_tuple_order_not_full_string():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    # Tuple (namespace, name) order: ("attack", "z") < ("attack-z", "a");
    # full-string order would put "attack-z.a" first ('-' < '.').
    assert validator.validate(_rule_with_tags(["attack.z", "attack-z.a"])) == []
    detection_rule = _rule_with_tags(["attack-z.a", "attack.z"])
    assert validator.validate(detection_rule) == [
        SigmahqTagsAlphabeticalOrderIssue(
            [detection_rule],
            ["attack-z.a", "attack.z"],
            ["attack.z", "attack-z.a"],
        )
    ]


def test_validator_SigmahqTagsAlphabeticalOrder_case_only_tie():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    assert validator.validate(_rule_with_tags(["attack.a", "attack.A"])) == []


def test_validator_SigmahqTagsAlphabeticalOrder_registered():
    from sigma.validators.sigmahq import validators

    assert validators["sigmahq_tags_alphabetical_order"] is SigmahqTagsAlphabeticalOrderValidator


def test_validator_SigmahqTagsAlphabeticalOrder_correlation():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    correlation_rule = SigmaCorrelationRule.from_yaml(
        """
    title: Test Correlation
    id: 0e95725d-7320-415d-80f7-004da920fc11
    tags:
        - detection.threat-hunting
        - attack.execution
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
        SigmahqTagsAlphabeticalOrderIssue(
            [correlation_rule],
            ["detection.threat-hunting", "attack.execution"],
            ["attack.execution", "detection.threat-hunting"],
        )
    ]


def test_validator_SigmahqTagsAlphabeticalOrder_correlation_valid():
    validator = SigmahqTagsAlphabeticalOrderValidator()
    correlation_rule = SigmaCorrelationRule.from_yaml(
        """
    title: Test Correlation
    id: 0e95725d-7320-415d-80f7-004da920fc11
    tags:
        - attack.execution
        - detection.threat-hunting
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

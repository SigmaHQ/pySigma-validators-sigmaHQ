from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaDetectionItem, SigmaRule

from sigma.validators.sigmahq.windows import (
    SigmahqWindowsPathStartswithIssue,
    SigmahqWindowsPathStartswithValidator,
)


def test_validator_SigmahqWindowsPathStartswith_colon():
    """Test that a startswith value beginning with a colon is detected."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Colon Start
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith: ':\Program Files'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule], "Image", r":\Program Files", "value starts with a colon"
        )
    ]


def test_validator_SigmahqWindowsPathStartswith_leading_space():
    """Test that a startswith value beginning with a space is detected."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Leading Space
status: test
logsource:
    category: image_load
    product: windows
detection:
    selection:
        Image|startswith:
            - ' C:\Program Files (x86)\Siber Systems\AI RoboForm\'
            - ' C:\Program Files\Siber Systems\AI RoboForm\'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule],
            "Image",
            " C:\\Program Files (x86)\\Siber Systems\\AI RoboForm\\",
            "value starts with whitespace",
        ),
        SigmahqWindowsPathStartswithIssue(
            [detection_rule],
            "Image",
            " C:\\Program Files\\Siber Systems\\AI RoboForm\\",
            "value starts with whitespace",
        ),
    ]


def test_validator_SigmahqWindowsPathStartswith_leading_whitespace_tab():
    """Test that a leading tab or newline is detected as whitespace."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Leading Whitespace
status: test
logsource:
    category: image_load
    product: windows
detection:
    selection:
        Image|startswith:
            - "\tC:\\Windows\\"
            - "\nC:\\Windows\\"
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule], "Image", "\tC:\\Windows\\", "value starts with whitespace"
        ),
        SigmahqWindowsPathStartswithIssue(
            [detection_rule], "Image", "\nC:\\Windows\\", "value starts with whitespace"
        ),
    ]


def test_validator_SigmahqWindowsPathStartswith_drive_letter_without_colon():
    """Test that a drive letter without a colon is detected."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Drive Letter Without Colon
status: test
logsource:
    category: image_load
    product: windows
detection:
    selection:
        ImageLoaded|startswith: 'C\Windows\WinSxS\'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule],
            "ImageLoaded",
            "C\\Windows\\WinSxS\\",
            "drive letter without a colon",
        )
    ]


def test_validator_SigmahqWindowsPathStartswith_valid():
    """Test that valid path prefixes are accepted."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Valid Prefixes
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        - Image|startswith: 'C:\Program Files\'
        - Image|startswith: '\\\\server\share\'
        - Image|startswith: '\Windows\'
        - Image|startswith: '%SystemRoot%\'
        - Image|startswith: '/usr/'
    condition: 1 of selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_single_letter_valid():
    """Test that a single drive letter prefix can start a path."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Single Letter
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith: 'C'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_pseudo_process_names_valid():
    """Test that pseudo-process name prefixes are accepted."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Pseudo Prefix
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith:
            - 'System'
            - 'Registry'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_wildcard_valid():
    """Test that a wildcard startswith value is not checked."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Wildcard Startswith
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith: 'C:\Program Files\*'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_empty_string_valid():
    """Test that an empty startswith value is ignored."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Empty Startswith
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith: ''
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_startswith_modifiers_allowed():
    """Test that |cased keeps startswith semantics and is checked."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Startswith Cased
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith|cased: ':\Program Files'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule], "Image", r":\Program Files", "value starts with a colon"
        )
    ]


def test_validator_SigmahqWindowsPathStartswith_case_insensitive_product_and_field():
    """Test that product and field names are matched case-insensitively."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Case Insensitive
status: test
logsource:
    category: process_creation
    product: Windows
detection:
    selection:
        image|startswith: ':\Program Files'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule], "image", r":\Program Files", "value starts with a colon"
        )
    ]


def test_validator_SigmahqWindowsPathStartswith_original_value_none_fallback():
    """Test that a missing original_value strips the appended startswith wildcard."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Original Value None
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|startswith: ':\Program Files'
    condition: selection
"""
    )
    for detection in detection_rule.detection.detections.values():
        for item in detection.detection_items:
            if isinstance(item, SigmaDetectionItem):
                item.original_value = None

    assert validator.validate(detection_rule) == [
        SigmahqWindowsPathStartswithIssue(
            [detection_rule], "Image", r":\Program Files", "value starts with a colon"
        )
    ]


def test_validator_SigmahqWindowsPathStartswith_other_modifier_valid():
    """Test that other modifiers on the same field are not checked."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Contains Modifier
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|contains: ':\Program Files'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_exact_match_ignored():
    """Test that exact matches without a startswith modifier are not checked."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Exact Match
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image: ':\Program Files'
        ImageLoaded: 'C\Windows\WinSxS\'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_non_path_field_skipped():
    """Test that startswith values on fields outside PATH_FIELDS are ignored."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Non Path Field
status: test
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|startswith: ' -dhl'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_not_windows():
    """Test that rules for other products are not checked."""
    validator = SigmahqWindowsPathStartswithValidator()
    detection_rule = SigmaRule.from_yaml(
        r"""
title: Linux Prefix
status: test
logsource:
    category: process_creation
    product: linux
detection:
    selection:
        Image|startswith: ':/usr/bin'
    condition: selection
"""
    )
    assert validator.validate(detection_rule) == []


def test_validator_SigmahqWindowsPathStartswith_correlation_rule():
    """Test that correlation rules are not checked."""
    validator = SigmahqWindowsPathStartswithValidator()
    correlation_rule = SigmaCorrelationRule.from_yaml(
        """
title: Test Correlation
id: 0e95725d-7320-415d-80f7-004da920fc11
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

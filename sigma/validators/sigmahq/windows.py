import re
from dataclasses import dataclass
from typing import ClassVar, List, Optional, Tuple

from sigma.correlations import SigmaCorrelationRule
from sigma.modifiers import (
    SigmaAllModifier,
    SigmaCaseSensitiveModifier,
    SigmaModifier,
    SigmaRegularExpressionFlagModifier,
    SigmaRegularExpressionModifier,
    SigmaStartswithModifier,
)
from sigma.rule import SigmaRule
from sigma.types import SigmaString, SigmaType, SpecialChars
from sigma.validators.base import (
    SigmaDetectionItem,
    SigmaDetectionItemValidator,
    SigmaValidationIssue,
    SigmaValidationIssueSeverity,
)

PATH_FIELDS: frozenset[str] = frozenset(
    (
        "Image",
        "ParentImage",
        "ImageLoaded",
        "TargetFilename",
        "SourceImage",
        "TargetImage",
    )
)
COMMAND_LINE_FIELDS: frozenset[str] = frozenset(("CommandLine", "ParentCommandLine"))
ORIGINAL_FILENAME_FIELD = "OriginalFileName"
PSEUDO_PROCESS_NAMES: frozenset[str] = frozenset(
    name.casefold()
    for name in (
        "System",
        "Registry",
        "Idle",
        "MemCompression",
        "vmmem",
        "vmmemWSL",
        "-",
        "<unknown process>",
    )
)
EXACT_MATCH_MODIFIERS: frozenset[type[SigmaModifier]] = frozenset(
    (SigmaAllModifier, SigmaCaseSensitiveModifier)
)
STARTSWITH_MODIFIERS: frozenset[type[SigmaModifier]] = frozenset(
    (SigmaStartswithModifier, SigmaAllModifier, SigmaCaseSensitiveModifier)
)
ABSOLUTE_PATH_PREFIXES: Tuple[str, ...] = (
    "\\\\",
    "\\Device\\",
    "\\SystemRoot\\",
    "\\??\\",
    "/",
)
ABSOLUTE_PATH_PREFIXES_CASEFOLDED: Tuple[str, ...] = tuple(
    prefix.casefold() for prefix in ABSOLUTE_PATH_PREFIXES
)
PATH_SEPARATORS: Tuple[str, ...] = ("\\", "/")
DRIVE_LETTER = re.compile(r"^[A-Za-z]:[\\/]")
ENV_VAR_PREFIX = re.compile(r"^%[^%]+%[\\/]")
DRIVE_LETTER_WITHOUT_COLON = re.compile(r"^[A-Za-z](?!:).")

_PATH_FIELDS_CASEFOLDED = frozenset(field.casefold() for field in PATH_FIELDS)
_COMMAND_LINE_FIELDS_CASEFOLDED = frozenset(field.casefold() for field in COMMAND_LINE_FIELDS)
_ORIGINAL_FILENAME_FIELD_CASEFOLDED = ORIGINAL_FILENAME_FIELD.casefold()


def _is_windows_rule(rule: SigmaRule) -> bool:
    """Return True for a detection rule of the Windows product."""
    return (rule.logsource.product or "").casefold() == "windows"


def _field_casefold(detection_item: SigmaDetectionItem) -> str:
    return (detection_item.field or "").casefold()


def _has_only_modifiers(
    detection_item: SigmaDetectionItem, allowed: frozenset[type[SigmaModifier]]
) -> bool:
    return all(modifier in allowed for modifier in detection_item.modifiers)


def _has_regex_modifier(detection_item: SigmaDetectionItem) -> bool:
    return any(
        modifier is SigmaRegularExpressionModifier
        or issubclass(modifier, SigmaRegularExpressionFlagModifier)
        for modifier in detection_item.modifiers
    )


def _plain_value(value: SigmaType, strip_trailing_wildcard: bool = False) -> Optional[str]:
    """Return the literal string of a SigmaString without wildcard or placeholder."""
    if not isinstance(value, SigmaString):
        return None
    parts = list(value.s)
    if strip_trailing_wildcard and parts and parts[-1] == SpecialChars.WILDCARD_MULTI:
        parts = parts[:-1]
    if any(not isinstance(part, str) for part in parts):
        return None
    return "".join(parts)


def _contains_path_separator(value: SigmaType) -> bool:
    """Return True if any literal part of a SigmaString contains a path separator."""
    if not isinstance(value, SigmaString):
        return False
    return any(
        isinstance(part, str) and any(separator in part for separator in PATH_SEPARATORS)
        for part in value.s
    )


def _is_pseudo_process_name(value: str) -> bool:
    return value.casefold() in PSEUDO_PROCESS_NAMES


def _original_values(detection_item: SigmaDetectionItem) -> List[SigmaType]:
    """Return the values before modifier application."""
    if detection_item.original_value is not None:
        return detection_item.original_value
    return detection_item.value


def _is_absolute_path(value: str) -> bool:
    if DRIVE_LETTER.match(value):
        return True
    if ENV_VAR_PREFIX.match(value):
        return True
    return value.casefold().startswith(ABSOLUTE_PATH_PREFIXES_CASEFOLDED)


class _WindowsDetectionItemValidator(SigmaDetectionItemValidator):
    """Detection-item validator restricted to Windows detection rules."""

    def validate(self, rule: SigmaRule | SigmaCorrelationRule) -> List[SigmaValidationIssue]:
        if not isinstance(rule, SigmaRule):
            return []
        if not _is_windows_rule(rule):
            return []
        return super().validate(rule)


@dataclass
class SigmahqWindowsPathNotAbsoluteIssue(SigmaValidationIssue):
    description: ClassVar[str] = (
        "Rule uses an exact match on a Windows path field with a value that is not an absolute path"
    )
    severity: ClassVar[SigmaValidationIssueSeverity] = SigmaValidationIssueSeverity.HIGH
    field: str
    value: str


class SigmahqWindowsPathNotAbsoluteValidator(_WindowsDetectionItemValidator):
    """Check exact matches on Windows path fields that cannot be a full path."""

    def validate_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> List[SigmaValidationIssue]:
        if _field_casefold(
            detection_item
        ) not in _PATH_FIELDS_CASEFOLDED or not _has_only_modifiers(
            detection_item, EXACT_MATCH_MODIFIERS
        ):
            return []

        return [
            SigmahqWindowsPathNotAbsoluteIssue([self.rule], detection_item.field, plain_value)
            for value in _original_values(detection_item)
            if (plain_value := _plain_value(value)) is not None
            and plain_value != ""
            and not _is_pseudo_process_name(plain_value)
            and not _is_absolute_path(plain_value)
        ]


@dataclass
class SigmahqWindowsPathFolderIssue(SigmaValidationIssue):
    description: ClassVar[str] = (
        "Rule uses an exact match on a Windows path field with a folder path"
    )
    severity: ClassVar[SigmaValidationIssueSeverity] = SigmaValidationIssueSeverity.HIGH
    field: str
    value: str


class SigmahqWindowsPathFolderValidator(_WindowsDetectionItemValidator):
    """Check exact matches on Windows path fields that end with a path separator."""

    def validate_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> List[SigmaValidationIssue]:
        if _field_casefold(
            detection_item
        ) not in _PATH_FIELDS_CASEFOLDED or not _has_only_modifiers(
            detection_item, EXACT_MATCH_MODIFIERS
        ):
            return []

        return [
            SigmahqWindowsPathFolderIssue([self.rule], detection_item.field, plain_value)
            for value in _original_values(detection_item)
            if (plain_value := _plain_value(value)) is not None
            and plain_value != ""
            and plain_value.endswith(PATH_SEPARATORS)
        ]


@dataclass
class SigmahqWindowsPathStartswithIssue(SigmaValidationIssue):
    description: ClassVar[str] = (
        "Rule uses a startswith match on a Windows path field with a value that cannot start a path"
    )
    severity: ClassVar[SigmaValidationIssueSeverity] = SigmaValidationIssueSeverity.HIGH
    field: str
    value: str
    reason: str


class SigmahqWindowsPathStartswithValidator(_WindowsDetectionItemValidator):
    """Check startswith matches on Windows path fields with a value that cannot start a path."""

    def validate_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> List[SigmaValidationIssue]:
        is_path_field = _field_casefold(detection_item) in _PATH_FIELDS_CASEFOLDED
        is_startswith = SigmaStartswithModifier in detection_item.modifiers
        if not (is_path_field and is_startswith) or not _has_only_modifiers(
            detection_item, STARTSWITH_MODIFIERS
        ):
            return []

        issues = []
        strip_trailing_wildcard = detection_item.original_value is None
        for value in _original_values(detection_item):
            plain_value = _plain_value(value, strip_trailing_wildcard)
            if plain_value is None or plain_value == "":
                continue
            if _is_pseudo_process_name(plain_value):
                continue
            if plain_value.startswith(":"):
                reason = "value starts with a colon"
            elif plain_value[:1].isspace():
                reason = "value starts with whitespace"
            elif DRIVE_LETTER_WITHOUT_COLON.match(plain_value):
                reason = "drive letter without a colon"
            else:
                continue
            issues.append(
                SigmahqWindowsPathStartswithIssue(
                    [self.rule], detection_item.field, plain_value, reason
                )
            )
        return issues


@dataclass
class SigmahqWindowsCommandLineWhitespaceIssue(SigmaValidationIssue):
    description: ClassVar[str] = (
        "Rule uses an exact match on a Windows command line field with leading or trailing "
        "whitespace"
    )
    severity: ClassVar[SigmaValidationIssueSeverity] = SigmaValidationIssueSeverity.HIGH
    field: str
    value: str


class SigmahqWindowsCommandLineWhitespaceValidator(_WindowsDetectionItemValidator):
    """Check exact matches on Windows command line fields with surrounding whitespace."""

    def validate_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> List[SigmaValidationIssue]:
        if _field_casefold(
            detection_item
        ) not in _COMMAND_LINE_FIELDS_CASEFOLDED or not _has_only_modifiers(
            detection_item, EXACT_MATCH_MODIFIERS
        ):
            return []

        return [
            SigmahqWindowsCommandLineWhitespaceIssue([self.rule], detection_item.field, plain_value)
            for value in _original_values(detection_item)
            if (plain_value := _plain_value(value)) is not None
            and plain_value != plain_value.strip()
        ]


@dataclass
class SigmahqWindowsOriginalFileNamePathIssue(SigmaValidationIssue):
    description: ClassVar[str] = (
        "OriginalFileName is a bare filename and must not contain a path separator"
    )
    severity: ClassVar[SigmaValidationIssueSeverity] = SigmaValidationIssueSeverity.HIGH
    field: str
    value: str


class SigmahqWindowsOriginalFileNamePathValidator(_WindowsDetectionItemValidator):
    """Check that OriginalFileName values do not contain a path separator."""

    def validate_detection_item(
        self, detection_item: SigmaDetectionItem
    ) -> List[SigmaValidationIssue]:
        if _field_casefold(detection_item) != _ORIGINAL_FILENAME_FIELD_CASEFOLDED:
            return []
        if _has_regex_modifier(detection_item):
            return []

        return [
            SigmahqWindowsOriginalFileNamePathIssue([self.rule], detection_item.field, str(value))
            for value in _original_values(detection_item)
            if _contains_path_separator(value)
        ]

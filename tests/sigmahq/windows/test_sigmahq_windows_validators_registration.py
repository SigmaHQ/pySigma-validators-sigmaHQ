from sigma.validators.sigmahq import validators
from sigma.validators.sigmahq.windows import (
    SigmahqWindowsCommandLineWhitespaceValidator,
    SigmahqWindowsOriginalFileNamePathValidator,
    SigmahqWindowsPathFolderValidator,
    SigmahqWindowsPathNotAbsoluteValidator,
    SigmahqWindowsPathStartswithValidator,
)


def test_validator_SigmahqWindows_validators_registered():
    """Test that the Windows path validators are auto-registered under their identifiers."""
    assert validators["sigmahq_windows_path_not_absolute"] is SigmahqWindowsPathNotAbsoluteValidator
    assert validators["sigmahq_windows_path_folder"] is SigmahqWindowsPathFolderValidator
    assert validators["sigmahq_windows_path_startswith"] is SigmahqWindowsPathStartswithValidator
    assert (
        validators["sigmahq_windows_command_line_whitespace"]
        is SigmahqWindowsCommandLineWhitespaceValidator
    )
    assert (
        validators["sigmahq_windows_original_file_name_path"]
        is SigmahqWindowsOriginalFileNamePathValidator
    )

"""Structured exception hierarchy shared by every layer."""


class EasyXError(Exception):
    """Base class for all easy_x failures."""


class UserInputError(EasyXError):
    """User supplied input that easy_x refuses to act on."""


class ValidationError(UserInputError):
    """An input, configuration or remote value failed strict validation."""


class ConfigError(EasyXError):
    """Local configuration is inconsistent or unusable."""


class StateError(EasyXError):
    """Persisted state is missing, corrupt or violates its invariants."""


class ExternalCommandError(EasyXError):
    """An external command failed or timed out."""


class CloudApiError(EasyXError):
    """A cloud provider API call failed."""


class VerificationError(EasyXError):
    """Post-change verification did not confirm the expected end state."""


class RollbackError(EasyXError):
    """Compensating rollback itself failed and needs operator attention."""

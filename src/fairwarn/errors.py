from fairwarn.models import NetworkFailure


class FairwarnError(Exception):
    pass


class ScanInputError(FairwarnError):
    pass


class SsrfBlockedError(FairwarnError):
    pass


class ScanNetworkError(FairwarnError):
    def __init__(self, message: str, *, failure_code: NetworkFailure | None = None) -> None:
        super().__init__(message)
        self.failure_code = failure_code


class ScanDeadlineError(FairwarnError):
    pass


class PriceCardError(FairwarnError):
    pass


class PackError(FairwarnError):
    pass


class ReportInputError(FairwarnError):
    pass


class BrandError(FairwarnError):
    pass


class CheckEvaluationError(FairwarnError):
    pass


class AiUnavailableError(FairwarnError):
    def __init__(self) -> None:
        super().__init__("AI text is unavailable")

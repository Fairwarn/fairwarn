class FairwarnError(Exception):
    pass


class ScanInputError(FairwarnError):
    pass


class SsrfBlockedError(FairwarnError):
    pass


class ScanNetworkError(FairwarnError):
    pass


class ScanDeadlineError(FairwarnError):
    pass


class PriceCardError(FairwarnError):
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

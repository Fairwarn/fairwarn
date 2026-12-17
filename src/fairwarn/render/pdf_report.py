"""Render the shared report layout with an offline WeasyPrint backend."""

import base64
from dataclasses import dataclass
from importlib import import_module
from typing import Literal, Protocol, cast

from fairwarn.branding import BrandProfile
from fairwarn.config import MAX_LOGO_BYTES, MAX_PDF_BYTES, MAX_PDF_HTML_BYTES, MAX_PDF_PAGES
from fairwarn.errors import FairwarnError

_INSTALL_HINT = (
    "PDF needs pip install 'fairwarn[pdf]' and the WeasyPrint native libraries (see README)."
)
_SMOKE_HTML = "<!doctype html><p style='font-family: sans-serif'>Fairwarn PDF</p>"


@dataclass(frozen=True)
class EmbeddedImage:
    uri: str
    mime_type: Literal["image/png", "image/jpeg"]
    data: bytes


class PdfRenderer(Protocol):
    def __call__(self, html: str, *, logo: EmbeddedImage | None = None) -> bytes: ...


class URLFetcherResponse(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...
    def close(self) -> None: ...


class PdfUrlFetcher(Protocol):
    def __call__(self, url: str, /, *args: object, **kwargs: object) -> URLFetcherResponse: ...


def embedded_logo(brand: BrandProfile | None) -> EmbeddedImage | None:
    """Use the canonical raster URI provided by the branding loader."""
    if brand is None or brand.logo_data_url is None:
        return None
    return _decode_logo(brand.logo_data_url)


def _decode_logo(uri: str) -> EmbeddedImage:
    max_encoded = 4 * ((MAX_LOGO_BYTES + 2) // 3)
    if len(uri) > len("data:image/jpeg;base64,") + max_encoded:
        raise FairwarnError("PDF logo exceeds the size limit")
    prefix, _, encoded = uri.partition(",")
    mime_type: Literal["image/png", "image/jpeg"]
    if prefix == "data:image/png;base64":
        mime_type = "image/png"
    elif prefix == "data:image/jpeg;base64":
        mime_type = "image/jpeg"
    else:
        raise FairwarnError("PDF logo must be an embedded PNG or JPEG")
    if len(encoded) > max_encoded:
        raise FairwarnError("PDF logo exceeds the size limit")
    try:
        data = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise FairwarnError("PDF logo has invalid base64 data") from None
    if not data or base64.b64encode(data).decode("ascii") != encoded:
        raise FairwarnError("PDF logo has invalid base64 data")
    if len(data) > MAX_LOGO_BYTES:
        raise FairwarnError("PDF logo exceeds the size limit")
    return EmbeddedImage(uri, mime_type, data)


def make_url_fetcher(logo: EmbeddedImage | None) -> PdfUrlFetcher:
    urls = import_module("weasyprint.urls")
    response = urls.URLFetcherResponse
    fatal_error = urls.FatalURLFetchingError
    if logo is not None and _decode_logo(logo.uri) != logo:
        raise FairwarnError("PDF logo does not match its embedded image")

    def fetch(url: str, /, *args: object, **kwargs: object) -> URLFetcherResponse:
        if logo is None or url != logo.uri:
            raise fatal_error("PDF resource is not the approved embedded logo")
        return cast(
            URLFetcherResponse,
            response(url, body=logo.data, headers={"Content-Type": logo.mime_type}, status=200),
        )

    return fetch


def require_pdf_renderer() -> PdfRenderer:
    try:
        backend = import_module("weasyprint")
        fatal_error = import_module("weasyprint.urls").FatalURLFetchingError

        def render(
            html: str, *, logo: EmbeddedImage | None = None, max_pages: int = MAX_PDF_PAGES
        ) -> bytes:
            try:
                if len(html) > MAX_PDF_HTML_BYTES or len(html.encode("utf-8")) > MAX_PDF_HTML_BYTES:
                    raise FairwarnError("PDF HTML exceeds the size limit")
                document = backend.HTML(string=html, url_fetcher=make_url_fetcher(logo)).render()
                if not 1 <= len(document.pages) <= max_pages:
                    raise FairwarnError("PDF page count is outside the allowed range")
                contents = document.write_pdf()
                if not isinstance(contents, bytes) or not contents.startswith(b"%PDF-"):
                    raise FairwarnError("PDF renderer produced invalid output")
                if len(contents) > MAX_PDF_BYTES:
                    raise FairwarnError("PDF exceeds the size limit")
                return contents
            except FairwarnError:
                raise
            except fatal_error:
                raise FairwarnError("PDF rendering denied a resource request") from None
            except Exception:
                raise FairwarnError("PDF rendering failed") from None

        render(_SMOKE_HTML, max_pages=1)
    except Exception:
        raise FairwarnError(_INSTALL_HINT) from None
    return render

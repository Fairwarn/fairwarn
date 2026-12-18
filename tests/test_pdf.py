import builtins
import importlib.util
import io
import os
from pathlib import Path
from types import SimpleNamespace
from urllib import request

import pytest
from PIL import Image
from test_cli import FIXTURES, mocked_scan_snapshot

import fairwarn.cli as cli
from fairwarn.branding import load_brand_inputs
from fairwarn.errors import FairwarnError
from fairwarn.render import pdf_report


class StubFatalError(BaseException):
    pass


class StubResponse:
    def __init__(self, url, *, body, headers, status):
        self.url = url
        self.body = body
        self.headers = headers
        self.status = status

    def read(self):
        return self.body

    def close(self):
        pass


@pytest.fixture
def stub_backend(monkeypatch):
    def html(*, string, url_fetcher):
        return SimpleNamespace(
            render=lambda: SimpleNamespace(pages=[object()], write_pdf=lambda: b"%PDF-stub")
        )

    backend = SimpleNamespace(HTML=html)
    urls = SimpleNamespace(URLFetcherResponse=StubResponse, FatalURLFetchingError=StubFatalError)
    monkeypatch.setattr(
        pdf_report,
        "import_module",
        {"weasyprint": backend, "weasyprint.urls": urls}.__getitem__,
    )
    return backend


@pytest.fixture
def real_backend():
    if importlib.util.find_spec("weasyprint") is None and not os.getenv(
        "FAIRWARN_REQUIRE_PDF_TESTS"
    ):
        pytest.skip("fairwarn[pdf] is not installed")
    from weasyprint import urls

    return urls


def guard_file_opens(patch, forbidden_path):
    def guard_open(open_file):
        def guarded(file, *args, **kwargs):
            if isinstance(file, (str, bytes, os.PathLike)):
                assert not forbidden_path(Path(os.fsdecode(file)).resolve()), (
                    "Unexpected local resource read"
                )
            return open_file(file, *args, **kwargs)

        return guarded

    for module in (builtins, io, os):
        patch.setattr(module, "open", guard_open(module.open))


@pytest.fixture
def resource_guards(monkeypatch, tmp_path):
    target = tmp_path / "private.txt"
    target.write_text("local secret", encoding="utf-8")

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected network or stock URL fetch")

    monkeypatch.setattr(request, "urlopen", forbidden)
    monkeypatch.setattr(request.OpenerDirector, "open", forbidden)

    guard_file_opens(monkeypatch, lambda path: path == target)
    return target


def load_test_brand(tmp_path, format):
    logo_path = tmp_path / ("logo.png" if format == "PNG" else "logo.jpg")
    Image.new("RGB", (12, 4), "navy").save(logo_path, format=format)
    brand_path = tmp_path / "brand.yaml"
    brand_path.write_text(
        f"name: Studio Example\nlogo_path: {logo_path.name}\n"
        "contact_url: https://studio.example/contact\nfooter_text: Made in Porto\n",
        encoding="utf-8",
    )
    return brand_path, load_brand_inputs(brand_path).profile


@pytest.mark.parametrize("command", ["scan", "diff"])
@pytest.mark.parametrize("failure", ["missing-extra", "missing-native", "smoke-render"])
def test_pdf_preflight_precedes_all_io(
    command, failure, stub_backend, monkeypatch, tmp_path, capsys
):
    def forbidden(*args, **kwargs):
        pytest.fail("PDF preflight allowed I/O before detecting a missing dependency")

    def fail(*args, **kwargs):
        if failure == "missing-extra":
            raise ModuleNotFoundError("weasyprint")
        if failure == "missing-native":
            raise OSError("cannot load libpango")
        raise RuntimeError("cannot render with native fonts")

    if failure == "smoke-render":
        stub_backend.HTML = fail
    else:
        monkeypatch.setattr(pdf_report, "import_module", fail)
    for name in (
        "load_report",
        "load_brand_inputs",
        "_load_prices",
        "collect_snapshot",
        "load_ai_settings",
        "request_ai",
        "write_report",
        "write_outreach",
    ):
        monkeypatch.setattr(cli, name, forbidden)

    output = tmp_path / "report.pdf"
    if command == "scan":
        args = ["scan", "example.com", "--baseline", "before.json", "--ai"]
        args += ["--outreach-output", str(tmp_path / "draft.txt")]
    else:
        args = ["diff", "before.json", "after.json"]
    args += ["--brand", "brand.yaml", "--prices", "prices.yaml", "--output", str(output)]
    assert cli.main([*args, "--format", "pdf"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert (
        "PDF needs pip install 'fairwarn[pdf]' and the WeasyPrint native libraries" in captured.err
    )
    assert not list(tmp_path.iterdir())


def assert_guarded_fetcher(tmp_path, target, fatal_error):
    for format, mime in [("PNG", "image/png"), ("JPEG", "image/jpeg")]:
        _, brand = load_test_brand(tmp_path, format)
        logo = pdf_report.embedded_logo(brand)
        assert logo is not None and logo.mime_type == mime
        fetch = pdf_report.make_url_fetcher(logo)
        with pytest.raises(fatal_error):
            pdf_report.make_url_fetcher(None)(logo.uri)
        for url in (
            target.as_uri(),
            "http://example.com/image.png",
            "https://example.com/redirect",
            target.name,
            str(target),
            "//example.com/logo.png",
            logo.uri + "#changed",
            "data:image/png;base64,YQ==",
            "data:image/svg+xml;base64,YQ==",
            "data:text/plain;base64,YQ==",
        ):
            with pytest.raises(fatal_error):
                fetch(url, "ignored", headers={"Location": logo.uri})
        response = fetch(logo.uri, 1, headers={"Location": target.as_uri()})
        try:
            assert response.status == 200
            assert response.headers["Content-Type"] == mime
            assert response.headers.get("Location") is None
            assert response.read() == logo.data
        finally:
            response.close()


def test_fetcher_with_stub(stub_backend, resource_guards, tmp_path):
    assert_guarded_fetcher(tmp_path, resource_guards, StubFatalError)


def test_fetcher_with_weasyprint(real_backend, resource_guards, tmp_path, monkeypatch):
    monkeypatch.setattr(real_backend.URLFetcher, "fetch", lambda *a: pytest.fail("Stock fetcher"))
    assert_guarded_fetcher(tmp_path, resource_guards, real_backend.FatalURLFetchingError)


@pytest.mark.parametrize(
    ("setting", "value", "message"),
    [
        ("MAX_PDF_HTML_BYTES", 2, "HTML exceeds"),
        ("MAX_PDF_BYTES", 4, "PDF exceeds"),
        ("MAX_PDF_PAGES", 1, "page count"),
    ],
)
def test_pdf_limits(stub_backend, monkeypatch, setting, value, message):
    original_html = stub_backend.HTML

    def html(**kwargs):
        result = original_html(**kwargs)
        document = result.render()
        if kwargs["string"] == "<p>éé</p>":
            document.pages.append(object())
        return SimpleNamespace(render=lambda: document)

    stub_backend.HTML = html
    if setting == "MAX_PDF_PAGES":
        # The page cap is captured when preflight constructs the renderer.
        monkeypatch.setattr(pdf_report, setting, value)
        render = pdf_report.require_pdf_renderer()
    else:
        render = pdf_report.require_pdf_renderer()
        monkeypatch.setattr(pdf_report, setting, value)
    with pytest.raises(FairwarnError, match=message):
        render("<p>éé</p>")


def test_real_renderer_aborts_on_resource_denial(real_backend, resource_guards):
    render = pdf_report.require_pdf_renderer()
    for url in (resource_guards.as_uri(), "http://example.com/image.png"):
        with pytest.raises(FairwarnError, match="denied a resource request"):
            render(f'<img src="{url}">')


@pytest.mark.parametrize("command", ["scan", "diff"])
def test_real_pdf_cli(command, real_backend, resource_guards, monkeypatch, tmp_path, capsysbinary):
    brand_path, brand = load_test_brand(tmp_path, "PNG")
    prices_path = tmp_path / "prices.yaml"
    prices_path.write_text(
        "currency: USD\npackages:\n  security-headers:\n"
        "    name: Headers\n    summary: Add the missing headers\n    price: '150.00'\n",
        encoding="utf-8",
    )
    seen_html = []
    seen_urls = []
    original_factory = pdf_report.make_url_fetcher
    real_renderer = pdf_report.require_pdf_renderer

    def fetcher(logo):
        fetch = original_factory(logo)

        def tracked(url, *args, **kwargs):
            seen_urls.append(url)
            return fetch(url, *args, **kwargs)

        return tracked

    def capture_renderer():
        render = real_renderer()

        def captured(html, *, logo):
            seen_html.append(html)
            with monkeypatch.context() as patch:
                guard_file_opens(patch, lambda path: path.is_relative_to(tmp_path))
                return render(html, logo=logo)

        return captured

    def forbidden(*args, **kwargs):
        pytest.fail("Unexpected collection or stock resource fetch")

    monkeypatch.setattr(pdf_report, "make_url_fetcher", fetcher)
    monkeypatch.setattr(cli, "require_pdf_renderer", capture_renderer)
    monkeypatch.setattr(real_backend.URLFetcher, "fetch", forbidden)
    monkeypatch.chdir(tmp_path)
    if command == "scan":
        args = ["scan", "http://example.com:80"]
        monkeypatch.setattr(cli, "collect_snapshot", lambda url: mocked_scan_snapshot())
    else:
        args = ["diff", str(FIXTURES / "v0.1.1-before.json"), str(FIXTURES / "v0.1.1-after.json")]
        monkeypatch.setattr(cli, "collect_snapshot", forbidden)
    args += ["--format", "pdf", "--brand", str(brand_path), "--prices", str(prices_path)]
    assert cli.main(args) == 0
    captured = capsysbinary.readouterr()
    assert captured.out == b""
    contents = (tmp_path / "fairwarn-report.pdf").read_bytes()
    assert contents.startswith(b"%PDF-")
    assert b"/EmbeddedFiles" not in contents
    assert seen_urls == [brand.logo_data_url]
    (html,) = seen_html
    assert "Studio Example" in html and "Made in Porto" in html
    assert "150.00" in html and "Fix package quote" in html
    assert 'rel="attachment"' not in html
    if command == "diff":
        assert "Remaining" in html and "Could not verify" in html


def test_incomplete_pack_name_in_pdf(real_backend, tmp_path, monkeypatch):
    from pypdf import PdfReader
    from test_checks import BROKEN_HTTPS, HOST, snapshot
    from test_packs import write_server_pack

    monkeypatch.setattr(
        cli, "collect_snapshot", lambda url: snapshot(https=BROKEN_HTTPS, http_probe=None)
    )
    out = tmp_path / "scan.pdf"
    assert (
        cli.main(
            [
                "scan",
                HOST,
                "--pack",
                str(write_server_pack(tmp_path)),
                "--format",
                "pdf",
                "--output",
                str(out),
            ]
        )
        == 0
    )
    text = "".join(page.extract_text() for page in PdfReader(out).pages)
    assert "Packcheck(custom-acme-server-equal)" in "".join(text.split())

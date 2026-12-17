"""Offline tests for agency branding: YAML rules, links and logos."""

import base64
import io
import os
import shutil
import stat
import zlib

import pytest
import yaml
from PIL import Image, PngImagePlugin

from fairwarn.branding import load_brand, load_brand_inputs
from fairwarn.config import MAX_LOGO_BYTES
from fairwarn.errors import BrandError


def png_bytes(size=(120, 40), color=(10, 20, 30), mode="RGB"):
    buffer = io.BytesIO()
    Image.new(mode, size, color).save(buffer, format="PNG")
    return buffer.getvalue()


def jpeg_bytes(size=(64, 64), color=(200, 10, 10)):
    buffer = io.BytesIO()
    Image.new("RGB", size, color).save(buffer, format="JPEG", quality=90)
    return buffer.getvalue()


def write_brand(directory, text):
    path = directory / "studio.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def flip_chunk_crc(body: bytearray, target: bytes) -> bytearray:
    offset = 8
    while offset + 8 <= len(body):
        length = int.from_bytes(body[offset : offset + 4], "big")
        if bytes(body[offset + 4 : offset + 8]) == target:
            body[offset + 8 + length] ^= 0xFF  # the stored checksum, payload left intact
            return body
        offset += 12 + length
    raise AssertionError(f"no {target} chunk to corrupt")


def restamp_chunk_crc(body: bytearray, offset: int) -> None:
    length = int.from_bytes(body[offset : offset + 4], "big")
    checksum = zlib.crc32(bytes(body[offset + 4 : offset + 8 + length])) & 0xFFFFFFFF
    body[offset + 8 + length : offset + 12 + length] = checksum.to_bytes(4, "big")


def write_logo(directory, data, name="logo.png"):
    path = directory / name
    path.write_bytes(data)
    return path


def expect_brand_error(path, fragment):
    with pytest.raises(BrandError) as raised:
        load_brand(path)
    assert fragment in str(raised.value)


def test_valid_profile_trims_and_embeds_logo(tmp_path):
    write_logo(tmp_path, png_bytes())
    path = write_brand(
        tmp_path,
        "name:  Studio Nome \n"
        "contact_url: https://studio.example/contact\n"
        "cta_label:  Talk to us \n"
        "logo_path: logo.png\n"
        "footer_text: Made in Porto\n",
    )
    profile = load_brand(path)
    assert profile.name == "Studio Nome"
    assert profile.contact_url == "https://studio.example/contact"
    assert profile.cta_label == "Talk to us"
    assert profile.footer_text == "Made in Porto"
    assert profile.logo_data_url.startswith("data:image/png;base64,")
    pixels = base64.b64decode(profile.logo_data_url.split(",", 1)[1])
    assert pixels.startswith(b"\x89PNG")


@pytest.mark.parametrize(
    "suffix,data,make,data_url",
    [
        ("logo.png", None, png_bytes(), "data:image/png;base64,"),
        ("logo.jpg", None, jpeg_bytes(), "data:image/jpeg;base64,"),
        ("logo", None, png_bytes(), "data:image/png;base64,"),
    ],
)
def test_logo_format_follows_magic_bytes_not_extension(tmp_path, suffix, data, make, data_url):
    write_logo(tmp_path, make, f"logo{suffix}")
    path = write_brand(tmp_path, f"name: S\nlogo_path: logo{suffix}\n")
    profile = load_brand(path)
    assert profile.logo_data_url.startswith(data_url)


def test_default_cta_and_null_contact_fields(tmp_path):
    path = write_brand(tmp_path, "name: S\ncontact_url: mailto:hi@studio.example\n")
    profile = load_brand(path)
    assert profile.cta_label == "Contact agency"
    plain = load_brand(write_brand(tmp_path, "name: S\n"))
    assert plain.contact_url is None and plain.cta_label is None and plain.footer_text is None


def test_logo_in_subdirectory(tmp_path):
    (tmp_path / "assets").mkdir()
    write_logo(tmp_path / "assets", jpeg_bytes(), "mark.jpg")
    path = write_brand(tmp_path, "name: S\nlogo_path: assets/mark.jpg\n")
    assert load_brand(path).logo_data_url.startswith("data:image/jpeg;base64,")


def test_missing_name_rejected(tmp_path):
    expect_brand_error(write_brand(tmp_path, "contact_url: https://studio.example/\n"), "name")


@pytest.mark.parametrize(
    "text,fragment",
    [
        ("name: S\nbanner: hi\n", "unknown key"),
        ("name: S\nname: T\n", "mapping"),
        ("name: &a S\nfooter_text: *a\n", "mapping"),
        ("name: S\n<<: {footer_text: f}\n", "mapping"),
        ("name: !!int 5\n", "must be a string"),
        ("name: S\nfooter_text: [a]\n", "must be a string"),
        ("name: S\nfooter_text: {a: 1}\n", "must be a string"),
        ("name: ''\n", "must not be empty"),
        ("name: '   '\n", "must not be empty"),
        ("name: S\ncta_label: Hi\n", "requires contact_url"),
    ],
)
def test_structural_rejections(tmp_path, text, fragment):
    expect_brand_error(write_brand(tmp_path, text), fragment)


@pytest.mark.parametrize(
    "field,at_limit_value,over_limit_value",
    [
        ("name", "x" * 100, "x" * 101),
        (
            "contact_url",
            "https://studio.example/" + "a" * (512 - len("https://studio.example/")),
            "https://studio.example/" + "a" * (512 - len("https://studio.example/") + 1),
        ),
        ("cta_label", "x" * 60, "x" * 61),
        ("logo_path", "a" * 1_024, "a" * 1_025),
        ("footer_text", "x" * 240, "x" * 241),
    ],
)
def test_length_caps(tmp_path, field, at_limit_value, over_limit_value):
    header = {
        "name": "contact_url: mailto:a@b.example\n",
        "contact_url": "name: S\n",
        "cta_label": "name: S\ncontact_url: mailto:a@b.example\n",
        "logo_path": "name: S\n",
        "footer_text": "name: S\n",
    }[field]
    at_limit = write_brand(tmp_path, f"{header}{field}: {at_limit_value}\n")
    if field == "logo_path":
        with pytest.raises(BrandError) as raised:  # length ok, file just missing
            load_brand(at_limit)
        assert "exceeds" not in str(raised.value)
    elif field == "cta_label":
        assert load_brand(at_limit).cta_label == at_limit_value
    else:
        assert load_brand(at_limit) is not None
    expect_brand_error(write_brand(tmp_path, f"{header}{field}: {over_limit_value}\n"), "exceeds")


@pytest.mark.parametrize(
    "quoted",
    ['"S\\x00"', '"S\\x1b"', '"S\\x7f"', "S\u202e", "S\u200f", "S\u2066"],
)
def test_control_and_bidi_characters_rejected(tmp_path, quoted):
    expect_brand_error(write_brand(tmp_path, f"name: {quoted}\n"), "control or bidi")


@pytest.mark.parametrize(
    "field,quoted",
    [
        ("name", '"\\tStudio\\n"'),
        ("contact_url", '"\\thttps://studio.example/\\n"'),
        ("footer_text", '"Made in Porto\\r\\n"'),
    ],
)
def test_control_characters_rejected_before_trimming(tmp_path, field, quoted):
    preamble = {"name": "", "contact_url": "name: S\n", "footer_text": "name: S\n"}[field]
    expect_brand_error(write_brand(tmp_path, f"{preamble}{field}: {quoted}\n"), "control or bidi")


def test_tab_in_contact_url_rejected(tmp_path):
    expect_brand_error(
        write_brand(tmp_path, 'name: S\ncontact_url: "https://studio.exa\\tmple/"\n'),
        "contact_url",
    )


def test_oversized_brand_file_rejected(tmp_path):
    filler = "# " + "x" * 200 + "\n"
    expect_brand_error(write_brand(tmp_path, "name: S\n" + filler * 90), "size limit")


def test_brand_file_must_be_regular_file(tmp_path):
    fifo = tmp_path / "pipe.yaml"
    os.mkfifo(fifo)
    expect_brand_error(fifo, "not a regular file")
    expect_brand_error(tmp_path, "not a regular file")


def test_brand_file_needs_utf8_and_mapping(tmp_path):
    (tmp_path / "studio.yaml").write_bytes(b"name: \xff\xfe\n")
    expect_brand_error(tmp_path / "studio.yaml", "UTF-8")
    expect_brand_error(write_brand(tmp_path, "name: [unclosed\n"), "mapping")
    expect_brand_error(write_brand(tmp_path, "just a string\n"), "mapping")


VALID_LINKS = [
    "https://studio.example/contact",
    "https://studio.example:8443/path?plan=web#form",
    "https://8.8.8.8/",
    "https://0x8.8.8.8/",
    "https://[::ffff:8.8.8.8]/",
    "mailto:hi@studio.example",
    "mailto:First.Last+tag@sub.example.com",
]

INVALID_LINKS = [
    "javascript:alert(1)",
    "data:text/html,hi",
    "http://studio.example/",
    "ftp://studio.example/",
    "//studio.example/",
    "https://user:pw@studio.example/",
    "https://user@studio.example/",
    "https://:pw@studio.example/",
    "https://@studio.example/",
    "https://127.0.0.1/",
    "https://10.0.0.1/",
    "https://169.254.1.1/",
    "https://100.64.1.1/",
    "https://0.0.0.0/",
    "https://[::1]/",
    "https://[::ffff:127.0.0.1]/",
    "https://localhost/",
    "https://999.1.2.3/",
    "https://2130706433/",
    "https://0x7f000001/",
    "https://0x7f.1/",
    "https://0177.0.0.1/",
    "https://0177.1/",
    "https://example.0x1/",
    "https://example.com.0x8/",
    "https://1.2.3.4.5/",
    "https://studio.example:0/",
    "https://studio.example:70000/",
    "https://studio.example:port/",
    "https://studio.example/a%zzb",
    "https://studio.example/a%00b",
    "https://studio.example/%E2%AE",
    "https://stu dio.example/",
    "https://studi\\o.example/",
    "https://studio.example/\u202e",
    "mailto:hi@studio.example?subject=hi",
    "mailto:hi@studio.example#frag",
    "mailto:hi@studio.example?",
    "mailto:hi@studio.example#",
    "mailto:hi%40studio.example",
    "mailto:a@b@c.example",
    "mailto:@studio.example",
    "mailto:hi@",
    "mailto:hi@127.0.0.1",
    "mailto:hi@0x7f.1",
    "mailto:hi@localhost",
    "mailto:hi@stu dio.example",
    "mailto:hi@studio_ex.example",
    "mailto:.hi@studio.example",
    "mailto:hi.@studio.example",
    "mailto:hi@stu..example",
]


@pytest.mark.parametrize("url", VALID_LINKS)
def test_valid_contact_links_accepted(tmp_path, url):
    path = write_brand(tmp_path, f"name: S\ncontact_url: {url}\n")
    assert load_brand(path).contact_url == url


@pytest.mark.parametrize("url", INVALID_LINKS)
def test_invalid_contact_links_rejected(tmp_path, url):
    expect_brand_error(write_brand(tmp_path, f"name: S\ncontact_url: {url}\n"), "contact_url")


@pytest.mark.parametrize(
    "data,fragment",
    [
        (b"<?xml version='1.0'?><svg xmlns='http://www.w3.org/2000/svg'/><svg/>", "PNG or JPEG"),
        (b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", "PNG or JPEG"),
        (b"GIF89a" + b"\x00" * 40, "PNG or JPEG"),
        (b"BM" + b"\x00" * 40, "PNG or JPEG"),
        (b"RIFF....WEBPVP8 " + b"\x00" * 32, "PNG or JPEG"),
        (b"\x89PNG\r\n\x1a\n" + b"garbage that is not a chunk", "well-formed PNG"),
    ],
)
def test_logo_magic_bytes_reject_non_rasters(tmp_path, data, fragment):
    write_logo(tmp_path, data)
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), fragment)


def test_corrupt_and_truncated_rasters_rejected(tmp_path):
    write_logo(tmp_path, png_bytes()[:24], "cut.png")
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: cut.png\n"), "complete PNG")
    write_logo(tmp_path, jpeg_bytes()[:32], "cut.jpg")
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: cut.jpg\n"), "readable")
    write_logo(tmp_path, b"\xff\xd8\xff\xe0" + b"\x00" * 64, "fake.jpg")
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: fake.jpg\n"), "readable")


def test_png_without_the_closing_chunk_rejected(tmp_path):
    body = png_bytes((64, 64))
    write_logo(tmp_path, body[:-12], "no-iend.png")
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: no-iend.png\n"), "complete PNG")
    write_logo(tmp_path, body + b"\x89PNG\r\n\x1a\n", "trailing.png")
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: trailing.png\n"), "well-formed PNG"
    )


def test_corrupt_chunk_crc_rejected(tmp_path):
    body = flip_chunk_crc(bytearray(png_bytes((64, 64))), b"IDAT")
    write_logo(tmp_path, bytes(body), "bad-crc.png")
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: bad-crc.png\n"), "checksum")


def test_corrupt_iend_crc_rejected(tmp_path):
    body = bytearray(png_bytes((64, 64)))
    body[-1] ^= 0xFF  # the file ends with the four IEND CRC bytes
    write_logo(tmp_path, bytes(body), "bad-iend.png")
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: bad-iend.png\n"), "checksum")


def test_corrupt_pixel_data_rejected_after_a_full_decode(tmp_path):
    body = bytearray(png_bytes((64, 64)))
    idat_start = len(b"\x89PNG\r\n\x1a\n") + 12 + 13  # signature + IHDR chunk
    idat_length = int.from_bytes(body[idat_start : idat_start + 4], "big")
    data_start = idat_start + 8
    for offset in range(data_start + 2, data_start + idat_length - 2, 16):
        body[offset] ^= 0xFF
    restamp_chunk_crc(body, idat_start)  # the checksum lies; the pixels are still corrupt
    write_logo(tmp_path, bytes(body), "broken-idat.png")
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: broken-idat.png\n"),
        "readable static image",
    )


def test_oversized_logo_bytes_rejected(tmp_path):
    body = png_bytes((600, 600))
    write_logo(tmp_path, body + b"\x00" * (102_401 - len(body)))
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "size limit")


@pytest.mark.parametrize("size", [(2000, 50), (50, 2000), (1025, 1024)])
def test_oversized_dimensions_rejected(tmp_path, size):
    write_logo(tmp_path, png_bytes(size))
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "pixels")


def test_dimension_cap_boundary(tmp_path):
    write_logo(tmp_path, png_bytes((1024, 1024)))
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"))
    assert profile.logo_data_url.startswith("data:image/png;base64,")


def test_animated_png_rejected(tmp_path):
    frame = Image.new("RGB", (32, 32), "red")
    buffer = io.BytesIO()
    frame.save(buffer, format="PNG", save_all=True, append_images=[frame])
    write_logo(tmp_path, buffer.getvalue())
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "single-frame")


def test_valid_single_frame_apng_rejected(tmp_path):
    # A well-formed still APNG: acTL plus the frame control that makes the
    # default image the animation's only frame, so Pillow reports one frame.
    def apng_chunk(data: bytes) -> bytes:
        return len(data[4:]).to_bytes(4, "big") + data + zlib.crc32(data).to_bytes(4, "big")

    actl = b"acTL" + (1).to_bytes(4, "big") + (0).to_bytes(4, "big")
    fctl = (
        b"fcTL"
        + (0).to_bytes(4, "big")  # sequence
        + (64).to_bytes(4, "big")
        + (64).to_bytes(4, "big")  # frame size
        + (0).to_bytes(4, "big")
        + (0).to_bytes(4, "big")  # frame offset
        + (1).to_bytes(2, "big")
        + (1).to_bytes(2, "big")  # delay
        + b"\x00\x00"  # dispose none, blend source
    )
    insert = len(b"\x89PNG\r\n\x1a\n") + 12 + 13  # after the IHDR chunk, before IDAT
    body = bytearray(png_bytes((64, 64)))
    body[insert:insert] = apng_chunk(actl) + apng_chunk(fctl)
    probe = Image.open(io.BytesIO(bytes(body)))
    probe.load()
    assert probe.format == "PNG" and probe.n_frames == 1 and probe.is_animated is False
    write_logo(tmp_path, bytes(body))
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "single-frame")


def test_logo_metadata_is_stripped(tmp_path):
    buffer = io.BytesIO()
    image = Image.new("RGB", (200, 80), "white")
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "secret-metadata")
    image.save(buffer, format="PNG", pnginfo=info)
    write_logo(tmp_path, buffer.getvalue(), "meta.png")
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: meta.png\n"))
    pixels = base64.b64decode(profile.logo_data_url.split(",", 1)[1])
    assert b"secret-metadata" not in pixels and b"tEXt" not in pixels

    exif = io.BytesIO()
    Image.new("RGB", (200, 80), "white").save(exif, format="JPEG", exif=b"Exif\x00\x00secret-exif")
    write_logo(tmp_path, exif.getvalue(), "meta.jpg")
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: meta.jpg\n"))
    pixels = base64.b64decode(profile.logo_data_url.split(",", 1)[1])
    assert b"secret-exif" not in pixels


@pytest.mark.parametrize(
    "value",
    [
        "/etc/logo.png",
        "C:\\logo.png",
        "C:logo.png",
        "https://studio.example/logo.png",
        "file://logo.png",
        "https:logo.png",
        "..\\logo.png",
        "assets\\logo.png",
        "../logo.png",
        "assets/../../logo.png",
        "sub/..",
        ".",
        "",
    ],
)
def test_unsafe_logo_paths_rejected(tmp_path, value):
    (tmp_path / "assets").mkdir()
    if value and value != ".":
        write_logo(tmp_path, png_bytes(), "logo.png")
    expect_brand_error(
        write_brand(tmp_path, f"name: S\nlogo_path: {yaml.dump(value).strip()}\n"), "logo_path"
    )


def test_logo_symlink_file_rejected_for_the_symlink(tmp_path):
    real = write_logo(tmp_path, png_bytes(), "real.png")
    link = tmp_path / "logo.png"
    link.symlink_to(real)
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "symbolic links")
    assert real.exists()


def test_logo_symlinked_directory_with_a_real_raster_rejected(tmp_path):
    (tmp_path / "vault").mkdir()
    write_logo(tmp_path / "vault", jpeg_bytes(), "mark.jpg")
    (tmp_path / "alias").symlink_to(tmp_path / "vault", target_is_directory=True)
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: alias/mark.jpg\n"), "Not a directory"
    )


def test_logo_symlink_outside_directory_rejected_by_containment(tmp_path):
    write_logo(tmp_path.parent, png_bytes(), "logo.png")
    (tmp_path / "escape").symlink_to(tmp_path.parent, target_is_directory=True)
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: escape/logo.png\n"), "inside the brand"
    )


def test_yaml_parent_swap_after_the_open_cannot_redirect_the_logo(tmp_path, monkeypatch):
    import fairwarn.branding as branding

    write_logo(tmp_path, png_bytes(), "logo.png")
    original = branding._resolved_logo_path

    def swap_then_resolve(yaml_dir, value, path):
        resolved = original(yaml_dir, value, path)
        replacement = tmp_path.parent / tmp_path.name
        os.rename(tmp_path, tmp_path.with_name(tmp_path.name + "-moved"))
        replacement.mkdir()
        write_logo(replacement, jpeg_bytes(), "logo.png")
        return resolved

    monkeypatch.setattr(branding, "_resolved_logo_path", swap_then_resolve)
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"))
    assert profile.logo_data_url.startswith("data:image/png;base64,")


def test_directory_swap_before_the_walk_cannot_redirect_the_logo(tmp_path, monkeypatch):
    import fairwarn.branding as branding

    (tmp_path / "vault").mkdir()
    write_logo(tmp_path / "vault", png_bytes(), "logo.png")
    (tmp_path / "raided").mkdir()
    write_logo(tmp_path / "raided", jpeg_bytes(), "logo.png")
    original = branding._resolved_logo_path

    def swap_then_resolve(yaml_dir, value, path):
        resolved = original(yaml_dir, value, path)
        shutil.rmtree(tmp_path / "vault")
        (tmp_path / "vault").symlink_to(tmp_path / "raided", target_is_directory=True)
        return resolved

    monkeypatch.setattr(branding, "_resolved_logo_path", swap_then_resolve)
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: vault/logo.png\n"), "Not a directory"
    )


def test_cyclic_logo_symlink_keeps_the_field_diagnostic(tmp_path):
    loop = tmp_path / "loop"
    loop.symlink_to(loop, target_is_directory=True)
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: loop/logo.png\n"), "logo_path")


def test_transparency_survives_the_reencode_as_alpha(tmp_path):
    buffer = io.BytesIO()
    image = Image.new("RGB", (4, 4), (0, 255, 0))
    image.putpixel((0, 0), (255, 0, 0))
    image.save(buffer, format="PNG", transparency=(255, 0, 0))
    write_logo(tmp_path, buffer.getvalue(), "key.png")
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: key.png\n"))
    clean = Image.open(io.BytesIO(base64.b64decode(profile.logo_data_url.split(",", 1)[1])))
    assert clean.mode == "RGBA"
    assert clean.getpixel((0, 0))[3] == 0 and clean.getpixel((1, 1))[3] == 255

    gray = io.BytesIO()
    tone = Image.new("L", (4, 4), 255)
    tone.putpixel((0, 0), 0)
    tone.save(gray, format="PNG", transparency=0)
    write_logo(tmp_path, gray.getvalue(), "tone.png")
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: tone.png\n"))
    clean = Image.open(io.BytesIO(base64.b64decode(profile.logo_data_url.split(",", 1)[1])))
    assert clean.mode == "LA"
    assert clean.getpixel((0, 0))[1] == 0 and clean.getpixel((1, 1))[1] == 255

    deep = io.BytesIO()
    tone16 = Image.new("I;16", (4, 4), 65535)
    tone16.putpixel((0, 0), 0)
    tone16.save(deep, format="PNG", transparency=0)
    write_logo(tmp_path, deep.getvalue(), "deep.png")
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: deep.png\n"))
    clean = Image.open(io.BytesIO(base64.b64decode(profile.logo_data_url.split(",", 1)[1])))
    assert clean.mode == "LA"
    assert clean.getpixel((0, 0)) == (0, 0) and clean.getpixel((1, 1)) == (255, 255)
    assert "transparency" not in clean.info

    # The 16-bit key must match exactly, not after any 8-bit rounding.
    keyed = Image.new("I;16", (6, 1), 65535)
    keyed.putpixel((0, 0), 1000)
    keyed.putpixel((1, 0), 1001)
    buffer = io.BytesIO()
    keyed.save(buffer, format="PNG", transparency=1000)
    write_logo(tmp_path, buffer.getvalue(), "deep-key.png")
    profile = load_brand(write_brand(tmp_path, "name: S\nlogo_path: deep-key.png\n"))
    clean = Image.open(io.BytesIO(base64.b64decode(profile.logo_data_url.split(",", 1)[1])))
    assert clean.mode == "LA"
    assert clean.getpixel((0, 0))[1] == 0
    assert clean.getpixel((1, 0))[1] == 255 and clean.getpixel((2, 0))[1] == 255
    assert clean.getpixel((5, 0)) == (255, 255)


def test_oversized_logo_reads_stay_inside_the_budget(tmp_path, monkeypatch):
    import fairwarn.branding as branding

    body = png_bytes((600, 600))
    logo = write_logo(tmp_path, body + b"\x00" * (MAX_LOGO_BYTES + 1024 - len(body)))
    logo_identity = (logo.stat().st_dev, logo.stat().st_ino)
    requested: list[int] = []
    logo_total = 0
    real_read = os.read

    def counted(fd, size):
        nonlocal logo_total
        chunk = real_read(fd, size)
        requested.append(size)
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == logo_identity:
            logo_total += len(chunk)
        return chunk

    monkeypatch.setattr(branding.os, "read", counted)
    expect_brand_error(write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "size limit")
    assert requested
    assert max(requested) <= MAX_LOGO_BYTES + 1
    assert logo_total <= MAX_LOGO_BYTES + 1


def test_logo_must_be_regular_file(tmp_path):
    fifo = tmp_path / "logo.png"
    os.mkfifo(fifo)
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: logo.png\n"), "not a regular file"
    )
    expect_brand_error(
        write_brand(tmp_path, "name: S\nlogo_path: logo.png\n".replace("logo.png", "missing.png")),
        "No such file",
    )


def test_brand_inputs_carry_paths_from_the_single_load(tmp_path):
    path = write_brand(tmp_path, "name: S\n")
    plain = load_brand_inputs(path)
    assert plain.paths == (path,)
    assert plain.identities == ((path.stat().st_dev, path.stat().st_ino),)
    logo = write_logo(tmp_path, png_bytes())
    branded = write_brand(tmp_path, "name: S\nlogo_path: logo.png\n")
    inputs = load_brand_inputs(branded)
    assert inputs.paths == (branded, logo)
    assert inputs.identities == (
        (branded.stat().st_dev, branded.stat().st_ino),
        (logo.stat().st_dev, logo.stat().st_ino),
    )
    assert os.path.samestat(logo.stat(), inputs.paths[1].stat())
    assert stat.S_ISREG(os.stat(inputs.paths[1]).st_mode)
    assert inputs.profile.logo_data_url.startswith("data:image/png;base64,")

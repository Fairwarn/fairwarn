"""Load and validate agency branding for HTML reports."""

import base64
import io
import ipaddress
import os
import re
import stat
import unicodedata
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import SplitResult, unquote, urlsplit

import yaml
from PIL import Image, ImageFile
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node

from fairwarn.config import (
    MAX_BRAND_BYTES,
    MAX_BRAND_NAME_CHARS,
    MAX_CONTACT_URL_CHARS,
    MAX_CTA_LABEL_CHARS,
    MAX_FOOTER_CHARS,
    MAX_LOGO_BYTES,
    MAX_LOGO_DIMENSION,
    MAX_LOGO_PATH_CHARS,
    MAX_LOGO_PIXELS,
)
from fairwarn.errors import BrandError

# Truncated rasters must fail the full decode instead of filling in missing data.
ImageFile.LOAD_TRUNCATED_IMAGES = False

_FIELDS = frozenset({"name", "contact_url", "cta_label", "logo_path", "footer_text"})
_BIDI = frozenset((0x061C, 0x200E, 0x200F, *range(0x202A, 0x202F), *range(0x2066, 0x206A)))
_LABEL = re.compile(r"[0-9A-Za-z](?:[0-9A-Za-z-]{0,61}[0-9A-Za-z])?", re.ASCII)
_LOCAL_PART = re.compile(r"[0-9A-Za-z_+-]+", re.ASCII)
_SCHEME_PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:", re.ASCII)
_BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_APNG_CHUNKS = frozenset((b"acTL", b"fcTL", b"fdAT"))
_JPEG_SOI = b"\xff\xd8"
_READ_CHUNK = 65536
_DEFAULT_CTA = "Contact agency"


class _FlatLoader(yaml.SafeLoader):
    """SafeLoader that only accepts anchor-free core-schema YAML."""

    def compose_node(self, parent: Node | None, index: Any) -> Node:
        if self.check_event(AliasEvent):
            raise yaml.YAMLError("aliases are not allowed")
        if self.peek_event().anchor is not None:  # type: ignore[no-untyped-call]
            raise yaml.YAMLError("anchors are not allowed")
        node = super().compose_node(parent, index)
        if node is None or not node.tag.startswith("tag:yaml.org,2002:"):
            raise yaml.YAMLError("custom tags are not allowed")
        return node

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Any, Any]:
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.YAMLError("merge keys are not allowed")
            key = key_node.value
            if key in seen:
                raise yaml.YAMLError("duplicate keys are not allowed")
            seen.add(key)
        return super().construct_mapping(node, deep)


class _Fields(NamedTuple):
    name: str
    contact_url: str | None
    cta_label: str | None
    logo_path: str | None
    footer_text: str | None


@dataclass(frozen=True)
class BrandProfile:
    name: str
    contact_url: str | None = None
    cta_label: str | None = None
    logo_data_url: str | None = None
    footer_text: str | None = None


class BrandInputs(NamedTuple):
    profile: BrandProfile
    paths: tuple[Path, ...]
    identities: tuple[tuple[int, int], ...]


def load_brand(path: Path) -> BrandProfile:
    return load_brand_inputs(path).profile


def load_brand_inputs(path: Path) -> BrandInputs:
    """Parse the brand file once and keep its exact local inputs for collision checks."""
    dir_fd = _open_directory(path.parent, path)
    try:
        fields, yaml_identity = _parse_fields(path, dir_fd)
        paths: tuple[Path, ...] = (path,)
        identities: tuple[tuple[int, int], ...] = (yaml_identity,)
        logo_data_url = None
        if fields.logo_path is not None:
            logo_input = _resolved_logo_path(path.parent, fields.logo_path, path)
            logo_data_url, logo_identity = _load_logo(dir_fd, fields.logo_path, path)
            paths = (path, logo_input)
            identities = (yaml_identity, logo_identity)
    finally:
        os.close(dir_fd)
    profile = BrandProfile(
        fields.name,
        fields.contact_url,
        fields.cta_label,
        logo_data_url,
        fields.footer_text,
    )
    return BrandInputs(profile, paths, identities)


def _open_directory(directory: Path, path: Path) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        return os.open(directory, flags)
    except OSError as exc:
        reason = exc.strerror or "could not open directory"
        raise BrandError(f"Invalid brand file {path}: {reason}") from None


def _parse_fields(path: Path, dir_fd: int) -> tuple[_Fields, tuple[int, int]]:
    data, identity = _load_mapping(path, dir_fd)
    for key in data:
        if key not in _FIELDS:
            raise BrandError(f"Invalid brand file {path}: unknown key {key}")
    name = _field_string(data, "name", path, MAX_BRAND_NAME_CHARS)
    if name is None:
        raise BrandError(f"Invalid brand file {path}: name is required")
    contact_url = _validate_contact_url(
        _field_string(data, "contact_url", path, MAX_CONTACT_URL_CHARS), path
    )
    cta_label = _field_string(data, "cta_label", path, MAX_CTA_LABEL_CHARS)
    if cta_label is not None and contact_url is None:
        raise BrandError(f"Invalid brand file {path}: cta_label requires contact_url")
    if contact_url is not None:
        cta_label = cta_label or _DEFAULT_CTA
    logo_path = _field_string(data, "logo_path", path, MAX_LOGO_PATH_CHARS)
    footer_text = _field_string(data, "footer_text", path, MAX_FOOTER_CHARS)
    return _Fields(name, contact_url, cta_label, logo_path, footer_text), identity


def _load_mapping(path: Path, dir_fd: int) -> tuple[dict[object, object], tuple[int, int]]:
    source, identity = _read_bounded_source(path, MAX_BRAND_BYTES, "brand file", dir_fd=dir_fd)
    try:
        data = yaml.load(source, Loader=_FlatLoader)
    except (yaml.YAMLError, TypeError, ValueError, RecursionError):
        raise BrandError(f"Invalid brand file {path}: not a flat YAML mapping") from None
    if not isinstance(data, dict):
        raise BrandError(f"Invalid brand file {path}: must be a flat YAML mapping")
    return data, identity


def _read_bounded_source(
    path: Path, limit: int, kind: str, *, dir_fd: int | None = None
) -> tuple[str, tuple[int, int]]:
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    name = path.name if dir_fd is not None else path
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        reason = exc.strerror or "could not open file"
        raise BrandError(f"Invalid {kind} {path}: {reason}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BrandError(f"Invalid {kind} {path}: not a regular file")
        identity = (info.st_dev, info.st_ino)
        chunks: list[bytes] = []
        size = 0
        while True:
            chunk = os.read(fd, _READ_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise BrandError(f"Invalid {kind} {path}: file exceeds the size limit")
            chunks.append(chunk)
    finally:
        os.close(fd)
    try:
        text = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise BrandError(f"Invalid {kind} {path}: file is not valid UTF-8") from None
    return text, identity


def _field_string(data: dict[object, object], key: str, path: Path, limit: int) -> str | None:
    if key not in data:
        return None
    value = data[key]
    if not isinstance(value, str):
        raise BrandError(f"Invalid brand file {path}: {key} must be a string")
    if _forbidden_text(value):
        raise BrandError(f"Invalid brand file {path}: {key} contains control or bidi characters")
    value = value.strip(" ")
    if not value:
        raise BrandError(f"Invalid brand file {path}: {key} must not be empty")
    if len(value) > limit:
        raise BrandError(f"Invalid brand file {path}: {key} exceeds {limit} characters")
    return value


def _forbidden_text(text: str) -> bool:
    return any(unicodedata.category(char) in ("Cc", "Cs") or ord(char) in _BIDI for char in text)


def _validate_contact_url(value: str | None, path: Path) -> str | None:
    if value is None:
        return None
    if any(char.isspace() or char == "\\" or _forbidden_text(char) for char in value):
        raise BrandError(f"Invalid brand file {path}: contact_url contains forbidden characters")
    if _BAD_ESCAPE.search(value):
        raise BrandError(f"Invalid brand file {path}: contact_url has a malformed percent escape")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise BrandError(f"Invalid brand file {path}: contact_url is not a valid link") from None
    if parts.scheme == "mailto":
        return _validate_mailto(value, parts, path)
    if parts.scheme != "https":
        raise BrandError(f"Invalid brand file {path}: contact_url must use https or mailto")
    _reject_encoded_controls(value, path)
    if parts.username is not None or parts.password is not None:
        raise BrandError(f"Invalid brand file {path}: contact_url must not carry credentials")
    try:
        port = parts.port
    except ValueError:
        raise BrandError(f"Invalid brand file {path}: contact_url has an invalid port") from None
    if port == 0:
        raise BrandError(f"Invalid brand file {path}: contact_url has an invalid port")
    host = parts.hostname
    if not host:
        raise BrandError(f"Invalid brand file {path}: contact_url needs a host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        _validate_hostname(host, path, allow_ipv4=True)
        return value
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not address.is_global:
        raise BrandError(f"Invalid brand file {path}: contact_url host is not a public address")
    return value


def _validate_mailto(value: str, parts: SplitResult, path: Path) -> str:
    if "%" in value or "?" in value or "#" in value:
        raise BrandError(f"Invalid brand file {path}: contact_url mailto link is too complex")
    address = parts.path
    local, separator, domain = address.rpartition("@")
    if not separator or "@" in domain:
        raise BrandError(f"Invalid brand file {path}: contact_url needs one mail address")
    for part in local.split("."):
        if not _LOCAL_PART.fullmatch(part):
            raise BrandError(
                f"Invalid brand file {path}: contact_url has an invalid mail local part"
            )
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        _validate_hostname(domain, path, minimum_two=True)
        return value
    raise BrandError(f"Invalid brand file {path}: contact_url needs a DNS mail host")


def _ipv4_number(part: str) -> int | None:
    """Parse one authority label the way browsers do: decimal, hex or octal."""
    if not part:
        return None
    digits = part
    radix = 10
    if len(part) >= 2 and part[:2] in ("0x", "0X"):
        radix, digits = 16, part[2:]
    elif len(part) >= 2 and part[0] == "0":
        radix, digits = 8, part[1:]
    if not digits:
        return 0
    try:
        return int(digits, radix)
    except ValueError:
        return None


def _ends_in_number(labels: list[str]) -> bool:
    last = labels[-1]
    return last.isdigit() or _ipv4_number(last) is not None


def _parse_ipv4(labels: list[str]) -> ipaddress.IPv4Address | None:
    parts = list(labels)
    if len(parts) > 4:
        return None
    for part in parts[:-1]:
        number = _ipv4_number(part)
        if number is None or number > 255:
            return None
    last = _ipv4_number(parts[-1])
    if last is None or last >= 256 ** (5 - len(parts)):
        return None
    value = 0
    for index in range(len(parts) - 1):
        value += _ipv4_number(parts[index]) * 256 ** (3 - index)
    return ipaddress.IPv4Address(value + last)


def _validate_hostname(
    host: str, path: Path, *, minimum_two: bool = True, allow_ipv4: bool = False
) -> None:
    if len(host) > 253:
        raise BrandError(f"Invalid brand file {path}: contact_url host is too long")
    labels = host.split(".")
    if minimum_two and len(labels) < 2:
        raise BrandError(f"Invalid brand file {path}: contact_url host needs two or more labels")
    for label in labels:
        if not _LABEL.fullmatch(label):
            raise BrandError(f"Invalid brand file {path}: contact_url has an invalid host")
    if not _ends_in_number(labels):
        return
    # Browsers read numeric authorities as IPv4 literals, so parse it as one.
    address = _parse_ipv4(labels)
    if address is None or not allow_ipv4:
        raise BrandError(f"Invalid brand file {path}: contact_url has an invalid host")
    if not address.is_global:
        raise BrandError(f"Invalid brand file {path}: contact_url host is not a public address")


def _reject_encoded_controls(value: str, path: Path) -> None:
    try:
        decoded = unquote(value, errors="strict")
    except UnicodeDecodeError:
        raise BrandError(
            f"Invalid brand file {path}: contact_url has an invalid percent escape"
        ) from None
    if _forbidden_text(decoded) or any(char.isspace() or char == "\\" for char in decoded):
        raise BrandError(f"Invalid brand file {path}: contact_url encodes forbidden characters")


def _resolved_logo_path(yaml_dir: Path, value: str, path: Path) -> Path:
    if "\\" in value or value.startswith("/") or _SCHEME_PREFIX.match(value):
        raise BrandError(f"Invalid brand file {path}: logo_path must be a relative path")
    if ".." in value.split("/"):
        raise BrandError(f"Invalid brand file {path}: logo_path must not contain '..'")
    try:
        root = yaml_dir.resolve(strict=True)
        target = (yaml_dir / value).resolve()
    except (OSError, RuntimeError):
        raise BrandError(f"Invalid brand file {path}: logo_path could not be resolved") from None
    if target == root or not target.is_relative_to(root):
        raise BrandError(
            f"Invalid brand file {path}: logo_path must stay inside the brand file directory"
        )
    return target


def _load_logo(dir_fd: int, value: str, path: Path) -> tuple[str, tuple[int, int]]:
    components = tuple(part for part in value.split("/") if part and part != ".")
    data, identity = _walk_logo(dir_fd, components, path)
    return _validate_logo_pixels(data, path), identity


def _walk_logo(
    dir_fd: int, components: tuple[str, ...], path: Path
) -> tuple[bytes, tuple[int, int]]:
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    walked: list[int] = []
    current = dir_fd
    try:
        for component in components[:-1]:
            try:
                walked_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
                current = os.open(component, walked_flags, dir_fd=current)
            except OSError as exc:
                reason = exc.strerror or "could not open path"
                raise BrandError(f"Invalid brand file {path}: logo_path: {reason}") from None
            walked.append(current)
        try:
            logo_fd = os.open(components[-1], file_flags, dir_fd=current)
        except OSError as exc:
            reason = exc.strerror or "could not open file"
            raise BrandError(f"Invalid brand file {path}: logo_path: {reason}") from None
        try:
            info = os.fstat(logo_fd)
            if not stat.S_ISREG(info.st_mode):
                raise BrandError(f"Invalid brand file {path}: logo_path: not a regular file")
            return _read_logo_bytes(logo_fd, path), (info.st_dev, info.st_ino)
        finally:
            os.close(logo_fd)
    finally:
        for fd in walked:
            os.close(fd)


def _read_logo_bytes(fd: int, path: Path) -> bytes:
    chunks: list[bytes] = []
    size = 0
    while size <= MAX_LOGO_BYTES:
        chunk = os.read(fd, MAX_LOGO_BYTES + 1 - size)
        if not chunk:
            break
        size += len(chunk)
        chunks.append(chunk)
    if size > MAX_LOGO_BYTES:
        raise BrandError(f"Invalid brand file {path}: logo_path exceeds the size limit")
    return b"".join(chunks)


def _validate_logo_pixels(data: bytes, path: Path) -> str:
    if data.startswith(_PNG_SIGNATURE):
        mime, fmt = "image/png", "PNG"
    elif data.startswith(_JPEG_SOI):
        mime, fmt = "image/jpeg", "JPEG"
    else:
        raise BrandError(f"Invalid brand file {path}: logo_path is not a PNG or JPEG image")
    if fmt == "PNG":
        _validate_png_chunks(data, path)
    try:
        image = Image.open(io.BytesIO(data))
    except Exception:
        raise BrandError(f"Invalid brand file {path}: logo_path is not a readable image") from None
    if image.format != fmt or getattr(image, "n_frames", 1) != 1:
        raise BrandError(f"Invalid brand file {path}: logo_path must be a single-frame image")
    width, height = image.size
    if not (1 <= width <= MAX_LOGO_DIMENSION and 1 <= height <= MAX_LOGO_DIMENSION):
        raise BrandError(
            f"Invalid brand file {path}: logo_path must be at most {MAX_LOGO_DIMENSION} pixels "
            "per axis"
        )
    if width * height > MAX_LOGO_PIXELS:
        raise BrandError(f"Invalid brand file {path}: logo_path has too many pixels")
    try:
        image.load()
        encoded = _reencode(image, fmt)
    except Exception:
        raise BrandError(
            f"Invalid brand file {path}: logo_path is not a readable static image"
        ) from None
    if len(encoded) > MAX_LOGO_BYTES:
        raise BrandError(f"Invalid brand file {path}: encoded logo exceeds the size limit")
    return f"data:{mime};base64,{base64.b64encode(encoded).decode('ascii')}"


def _validate_png_chunks(data: bytes, path: Path) -> None:
    offset = len(_PNG_SIGNATURE)
    total = len(data)
    while True:
        if offset + 8 > total:
            raise BrandError(f"Invalid brand file {path}: logo_path is not a complete PNG image")
        length = int.from_bytes(data[offset : offset + 4], "big")
        kind = data[offset + 4 : offset + 8]
        if length > 0x7FFFFFFF or not all(65 <= byte <= 90 or 97 <= byte <= 122 for byte in kind):
            raise BrandError(f"Invalid brand file {path}: logo_path is not a well-formed PNG image")
        end = offset + 12 + length
        if end > total:
            raise BrandError(f"Invalid brand file {path}: logo_path is not a complete PNG image")
        stored = data[offset + 8 + length : end]
        checksum = zlib.crc32(kind + data[offset + 8 : offset + 8 + length]) & 0xFFFFFFFF
        if stored != checksum.to_bytes(4, "big"):
            raise BrandError(f"Invalid brand file {path}: logo_path fails the PNG chunk checksum")
        if kind in _APNG_CHUNKS:
            raise BrandError(f"Invalid brand file {path}: logo_path must be a single-frame image")
        if kind == b"IEND":
            if length != 0 or end != total:
                raise BrandError(
                    f"Invalid brand file {path}: logo_path is not a well-formed PNG image"
                )
            return
        offset = end


def _reencode(image: Image.Image, fmt: str) -> bytes:
    clean = _materialized(image, fmt)
    clean.info = {}  # the encoders copy metadata chunks from this mapping
    buffer = io.BytesIO()
    if fmt == "JPEG":
        clean.save(buffer, format="JPEG", quality=85)
    else:
        clean.save(buffer, format="PNG")
    return buffer.getvalue()


def _materialized(image: Image.Image, fmt: str) -> Image.Image:
    """Flatten palette and color-key transparency into real alpha channels."""
    mode = image.mode
    if fmt == "JPEG" or mode == "CMYK":
        return image.convert("RGB")
    if mode in ("P", "PA"):
        return image.convert("RGBA")
    if "transparency" in image.info and mode in ("RGB", "L"):
        # Materialize the color key as alpha before the metadata strip drops it.
        return image.convert("RGBA" if mode == "RGB" else "LA")
    if mode == "I;16" and "transparency" in image.info:
        return _sixteen_bit_key_alpha(image)
    return image.convert(mode)


def _sixteen_bit_key_alpha(image: Image.Image) -> Image.Image:
    """Turn an I;16 color key into alpha; Pillow only honors 8-bit keys on its own."""
    key = image.info["transparency"]
    wide = image.convert("I")
    gray = wide.point(bytes(value >> 8 for value in range(1 << 16)), mode="L")
    alpha = wide.point(bytes(0 if value == key else 255 for value in range(1 << 16)), mode="L")
    return Image.merge("LA", (gray, alpha))

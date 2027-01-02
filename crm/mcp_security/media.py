"""Private image validation and re-encoding (no URL fetch)."""
import base64, binascii, io, re, warnings
import frappe
from frappe.utils import cint
from .diagnostics import deny
from .relationships import require_link
from .policy import IMAGE_FIELDS, MAX_IMAGE_BYTES, MAX_IMAGE_SIDE, FILE_NAME

def validate_image_upload(data):
    fields = {"file_name", "content", "decode", "is_private",
              "attached_to_doctype", "attached_to_name", "attached_to_field"}
    if set(data) != fields:
        deny()
    dt, field = data.get("attached_to_doctype"), data.get("attached_to_field")
    if not isinstance(dt, str) or dt not in IMAGE_FIELDS or field != IMAGE_FIELDS[dt]:
        deny()
    # Only actual private file uploads; no remote URLs, paths or arbitrary attachments.
    if type(data["decode"]) not in (bool, int) or data["decode"] != 1:
        deny()
    if type(data["is_private"]) not in (bool, int) or data["is_private"] != 1:
        deny()
    name = data["file_name"]
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        deny()
    require_link(dt, data.get("attached_to_name"), "write")
    content = data["content"]
    if not isinstance(content, str) or not content or len(content) > 4 * ((MAX_IMAGE_BYTES + 2) // 3):
        deny()
    try:
        raw = base64.b64decode(content, validate=True)
    except (ValueError, binascii.Error):
        deny()
    if not raw or len(raw) > MAX_IMAGE_BYTES:
        deny()
    extension = name.rsplit(".", 1)[1].lower()
    expected_format = {"png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "webp": "WEBP"}[extension]
    from PIL import Image, ImageOps, UnidentifiedImageError
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw), formats=[expected_format]) as im:
                good = (im.format == expected_format and
                        0 < im.width <= MAX_IMAGE_SIDE and 0 < im.height <= MAX_IMAGE_SIDE and
                        not getattr(im, "is_animated", False) and
                        getattr(im, "n_frames", 1) == 1)
                if good:
                    im.verify()
            if good:
                with Image.open(io.BytesIO(raw), formats=[expected_format]) as im:
                    im.load()
                    oriented = ImageOps.exif_transpose(im)
                    mode = "RGBA" if expected_format != "JPEG" and (
                        "A" in oriented.getbands() or "transparency" in oriented.info
                    ) else "RGB"
                    converted = oriented.convert(mode)
                    # New pixel-only image: do not copy source metadata or trailing bytes.
                    clean = Image.new(mode, converted.size)
                    clean.paste(converted)
                    output = io.BytesIO()
                    options = {"quality": 90} if expected_format in {"JPEG", "WEBP"} else {}
                    clean.save(output, format=expected_format, **options)
                    sanitized = output.getvalue()
    except (OSError, ValueError, SyntaxError, EOFError, UnidentifiedImageError,
            Image.DecompressionBombError, Image.DecompressionBombWarning):
        deny()
    if not good or not sanitized or len(sanitized) > MAX_IMAGE_BYTES:
        deny()
    if not frappe.has_permission("File", ptype="create"):
        deny()
    return sanitized, {"PNG": "png", "JPEG": "jpg", "WEBP": "webp"}[expected_format]


def valid_private_image_url(url):
    return isinstance(url, str) and len(url) <= 512 and bool(
        re.fullmatch(r"/private/files/[A-Za-z0-9_-]+\.(?:png|jpg|jpeg|webp)", url, re.IGNORECASE)
    )


def validate_image_link(doctype, existing, field, url):
    if not existing or not isinstance(url, str) or len(url) > 512:
        deny()
    # Accept only the native private file path returned by the upload.
    # Reject external URLs, URL fragments, query strings, percent-escapes and traversal.
    if not valid_private_image_url(url):
        deny()
    matches = frappe.get_all("File", filters={
        "file_url": url, "attached_to_doctype": doctype,
        "attached_to_name": existing.name, "attached_to_field": field,
        "is_private": 1, "is_folder": 0, "owner": frappe.session.user,
    }, fields=["name", "file_size", "file_name"], limit=2)
    # Verify native read permission for the referenced attachment.
    for m in matches:
        if (isinstance(m.get("file_name"), str)
                and re.fullmatch(r"haight-mcp-[0-9a-f]{32}\.(?:png|jpg|webp)", m["file_name"])
                and 0 < cint(m.get("file_size")) <= MAX_IMAGE_BYTES):
            require_link("File", m["name"])
            return
    deny()

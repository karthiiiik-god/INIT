"""Safe, passive parsing for EML, TXT, and CSV email evidence."""
import base64
import hashlib
import html
import json
import re
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import urlsplit


URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)
CSV_ALIASES = {
    "sender_name": ("sender_name", "display_name", "from_name"),
    "sender_email": ("sender_email", "from_email", "from"),
    "recipient_email": ("recipient_email", "to_email", "recipient", "to"),
    "subject": ("subject",),
    "body": ("body", "email_body", "message"),
    "timestamp": ("timestamp", "email_timestamp", "date"),
    "reply_to": ("reply_to", "reply-to"),
    "cc": ("cc",),
    "attachment_filenames": ("attachment_filenames", "attachments", "attachment_names"),
    "authentication_results": ("authentication_results", "auth_results"),
}


class _HTMLText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text_parts = []
        self.links = []
        self._active_href = None
        self._active_text = []

    def handle_starttag(self, tag, attrs):
        if tag.casefold() == "a":
            self._active_href = dict(attrs).get("href", "")
            self._active_text = []

    def handle_data(self, data):
        if data.strip():
            self.text_parts.append(data.strip())
        if self._active_href is not None:
            self._active_text.append(data)

    def handle_endtag(self, tag):
        if tag.casefold() == "a" and self._active_href is not None:
            self.links.append({"text": " ".join(" ".join(self._active_text).split()), "href": self._active_href})
            self._active_href = None
            self._active_text = []


def safe_filename(filename: str) -> str:
    leaf = PureWindowsPath(filename.replace("/", "\\")).name
    leaf = PurePosixPath(leaf).name
    cleaned = "".join(ch for ch in leaf if ch.isprintable() and ch not in {"\r", "\n", "\x00"})
    return (cleaned or "uploaded-email")[:255]


def _addresses(value: str) -> tuple[str, str]:
    parsed = getaddresses([value or ""])
    parsed = [(name.strip(), address.strip()) for name, address in parsed if address.strip()]
    if not parsed:
        return "", ""
    first_name, first_email = parsed[0]
    return first_name, ", ".join(address for _, address in parsed)


def _date(value: str):
    try:
        parsed = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        try:
            iso_value = value.strip().replace("Z", "+00:00")
            parsed = datetime.fromisoformat(iso_value)
        except (TypeError, ValueError, OverflowError):
            return None
    try:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError):
        return None


def _clean_url(value: str) -> str:
    return html.unescape(value).rstrip(".,;:!?)]}")


def _body_urls(body: str, html_links: list[dict] | None = None) -> tuple[list[str], list[dict]]:
    urls = {_clean_url(value) for value in URL_RE.findall(body or "")}
    links = []
    for link in html_links or []:
        href = html.unescape((link.get("href") or "").strip())
        if href.casefold().startswith(("http://", "https://")):
            urls.add(_clean_url(href))
            links.append({"text": link.get("text", ""), "url": _clean_url(href)})
    return sorted(urls), links


def _attachment_metadata(message) -> list[dict]:
    attachments = []
    for part in message.walk():
        if part.is_multipart():
            continue
        original_name = part.get_filename()
        disposition = (part.get_content_disposition() or "").casefold()
        if not original_name and disposition != "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        raw_name = str(original_name or "unnamed-attachment")
        leaf = raw_name.replace("\\", "/").split("/")[-1]
        attachments.append({
            "filename": safe_filename(leaf),
            "content_type": part.get_content_type() or "application/octet-stream",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest() if payload else None,
        })
    return attachments


def _authentication(message) -> dict:
    values = message.get_all("Authentication-Results", []) or []
    raw = "\n".join(str(item) for item in values)
    results = {"spf": "NOT PROVIDED", "dkim": "NOT PROVIDED", "dmarc": "NOT PROVIDED", "raw": raw}
    for name, result in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", raw, re.IGNORECASE):
        results[name.casefold()] = result.upper()
    for header, name in (("Received-SPF", "spf"), ("X-SPF-Result", "spf"), ("X-DKIM-Result", "dkim"), ("X-DMARC-Result", "dmarc")):
        for value in message.get_all(header, []) or []:
            match = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", str(value), re.IGNORECASE)
            if match:
                results[name] = match.group(1).upper()
                raw = f"{raw}\n{header}: {value}".strip()
    results["raw"] = raw
    return results


def parse_message_bytes(content: bytes, filename: str, source_format: str) -> dict:
    message = BytesParser(policy=policy.default).parsebytes(content)
    from_name, sender_email = _addresses(str(message.get("From", "")))
    _, recipients = _addresses(str(message.get("To", "")))
    _, cc = _addresses(str(message.get("Cc", "")))
    _, reply_to = _addresses(str(message.get("Reply-To", "")))

    plain_parts, html_parts, html_links = [], [], []
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment" or part.get_filename():
            continue
        content_type = part.get_content_type().casefold()
        if content_type not in {"text/plain", "text/html"}:
            continue
        try:
            decoded = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
        if isinstance(decoded, bytes):
            decoded = decoded.decode("utf-8", errors="replace")
        if content_type == "text/html":
            parser = _HTMLText()
            try:
                parser.feed(decoded)
            except Exception:
                pass
            html_parts.append(" ".join(parser.text_parts))
            html_links.extend(parser.links)
        else:
            plain_parts.append(decoded)
    body = "\n\n".join(part.strip() for part in plain_parts if part.strip())
    if not body:
        body = "\n\n".join(part.strip() for part in html_parts if part.strip())
    original_text = content.decode("utf-8", errors="replace")
    # A .txt evidence file may be plain text without RFC 5322 headers. BytesParser
    # treats its first line as a header, so preserve the whole file as the body.
    if source_format.casefold() == "txt" and not body:
        body = original_text.strip()

    headers = {}
    for name, value in message.items():
        headers.setdefault(str(name), []).append(str(value))
    urls, links = _body_urls(body, html_links)
    return {
        "source_filename": safe_filename(filename),
        "source_format": source_format,
        "sender_name": from_name,
        "sender_email": sender_email,
        "recipient_email": recipients,
        "subject": str(message.get("Subject", ""))[:1000],
        "body": body,
        "email_timestamp": _date(str(message.get("Date", ""))),
        "reply_to": reply_to,
        "cc": cc,
        "headers": headers,
        "urls": urls,
        "links": links,
        "attachments": _attachment_metadata(message),
        "authentication": _authentication(message),
        "original_evidence_b64": base64.b64encode(content).decode("ascii"),
        "original_text": original_text,
        "source_record": {},
    }


def parse_csv_record(source: dict, filename: str) -> dict:
    row = {str(key).strip().casefold(): "" if value is None else str(value) for key, value in source.items()}
    normalized = {}
    for target, aliases in CSV_ALIASES.items():
        normalized[target] = next((row[key].strip() for key in aliases if row.get(key, "").strip()), "")
    from_name, sender_email = _addresses(normalized["sender_email"])
    if normalized["sender_name"]:
        from_name = normalized["sender_name"]
    _, recipients = _addresses(normalized["recipient_email"])
    _, cc = _addresses(normalized["cc"])
    _, reply_to = _addresses(normalized["reply_to"])
    timestamp = _date(normalized["timestamp"])
    attachment_names = [name.strip() for name in re.split(r"[;|,]", normalized["attachment_filenames"]) if name.strip()]
    attachments = [
        {"filename": safe_filename(name), "content_type": "application/octet-stream", "size": None, "sha256": None, "metadata_only": True}
        for name in attachment_names
    ]
    body = normalized["body"]
    urls, links = _body_urls(body)
    auth_header = normalized["authentication_results"]
    auth_message = BytesParser(policy=policy.default).parsebytes(
        f"Authentication-Results: {auth_header}\n\n".encode("utf-8", errors="replace")
    ) if auth_header else BytesParser(policy=policy.default).parsebytes(b"\n")
    source_record = dict(source)
    original_json = json.dumps(source_record, ensure_ascii=False)
    evidence = original_json.encode("utf-8")
    headers = {"Authentication-Results": [auth_header]} if auth_header else {}
    return {
        "source_filename": safe_filename(filename),
        "source_format": "csv",
        "sender_name": from_name,
        "sender_email": sender_email,
        "recipient_email": recipients,
        "subject": normalized["subject"][:1000],
        "body": body,
        "email_timestamp": timestamp,
        "reply_to": reply_to,
        "cc": cc,
        "headers": headers,
        "urls": urls,
        "links": links,
        "attachments": attachments,
        "authentication": _authentication(auth_message),
        "original_evidence_b64": base64.b64encode(evidence).decode("ascii"),
        "original_text": original_json,
        "source_record": source_record,
    }


def dedupe_hash(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


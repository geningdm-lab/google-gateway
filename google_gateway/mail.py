"""Turning Gmail API messages into what the reader and the main agent see,
and building drafts. Stdlib only."""

import base64
import email.message
import email.utils
import html
import re

BODY_LIMIT = 12000


def headers(message):
    out = {}
    for header in message.get("payload", {}).get("headers", []):
        out.setdefault(header["name"].lower(), header["value"])
    return out


def address(value):
    return email.utils.parseaddr(value or "")[1].lower()


def domain(value):
    addr = address(value)
    return addr.rsplit("@", 1)[-1] if "@" in addr else ""


def auth_results(value):
    """SPF/DKIM/DMARC verdicts from Gmail's own Authentication-Results header."""
    out = {}
    for check in ("spf", "dkim", "dmarc"):
        match = re.search(rf"\b{check}=(\w+)", value or "", re.I)
        out[check] = match.group(1).lower() if match else "none"
    return out


def _decode(data):
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", errors="replace")


def _strip_html(text):
    text = re.sub(r"(?is)<(script|style|head).*?</\1>", " ", text)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t\r\f\v]+", " ", text)
    return re.sub(r"\n\s*\n+", "\n\n", text).strip()


def body_text(message, limit=BODY_LIMIT):
    """text/plain if there is one, else text/html stripped of markup."""
    plain, rich = [], []

    def walk(part):
        mime = part.get("mimeType", "")
        data = part.get("body", {}).get("data")
        if data and mime == "text/plain":
            plain.append(_decode(data))
        elif data and mime == "text/html":
            rich.append(_decode(data))
        for child in part.get("parts", []) or []:
            walk(child)

    walk(message.get("payload", {}))
    text = "\n".join(plain) if plain else _strip_html("\n".join(rich))
    return text[:limit]


def attachments(message):
    """Parts with a file name, as {part, filename, mime_type, size}. The part id
    names an attachment: Gmail's attachmentId changes on every fetch."""
    out = []

    def walk(part):
        if part.get("filename"):
            out.append({"part": part.get("partId", ""), "filename": part["filename"],
                        "mime_type": part.get("mimeType", ""), "size": int(part.get("body", {}).get("size", 0))})
        for child in part.get("parts", []) or []:
            walk(child)

    walk(message.get("payload", {}))
    return out


def find_part(message, part_id):
    def walk(part):
        if part.get("partId") == part_id and part.get("filename"):
            return part
        for child in part.get("parts", []) or []:
            found = walk(child)
            if found:
                return found
        return None

    return walk(message.get("payload", {}))


def safe_filename(name, fallback):
    """A file name that stays inside its directory: no path, no control
    characters, no leading dot, at most 120 characters."""
    name = re.split(r"[/\\]", str(name or ""))[-1]
    name = "".join(ch if ch.isprintable() else "_" for ch in name)
    name = re.sub(r"[^\w.\- ()+,=@\[\]]", "_", name).strip(" .")
    if len(name) > 120:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:110] + dot + ext[:9]) if dot and len(ext) <= 9 else name[:120]
    return name or fallback


def link(message_id):
    return f"https://mail.google.com/mail/u/0/#all/{message_id}"


def card(message):
    """What the main agent may see about a message without the reader:
    headers Gmail set or checked, labels, a link. Subject is the sender's text."""
    h = headers(message)
    return {
        "id": message["id"],
        "thread_id": message.get("threadId"),
        "date": h.get("date"),
        "from": address(h.get("from")),
        "to": h.get("to"),
        "subject_untrusted": (h.get("subject") or "")[:200],
        "labels": message.get("labelIds", []),
        "auth": auth_results(h.get("authentication-results")),
        "link": link(message["id"]),
    }


def build_message(sender, to, subject, body, cc=None, reply_headers=None, attachments=()):
    """RFC 822 bytes. attachments: (filename, mime_type, data) each."""
    msg = email.message.EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = subject
    if reply_headers:
        original = reply_headers.get("message-id")
        if original:
            msg["In-Reply-To"] = original
            msg["References"] = (reply_headers.get("references", "") + " " + original).strip()
    msg.set_content(body)
    for filename, mime_type, data in attachments:
        maintype, _, subtype = mime_type.partition("/")
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=filename)
    return msg.as_bytes()


def build_draft(sender, to, subject, body, cc=None, reply_headers=None):
    return base64.urlsafe_b64encode(build_message(sender, to, subject, body, cc, reply_headers)).decode()


def reply_target(h):
    return address(h.get("reply-to") or h.get("from"))


def reply_subject(h):
    subject = h.get("subject") or ""
    return subject if re.match(r"(?i)^re:", subject) else f"Re: {subject}"

"""The only code that talks to Google. Every call is checked against ALLOWED
before it leaves, so a bug elsewhere cannot send, trash or forward mail."""

import base64
import json
import re
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
UPLOAD = "https://gmail.googleapis.com/upload/gmail/v1/users/me"
DRIVE = "https://www.googleapis.com/drive/v3"

# (method, URL pattern). Sending is only drafts/send, and the server calls it
# only after the person approved that draft in Telegram.
ALLOWED = [
    ("GET", GMAIL + r"/profile"),
    ("GET", GMAIL + r"/labels"),
    ("POST", GMAIL + r"/labels"),
    ("GET", GMAIL + r"/messages"),
    ("GET", GMAIL + r"/messages/[A-Za-z0-9]+"),
    ("GET", GMAIL + r"/messages/[A-Za-z0-9]+/attachments/[A-Za-z0-9_-]+"),
    ("POST", GMAIL + r"/messages/[A-Za-z0-9]+/modify"),
    ("GET", GMAIL + r"/history"),
    ("GET", GMAIL + r"/settings/filters"),
    ("POST", GMAIL + r"/settings/filters"),
    ("DELETE", GMAIL + r"/settings/filters/[A-Za-z0-9_-]+"),
    ("POST", GMAIL + r"/drafts"),
    ("POST", UPLOAD + r"/drafts"),
    ("GET", GMAIL + r"/drafts/[A-Za-z0-9_-]+"),
    ("POST", GMAIL + r"/drafts/send"),
    ("GET", DRIVE + r"/files/[A-Za-z0-9_-]+"),
    ("GET", DRIVE + r"/files/[A-Za-z0-9_-]+/export"),
]
ALLOWED_RE = [(method, re.compile(pattern + r"$")) for method, pattern in ALLOWED]


class GoogleError(RuntimeError):
    def __init__(self, status, message):
        super().__init__(f"Google API {status}: {message}")
        self.status = status


class Google:
    """One account. credentials: {client_id, client_secret, refresh_token}."""

    def __init__(self, credentials, opener=None, sleep=time.sleep):
        self.credentials = credentials
        self.opener = opener or urllib.request.build_opener()
        self.sleep = sleep
        self._token = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def _access_token(self):
        with self._lock:
            if self._token and time.time() < self._expires - 60:
                return self._token
            body = urllib.parse.urlencode({
                "client_id": self.credentials["client_id"],
                "client_secret": self.credentials["client_secret"],
                "refresh_token": self.credentials["refresh_token"],
                "grant_type": "refresh_token",
            }).encode()
            request = urllib.request.Request(TOKEN_URL, data=body, method="POST")
            try:
                with self.opener.open(request, timeout=30) as response:
                    data = json.load(response)
            except urllib.error.HTTPError as error:
                raise GoogleError(error.code, "token refresh failed (revoked or expired grant?)") from None
            self._token = data["access_token"]
            self._expires = time.time() + float(data.get("expires_in", 3600))
            return self._token

    def call(self, method, url, params=None, body=None, raw=False, content_type=None):
        if not any(m == method and pattern.match(url) for m, pattern in ALLOWED_RE):
            raise PermissionError(f"refused: {method} {url}")
        if params:
            url = url + "?" + urllib.parse.urlencode(params, doseq=True)
        if isinstance(body, bytes):
            data = body
        else:
            data = json.dumps(body).encode() if body is not None else None
            content_type = "application/json"
        for attempt in range(5):
            request = urllib.request.Request(url, data=data, method=method)
            request.add_header("Authorization", "Bearer " + self._access_token())
            if data is not None:
                request.add_header("Content-Type", content_type)
            try:
                with self.opener.open(request, timeout=60) as response:
                    payload = response.read()
                    if raw:
                        return payload
                    return json.loads(payload) if payload else {}
            except urllib.error.HTTPError as error:
                detail = error.read().decode(errors="replace")[:300]
                if error.code == 401 and attempt == 0:
                    self._token = None
                    continue
                if error.code in (429, 500, 502, 503) or (error.code == 403 and "rateLimitExceeded" in detail):
                    self.sleep(min(2 ** attempt, 30))
                    continue
                raise GoogleError(error.code, detail) from None
        raise GoogleError(429, "gave up after retries")

    # Gmail
    def profile(self):
        return self.call("GET", GMAIL + "/profile")

    def labels(self):
        return self.call("GET", GMAIL + "/labels").get("labels", [])

    def create_label(self, name):
        return self.call("POST", GMAIL + "/labels", body={
            "name": name, "labelListVisibility": "labelShow", "messageListVisibility": "show",
        })

    def search(self, query, limit=50):
        ids, token = [], None
        while len(ids) < limit:
            params = {"q": query, "maxResults": min(100, limit - len(ids))}
            if token:
                params["pageToken"] = token
            page = self.call("GET", GMAIL + "/messages", params)
            ids += [m["id"] for m in page.get("messages", [])]
            token = page.get("nextPageToken")
            if not token:
                break
        return ids

    def message(self, message_id, fmt="metadata"):
        params = {"format": fmt}
        if fmt == "metadata":
            params["metadataHeaders"] = ["From", "To", "Reply-To", "Subject", "Date",
                                         "Message-ID", "References", "List-Unsubscribe",
                                         "Authentication-Results"]
        return self.call("GET", f"{GMAIL}/messages/{message_id}", params)

    def attachment(self, message_id, attachment_id):
        """The attachment's bytes."""
        data = self.call("GET", f"{GMAIL}/messages/{message_id}/attachments/{attachment_id}").get("data", "")
        return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))

    def modify(self, message_id, add_ids, remove_ids):
        return self.call("POST", f"{GMAIL}/messages/{message_id}/modify",
                         body={"addLabelIds": sorted(add_ids), "removeLabelIds": sorted(remove_ids)})

    def history(self, start, page_token=None):
        params = {"startHistoryId": start, "historyTypes": ["messageAdded", "labelAdded", "labelRemoved"]}
        if page_token:
            params["pageToken"] = page_token
        return self.call("GET", GMAIL + "/history", params)

    def filters(self):
        return self.call("GET", GMAIL + "/settings/filters").get("filter", [])

    def create_filter(self, criteria, add_ids, remove_ids):
        return self.call("POST", GMAIL + "/settings/filters", body={
            "criteria": criteria,
            "action": {"addLabelIds": sorted(add_ids), "removeLabelIds": sorted(remove_ids)},
        })

    def delete_filter(self, filter_id):
        return self.call("DELETE", f"{GMAIL}/settings/filters/{filter_id}")

    def create_draft(self, raw_b64, thread_id=None):
        message = {"raw": raw_b64}
        if thread_id:
            message["threadId"] = thread_id
        return self.call("POST", GMAIL + "/drafts", body={"message": message})

    def upload_draft(self, mime_bytes, thread_id=None):
        """A draft too large for a JSON body (attachments): multipart upload,
        metadata first, then the message itself."""
        boundary = "gw" + secrets.token_hex(16)
        metadata = {"message": {"threadId": thread_id}} if thread_id else {}
        body = (f"--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"
                f"{json.dumps(metadata)}\r\n--{boundary}\r\nContent-Type: message/rfc822\r\n\r\n").encode()
        body += mime_bytes + f"\r\n--{boundary}--\r\n".encode()
        return self.call("POST", UPLOAD + "/drafts", {"uploadType": "multipart"}, body=body,
                         content_type=f"multipart/related; boundary={boundary}")

    def draft(self, draft_id):
        # full: the approval prompt shows the body and lists the attachments.
        return self.call("GET", f"{GMAIL}/drafts/{draft_id}", {"format": "full"})

    def send_draft(self, draft_id):
        return self.call("POST", GMAIL + "/drafts/send", body={"id": draft_id})

    # Drive: read only
    def drive_file(self, file_id):
        return self.call("GET", f"{DRIVE}/files/{file_id}", {
            "fields": "id,name,mimeType,modifiedTime,size,owners(displayName),webViewLink",
            "supportsAllDrives": "true",
        })

    def drive_export(self, file_id, mime):
        return self.call("GET", f"{DRIVE}/files/{file_id}/export", {"mimeType": mime}, raw=True)

    def drive_download(self, file_id):
        return self.call("GET", f"{DRIVE}/files/{file_id}", {"alt": "media", "supportsAllDrives": "true"}, raw=True)

"""HTTP on a unix socket for the agents, plus the poll and digest loops."""

import datetime
import json
import logging
import os
import re
import socket
import socketserver
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler

from .google import GoogleError
from .policy import PolicyError

log = logging.getLogger("google-gateway")
MAX_UPLOAD_REQUEST = 40_000_000


class Handler(BaseHTTPRequestHandler):
    server_version = "google-gateway"
    routes = [
        ("GET", r"/v1/profiles", "profiles"),
        ("GET", r"/v1/(?P<p>\w+)/status", "status"),
        ("GET", r"/v1/(?P<p>\w+)/search", "search"),
        ("POST", r"/v1/(?P<p>\w+)/ask", "ask"),
        ("POST", r"/v1/(?P<p>\w+)/labels", "labels"),
        ("GET", r"/v1/(?P<p>\w+)/messages/(?P<id>[A-Za-z0-9]+)/attachments", "attachments"),
        ("POST", r"/v1/(?P<p>\w+)/messages/(?P<id>[A-Za-z0-9]+)/attachments/(?P<part>[0-9.]+)", "save_attachment"),
        ("GET", r"/v1/(?P<p>\w+)/rules", "get_rules"),
        ("PUT", r"/v1/(?P<p>\w+)/rules", "put_rules"),
        ("PUT", r"/v1/(?P<p>\w+)/loops", "put_loops"),
        ("GET", r"/v1/(?P<p>\w+)/filters", "filters"),
        ("POST", r"/v1/(?P<p>\w+)/filters/propose", "propose_filter"),
        ("DELETE", r"/v1/(?P<p>\w+)/filters/(?P<id>[\w-]+)", "delete_filter"),
        ("POST", r"/v1/(?P<p>\w+)/drafts", "create_draft"),
        ("POST", r"/v1/(?P<p>\w+)/drafts/(?P<id>[\w-]+)/send", "request_send"),
        ("POST", r"/v1/(?P<p>\w+)/drive/ask", "drive_ask"),
        ("POST", r"/v1/(?P<p>\w+)/poll", "poll"),
        ("POST", r"/v1/(?P<p>\w+)/approvals/(?P<id>[0-9a-f]+)", "approval"),
    ]

    def log_message(self, fmt, *args):
        log.debug("http: " + fmt, *args)

    def address_string(self):
        return "socket"

    def _dispatch(self, method):
        parsed = urllib.parse.urlsplit(self.path)
        for verb, pattern, name in self.routes:
            match = re.fullmatch(pattern, parsed.path)
            if verb == method and match:
                break
        else:
            return self._reply(404, {"error": "no such endpoint"})
        args = match.groupdict()
        query = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        try:
            body = {}
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                # Drafts may carry attachments as base64 (25 MB of files is about 34 MB).
                if length > (MAX_UPLOAD_REQUEST if name == "create_draft" else 1_000_000):
                    raise PolicyError("request too large")
                body = json.loads(self.rfile.read(length))
            profile = None
            if "p" in args:
                profile = self.server.gateway.profiles.get(args["p"])
                if not profile:
                    return self._reply(404, {"error": f"no profile {args['p']}"})
            result = getattr(self, "do_" + name)(profile, args, query, body)
            self._reply(200, result)
        except (PolicyError, json.JSONDecodeError, KeyError, TypeError) as error:
            self._reply(400, {"error": str(error)})
        except PermissionError as error:
            self._reply(403, {"error": str(error)})
        except GoogleError as error:
            self._reply(502, {"error": str(error)})
        except Exception as error:
            log.exception("request failed")
            self._reply(500, {"error": type(error).__name__})

    def _reply(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_DELETE(self):
        self._dispatch("DELETE")

    # Endpoints
    def do_profiles(self, profile, args, query, body):
        return {name: {"account": p.account, "main_agent": p.main_agent}
                for name, p in self.server.gateway.profiles.items()}

    def do_status(self, profile, args, query, body):
        state = profile.store.read()
        return {"account": profile.account, "history_id": state["history_id"],
                "processed": len(state["processed"]), "withheld": len(state["withheld"]),
                "corrections": len(state["corrections"]), "pending_approvals": len(state["pending"]),
                "owned_filters": len(state["owned_filters"]), "loops": len(state["loops"]),
                "last_poll": self.server.gateway.last_poll.get(profile.name)}

    def do_search(self, profile, args, query, body):
        return {"messages": profile.search(query["q"], int(query.get("limit", 20)))}

    def do_ask(self, profile, args, query, body):
        return profile.ask(body["message_ids"], body["question"])

    def do_labels(self, profile, args, query, body):
        return profile.change_labels(body["message_id"], body.get("add", []), body.get("remove", []))

    def do_attachments(self, profile, args, query, body):
        return profile.attachments(args["id"])

    def do_save_attachment(self, profile, args, query, body):
        return profile.save_attachment(args["id"], args["part"])

    def do_get_rules(self, profile, args, query, body):
        state = profile.store.read()
        return {"rules": state["rules"], "loops": state["loops"]}

    def do_put_rules(self, profile, args, query, body):
        return profile.put_rules(body)

    def do_put_loops(self, profile, args, query, body):
        return profile.put_loops(body["loops"])

    def do_filters(self, profile, args, query, body):
        return {"filters": profile.filters()}

    def do_propose_filter(self, profile, args, query, body):
        return profile.propose_filter(body["spec"], body.get("apply_existing", False), body.get("reason", ""))

    def do_delete_filter(self, profile, args, query, body):
        return profile.delete_filter(args["id"])

    def do_create_draft(self, profile, args, query, body):
        return profile.create_draft(body["body"], body.get("to"), body.get("cc"),
                                    body.get("subject"), body.get("reply_to"), body.get("attachments"))

    def do_request_send(self, profile, args, query, body):
        return profile.request_send(args["id"])

    def do_drive_ask(self, profile, args, query, body):
        return profile.drive_ask(body["file"], body["question"])

    def do_approval(self, profile, args, query, body):
        return profile.decide(args["id"], bool(body.get("approve")), body.get("code"))

    def do_poll(self, profile, args, query, body):
        return self.server.gateway.poll_one(profile)


class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class Gateway:
    def __init__(self, profiles, bot, socket_path, poll_minutes=10, digest_hour=9, tz=None):
        self.profiles = profiles
        self.bot = bot
        self.socket_path = socket_path
        self.poll_minutes = poll_minutes
        self.digest_hour = digest_hour
        self.tz = tz
        self.last_poll = {}
        self._poll_lock = threading.Lock()

    def poll_one(self, profile):
        with self._poll_lock:
            result = profile.poll()
        self.last_poll[profile.name] = {"at": time.time(), **result}
        return result

    def _poll_loop(self):
        # Off the start path: a slow Google must not hold up READY.
        for profile in self.profiles.values():
            try:
                profile.ensure_labels()
            except Exception:
                log.exception("%s: could not check taxonomy labels", profile.name)
        while True:
            for profile in self.profiles.values():
                try:
                    self.poll_one(profile)
                except Exception:
                    log.exception("%s: poll failed", profile.name)
            time.sleep(self.poll_minutes * 60)

    def _digest_loop(self):
        last = None
        while True:
            now = datetime.datetime.now(self.tz)
            if now.hour == self.digest_hour and last != now.date():
                last = now.date()
                for profile in self.profiles.values():
                    try:
                        profile.digest()
                    except Exception:
                        log.exception("%s: digest failed", profile.name)
            time.sleep(60)

    def serve(self):
        if os.path.exists(self.socket_path):
            os.unlink(self.socket_path)
        server = UnixServer(self.socket_path, Handler)
        os.chmod(self.socket_path, 0o660)
        server.gateway = self
        for loop in (self._poll_loop, self._digest_loop):
            threading.Thread(target=loop, daemon=True, name=loop.__name__).start()
        notify_ready()
        log.info("listening on %s for %s", self.socket_path, ", ".join(self.profiles))
        server.serve_forever()


def notify_ready():
    target = os.environ.get("NOTIFY_SOCKET")
    if not target:
        return
    if target.startswith("@"):
        target = "\0" + target[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"READY=1", target)

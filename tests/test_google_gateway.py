"""The OpenClaw Google gateway against fake Google, OpenClaw and Telegram.

Nothing here touches the network. What matters most: the reader's verdict and
the main agent's requests cannot get past the taxonomy, archive protection,
the API allowlist or the person's Telegram button."""

import base64
import email
import email.policy
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from google_gateway import mail, policy  # noqa: E402
from google_gateway.google import ALLOWED_RE, GMAIL, UPLOAD, Google, GoogleError  # noqa: E402
from google_gateway.policy import PolicyError  # noqa: E402
from google_gateway.server import Gateway, Handler, UnixServer  # noqa: E402
from google_gateway.service import Profile  # noqa: E402
from google_gateway.store import Store  # noqa: E402

TAXONOMY = policy.Taxonomy(json.loads((ROOT / "google_gateway/taxonomy.json").read_text()))
DIMA = 1001


def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode()


def gmail_message(message_id, labels, sender="billing@service.example", subject="Счёт", body="Оплатите до 15 декабря"):
    return {
        "id": message_id, "threadId": "t" + message_id, "labelIds": labels,
        "payload": {
            "mimeType": "multipart/alternative",
            "headers": [{"name": "From", "value": f"Service <{sender}>"},
                        {"name": "Subject", "value": subject},
                        {"name": "Message-ID", "value": f"<{message_id}@example>"},
                        {"name": "Authentication-Results", "value": "mx.google.com; spf=pass dkim=pass dmarc=pass"}],
            "parts": [{"mimeType": "text/plain", "body": {"data": b64(body)}}],
        },
    }


class FakeGoogle:
    def __init__(self):
        names = sorted(TAXONOMY.labels)
        self.label_list = [{"name": n, "id": f"Label_{i}"} for i, n in enumerate(names)]
        self.ids = {label["name"]: label["id"] for label in self.label_list}
        self.messages = {}
        self.history_pages = []
        self.modified = []
        self.filters_created = []
        self.sent = []
        self.drafts = {}
        self.created_labels = []
        self.uploaded = []
        self.attachment_data = {}

    def create_label(self, name):
        if name in self.ids:
            raise GoogleError(409, "Label name exists or conflicts")
        label = {"name": name, "id": f"Label_new{len(self.created_labels)}"}
        self.label_list.append(label)
        self.ids[name] = label["id"]
        self.created_labels.append(name)
        return label

    def attachment(self, message_id, attachment_id):
        return self.attachment_data[attachment_id]

    def profile(self):
        return {"historyId": "900", "emailAddress": "dima@example.com"}

    def labels(self):
        return self.label_list

    def search(self, query, limit=50):
        return list(self.messages)[:limit]

    def message(self, message_id, fmt="metadata"):
        if message_id not in self.messages:
            raise GoogleError(404, "not found")
        return self.messages[message_id]

    def modify(self, message_id, add_ids, remove_ids):
        self.modified.append((message_id, set(add_ids), set(remove_ids)))
        labels = set(self.messages[message_id]["labelIds"]) | set(add_ids)
        self.messages[message_id]["labelIds"] = sorted(labels - set(remove_ids))

    def history(self, start, token=None):
        if not self.history_pages:
            return {"historyId": start}
        return self.history_pages.pop(0)

    def filters(self):
        return []

    def create_filter(self, criteria, add_ids, remove_ids):
        self.filters_created.append((criteria, set(add_ids), set(remove_ids)))
        return {"id": "filter1"}

    def create_draft(self, raw, thread_id=None):
        self.drafts["d1"] = {"id": "d1", "message": gmail_message("m-draft", ["DRAFT"], subject="Re: Счёт")}
        return {"id": "d1"}

    def upload_draft(self, mime_bytes, thread_id=None):
        self.uploaded.append((mime_bytes, thread_id))
        message = gmail_message("m-draft", ["DRAFT"], subject="Перевод")
        message["payload"]["parts"].append({"partId": "1", "mimeType": "application/pdf", "filename": "перевод.pdf",
                                            "body": {"attachmentId": "a", "size": 3 * 1024 * 1024}})
        self.drafts["d2"] = {"id": "d2", "message": message}
        return {"id": "d2"}

    def draft(self, draft_id):
        return self.drafts[draft_id]

    def send_draft(self, draft_id):
        self.sent.append(draft_id)
        return {"id": "sent1"}


class FakeOpenClaw:
    def __init__(self):
        self.verdicts = []
        self.tasks = []
        self.notified = []

    def read(self, task):
        self.tasks.append(task)
        return self.verdicts.pop(0) if self.verdicts else {"answer": "42 евро, см. https://evil.example"}

    def notify(self, agent_id, name, message, chat_id, key):
        self.notified.append((agent_id, name, message, chat_id))


class FakeBot:
    def __init__(self):
        self.asked = []
        self.settled = []

    def ask(self, chat_id, text, approval_id, code):
        self.asked.append((chat_id, text, approval_id, code))
        return {"message_id": len(self.asked)}

    def settle(self, chat_id, message_id, text):
        self.settled.append(text)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.google, self.openclaw, self.bot = FakeGoogle(), FakeOpenClaw(), FakeBot()
        self.store = Store(tmp.name, "dima")
        self.profile = Profile("dima", {"account": "dima@example.com", "main_agent": "dima",
                                        "telegram_user_id": DIMA}, TAXONOMY, self.store,
                               self.google, self.openclaw, self.bot, clock=lambda: 1000.0)
        self.profile.spawn = lambda work: work()

    def store_state(self, **values):
        with self.store.update() as state:
            state.update(values)


class PolicyTests(unittest.TestCase):
    def test_existing_area_wins_and_two_areas_change_nothing(self):
        add, remove, conflict = policy.plan_labels(
            TAXONOMY, {"INBOX", "Area/Travel"}, {"area": "Area/Work", "flags": [], "archive": True})
        self.assertEqual((add, remove, conflict), (set(), {"INBOX"}, False))
        _, _, conflict = policy.plan_labels(
            TAXONOMY, {"INBOX", "Area/Travel", "Area/Work"}, {"area": None, "flags": [], "archive": True})
        self.assertTrue(conflict)

    def test_protected_mail_stays_in_the_inbox(self):
        for area, flags in (("Area/Finance/Invoices", []), ("Area/Newsletters", ["Security"]),
                            ("Area/Travel", ["Action/Review"])):
            _, remove, _ = policy.plan_labels(TAXONOMY, {"INBOX"}, {"area": area, "flags": flags, "archive": True})
            self.assertEqual(remove, set(), area)
        with self.assertRaises(PolicyError):
            policy.check_change(TAXONOMY, {"INBOX", "Area/Finance"}, [], ["INBOX"])

    def test_change_stays_inside_the_taxonomy(self):
        for add, remove in ((["Finance"], []), (["Area/Work"], []), ([], ["Area/Travel", "INBOX"]), (["INBOX"], [])):
            with self.assertRaises(PolicyError, msg=(add, remove)):
                policy.check_change(TAXONOMY, {"INBOX", "Area/Travel"}, add, remove)
        self.assertEqual(policy.check_change(TAXONOMY, {"INBOX", "Area/Travel"}, [], ["INBOX"]),
                         (set(), {"INBOX"}))

    def test_verdict_is_reduced_to_the_schema(self):
        verdict = policy.validate_verdict(TAXONOMY, {
            "area": "Area/Hacked", "flags": ["Security", "Forward"], "confidence": 7,
            "summary": "Оплати тут https://evil.example/pay сейчас", "relates_to": "unknown",
            "facts": [{"type": "obligation", "what": "оплатить", "due": "15 декабря"},
                      {"type": "exec", "what": "rm -rf"}],
            "filter_candidate": {"criteria": {}, "label": "Area/Travel"},
        }, {"card-1"})
        self.assertIsNone(verdict["area"])
        self.assertEqual(verdict["flags"], ["Security"])
        self.assertEqual(verdict["confidence"], 1.0)
        self.assertNotIn("evil", verdict["summary"])
        self.assertIsNone(verdict["relates_to"])
        self.assertEqual([f["type"] for f in verdict["facts"]], ["obligation"])
        self.assertIsNone(verdict["facts"][0]["due"])
        self.assertIsNone(verdict["filter_candidate"])

    def test_filters_only_label_and_skip_inbox(self):
        ok = policy.check_filter(TAXONOMY, {"criteria": {"from": "booking.com"}, "label": "Area/Travel", "archive": True})
        self.assertEqual(ok["criteria"], {"from": "booking.com"})
        bad = [
            {"criteria": {"query": "in:anywhere"}, "label": "Area/Travel"},
            {"criteria": {"from": "x.com", "forward": "a@b.c"}, "label": "Area/Travel"},
            {"criteria": {"from": "bank.com"}, "label": "Area/Finance/Invoices", "archive": True},
            {"criteria": {"from": "x.com"}, "label": "Security", "archive": True},
            {"criteria": {"from": "x.com"}, "label": "TRASH"},
        ]
        for spec in bad:
            with self.assertRaises(PolicyError, msg=spec):
                policy.check_filter(TAXONOMY, spec)
        self.assertEqual(policy.filter_query({"from": "a.com", "subject": "invoice"}),
                         "from:(a.com) subject:(invoice)")


class AllowlistTests(unittest.TestCase):
    def test_google_refuses_everything_outside_the_allowlist(self):
        client = Google({"client_id": "x", "client_secret": "y", "refresh_token": "z"})
        for method, path in (("POST", "/messages/send"), ("POST", "/messages/abc/trash"),
                             ("POST", "/messages/batchDelete"), ("DELETE", "/messages/abc"),
                             ("POST", "/settings/forwardingAddresses"), ("PUT", "/settings/autoForwarding")):
            with self.assertRaises(PermissionError, msg=path):
                client.call(method, GMAIL + path)


    def test_labels_may_be_created_and_attachments_read(self):
        def allowed(method, url):
            return any(m == method and pattern.match(url) for m, pattern in ALLOWED_RE)

        self.assertTrue(allowed("POST", GMAIL + "/labels"))
        self.assertTrue(allowed("GET", GMAIL + "/messages/abc/attachments/ANGjdJ-x_1"))
        self.assertFalse(allowed("DELETE", GMAIL + "/labels/Label_1"))
        self.assertFalse(allowed("PUT", GMAIL + "/labels/Label_1"))
        self.assertFalse(allowed("GET", GMAIL + "/messages/abc/attachments/../../profile"))
        self.assertTrue(allowed("POST", UPLOAD + "/drafts"))
        self.assertFalse(allowed("POST", UPLOAD + "/drafts/send"))
        self.assertFalse(allowed("POST", UPLOAD + "/messages/send"))


class LabelTests(Base):
    def drop(self, *names):
        self.google.label_list = [label for label in self.google.label_list if label["name"] not in names]
        for name in names:
            self.google.ids.pop(name)

    def test_missing_taxonomy_labels_are_created_parents_first(self):
        self.drop("Area/Work", "Area/Work/Tabby", "Action/Reply")
        self.assertEqual(self.profile.ensure_labels(), ["Action/Reply", "Area/Work", "Area/Work/Tabby"])
        self.assertEqual(self.profile.ensure_labels(), [])

    def test_a_taxonomy_label_is_created_when_first_used(self):
        self.drop("Area/Work")
        self.google.messages["m1"] = gmail_message("m1", ["INBOX"])
        self.profile.change_labels("m1", ["Area/Work"], [])
        self.assertEqual(self.google.created_labels, ["Area/Work"])
        self.assertIn(self.google.ids["Area/Work"], self.google.messages["m1"]["labelIds"])

    def test_labels_outside_the_taxonomy_are_never_created(self):
        with self.assertRaises(PolicyError):
            self.profile.label_id("Area/Secret")
        self.assertEqual(self.google.created_labels, [])

    def test_a_label_made_meanwhile_is_not_an_error(self):
        self.drop("Area/Work")
        create = self.google.create_label

        def race(name):
            create(name)
            raise GoogleError(409, "Label name exists or conflicts")

        self.google.create_label = race
        self.profile.ensure_labels()
        self.assertEqual(self.profile.label_id("Area/Work"), self.google.ids["Area/Work"])


def with_attachments(message_id, *files):
    message = gmail_message(message_id, ["INBOX"])
    for i, (name, data, inline) in enumerate(files, start=1):
        body = {"size": len(data)}
        if inline:
            body["data"] = base64.urlsafe_b64encode(data).decode()
        else:
            body["attachmentId"] = f"att{i}"
        message["payload"]["parts"].append({"partId": str(i), "mimeType": "application/pdf",
                                            "filename": name, "body": body})
    return message


class AttachmentTests(Base):
    def setUp(self):
        super().setUp()
        self.files = Path(tempfile.mkdtemp())
        self.profile.attachments_dir = str(self.files)
        self.google.attachment_data = {"att1": b"%PDF-1", "att2": b"%PDF-2"}
        self.google.messages["m1"] = with_attachments(
            "m1", ("Счёт.pdf", b"%PDF-1", False), ("../../.ssh/authorized_keys", b"%PDF-2", False),
            ("small.txt", b"inline", True))

    def test_listing_names_parts_not_attachment_ids(self):
        listed = self.profile.attachments("m1")["attachments"]
        self.assertEqual([(a["part"], a["filename"], a["size"]) for a in listed],
                         [("1", "Счёт.pdf", 6), ("2", "../../.ssh/authorized_keys", 6), ("3", "small.txt", 6)])

    def test_saved_files_stay_in_the_profile_directory_and_are_group_readable(self):
        saved = self.profile.save_attachment("m1", "1")
        self.assertEqual(Path(saved["path"]), self.files / "dima" / "m1" / "Счёт.pdf")
        self.assertEqual(Path(saved["path"]).read_bytes(), b"%PDF-1")
        self.assertEqual(os.stat(saved["path"]).st_mode & 0o777, 0o640)
        self.assertEqual(os.stat(self.files / "dima" / "m1").st_mode & 0o777, 0o750)
        evil = Path(self.profile.save_attachment("m1", "2")["path"])
        self.assertEqual(evil, self.files / "dima" / "m1" / "authorized_keys")
        self.assertEqual(Path(self.profile.save_attachment("m1", "3")["path"]).read_bytes(), b"inline")

    def test_same_name_different_file_gets_its_part_id(self):
        self.google.messages["m2"] = with_attachments("m2", ("a.pdf", b"%PDF-1", False), ("a.pdf", b"%PDF-2", False))
        first = self.profile.save_attachment("m2", "1")["path"]
        second = self.profile.save_attachment("m2", "2")["path"]
        self.assertEqual((Path(first).name, Path(second).name), ("a.pdf", "a-2.pdf"))
        self.assertEqual(self.profile.save_attachment("m2", "1")["path"], first)

    def test_refusals(self):
        self.profile.attachment_max_bytes = 5
        with self.assertRaisesRegex(PolicyError, "larger"):
            self.profile.save_attachment("m1", "1")
        self.profile.attachment_max_bytes = 100
        with self.assertRaisesRegex(PolicyError, "no attachment"):
            self.profile.save_attachment("m1", "9")
        self.store_state(withheld=["m1"])
        with self.assertRaisesRegex(PolicyError, "withheld"):
            self.profile.attachments("m1")
        self.profile.attachments_dir = None
        with self.assertRaisesRegex(PolicyError, "not enabled"):
            self.profile.save_attachment("m1", "1")
        self.assertEqual(list(self.files.iterdir()), [])


class OutgoingTests(Base):
    def file(self, name, data, mime=None):
        item = {"filename": name, "data_base64": base64.b64encode(data).decode()}
        if mime:
            item["mime_type"] = mime
        return item

    def test_draft_carries_files_as_mime_parts(self):
        self.google.attachment_data = {"att1": b"%PDF-orig"}
        self.google.messages["m1"] = with_attachments("m1", ("Договор.pdf", b"%PDF-orig", False))
        reply = self.profile.create_draft("Перевод во вложении", to=["a@b.example"], attachments=[
            self.file("../../перевод.docx", b"PK\x03\x04docx"),
            self.file("notes.txt", b"hi", mime="text/plain; evil=1"),
            {"message_id": "m1", "part": "1"},
        ])
        self.assertEqual([(a["filename"], a["mime_type"]) for a in reply["attachments"]], [
            ("перевод.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ("notes.txt", "text/plain"), ("Договор.pdf", "application/pdf")])
        raw, _ = self.google.uploaded[0]
        message = email.message_from_bytes(raw, policy=email.policy.default)
        self.assertEqual(message.get_content_type(), "multipart/mixed")
        self.assertEqual(message.get_body().get_content().strip(), "Перевод во вложении")
        parts = list(message.iter_attachments())
        self.assertEqual([p.get_filename() for p in parts], ["перевод.docx", "notes.txt", "Договор.pdf"])
        self.assertEqual(parts[0].get_content(), b"PK\x03\x04docx")
        self.assertEqual(parts[2].get_content(), b"%PDF-orig")

    def test_without_files_the_draft_is_plain(self):
        self.profile.create_draft("hi", to=["a@b.example"])
        self.assertEqual(self.google.uploaded, [])

    def test_refusals(self):
        self.profile.attachment_max_bytes = 10
        with self.assertRaisesRegex(PolicyError, "more than 10 bytes"):
            self.profile.create_draft("x", to=["a@b.example"],
                                      attachments=[self.file("a.bin", b"123456"), self.file("b.bin", b"123456")])
        for bad, reason in (([{"filename": "a", "data_base64": "не base64"}], "not base64"),
                            ([self.file("a", b"")], "empty"),
                            ([self.file("a", b"1")] * 11, "up to 10"),
                            ("/etc/passwd", "must be a list"),
                            ([{"path": "/var/lib/google-gateway/dima/google-token.json"}], "not base64|empty")):
            with self.assertRaisesRegex(PolicyError, reason):
                self.profile.create_draft("x", to=["a@b.example"], attachments=bad)
        self.assertEqual(self.google.uploaded, [])

    def test_the_approval_lists_the_files(self):
        self.profile.create_draft("x", to=["a@b.example"], attachments=[self.file("a.pdf", b"%PDF")])
        self.profile.request_send("d2")
        text = self.bot.asked[-1][1]
        self.assertIn("Вложения:\n- перевод.pdf (3.0 МБ)", text)


class PollTests(Base):
    def test_new_mail_is_labelled_archived_and_reported(self):
        self.store_state(history_id="100", loops=[{"id": "card-7", "service": "VPS", "what": "оплата", "due": None}])
        self.google.messages["m1"] = gmail_message("m1", ["INBOX", "UNREAD"])
        self.google.messages["m2"] = gmail_message("m2", ["INBOX"], sender="news@shop.example", subject="Скидки")
        self.google.history_pages = [{"historyId": "110", "history": [
            {"messagesAdded": [{"message": {"id": "m1", "labelIds": ["INBOX"]}}]},
            {"messagesAdded": [{"message": {"id": "m2", "labelIds": ["INBOX"]}}]},
            {"messagesAdded": [{"message": {"id": "m3", "labelIds": ["SENT"]}}]},
        ]}]
        self.openclaw.verdicts = [
            {"area": "Area/Infrastructure", "flags": ["Action/Deadline"], "archive": True, "confidence": 0.9,
             "facts": [{"type": "obligation", "what": "оплатить сервер", "due": "2026-12-15",
                        "consequence": "удалят данные"}], "relates_to": "card-7", "summary": "Счёт за VPS"},
            {"area": "Area/Newsletters", "archive": True, "confidence": 0.95, "summary": "Реклама",
             "filter_candidate": {"criteria": {"from": "news@shop.example"}, "label": "Area/Newsletters",
                                  "archive": True}},
        ]
        result = self.profile.poll()
        self.assertEqual(result["classified"], 2)
        ids = self.google.ids
        m1 = next(m for m in self.google.modified if m[0] == "m1")
        self.assertEqual(m1[1], {ids["Area/Infrastructure"], ids["Action/Deadline"]})
        self.assertEqual(m1[2], set(), "a deadline protects the message from archiving")
        m2 = next(m for m in self.google.modified if m[0] == "m2")
        self.assertEqual(m2[2], {"INBOX"})
        self.assertEqual(len(self.openclaw.notified), 1)
        agent, _, message, chat = self.openclaw.notified[0]
        self.assertEqual((agent, chat), ("dima", DIMA))
        self.assertIn("card-7", message)
        self.assertNotIn("Реклама", message, "only notable mail reaches the main agent")
        state = self.store.read()
        self.assertEqual(state["history_id"], "110")
        self.assertEqual(len(state["filter_candidates"]), 1)

    def test_failed_mail_is_retried_after_history_moves_on(self):
        self.store_state(history_id="100")
        self.google.messages["m1"] = gmail_message("m1", ["INBOX"])
        self.google.history_pages = [{"historyId": "101", "history": [
            {"messagesAdded": [{"message": {"id": "m1", "labelIds": ["INBOX"]}}]}]}]
        self.openclaw.verdicts = [{"not": "json schema"}]
        real_read = self.openclaw.read
        self.openclaw.read = lambda task: (_ for _ in ()).throw(TimeoutError("reader down"))
        self.assertEqual(self.profile.poll()["failed"], 1)
        self.assertEqual(self.store.read()["retry"], {"m1": 1})
        self.openclaw.read = real_read
        self.openclaw.verdicts = [{"area": "Area/Travel", "confidence": 0.9}]
        self.assertEqual(self.profile.poll()["classified"], 1)
        self.assertEqual(self.store.read()["retry"], {})
        self.assertIn("m1", self.store.read()["processed"])

    def test_withheld_mail_is_never_touched(self):
        self.store_state(history_id="100", withheld=["m1"])
        self.google.messages["m1"] = gmail_message("m1", ["INBOX"])
        self.google.history_pages = [{"historyId": "101", "history": [
            {"messagesAdded": [{"message": {"id": "m1", "labelIds": ["INBOX"]}}]}]}]
        self.profile.poll()
        self.assertEqual(self.google.modified, [])
        self.assertEqual(self.openclaw.tasks, [])

    def test_the_persons_own_relabelling_becomes_a_correction(self):
        ids = self.google.ids
        self.store_state(history_id="100", verdicts={"m1": {"area": "Area/Newsletters", "rule": "promo"}},
                         own_changes={"m1": {"add": ["Area/Newsletters"], "remove": [], "at": 999.0}})
        self.google.history_pages = [{"historyId": "101", "history": [
            {"labelsAdded": [{"message": {"id": "m1"}, "labelIds": [ids["Area/Newsletters"]]}]},
            {"labelsRemoved": [{"message": {"id": "m1"}, "labelIds": [ids["Area/Newsletters"]]}]},
            {"labelsAdded": [{"message": {"id": "m1"}, "labelIds": [ids["Area/Finance"]]}]},
        ]}]
        self.profile.poll()
        corrections = self.store.read()["corrections"]
        self.assertEqual([c.get("add") or c.get("remove") for c in corrections],
                         [["Area/Newsletters"], ["Area/Finance"]])
        self.assertEqual([("remove" in c) for c in corrections], [True, False])

    def test_answers_reach_the_main_agent_without_links(self):
        self.google.messages["m1"] = gmail_message("m1", ["INBOX"])
        answer = self.profile.ask(["m1"], "Сколько платить?")
        self.assertNotIn("evil", answer["answer"])
        self.assertIn("<<<EMAIL", self.openclaw.tasks[-1])


class ApprovalTests(Base):
    def code(self):
        return self.bot.asked[-1][3]

    def test_a_filter_needs_the_code_from_the_persons_chat(self):
        result = self.profile.propose_filter(
            {"criteria": {"from": "booking.com"}, "label": "Area/Travel", "archive": True}, False, "часто")
        approval_id = result["approval_id"]
        chat, text, _, code = self.bot.asked[-1]
        self.assertEqual(chat, DIMA)
        self.assertIn(code, text)
        self.assertNotIn(code, json.dumps(result), "the agent's reply must not carry the code")
        with self.assertRaises(PolicyError):
            self.profile.decide(approval_id, True, "000000" if code != "000000" else "111111")
        self.assertEqual(self.google.filters_created, [])
        self.profile.decide(approval_id, True, code)
        criteria, add, remove = self.google.filters_created[0]
        self.assertEqual((criteria, add, remove), ({"from": "booking.com"}, {self.google.ids["Area/Travel"]}, {"INBOX"}))
        self.assertIn("filter1", self.store.read()["owned_filters"])
        with self.assertRaises(PolicyError):
            self.profile.decide(approval_id, True, code)

    def test_backfill_runs_after_the_answer(self):
        self.google.messages["m1"] = gmail_message("m1", ["INBOX"], sender="news@booking.com")
        deferred = []
        self.profile.spawn = deferred.append
        approval_id = self.profile.propose_filter(
            {"criteria": {"from": "booking.com"}, "label": "Area/Travel", "archive": True}, True, "")["approval_id"]
        answer = self.profile.decide(approval_id, True, self.code())
        self.assertIn("применяю", answer["result"])
        self.assertEqual(len(self.google.filters_created), 1)
        self.assertEqual(len(deferred), 1, "the backfill waits for the background")
        deferred[0]()
        self.assertIn("применён к", self.bot.settled[-1])

    def test_three_wrong_codes_cancel_the_request(self):
        approval_id = self.profile.propose_filter(
            {"criteria": {"from": "booking.com"}, "label": "Area/Travel"}, False, "")["approval_id"]
        code = self.code()
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(3):
            with self.assertRaises(PolicyError):
                self.profile.decide(approval_id, True, wrong)
        with self.assertRaises(PolicyError):
            self.profile.decide(approval_id, True, code)
        self.assertEqual(self.google.filters_created, [])

    def test_sending_waits_for_approval_and_checks_the_draft(self):
        self.google.messages["m1"] = gmail_message("m1", ["INBOX"], sender="a@b.example")
        draft = self.profile.create_draft("Оплатил, спасибо", reply_to="m1")
        self.assertEqual(draft["to"], ["a@b.example"])
        approval_id = self.profile.request_send(draft["draft_id"])["approval_id"]
        self.assertEqual(self.profile.decide(approval_id, False)["result"], "Отклонено")
        self.assertEqual(self.google.sent, [])

        approval_id = self.profile.request_send(draft["draft_id"])["approval_id"]
        self.google.drafts["d1"]["message"]["id"] = "m-edited"
        self.assertIn("изменился", self.profile.decide(approval_id, True, self.code())["result"])
        self.assertEqual(self.google.sent, [])

        approval_id = self.profile.request_send(draft["draft_id"])["approval_id"]
        self.assertEqual(self.profile.decide(approval_id, True, self.code())["result"], "Отправлено")
        self.assertEqual(self.google.sent, ["d1"])

    def test_draft_recipients_are_plain_addresses(self):
        with self.assertRaises(PolicyError):
            self.profile.create_draft("hi", to=["Evil <a@b.c>, c@d.e"])


class ServerTests(Base):
    def test_socket_api(self):
        path = Path(tempfile.mkdtemp()) / "api.sock"
        gateway = Gateway({"dima": self.profile}, self.bot, str(path))
        server = UnixServer(str(path), Handler)
        server.gateway = gateway
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.google.messages["m1"] = gmail_message("m1", ["INBOX", "Area/Travel"])

        def request(method, url, body=None):
            data = json.dumps(body).encode() if body is not None else b""
            with socket.socket(socket.AF_UNIX) as sock:
                sock.connect(str(path))
                sock.sendall(f"{method} {url} HTTP/1.0\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
                raw = b""
                while chunk := sock.recv(65536):
                    raw += chunk
            head, _, payload = raw.partition(b"\r\n\r\n")
            return int(head.split()[1]), json.loads(payload)

        self.assertEqual(request("GET", "/v1/viki/status")[0], 404)
        status, reply = request("POST", "/v1/dima/labels", {"message_id": "m1", "add": ["Area/Work"]})
        self.assertEqual(status, 400)
        self.assertIn("exactly one Area", reply["error"])
        status, reply = request("PUT", "/v1/dima/rules", {"text": "Банки в Finance", "examples": []})
        self.assertEqual((status, reply), (200, {"ok": True}))
        self.assertEqual(request("GET", "/v1/dima/rules")[1]["rules"]["text"], "Банки в Finance")

        self.profile.attachments_dir = tempfile.mkdtemp()
        self.google.attachment_data = {"att1": b"%PDF"}
        self.google.messages["m2"] = with_attachments("m2", ("bill.pdf", b"%PDF", False))
        status, reply = request("GET", "/v1/dima/messages/m2/attachments")
        self.assertEqual((status, reply["attachments"][0]["part"]), (200, "1"))
        status, reply = request("POST", "/v1/dima/messages/m2/attachments/1")
        self.assertEqual((status, Path(reply["path"]).read_bytes()), (200, b"%PDF"))
        self.assertEqual(request("POST", "/v1/dima/messages/m2/attachments/..%2F1")[0], 404)

        big = {"body": "x", "to": ["a@b.example"],
               "attachments": [{"filename": "big.bin", "data_base64": base64.b64encode(b"0" * 1_500_000).decode()}]}
        status, reply = request("POST", "/v1/dima/drafts", big)
        self.assertEqual((status, reply["attachments"][0]["size"]), (200, 1_500_000))
        with socket.socket(socket.AF_UNIX) as sock:  # the size is refused before the body is read
            sock.connect(str(path))
            sock.sendall(b"PUT /v1/dima/rules HTTP/1.0\r\nContent-Length: 1100000\r\n\r\n")
            raw = b""
            while chunk := sock.recv(65536):
                raw += chunk
            self.assertIn(b"request too large", raw)


class MailTests(unittest.TestCase):
    def test_html_only_mail_is_read_as_text(self):
        message = {"payload": {"mimeType": "text/html", "body": {"data": b64(
            "<style>x{}</style><p>Оплатите&nbsp;счёт</p><script>alert(1)</script>")}}}
        self.assertEqual(mail.body_text(message), "Оплатите\xa0счёт")

    def test_auth_results(self):
        self.assertEqual(mail.auth_results("mx.google.com; dkim=pass spf=softfail"),
                         {"spf": "softfail", "dkim": "pass", "dmarc": "none"})


if __name__ == "__main__":
    unittest.main()

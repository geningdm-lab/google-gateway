"""Approval prompts in the person's chat with their agent, sent straight through the
Bot API with that agent's bot token. The agent never sees the prompt or its code:
it learns the code only when the person taps the button (OpenClaw hands the
tap to the agent as callback_data) or types the code. Polling for updates
stays OpenClaw's."""

import json
import urllib.parse
import urllib.request


class Bot:
    def __init__(self, token, opener=None):
        self.base = f"https://api.telegram.org/bot{token}/"
        self.opener = opener or urllib.request.build_opener()

    def _call(self, method, payload, timeout=40):
        request = urllib.request.Request(self.base + method, data=json.dumps(payload).encode(), method="POST")
        request.add_header("Content-Type", "application/json")
        with self.opener.open(request, timeout=timeout) as response:
            data = json.load(response)
        if not data.get("ok"):
            raise RuntimeError(f"telegram {method}: {data.get('description')}")
        return data["result"]

    def ask(self, chat_id, text, approval_id, code):
        keyboard = {"inline_keyboard": [[
            {"text": "Разрешить", "callback_data": f"gw:a:{approval_id}:{code}"},
            {"text": "Отклонить", "callback_data": f"gw:r:{approval_id}"},
        ]]}
        return self._call("sendMessage", {"chat_id": chat_id, "text": text[:4000],
                                          "reply_markup": keyboard, "disable_web_page_preview": True})

    def settle(self, chat_id, message_id, text):
        self._call("editMessageText", {"chat_id": chat_id, "message_id": message_id,
                                       "text": text[:4000], "disable_web_page_preview": True})


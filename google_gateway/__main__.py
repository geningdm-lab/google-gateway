"""google-gateway serve | auth <profile> <client.json> | import-hermes <profile> <state.json> | digest <profile>"""

import base64
import hashlib
import json
import logging
import os
import secrets
import sys
import urllib.parse
import urllib.request
import zoneinfo
from pathlib import Path

from . import policy
from .google import TOKEN_URL, Google
from .openclaw import OpenClaw
from .server import Gateway
from .service import Profile
from .store import Store
from .telegram import Bot

SCOPES = [
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.settings.basic",
    "https://www.googleapis.com/auth/drive.readonly",
]
REDIRECT = "http://127.0.0.1:8765/"


def load_config():
    return json.loads(Path(os.environ.get("GOOGLE_GATEWAY_CONFIG", "/etc/google-gateway/config.json")).read_text())


def build(config):
    taxonomy_file = config.get("taxonomy_file") or Path(__file__).with_name("taxonomy.json")
    taxonomy = policy.Taxonomy(json.loads(Path(taxonomy_file).read_text()))
    openclaw = OpenClaw(config["openclaw_url"], config["reader_agent"],
                        os.environ["OPENCLAW_GATEWAY_PASSWORD"], os.environ["OPENCLAW_HOOKS_TOKEN"])
    bot = Bot(os.environ["TELEGRAM_BOT_TOKEN"])
    profiles = {}
    for name, profile_config in config["profiles"].items():
        store = Store(config["state_dir"], name)
        if not store.credentials_path().exists():
            logging.warning("%s: no Google token yet, skipped (run: google-gateway auth %s ...)", name, name)
            continue
        profile_config = {**profile_config, "attachments_dir": config.get("attachments_dir"),
                          "attachment_max_mb": config.get("attachment_max_mb", 25)}
        profiles[name] = Profile(name, profile_config, taxonomy, store, Google(store.credentials()), openclaw, bot)
    return profiles, bot


def auth(config, name, client_file):
    """Desktop-app OAuth without a browser on this host: open the link on any
    machine, sign in, then paste the 127.0.0.1 address the browser ends on."""
    client = json.loads(Path(client_file).read_text())
    client = client.get("installed") or client
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    account = config["profiles"][name]["account"]
    url = "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode({
        "client_id": client["client_id"], "redirect_uri": REDIRECT, "response_type": "code",
        "scope": " ".join(SCOPES), "access_type": "offline", "prompt": "consent",
        "code_challenge": challenge, "code_challenge_method": "S256", "login_hint": account,
    })
    print(f"Открой и войди как {account}:\n\n{url}\n")
    print("Браузер закончит на странице 127.0.0.1, которая не откроется. Скопируй её адрес сюда:")
    pasted = input("> ").strip()
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(pasted).query).get("code", [pasted])[0]
    body = urllib.parse.urlencode({
        "client_id": client["client_id"], "client_secret": client["client_secret"], "code": code,
        "code_verifier": verifier, "grant_type": "authorization_code", "redirect_uri": REDIRECT,
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(TOKEN_URL, data=body, method="POST"), timeout=30) as response:
        token = json.load(response)
    granted = set(token.get("scope", "").split())
    missing = set(SCOPES) - granted
    extra = granted - set(SCOPES)
    if missing:
        sys.exit(f"Не выданы скоупы: {sorted(missing)}. Поставь все галочки и повтори.")
    Store(config["state_dir"], name).save_credentials({
        "client_id": client["client_id"], "client_secret": client["client_secret"],
        "refresh_token": token["refresh_token"], "scopes": sorted(granted),
    })
    profile = Google(Store(config["state_dir"], name).credentials()).profile()
    print(f"Готово: {profile['emailAddress']}, скоупы {sorted(granted)}" + (f", лишние {sorted(extra)}" if extra else ""))


def import_hermes(config, name, path):
    """Carry over the Hermes classifier's processed and withheld message ids."""
    data = json.loads(Path(path).read_text())
    with Store(config["state_dir"], name).update() as state:
        state["processed"] = sorted(set(state["processed"]) | set(data.get("processed", [])))
        state["withheld"] = sorted(set(state["withheld"]) | set(data.get("withheld", [])))
        print(f"processed {len(state['processed'])}, withheld {len(state['withheld'])}")


def main(argv=None):
    argv = sys.argv if argv is None else argv
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(levelname)s %(name)s: %(message)s")
    config = load_config()
    command = argv[1] if len(argv) > 1 else "serve"
    if command == "serve":
        profiles, bot = build(config)
        Gateway(profiles, bot, config["socket"], config.get("poll_minutes", 10),
                config.get("digest_hour", 9), zoneinfo.ZoneInfo(config.get("timezone", "UTC"))).serve()
    elif command == "auth" and len(argv) == 4:
        auth(config, argv[2], argv[3])
    elif command == "import-hermes" and len(argv) == 4:
        import_hermes(config, argv[2], argv[3])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()

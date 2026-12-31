"""
موقع استضافة سكربتات Lua على Vercel — ملف واحد بس.

السكربت الأساسي بتاعك جوه الملف ده في BUILT_IN_SCRIPTS
وحط كودك مكان الكود التجريبي تحت.
رابطه الثابت:  https://luavalut-auth.vercel.app/raw/main
"""

import hashlib
import hmac
import os
import secrets
import string
import time
import random
import re
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

SITE_NAME = os.getenv("SITE_NAME", "MyScripts")
API_KEY = os.getenv("API_KEY", "change-me-to-a-long-random-secret")
# الدومين بتاع موقعك — بيظهر في كل الـ loadstring.
# لو حطيت PUBLIC_BASE_URL في Vercel (Environment Variables) هيتستخدم هو بدل ده.
PUBLIC_BASE_URL = os.getenv(
    "PUBLIC_BASE_URL", "https://luavalut-auth.vercel.app"
).rstrip("/")

# سيكريت توقيع ردود /api/auth — لازم يطابق اللي مفكوك من تمويه اللودر الآمن.
# غيّره في Vercel (Environment Variables) واللودرات الجديدة هتتولد بالجديد تلقائياً من /files/v1/loaders.
AUTH_HMAC_SECRET = os.getenv("AUTH_HMAC_SECRET", "luavault-demo-hmac-secret-change-me")

# ============================================================
# حط كود السكربت بتاعك هنا 👇
# ده دائم: كل deploy هتلاقيه شغال على /raw/main من غير 404
# ============================================================
MAIN_SCRIPT_CODE = '''
print("Hello from my script!")
warn("حط كود السكربت بتاعك هنا في app.py")
'''

BUILT_IN_SCRIPTS = {
    "main": {
        "name": "Main Script",
        "owner_id": "builtin",
        "code": MAIN_SCRIPT_CODE,
        "views": 0,
    },
    "example": {
        "name": "Example Script",
        "owner_id": "builtin",
        "code": MAIN_SCRIPT_CODE,
        "views": 0,
    },
}

# السكربتات اللي بترتفع من البوت:
# ملحوظة: بتتخزن في ذاكرة Vercel، فممكن تضيع لو السيرفر عمل cold start.
# عشان كده السكربت الأساسي خليه جوه BUILT_IN_SCRIPTS فوق.
uploaded_scripts = {}

# ===================== نظام المفاتيح والـ HWID =====================
# ملحوظة: المفاتيح وربط الأجهزة متخزنة في ذاكرة السيرفر.
# شغالة على طول طالما السيرفر شغال، وبتتصفر مع redeploy جديد.
KEYS_DB = {}
BLACKLIST = set()  # مفاتيح معمولها بلاك ليست — أي محاولة تفعيل ليها كيك Blacklist

MSG_NOT_WHITELISTED = "luavault: u are not whitelist ask owner"
MSG_HWID_MISMATCH = "luavault: HWID mismatch"


def now_ts() -> int:
    return int(time.time())


def make_key() -> str:
    chars = string.ascii_uppercase + string.digits
    parts = ["".join(secrets.choice(chars) for _ in range(4)) for _ in range(3)]
    return "LV-" + "-".join(parts)


def key_expired(record: dict) -> bool:
    return now_ts() >= int(record.get("expires_at", 0))


def kick_lua(message: str) -> str:
    safe = message.replace('"', "").replace("\n", " ")
    return (
        f'warn("{safe}")\n'
        f'if game.Players.LocalPlayer then game.Players.LocalPlayer:Kick("{safe}") end\n'
    )


def loader_token(key: str, expires_unix: int) -> str:
    return hmac.new(API_KEY.encode(), f"{key}:{expires_unix}".encode(), hashlib.sha256).hexdigest()[:32]


def loader_expires_unix(record: dict) -> int:
    if int(record.get("days", 0)) >= 36500:
        return 4102444800  # 2100-01-01 — مفتاح Lifetime
    return int(record.get("expires_at") or (now_ts() + 86400))


def make_loader_url(record: dict) -> str:
    key = record["key"]
    e = loader_expires_unix(record)
    t = loader_token(key, e)
    base = (PUBLIC_BASE_URL or "").rstrip("/")
    return f"{base}/files/v1/loaders/{key}.lua?t={t}&e={e}"


def is_browser(request: Request) -> bool:
    """المتصفحات بتبعت Mozilla في الـ User-Agent — Roblox والبوت لأ."""
    return "Mozilla/" in (request.headers.get("user-agent", "") or "")


def deny_browser(request: Request):
    """لو الرابط اتفتح من متصفح نرد u cant access بدل الكود."""
    if is_browser(request):
        return PlainTextResponse("u cant access", status_code=403)
    return None


def public_key_info(record: dict) -> dict:
    hwid = record.get("hwid") or ""
    return {
        "key": record["key"],
        "slug": record["slug"],
        "script_name": record.get("script_name", ""),
        "days": record.get("days"),
        "created_at": record.get("created_at", ""),
        "expires_at": record.get("expires_at_iso", ""),
        "expired": key_expired(record),
        "lifetime": int(record.get("days", 0)) >= 36500,
        "blacklisted": bool(record.get("blacklisted") or record["key"] in BLACKLIST),
        "redeemed_by": record.get("redeemed_by"),
        "hwid_bound": bool(hwid),
        "hwid_masked": (hwid[:8] + "...") if hwid else "",
        "activations": record.get("activations", 0),
        "script_key": record["key"],
        "loader_url": make_loader_url(record),
    }


def clean_slug(slug: str) -> str:
    slug = slug.strip()
    for suffix in (".lua", ".txt"):
        if slug.lower().endswith(suffix):
            slug = slug[: -len(suffix)]
    return slug


def base_url(request: Request) -> str:
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL
    return str(request.base_url).rstrip("/")


def make_loadstring(slug: str, request: Request) -> str:
    return f'loadstring(game:HttpGet("{base_url(request)}/raw/{slug}"))()'


def find_script(slug: str):
    slug = clean_slug(slug)
    if slug in uploaded_scripts:
        return slug, uploaded_scripts[slug]
    if slug in BUILT_IN_SCRIPTS:
        return slug, BUILT_IN_SCRIPTS[slug]
    return slug, None


app = FastAPI(title=f"{SITE_NAME} Scripts API")


class UploadRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    owner_id: str = Field(..., min_length=1, max_length=32)
    code: str = Field(..., min_length=1, max_length=4_000_000)
    slug: str | None = Field(default=None, max_length=64)  # اختياري: slug ثابت للبنلات


def require_api_key(x_api_key: str = Header(default="")):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    denied = deny_browser(request)
    if denied is not None:
        return denied
    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>{SITE_NAME}</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f1115;color:#eee;display:flex;
min-height:100vh;align-items:center;justify-content:center;margin:0}}
.card{{background:#171b22;padding:30px 36px;border-radius:16px;text-align:center}}
code{{background:#0b0d10;padding:4px 10px;border-radius:8px;direction:ltr;display:inline-block}}</style>
</head><body><div class="card"><h1>{SITE_NAME}</h1>
<p>✅ الموقع شغال — رابط السكربت الأساسي:</p>
<p><code>{make_loadstring("main", request)}</code></p>
</div></body></html>"""


@app.get("/health")
def health():
    return {"ok": True, "site": SITE_NAME}


@app.get("/loadstring", response_class=PlainTextResponse)
def loadstring_line(request: Request):
    """افتح الرابط ده هيظهرلك سطر الـ loadstring جاهز للنسخ."""
    denied = deny_browser(request)
    if denied is not None:
        return denied
    return make_loadstring("main", request)


@app.get("/raw/{slug}", response_class=PlainTextResponse)
def raw_script(slug: str, request: Request):
    denied = deny_browser(request)
    if denied is not None:
        return denied
    slug, script = find_script(slug)
    if script is None:
        return PlainTextResponse(
            f'-- [{SITE_NAME}] 404 Script Not Found: {slug}\n'
            f'warn("[{SITE_NAME}] 404: {slug}")\n',
            status_code=404,
        )
    script["views"] = script.get("views", 0) + 1
    return PlainTextResponse(
        fake_wrap_cached(script["code"]),
        headers={"Cache-Control": "no-store"},
    )


@app.post("/api/upload", dependencies=[Depends(require_api_key)])
def api_upload(payload: UploadRequest, request: Request):
    custom = clean_slug(payload.slug) if payload.slug else ""
    if custom and not all(c.isalnum() or c in "-_" for c in custom):
        raise HTTPException(status_code=400, detail="Invalid slug")
    slug = custom or "".join(
        secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8)
    )
    uploaded_scripts[slug] = {
        "name": payload.name.strip(),
        "owner_id": str(payload.owner_id),
        "code": payload.code,
        "views": 0,
    }
    return {
        "ok": True,
        "slug": slug,
        "name": payload.name.strip(),
        "raw_url": f"{base_url(request)}/raw/{slug}",
        "loadstring": make_loadstring(slug, request),
        "views": 0,
    }


@app.get("/api/scripts/{owner_id}", dependencies=[Depends(require_api_key)])
def api_my_scripts(owner_id: str, request: Request):
    scripts = []
    for slug, s in uploaded_scripts.items():
        if str(s["owner_id"]) == str(owner_id):
            scripts.append(
                {
                    "slug": slug,
                    "name": s["name"],
                    "owner_id": s["owner_id"],
                    "views": s["views"],
                    "raw_url": f"{base_url(request)}/raw/{slug}",
                    "loadstring": make_loadstring(slug, request),
                }
            )
    return {"ok": True, "count": len(scripts), "scripts": scripts}


@app.get("/api/stats/{slug}")
def api_stats(slug: str, request: Request):
    slug, script = find_script(slug)
    if script is None:
        raise HTTPException(status_code=404, detail="Script not found")
    return {
        "ok": True,
        "slug": slug,
        "name": script["name"],
        "views": script.get("views", 0),
        "raw_url": f"{base_url(request)}/raw/{slug}",
        "loadstring": make_loadstring(slug, request),
    }


@app.delete("/api/scripts/{slug}", dependencies=[Depends(require_api_key)])
def api_delete(slug: str, owner_id: str):
    slug = clean_slug(slug)
    script = uploaded_scripts.get(slug)
    if script is None or str(script["owner_id"]) != str(owner_id):
        raise HTTPException(status_code=404, detail="Script not found for this owner")
    del uploaded_scripts[slug]
    return {"ok": True, "deleted": slug}


# ===================== endpoints المفاتيح والـ HWID =====================
class GenerateKeyRequest(BaseModel):
    slug: str
    days: int = Field(..., ge=1, le=36500)
    count: int = Field(default=1, ge=1, le=10)


class RedeemKeyRequest(BaseModel):
    key: str
    discord_id: str
    slug: str | None = None


class KeyActionRequest(BaseModel):
    key: str
    discord_id: str | None = None


class ByDiscordRequest(BaseModel):
    discord_id: str
    slug: str


def get_key_record(key: str) -> dict | None:
    return KEYS_DB.get((key or "").strip().upper())


@app.post("/api/keys/generate", dependencies=[Depends(require_api_key)])
def api_generate_key(payload: GenerateKeyRequest, request: Request):
    slug = clean_slug(payload.slug)
    script = find_script(slug)[1]
    if script is None:
        raise HTTPException(status_code=404, detail="Panel script not found")
    created = datetime.now(timezone.utc).isoformat()
    expires_ts = now_ts() + payload.days * 86400
    expires_iso = datetime.fromtimestamp(expires_ts, tz=timezone.utc).isoformat()
    made = []
    for _ in range(payload.count):
        key = make_key()
        while key in KEYS_DB or key in BLACKLIST:
            key = make_key()
        record = {
            "key": key,
            "slug": slug,
            "script_name": script.get("name", ""),
            "days": payload.days,
            "created_at": created,
            "expires_at": expires_ts,
            "expires_at_iso": expires_iso,
            "redeemed_by": None,
            "hwid": None,
            "activations": 0,
        }
        KEYS_DB[key] = record
        made.append(public_key_info(record))
    return {"ok": True, "keys": made}


@app.post("/api/keys/redeem", dependencies=[Depends(require_api_key)])
def api_redeem_key(payload: RedeemKeyRequest):
    if (payload.key or "").strip().upper() in BLACKLIST:
        raise HTTPException(status_code=403, detail="Blacklist")
    record = get_key_record(payload.key)
    if record is None:
        raise HTTPException(status_code=404, detail="Invalid key")
    if key_expired(record):
        raise HTTPException(status_code=403, detail="Key expired")
    if payload.slug and clean_slug(payload.slug) != record["slug"]:
        raise HTTPException(status_code=403, detail="This key is for another panel")
    owner = record.get("redeemed_by")
    if owner is not None and str(owner) != str(payload.discord_id):
        raise HTTPException(status_code=409, detail="Key already redeemed by another user")
    record["redeemed_by"] = str(payload.discord_id)
    return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/by-discord", dependencies=[Depends(require_api_key)])
def api_key_by_discord(payload: ByDiscordRequest):
    slug = clean_slug(payload.slug)
    matches = [
        r for r in KEYS_DB.values()
        if str(r.get("redeemed_by")) == str(payload.discord_id)
        and r["slug"] == slug
        and not key_expired(r)
        and not r.get("blacklisted")
        and r["key"] not in BLACKLIST
    ]
    if not matches:
        raise HTTPException(status_code=404, detail="No key for this user on this panel")
    matches.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    return {"ok": True, "info": public_key_info(matches[0])}


@app.post("/api/keys/by-discord-status", dependencies=[Depends(require_api_key)])
def api_key_by_discord_status(payload: ByDiscordRequest):
    """أحدث مفتاح للمستخدم على البنل ده — حتى لو منتهي أو Blacklist. 404 لو عمره ما اتفعل له."""
    slug = clean_slug(payload.slug)
    matches = [
        r for r in KEYS_DB.values()
        if str(r.get("redeemed_by")) == str(payload.discord_id)
        and r["slug"] == slug
    ]
    if not matches:
        raise HTTPException(status_code=404, detail="Not whitelisted")
    matches.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    return {"ok": True, "info": public_key_info(matches[0])}


@app.post("/api/keys/info", dependencies=[Depends(require_api_key)])
def api_key_info(payload: KeyActionRequest):
    record = get_key_record(payload.key)
    if record is None:
        raise HTTPException(status_code=404, detail="Invalid key")
    return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/reset-hwid", dependencies=[Depends(require_api_key)])
def api_reset_hwid(payload: KeyActionRequest):
    if (payload.key or "").strip().upper() in BLACKLIST:
        raise HTTPException(status_code=403, detail="Blacklist")
    record = get_key_record(payload.key)
    if record is None:
        raise HTTPException(status_code=404, detail="Invalid key")
    if str(record.get("redeemed_by")) != str(payload.discord_id):
        raise HTTPException(status_code=403, detail="This key is not yours")
    record["hwid"] = None
    return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/blacklist", dependencies=[Depends(require_api_key)])
def api_blacklist_key(payload: KeyActionRequest):
    key = (payload.key or "").strip().upper()
    if not key:
        raise HTTPException(status_code=400, detail="Key is required")
    BLACKLIST.add(key)
    record = KEYS_DB.get(key)
    if record is not None:
        record["blacklisted"] = True
    return {"ok": True, "blacklisted": key}


class BlacklistByDiscordRequest(BaseModel):
    discord_id: str = Field(..., min_length=1, max_length=32)
    slug: str | None = Field(default=None, max_length=64)  # اختياري: بنل معين — من غيره كل مفاتيح المستخدم


@app.post("/api/keys/blacklist-by-discord", dependencies=[Depends(require_api_key)])
def api_blacklist_by_discord(payload: BlacklistByDiscordRequest):
    """بلاك ليست لكل مفاتيح المستخدم (أو مفاتيحه على بنل معين لو slug موجود)."""
    slug_filter = clean_slug(payload.slug) if payload.slug else ""
    rows = []
    for key, rec in KEYS_DB.items():
        if str(rec.get("redeemed_by")) != str(payload.discord_id):
            continue
        if slug_filter and rec["slug"] != slug_filter:
            continue
        if rec.get("blacklisted") or key in BLACKLIST:
            continue
        BLACKLIST.add(key)
        rec["blacklisted"] = True
        rows.append({"key": key, "slug": rec["slug"], "script_name": rec.get("script_name", "")})
    return {"ok": True, "count": len(rows), "keys": rows}


# === luavault 1.1 obf START ===
# VM virtualizer + encryption + anti-tamper/anti-dump for Lua/Luau payloads.
# Changes a plain script into a self-contained protected chunk:
#   -- luavault 1.1 obf
# VM mode compiles the subset of Luau we support to bytecode and ships a
# register-less stack VM; anything unsupported falls back to full-source
# XOR encryption (byte-exact, decrypts inside Roblox then loadstrings).

import secrets as _secrets


class _LexError(Exception):
    pass


class _ParseError(Exception):
    pass


class _CompileError(Exception):
    pass


_KEYWORDS = {
    "and", "break", "continue", "do", "else", "elseif", "end", "false",
    "for", "function", "goto", "if", "in", "local", "nil", "not", "or",
    "repeat", "return", "then", "true", "until", "while",
}

_MULTI_SYMS = (
    "<<=", ">>=", "//=", "..=", "...",
    "->", "<<", ">>", "//", "..", "==", "~=", "<=", ">=",
    "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "::",
)
_SINGLE_SYMS = set("+-*/%^#&|~<>=(){}[],:.;?")


class _Tok:
    __slots__ = ("type", "value")

    def __init__(self, type_, value=None):
        self.type = type_
        self.value = value

    def __repr__(self):
        return f"<{self.type}:{self.value!r}>"


class _Lexer:
    def __init__(self, src):
        self.s = src
        self.n = len(src)
        self.i = 0
        # stack frames: None = base code | ["tpl", begun] | ["interp", depth]
        self.stack = [None]

    def tokenize(self):
        out = []
        while True:
            t = self.next_token()
            out.append(t)
            if t.type == "EOF":
                return out

    def _peekc(self, off=0):
        j = self.i + off
        return self.s[j] if j < self.n else ""

    def _long_bracket_at(self, i):
        s = self.s
        if i >= self.n or s[i] != "[":
            return -1
        j = i + 1
        cnt = 0
        while j < self.n and s[j] == "=":
            cnt += 1
            j += 1
        if j < self.n and s[j] == "[":
            return cnt
        return -1

    def _skip_ws_comments(self):
        s = self.s
        while self.i < self.n:
            c = s[self.i]
            if c in " \t\r\n\v\f":
                self.i += 1
                continue
            if c == "-" and self._peekc(1) == "-":
                lvl = self._long_bracket_at(self.i + 2)
                if lvl >= 0:
                    close = "]" + "=" * lvl + "]"
                    content_start = self.i + 2 + lvl + 2
                    end = s.find(close, content_start)
                    if end == -1:
                        raise _LexError("unterminated long comment")
                    self.i = end + len(close)
                else:
                    while self.i < self.n and s[self.i] != "\n":
                        self.i += 1
                continue
            break

    def _escape(self):
        # self.i is at the char right after the backslash; returns bytes.
        s = self.s
        c = s[self.i]
        mp = {"a": 7, "b": 8, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11,
              "\\": 92, '"': 34, "'": 39, "`": 96, "{": 123}
        if c in mp:
            self.i += 1
            return bytes([mp[c]])
        if c == "\n":
            self.i += 1
            return b"\n"
        if c == "\r":
            self.i += 1
            if self.i < self.n and s[self.i] == "\n":
                self.i += 1
            return b"\n"
        if c == "z":
            self.i += 1
            while self.i < self.n and s[self.i] in " \t\r\n\v\f":
                self.i += 1
            return b""
        if c == "x":
            h = s[self.i + 1:self.i + 3]
            if len(h) != 2 or any(ch not in "0123456789abcdefABCDEF" for ch in h):
                raise _LexError("bad \\x escape")
            self.i += 3
            return bytes([int(h, 16)])
        if c == "u":
            if self._peekc(1) != "{":
                raise _LexError("bad \\u escape")
            j = self.i + 2
            start = j
            while j < self.n and s[j] != "}":
                j += 1
            if j >= self.n:
                raise _LexError("unterminated \\u escape")
            try:
                cp = int(s[start:j], 16)
                ch = chr(cp)
            except Exception:
                raise _LexError("bad \\u escape")
            self.i = j + 1
            return ch.encode("utf-8")
        if c.isdigit():
            j = self.i
            cnt = 0
            while j < self.n and s[j].isdigit() and cnt < 3:
                j += 1
                cnt += 1
            val = int(s[self.i:j]) % 256
            self.i = j
            return bytes([val])
        raise _LexError(f"invalid escape \\{c}")

    def _scan_template(self):
        frame = self.stack[-1]
        s = self.s
        out = bytearray()
        while self.i < self.n:
            c = s[self.i]
            if c == "`":
                self.i += 1
                self.stack.pop()
                return _Tok("TPL_END" if frame[1] else "TPL_SINGLE", bytes(out))
            if c == "{":
                self.i += 1
                self.stack.append(["interp", 0])
                if not frame[1]:
                    frame[1] = True
                    return _Tok("TPL_BEGIN", bytes(out))
                return _Tok("TPL_MID", bytes(out))
            if c == "\\":
                self.i += 1
                if self.i >= self.n:
                    break
                out += self._escape()
                continue
            out += c.encode("utf-8")
            self.i += 1
        raise _LexError("unterminated template string")

    def next_token(self):
        top = self.stack[-1]
        if top is not None and top[0] == "tpl":
            return self._scan_template()
        return self._scan_code()

    def _scan_quoted(self, q):
        self.i += 1
        s = self.s
        out = bytearray()
        while self.i < self.n:
            c = s[self.i]
            if c == q:
                self.i += 1
                return bytes(out)
            if c == "\n" or c == "\r":
                raise _LexError("unterminated string")
            if c == "\\":
                self.i += 1
                if self.i >= self.n:
                    break
                out += self._escape()
                continue
            out += c.encode("utf-8")
            self.i += 1
        raise _LexError("unterminated string")

    def _scan_long(self):
        lvl = self._long_bracket_at(self.i)
        s = self.s
        content_start = self.i + lvl + 2
        close = "]" + "=" * lvl + "]"
        end = s.find(close, content_start)
        if end == -1:
            raise _LexError("unterminated long string")
        content = s[content_start:end]
        if content.startswith("\r\n"):
            content = content[2:]
        elif content[:1] in ("\n", "\r"):
            content = content[1:]
        self.i = end + len(close)
        return content.encode("utf-8")

    def _scan_number(self):
        s = self.s
        start = self.i
        if s.startswith(("0x", "0X"), self.i):
            j = self.i + 2
            k = j
            while k < self.n and (s[k] in "0123456789abcdefABCDEF" or s[k] == "_"):
                k += 1
            txt = s[j:k].replace("_", "")
            if not txt:
                raise _LexError("bad hex number")
            self.i = k
            return _Tok("NUMBER", float(int(txt, 16)))
        if s.startswith(("0b", "0B"), self.i):
            j = self.i + 2
            k = j
            while k < self.n and (s[k] in "01" or s[k] == "_"):
                k += 1
            txt = s[j:k].replace("_", "")
            if not txt:
                raise _LexError("bad binary number")
            self.i = k
            return _Tok("NUMBER", float(int(txt, 2)))
        j = self.i
        while j < self.n and (s[j].isdigit() or s[j] == "_"):
            j += 1
        if j < self.n and s[j] == "." and not s.startswith("..", j):
            j += 1
            while j < self.n and (s[j].isdigit() or s[j] == "_"):
                j += 1
        if j < self.n and s[j] in "eE":
            k = j + 1
            if k < self.n and s[k] in "+-":
                k += 1
            if k < self.n and s[k].isdigit():
                while k < self.n and (s[k].isdigit() or s[k] == "_"):
                    k += 1
                j = k
        txt = s[start:j].replace("_", "")
        self.i = j
        try:
            val = float(txt)
        except ValueError:
            raise _LexError(f"bad number {txt!r}")
        if val != val or val in (float("inf"), float("-inf")):
            raise _LexError("number overflow")
        return _Tok("NUMBER", val)

    def _scan_code(self):
        self._skip_ws_comments()
        if self.i >= self.n:
            if len(self.stack) > 1:
                raise _LexError("unterminated interpolation")
            return _Tok("EOF")
        s = self.s
        c = s[self.i]
        top = self.stack[-1]
        if c == "}" and top is not None and top[0] == "interp" and top[1] == 0:
            self.stack.pop()
            self.i += 1
            return self._scan_template()
        if c == "`":
            self.i += 1
            self.stack.append(["tpl", False])
            return self.next_token()
        if c == '"' or c == "'":
            return _Tok("STRING", self._scan_quoted(c))
        if c == "[" and self._long_bracket_at(self.i) >= 0:
            return _Tok("STRING", self._scan_long())
        if c.isdigit() or (c == "." and self._peekc(1).isdigit()):
            return self._scan_number()
        if c == "_" or c.isalpha():
            j = self.i
            while j < self.n and (s[j] == "_" or s[j].isalnum()):
                j += 1
            name = s[self.i:j]
            self.i = j
            return _Tok("NAME", name)
        for sym in _MULTI_SYMS:
            if s.startswith(sym, self.i):
                self.i += len(sym)
                return _Tok(sym)
        if c in _SINGLE_SYMS:
            self.i += 1
            if top is not None and top[0] == "interp":
                if c == "{":
                    top[1] += 1
                elif c == "}":
                    top[1] -= 1
            return _Tok(c)
        raise _LexError(f"unexpected char {c!r} at {self.i}")


_BINPREC = {
    "or": 1, "and": 2,
    "<": 3, ">": 3, "<=": 3, ">=": 3, "~=": 3, "==": 3,
    "|": 4, "~": 5, "&": 6, "<<": 7, ">>": 7,
    "..": 8, "+": 9, "-": 9, "*": 10, "/": 10, "//": 10, "%": 10,
    "^": 13,
}
_RIGHT_ASSOC = {"..", "^"}
_UNARY_PREC = 12
_COMPOUND = {"+=", "-=", "*=", "/=", "//=", "%=", "^=", "..=",
             "<<=", ">>=", "&=", "|="}


class _Parser:
    def __init__(self, toks):
        self.toks = toks
        self.i = 0

    def peek(self, off=0):
        j = min(self.i + off, len(self.toks) - 1)
        return self.toks[j]

    def next(self):
        t = self.toks[self.i]
        if self.i < len(self.toks) - 1:
            self.i += 1
        return t

    def at(self, typ):
        return self.peek().type == typ

    def at_kw(self, kw):
        t = self.peek()
        return t.type == "NAME" and t.value == kw

    def accept(self, typ):
        if self.peek().type == typ:
            return self.next()
        return None

    def accept_kw(self, kw):
        if self.at_kw(kw):
            return self.next()
        return None

    def expect(self, typ):
        t = self.next()
        if t.type != typ:
            raise _ParseError(f"expected {typ!r}, got {t.type!r} {t.value!r}")
        return t

    def expect_kw(self, kw):
        t = self.next()
        if not (t.type == "NAME" and t.value == kw):
            raise _ParseError(f"expected {kw}, got {t.type!r} {t.value!r}")
        return t

    def expect_name(self):
        t = self.next()
        if t.type != "NAME" or t.value in _KEYWORDS:
            raise _ParseError(f"expected name, got {t.type!r} {t.value!r}")
        return t.value

    # ---------- types (skipped) ----------
    def _skip_balanced(self, open_t, close_t):
        self.expect(open_t)
        depth = 1
        while depth > 0:
            t = self.next()
            if t.type == "EOF":
                raise _ParseError("unterminated type")
            if t.type == open_t:
                depth += 1
            elif t.type == close_t:
                depth -= 1
            elif close_t == ">" and t.type == ">>":
                depth -= 2
            elif open_t == "<" and t.type == "<<":
                depth += 2

    def parse_type(self):
        if self.at("|"):
            self.next()
        self._type_inter()
        while self.at("|"):
            self.next()
            self._type_inter()

    def _type_inter(self):
        self._type_primary()
        while self.at("&"):
            self.next()
            self._type_primary()

    def _type_primary(self):
        t = self.peek()
        if t.type == "NAME":
            self.next()
            if self.at("<"):
                self._skip_balanced("<", ">")
            if self.at("("):
                self._skip_balanced("(", ")")
                if self.at("->"):
                    self.next()
                    self.parse_type()
                    return
        elif t.type == "{":
            self._skip_balanced("{", "}")
        elif t.type == "(":
            self._skip_balanced("(", ")")
            if self.at("->"):
                self.next()
                self.parse_type()
                return
        elif t.type in ("STRING", "NUMBER"):
            self.next()
        else:
            raise _ParseError(f"bad type at {t.type!r} {t.value!r}")
        while self.at("?"):
            self.next()

    def skip_annotation(self):
        if self.accept(":"):
            self.parse_type()

    # ---------- chunk / blocks ----------
    def parse_chunk(self):
        body = self.parse_block(set())
        if not self.at("EOF"):
            raise _ParseError("trailing tokens")
        return body

    def parse_block(self, stop):
        stmts = []
        while True:
            t = self.peek()
            if t.type == "EOF":
                break
            if t.type == "NAME" and t.value in stop:
                break
            if self.accept(";"):
                continue
            stmt, ends_block = self.parse_statement()
            if stmt is not None:
                stmts.append(stmt)
            if ends_block:
                self.accept(";")
                break
        return stmts

    def parse_scoped_block(self, stop):
        return self.parse_block(stop)

    # ---------- statements ----------
    def parse_statement(self):
        t = self.peek()
        if t.type == "NAME":
            kw = t.value
            if kw == "do":
                self.next()
                body = self.parse_block({"end"})
                self.expect_kw("end")
                return ("do", body), False
            if kw == "while":
                self.next()
                cond = self.parse_expr()
                self.expect_kw("do")
                body = self.parse_block({"end"})
                self.expect_kw("end")
                return ("while", cond, body), False
            if kw == "repeat":
                self.next()
                body = self.parse_block({"until"})
                self.expect_kw("until")
                cond = self.parse_expr()
                return ("repeat", body, cond), False
            if kw == "if":
                return self._parse_if(), False
            if kw == "return":
                self.next()
                exprs = []
                if self._can_start_expr():
                    exprs = self.parse_exprlist()
                return ("return", exprs), True
            if kw == "break":
                self.next()
                return ("break",), True
            if kw == "continue":
                self.next()
                return ("continue",), False
            if kw == "for":
                return self._parse_for(), False
            if kw == "local":
                return self._parse_local(), False
            if kw == "function":
                self.next()
                target = self._parse_func_target()
                func = self._parse_func_rest(target[-1][0] == ":")
                return ("funcdef", target, func), False
            if kw == "goto":
                raise _ParseError("goto unsupported")
            if kw == "export":
                n1 = self.peek(1)
                if n1.type == "NAME" and n1.value == "type":
                    self.next()
                    self.next()
                    self._parse_type_alias_rest()
                    return None, False
            if kw == "type":
                n1 = self.peek(1)
                n2 = self.peek(2)
                if n1.type == "NAME" and n1.value not in _KEYWORDS and n2.type in ("=", "<"):
                    self.next()
                    self._parse_type_alias_rest()
                    return None, False
        return self._parse_expr_statement(), False

    def _parse_type_alias_rest(self):
        self.expect_name()
        if self.at("<"):
            self._skip_balanced("<", ">")
        self.expect("=")
        self.parse_type()

    def _parse_if(self):
        self.expect_kw("if")
        branches = []
        cond = self.parse_expr()
        self.expect_kw("then")
        branches.append((cond, self.parse_block({"elseif", "else", "end"})))
        while self.at_kw("elseif"):
            self.next()
            c = self.parse_expr()
            self.expect_kw("then")
            branches.append((c, self.parse_block({"elseif", "else", "end"})))
        elsebody = None
        if self.accept_kw("else"):
            elsebody = self.parse_block({"end"})
        self.expect_kw("end")
        return ("if", branches, elsebody)

    def _parse_for(self):
        self.expect_kw("for")
        first = self.expect_name()
        self.skip_annotation()
        if self.accept("="):
            start = self.parse_expr()
            self.expect(",")
            stop = self.parse_expr()
            step = None
            if self.accept(","):
                step = self.parse_expr()
            self.expect_kw("do")
            body = self.parse_block({"end"})
            self.expect_kw("end")
            return ("numericfor", first, start, stop, step, body)
        names = [first]
        while self.accept(","):
            names.append(self.expect_name())
            self.skip_annotation()
        self.expect_kw("in")
        exprs = self.parse_exprlist()
        self.expect_kw("do")
        body = self.parse_block({"end"})
        self.expect_kw("end")
        return ("genericfor", names, exprs, body)

    def _parse_local(self):
        self.expect_kw("local")
        if self.accept_kw("function"):
            name = self.expect_name()
            func = self._parse_func_rest(False)
            return ("localfunc", name, func)
        names = []
        while True:
            names.append(self.expect_name())
            self.skip_annotation()
            if not self.accept(","):
                break
        exprs = []
        if self.accept("="):
            exprs = self.parse_exprlist()
        return ("local", names, exprs)

    def _parse_func_target(self):
        parts = [(None, self.expect_name())]
        while True:
            if self.accept("."):
                parts.append((".", self.expect_name()))
            elif self.accept(":"):
                parts.append((":", self.expect_name()))
                break
            else:
                break
        return parts

    def _parse_params(self):
        self.expect("(")
        params = []
        isvararg = False
        if self.accept(")"):
            return params, isvararg
        while True:
            if self.accept("..."):
                isvararg = True
                break
            params.append(self.expect_name())
            self.skip_annotation()
            if self.accept(","):
                continue
            break
        self.expect(")")
        return params, isvararg

    def _parse_func_rest(self, is_method):
        params, isvararg = self._parse_params()
        if self.accept("->") or self.accept(":"):
            self.parse_type()
        if is_method:
            params = ["self"] + params
        body = self.parse_block({"end"})
        self.expect_kw("end")
        return ("func", params, isvararg, body)

    def _parse_expr_statement(self):
        first = self.parse_prefix_expr()
        t = self.peek()
        if t.type in _COMPOUND:
            self.next()
            if first[0] not in ("name", "index"):
                raise _ParseError("bad compound target")
            rhs = self.parse_expr()
            return ("compound", first, t.type[:-1], rhs)
        if t.type == "=" or t.type == ",":
            targets = [first]
            while self.accept(","):
                targets.append(self.parse_prefix_expr())
            self.expect("=")
            for tg in targets:
                if tg[0] not in ("name", "index"):
                    raise _ParseError("bad assignment target")
            exprs = self.parse_exprlist()
            return ("assign", targets, exprs)
        if first[0] in ("call", "methodcall"):
            return ("callstmt", first)
        raise _ParseError(f"expression statement must be a call, got {first[0]}")

    # ---------- expressions ----------
    def _can_start_expr(self):
        t = self.peek()
        if t.type in ("NUMBER", "STRING", "TPL_BEGIN", "TPL_SINGLE", "(", "{", "...", "-", "#", "~"):
            return True
        if t.type == "NAME":
            if t.value in ("true", "false", "nil", "function", "if", "not"):
                return True
            if t.value not in _KEYWORDS:
                return True
        return False

    def parse_exprlist(self):
        exprs = [self.parse_expr()]
        while self.accept(","):
            exprs.append(self.parse_expr())
        return exprs

    def parse_expr(self, min_prec=1):
        t = self.peek()
        if t.type == "NAME" and t.value == "not":
            self.next()
            left = ("unop", "not", self.parse_expr(_UNARY_PREC))
        elif t.type in ("-", "#", "~"):
            self.next()
            left = ("unop", t.type, self.parse_expr(_UNARY_PREC))
        else:
            left = self.parse_prefix_expr()
        while True:
            t = self.peek()
            op = None
            if t.type == "NAME" and t.value in ("and", "or"):
                op = t.value
            elif t.type in _BINPREC:
                op = t.type
            if op is None:
                break
            prec = _BINPREC[op]
            if prec < min_prec:
                break
            self.next()
            rhs = self.parse_expr(prec if op in _RIGHT_ASSOC else prec + 1)
            left = ("binop", op, left, rhs)
        return left

    def parse_prefix_expr(self):
        node = self._parse_primary()
        while True:
            t = self.peek()
            if t.type == ".":
                self.next()
                nm = self.expect_name()
                node = ("index", node, ("str", nm.encode("utf-8")))
            elif t.type == "[":
                self.next()
                key = self.parse_expr()
                self.expect("]")
                node = ("index", node, key)
            elif t.type == ":":
                self.next()
                nm = self.expect_name()
                args = self._parse_call_args()
                node = ("methodcall", node, nm, args)
            elif t.type == "(" or t.type == "STRING" or t.type == "{" or t.type in ("TPL_BEGIN", "TPL_SINGLE"):
                args = self._parse_call_args()
                node = ("call", node, args)
            else:
                break
        return node

    def _parse_call_args(self):
        t = self.peek()
        if t.type == "(":
            self.next()
            args = []
            if not self.at(")"):
                args = self.parse_exprlist()
            self.expect(")")
            return args
        if t.type == "STRING":
            self.next()
            return [("str", t.value)]
        if t.type == "{":
            return [self._parse_table()]
        if t.type == "TPL_SINGLE":
            self.next()
            return [("str", t.value)]
        if t.type == "TPL_BEGIN":
            return [self._parse_template()]
        raise _ParseError(f"bad call args at {t.type!r}")

    def _parse_template(self):
        # current token is TPL_BEGIN
        first = self.next()
        parts = [first.value]
        while True:
            # an interpolation expression follows (may be empty literal jump)
            if self.peek().type in ("TPL_MID", "TPL_END"):
                tok = self.next()
                parts.append(tok.value)
                if tok.type == "TPL_END":
                    break
                continue
            parts.append(self.parse_expr())
            tok = self.next()
            if tok.type not in ("TPL_MID", "TPL_END"):
                raise _ParseError(f"bad template token {tok.type!r}")
            parts.append(tok.value)
            if tok.type == "TPL_END":
                break
        # collapse pure-literal
        if all(isinstance(x, bytes) for x in parts):
            return ("str", b"".join(parts))
        return ("interp", parts)

    def _parse_table(self):
        self.expect("{")
        fields = []
        while not self.at("}"):
            if self.at("["):
                self.next()
                key = self.parse_expr()
                self.expect("]")
                self.expect("=")
                val = self.parse_expr()
                fields.append(("kv", key, val))
            elif self.peek().type == "NAME" and self.peek().value not in _KEYWORDS and self.peek(1).type == "=":
                nm = self.next().value
                self.expect("=")
                val = self.parse_expr()
                fields.append(("named", nm, val))
            else:
                fields.append(("array", self.parse_expr()))
            if not (self.accept(",") or self.accept(";")):
                break
        self.expect("}")
        return ("table", fields)

    def _parse_primary(self):
        t = self.peek()
        if t.type == "NUMBER":
            self.next()
            return ("num", t.value)
        if t.type == "STRING":
            self.next()
            return ("str", t.value)
        if t.type == "TPL_SINGLE":
            self.next()
            return ("str", t.value)
        if t.type == "TPL_BEGIN":
            return self._parse_template()
        if t.type == "...":
            self.next()
            return ("vararg",)
        if t.type == "(":
            self.next()
            e = self.parse_expr()
            self.expect(")")
            return ("paren", e)
        if t.type == "{":
            return self._parse_table()
        if t.type == "NAME":
            kw = t.value
            if kw == "nil":
                self.next()
                return ("nil",)
            if kw == "true":
                self.next()
                return ("true",)
            if kw == "false":
                self.next()
                return ("false",)
            if kw == "function":
                self.next()
                return self._parse_func_rest(False)
            if kw == "if":
                self.next()
                cond = self.parse_expr()
                self.expect_kw("then")
                then_e = self.parse_expr()
                self.expect_kw("else")
                else_e = self.parse_expr()
                return ("ifexpr", cond, then_e, else_e)
            if kw not in _KEYWORDS:
                self.next()
                return ("name", kw)
        raise _ParseError(f"unexpected token {t.type!r} {t.value!r}")


# ---------------- compiler ----------------

_OPS = {
    "LOADK": 1, "POP": 2, "GETLOCAL": 3, "SETLOCAL": 4, "GETUP": 5,
    "SETUP": 6, "GETGLOBAL": 7, "SETGLOBAL": 8, "GETVARARG": 9,
    "GETVARARGALL": 10, "NEWBOX": 11, "NEWTABLE": 12, "SETLIST": 13,
    "SETTABLE": 14, "GETTABLE": 15, "GETFIELD": 16, "SETFIELD": 17,
    "CALL": 18, "RETURN": 19, "RETURNVARARG": 20, "JMP": 21,
    "JMPFALSE": 22, "JMPFALSEPOP": 23, "JMPTRUEPOP": 24, "EQ": 25,
    "NE": 26, "LT": 27, "LE": 28, "ADD": 29, "SUB": 30, "MUL": 31,
    "DIV": 32, "MOD": 33, "POW": 34, "FLOORDIV": 35, "UNM": 36,
    "NOT": 37, "LEN": 38, "CONCATN": 39, "BITAND": 40, "BITOR": 41,
    "BITXOR": 42, "SHL": 43, "SHR": 44, "BITNOT": 45, "FORPREP": 46,
    "FORLOOP": 47, "TFORLOOP": 48, "GENITER": 49, "MAKEFUNC": 50,
    "ADJUST": 51, "TOSTR": 52, "DUP": 53, "ROT2": 54, "ROT3": 55,
    "TAILCALL": 56, "LOADNIL": 57,
}
_BINOP_OPS = {
    "+": "ADD", "-": "SUB", "*": "MUL", "/": "DIV", "//": "FLOORDIV",
    "%": "MOD", "^": "POW", "==": "EQ", "~=": "NE", "<": "LT",
    "<=": "LE", "&": "BITAND", "|": "BITOR", "~": "BITXOR",
    "<<": "SHL", ">>": "SHR",
}
_UNOP_OPS = {"-": "UNM", "not": "NOT", "#": "LEN", "~": "BITNOT"}


class _Obfuscator:
    def __init__(self):
        self.pool = []
        self.pool_index = {}
        self.protos = [None]  # chunk proto at index 0

    def const(self, entry):
        idx = self.pool_index.get(entry)
        if idx is None:
            self.pool.append(entry)
            idx = len(self.pool)
            self.pool_index[entry] = idx
        return idx


class _FuncCompiler:
    def __init__(self, obf, parent, params, isvararg):
        self.obf = obf
        self.parent = parent
        self.code = []
        self.scopes = [{}]
        self.used = 0
        self.maxslots = 0
        self.ups = []
        self.loops = []
        self.nparams = len(params)
        self.isvararg = isvararg
        for p in params:
            self.declare(p)

    # slots / scopes
    def _alloc(self):
        self.used += 1
        if self.used > self.maxslots:
            self.maxslots = self.used
        return self.used

    def declare(self, name):
        slot = self._alloc()
        if name is not None:
            self.scopes[-1][name] = slot
        return slot

    def push_scope(self):
        saved = self.used
        self.scopes.append({})
        return saved

    def pop_scope(self, saved):
        self.scopes.pop()
        self.used = saved

    def alloc_temp(self):
        return self._alloc()

    def free_temp(self):
        self.used -= 1

    def _resolve_local(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def _add_up(self, desc):
        for i, d in enumerate(self.ups):
            if d == desc:
                return i + 1
        self.ups.append(desc)
        return len(self.ups)

    def resolve(self, name):
        slot = self._resolve_local(name)
        if slot is not None:
            return ("local", slot)
        return self._resolve_up(name)

    def _resolve_up(self, name):
        parent = self.parent
        if parent is None:
            return ("global", name)
        slot = parent._resolve_local(name)
        if slot is not None:
            return ("up", self._add_up((0, slot)))
        r = parent._resolve_up(name)
        if r[0] == "up":
            return ("up", self._add_up((1, r[1])))
        return r

    # emission
    def emit(self, *vals):
        self.code.extend(vals)

    def pc(self):
        return len(self.code) + 1

    def emit_jump(self, opname):
        self.emit(_OPS[opname], -1)
        return len(self.code) - 1

    def patch(self, pos, target):
        self.code[pos] = target

    def loadk(self, entry):
        self.emit(_OPS["LOADK"], self.obf.const(entry))

    def loadnil(self):
        self.emit(_OPS["LOADNIL"])

    # ---------- blocks / statements ----------
    def compile_block(self, stmts):
        for s in stmts:
            self.compile_stmt(s)

    def compile_scoped(self, stmts):
        saved = self.push_scope()
        self.compile_block(stmts)
        self.pop_scope(saved)

    def compile_stmt(self, s):
        tag = s[0]
        if tag == "do":
            self.compile_scoped(s[1])
        elif tag == "local":
            names, exprs = s[1], s[2]
            if exprs:
                self.compile_list_adjust(exprs, len(names))
            else:
                for _ in names:
                    self.loadnil()
            slots = [self.declare(nm) for nm in names]
            for slot in reversed(slots):
                self.emit(_OPS["NEWBOX"], slot)
        elif tag == "localfunc":
            slot = self.declare(s[1])
            self.loadnil()
            self.emit(_OPS["NEWBOX"], slot)
            self.compile_function(s[2])
            self.emit(_OPS["SETLOCAL"], slot)
        elif tag == "funcdef":
            self._compile_funcdef(s[1], s[2])
        elif tag == "assign":
            self._compile_assign(s[1], s[2])
        elif tag == "compound":
            self._compile_compound(s[1], s[2], s[3])
        elif tag == "callstmt":
            self.compile_call_expr(s[1], 0)
        elif tag == "while":
            start = self.pc()
            self.compile_expr(s[1])
            jf = self.emit_jump("JMPFALSE")
            ctx = {"breaks": [], "continue_target": start, "continue_patches": []}
            self.loops.append(ctx)
            self.compile_scoped(s[2])
            self.loops.pop()
            self.emit(_OPS["JMP"], start)
            end = self.pc()
            self.patch(jf, end)
            for bp in ctx["breaks"]:
                self.patch(bp, end)
        elif tag == "repeat":
            saved = self.push_scope()
            start = self.pc()
            ctx = {"breaks": [], "continue_target": None, "continue_patches": []}
            self.loops.append(ctx)
            self.compile_block(s[1])
            self.loops.pop()
            cond_start = self.pc()
            for cp in ctx["continue_patches"]:
                self.patch(cp, cond_start)
            self.compile_expr(s[2])
            self.emit(_OPS["JMPFALSE"], start)
            end = self.pc()
            for bp in ctx["breaks"]:
                self.patch(bp, end)
            self.pop_scope(saved)
        elif tag == "if":
            end_jumps = []
            branches, elsebody = s[1], s[2]
            for i, (cond, body) in enumerate(branches):
                self.compile_expr(cond)
                jf = self.emit_jump("JMPFALSE")
                self.compile_scoped(body)
                last = (i == len(branches) - 1) and elsebody is None
                if not last:
                    end_jumps.append(self.emit_jump("JMP"))
                self.patch(jf, self.pc())
            if elsebody is not None:
                self.compile_scoped(elsebody)
            for pos in end_jumps:
                self.patch(pos, self.pc())
        elif tag == "numericfor":
            self._compile_numeric_for(s)
        elif tag == "genericfor":
            self._compile_generic_for(s)
        elif tag == "return":
            self._compile_return(s[1])
        elif tag == "break":
            if not self.loops:
                raise _CompileError("break outside loop")
            self.loops[-1]["breaks"].append(self.emit_jump("JMP"))
        elif tag == "continue":
            if not self.loops:
                raise _CompileError("continue outside loop")
            ctx = self.loops[-1]
            if ctx["continue_target"] is not None:
                self.emit(_OPS["JMP"], ctx["continue_target"])
            else:
                ctx["continue_patches"].append(self.emit_jump("JMP"))
        else:
            raise _CompileError(f"unknown stmt {tag}")

    def _compile_numeric_for(self, s):
        _, varname, start_e, stop_e, step_e, body = s
        self.compile_expr(start_e)
        self.compile_expr(stop_e)
        if step_e is not None:
            self.compile_expr(step_e)
        else:
            self.loadk(("n", 1.0))
        saved = self.push_scope()
        idx_s = self.declare(None)
        lim_s = self.declare(None)
        step_s = self.declare(None)
        self.emit(_OPS["NEWBOX"], step_s)
        self.emit(_OPS["NEWBOX"], lim_s)
        self.emit(_OPS["NEWBOX"], idx_s)
        var_s = self.declare(varname)
        prep_pos = len(self.code) + 1  # FORPREP opcode index (1-based below)
        self.emit(_OPS["FORPREP"], -1, idx_s, lim_s, step_s)
        addr_pos = prep_pos  # operand addr is at prep_pos (0-based index prep_pos)
        ltop = self.pc()
        self.emit(_OPS["GETLOCAL"], idx_s)
        self.emit(_OPS["NEWBOX"], var_s)
        ctx = {"breaks": [], "continue_target": None, "continue_patches": []}
        self.loops.append(ctx)
        self.compile_block(body)
        self.loops.pop()
        forloop_addr = self.pc()
        for cp in ctx["continue_patches"]:
            self.patch(cp, forloop_addr)
        self.emit(_OPS["FORLOOP"], ltop, idx_s, lim_s, step_s)
        end = self.pc()
        self.code[addr_pos] = end
        for bp in ctx["breaks"]:
            self.patch(bp, end)
        self.pop_scope(saved)

    def _compile_generic_for(self, s):
        _, names, exprs, body = s
        self.compile_list_adjust(exprs, 3)
        self.emit(_OPS["GENITER"])
        saved = self.push_scope()
        slots = [self.declare(nm) for nm in names]
        for slot in reversed(slots):
            self.loadnil()
            self.emit(_OPS["NEWBOX"], slot)
        ltop = self.pc()
        self.emit(_OPS["TFORLOOP"], -1, len(names), slots[0] if slots else 0)
        addr_pos = len(self.code) - 3
        ctx = {"breaks": [], "continue_target": ltop, "continue_patches": []}
        self.loops.append(ctx)
        self.compile_block(body)
        self.loops.pop()
        self.emit(_OPS["JMP"], ltop)
        end = self.pc()
        self.code[addr_pos] = end
        for bp in ctx["breaks"]:
            self.patch(bp, end)
        self.emit(_OPS["POP"], _OPS["POP"], _OPS["POP"])
        self.pop_scope(saved)

    def _compile_return(self, exprs):
        if not exprs:
            self.emit(_OPS["RETURN"], 0, 0)
            return
        if len(exprs) == 1 and exprs[0][0] in ("call", "methodcall"):
            # tail call optimisation
            node = exprs[0]
            if node[0] == "call":
                self.compile_expr(node[1])
                fixed, mult = self.compile_args(node[2])
            else:
                fixed, mult = self._compile_method_head(node)
            self.emit(_OPS["TAILCALL"], fixed, mult)
            return
        if exprs[0][0] == "vararg" and len(exprs) == 1:
            self.emit(_OPS["RETURNVARARG"])
            return
        for e in exprs[:-1]:
            self.compile_expr(e)
        last = exprs[-1]
        if self._is_multret(last):
            self.compile_multret(last)
            self.emit(_OPS["RETURN"], len(exprs) - 1, 1)
        else:
            self.compile_expr(last)
            self.emit(_OPS["RETURN"], len(exprs), 0)

    def _compile_assign(self, targets, exprs):
        infos = []
        allocs = []
        for t in targets:
            if t[0] == "name":
                infos.append(self.resolve(t[1]))
            elif t[0] == "index":
                tt = self.alloc_temp()
                allocs.append(tt)
                self.compile_expr(t[1])
                self.emit(_OPS["NEWBOX"], tt)
                tk = self.alloc_temp()
                allocs.append(tk)
                self.compile_expr(t[2])
                self.emit(_OPS["NEWBOX"], tk)
                infos.append(("index", tt, tk))
            else:
                raise _CompileError("bad target")
        self.compile_list_adjust(exprs, len(targets))
        for info in reversed(infos):
            kind = info[0]
            if kind == "local":
                self.emit(_OPS["SETLOCAL"], info[1])
            elif kind == "up":
                self.emit(_OPS["SETUP"], info[1])
            elif kind == "global":
                self.emit(_OPS["SETGLOBAL"], self.obf.const(("s", info[1].encode("utf-8"))))
            else:
                self.emit(_OPS["GETLOCAL"], info[1])
                self.emit(_OPS["GETLOCAL"], info[2])
                self.emit(_OPS["ROT3"])
                self.emit(_OPS["SETTABLE"])
                self.emit(_OPS["POP"])
        for _ in allocs:
            self.free_temp()

    def _compile_compound(self, target, op, rhs):
        if op == "..":
            opc = "CONCATN"
        else:
            opc = _BINOP_OPS.get(op)
            if opc is None:
                raise _CompileError(f"bad compound op {op}")
        if target[0] == "name":
            r = self.resolve(target[1])
            self._emit_get_var(r)
            self.compile_expr(rhs)
            if opc == "CONCATN":
                self.emit(_OPS["CONCATN"], 2)
            else:
                self.emit(_OPS[opc])
            self._emit_set_var(r)
        elif target[0] == "index":
            tt = self.alloc_temp()
            self.compile_expr(target[1])
            self.emit(_OPS["NEWBOX"], tt)
            tk = self.alloc_temp()
            self.compile_expr(target[2])
            self.emit(_OPS["NEWBOX"], tk)
            self.emit(_OPS["GETLOCAL"], tt)
            self.emit(_OPS["GETLOCAL"], tk)
            self.emit(_OPS["GETTABLE"])
            self.compile_expr(rhs)
            if opc == "CONCATN":
                self.emit(_OPS["CONCATN"], 2)
            else:
                self.emit(_OPS[opc])
            self.emit(_OPS["GETLOCAL"], tt)
            self.emit(_OPS["GETLOCAL"], tk)
            self.emit(_OPS["ROT3"])
            self.emit(_OPS["SETTABLE"])
            self.emit(_OPS["POP"])
            self.free_temp()
            self.free_temp()
        else:
            raise _CompileError("bad compound target")

    def _emit_get_var(self, r):
        if r[0] == "local":
            self.emit(_OPS["GETLOCAL"], r[1])
        elif r[0] == "up":
            self.emit(_OPS["GETUP"], r[1])
        else:
            self.emit(_OPS["GETGLOBAL"], self.obf.const(("s", r[1].encode("utf-8"))))

    def _emit_set_var(self, r):
        if r[0] == "local":
            self.emit(_OPS["SETLOCAL"], r[1])
        elif r[0] == "up":
            self.emit(_OPS["SETUP"], r[1])
        else:
            self.emit(_OPS["SETGLOBAL"], self.obf.const(("s", r[1].encode("utf-8"))))

    def _compile_funcdef(self, parts, func):
        base_name = parts[0][1]
        if len(parts) == 1:
            self.compile_function(func)
            self._emit_set_var(self.resolve(base_name))
            return
        self._emit_get_var(self.resolve(base_name))
        for sep, nm in parts[1:-1]:
            self.emit(_OPS["GETFIELD"], self.obf.const(("s", nm.encode("utf-8"))))
        last_name = parts[-1][1]
        self.emit(_OPS["LOADK"], self.obf.const(("s", last_name.encode("utf-8"))))
        self.compile_function(func)
        self.emit(_OPS["SETTABLE"])
        self.emit(_OPS["POP"])

    # ---------- functions ----------
    def compile_function(self, func):
        _, params, isvararg, body = func
        child = _FuncCompiler(self.obf, self, params, isvararg)
        child.compile_block(body)
        child.emit(_OPS["RETURN"], 0, 0)
        proto_idx = len(self.obf.protos)
        self.obf.protos.append({
            "nparams": child.nparams,
            "isvararg": 1 if child.isvararg else 0,
            "maxslots": max(child.maxslots, child.nparams),
            "code": child.code,
        })
        self.emit(_OPS["MAKEFUNC"], proto_idx + 1, len(child.ups))
        for kind, idx in child.ups:
            self.emit(kind, idx)

    # ---------- expression lists ----------
    def _is_multret(self, e):
        return e[0] in ("call", "methodcall", "vararg")

    def compile_multret(self, e):
        if e[0] == "call":
            self.compile_call_expr(e, -1)
        elif e[0] == "methodcall":
            self.compile_methodcall(e, -1)
        elif e[0] == "vararg":
            self.emit(_OPS["GETVARARGALL"])
        else:
            raise _CompileError("not multret")

    def compile_list_adjust(self, exprs, target):
        if target == 0:
            for e in exprs:
                self.compile_expr(e)
                self.emit(_OPS["POP"])
            return
        if not exprs:
            for _ in range(target):
                self.loadnil()
            return
        n = len(exprs)
        if n < target:
            for e in exprs[:-1]:
                self.compile_expr(e)
            last = exprs[-1]
            if self._is_multret(last):
                self.compile_multret(last)
                self.emit(_OPS["ADJUST"], target - (n - 1))
            else:
                self.compile_expr(last)
                for _ in range(target - n):
                    self.loadnil()
        else:
            for e in exprs[:target - 1]:
                self.compile_expr(e)
            self.compile_expr(exprs[target - 1])
            for e in exprs[target:]:
                self.compile_expr(e)
                self.emit(_OPS["POP"])

    def compile_args(self, args):
        if not args:
            return 0, 0
        for a in args[:-1]:
            self.compile_expr(a)
        last = args[-1]
        if self._is_multret(last):
            self.compile_multret(last)
            return len(args) - 1, 1
        self.compile_expr(last)
        return len(args), 0

    # ---------- expressions ----------
    def compile_call_expr(self, node, nres):
        if node[0] == "methodcall":
            return self.compile_methodcall(node, nres)
        # plain call
        self.compile_expr(node[1])
        fixed, mult = self.compile_args(node[2])
        self.emit(_OPS["CALL"], fixed, mult, nres)

    def _compile_method_head(self, node):
        # pushes function + self-as-first-arg; returns (fixed, multret)
        tmp = self.alloc_temp()
        self.compile_expr(node[1])
        self.emit(_OPS["NEWBOX"], tmp)
        self.emit(_OPS["GETLOCAL"], tmp)
        self.emit(_OPS["GETFIELD"], self.obf.const(("s", node[2].encode("utf-8"))))
        self.emit(_OPS["GETLOCAL"], tmp)
        fixed, mult = self.compile_args(node[3])
        self.free_temp()
        return fixed + 1, mult

    def compile_methodcall(self, node, nres):
        fixed, mult = self._compile_method_head(node)
        self.emit(_OPS["CALL"], fixed, mult, nres)

    def compile_expr(self, e):
        tag = e[0]
        ops = _OPS
        if tag == "num":
            self.loadk(("n", e[1]))
        elif tag == "str":
            self.loadk(("s", e[1]))
        elif tag == "true":
            self.loadk(("b", True))
        elif tag == "false":
            self.loadk(("b", False))
        elif tag == "nil":
            self.loadnil()
        elif tag == "vararg":
            self.emit(ops["GETVARARG"], 1)
        elif tag == "name":
            self._emit_get_var(self.resolve(e[1]))
        elif tag == "paren":
            self.compile_expr(e[1])
        elif tag == "index":
            self.compile_expr(e[1])
            self.compile_expr(e[2])
            self.emit(ops["GETTABLE"])
        elif tag == "call":
            self.compile_call_expr(e, 1)
        elif tag == "methodcall":
            self.compile_methodcall(e, 1)
        elif tag == "func":
            self.compile_function(e)
        elif tag == "table":
            self._compile_table(e[1])
        elif tag == "interp":
            count = 0
            for part in e[1]:
                if isinstance(part, bytes):
                    self.loadk(("s", part))
                else:
                    self.compile_expr(part)
                    self.emit(ops["TOSTR"])
                count += 1
            if count == 1:
                pass
            else:
                self.emit(ops["CONCATN"], count)
        elif tag == "ifexpr":
            self.compile_expr(e[1])
            jf = self.emit_jump("JMPFALSE")
            self.compile_expr(e[2])
            je = self.emit_jump("JMP")
            self.patch(jf, self.pc())
            self.compile_expr(e[3])
            self.patch(je, self.pc())
        elif tag == "unop":
            self.compile_expr(e[2])
            self.emit(ops[_UNOP_OPS[e[1]]])
        elif tag == "binop":
            self._compile_binop(e)
        else:
            raise _CompileError(f"unknown expr {tag}")

    def _compile_binop(self, e):
        _, op, left, right = e
        ops = _OPS
        if op == "and":
            self.compile_expr(left)
            jf = self.emit_jump("JMPFALSEPOP")
            self.emit(ops["POP"])
            self.compile_expr(right)
            self.patch(jf, self.pc())
            return
        if op == "or":
            self.compile_expr(left)
            jt = self.emit_jump("JMPTRUEPOP")
            self.emit(ops["POP"])
            self.compile_expr(right)
            self.patch(jt, self.pc())
            return
        if op == "..":
            parts = []

            def flatten(x):
                if x[0] == "binop" and x[1] == "..":
                    flatten(x[2])
                    flatten(x[3])
                else:
                    parts.append(x)

            flatten(e)
            for p in parts:
                self.compile_expr(p)
            self.emit(ops["CONCATN"], len(parts))
            return
        if op == ">":
            self.compile_expr(right)
            self.compile_expr(left)
            self.emit(ops["LT"])
            return
        if op == ">=":
            self.compile_expr(right)
            self.compile_expr(left)
            self.emit(ops["LE"])
            return
        opc = _BINOP_OPS.get(op)
        if opc is None:
            raise _CompileError(f"bad op {op}")
        self.compile_expr(left)
        self.compile_expr(right)
        self.emit(ops[opc])

    def _compile_table(self, fields):
        ops = _OPS
        self.emit(ops["NEWTABLE"])
        total = len(fields)
        # Lua semantics: hash fields are assigned first, the list part is
        # written afterwards (so list items win on index collisions).
        for f in fields:
            if f[0] == "named":
                self.loadk(("s", f[1].encode("utf-8")))
                self.compile_expr(f[2])
                self.emit(ops["SETTABLE"])
            elif f[0] == "kv":
                self.compile_expr(f[1])
                self.compile_expr(f[2])
                self.emit(ops["SETTABLE"])
        array_count = 0
        for idx, f in enumerate(fields):
            if f[0] != "array":
                continue
            expr = f[1]
            last_field = idx == total - 1
            if last_field and self._is_multret(expr):
                self.compile_multret(expr)
                self.emit(ops["SETLIST"], array_count + 1, -1)
            else:
                self.compile_expr(expr)
                self.emit(ops["SETLIST"], array_count + 1, 1)
                array_count += 1


# ---------------- chunk builders ----------------

def _lcg_stream(seed):
    st = seed & 0xFFFFFFFF
    while True:
        st = (st * 1664525 + 1013904223) & 0xFFFFFFFF
        yield (st >> 24) & 0xFF


def _xor_bytes(data, seed):
    g = _lcg_stream(seed)
    return bytes(b ^ next(g) for b in data)


def _esc_bytes(bs):
    return "".join("\\%03d" % b for b in bs)


def _build_vm_chunk(protos, pool):
    key = _secrets.token_bytes(16)
    seed0 = (int.from_bytes(key[:4], "little") ^ 0x9E3779B9) & 0xFFFFFFFF
    pool_enc = []
    pool_strs = []
    for idx, entry in enumerate(pool):
        kind, val = entry
        if kind == "s":
            plain = b"s" + val
        elif kind == "n":
            plain = b"n" + repr(val).encode("ascii")
        elif kind == "b":
            plain = b"t" if val else b"f"
        else:
            plain = b"N"
        seed = (seed0 + (idx + 1) * 974711) & 0xFFFFFFFF
        enc = _xor_bytes(plain, seed)
        pool_enc.append(enc)
        pool_strs.append('"' + _esc_bytes(enc) + '"')
    code_strs = []
    metas = []
    code_enc_all = []
    for pidx, pr in enumerate(protos):
        seed = (seed0 + (pidx + 1) * 2654435761) & 0xFFFFFFFF
        g = _lcg_stream(seed)
        enc = [((raw & 0xFFFFFFFF) ^ next(g)) for raw in pr["code"]]
        code_enc_all.append(enc)
        code_strs.append("{" + ",".join(str(x) for x in enc) + "}")
        metas.append("{%d,%d,%d}" % (pr["nparams"], pr["isvararg"], pr["maxslots"]))
    h = 5381
    for enc in pool_enc:
        for b in enc:
            h = ((h * 33) + b) & 0xFFFFFFFF
    for enc in code_enc_all:
        for v in enc:
            h = ((h * 33) + v) & 0xFFFFFFFF
    header = "-- luavault 1.1 obf\n-- build: VM | luavault-auth\n"
    runtime = _vm_runtime_template()
    runtime = runtime.replace("__POOL__", ",".join(pool_strs))
    runtime = runtime.replace("__CODE__", ",".join(code_strs))
    runtime = runtime.replace("__META__", ",".join(metas))
    runtime = runtime.replace("__KEY__", ",".join(str(b) for b in key))
    runtime = runtime.replace("__CHECKSUM__", str(h))
    return header + runtime


def _vm_runtime_template():
    r = _VM_RUNTIME
    for name, num in _OPS.items():
        r = r.replace("__OP_" + name + "__", str(num))
    return r


_VM_RUNTIME = r'''
local _K={__KEY__}
local _P={__POOL__}
local _EC={__CODE__}
local _M={__META__}
local _bx=bit32.bxor
local _s0=_K[1]+_K[2]*256+_K[3]*65536+_K[4]*16777216
_s0=_bx(_s0,2654435769)
if _s0<0 then _s0=_s0+4294967296 end
local _h=5381
for _i=1,#_P do local _s=_P[_i]; for _j=1,#_s do _h=(_h*33+string.byte(_s,_j))%4294967296 end end
for _i=1,#_EC do local _c=_EC[_i]; for _j=1,#_c do _h=(_h*33+_c[_j])%4294967296 end end
if _h~=__CHECKSUM__ then error("luavault 1.1 obf: integrity check failed") end
local _env=(getgenv and getgenv()) or _G
if _env==nil then return end
if typeof and typeof(game)~="Instance" then return end
local _const=function(_idx)
  local _st=(_s0+_idx*974711)%4294967296
  local _s=_P[_idx]
  local _o={}
  for _j=1,#_s do _st=(_st*1664525+1013904223)%4294967296; _o[_j]=string.char(_bx(string.byte(_s,_j),math.floor(_st/16777216))) end
  local _raw=table.concat(_o)
  local _t=string.sub(_raw,1,1)
  if _t=="s" then return string.sub(_raw,2)
  elseif _t=="n" then return tonumber(string.sub(_raw,2))
  elseif _t=="t" then return true
  elseif _t=="f" then return false
  else return nil end
end
local _protos={}
for _pi=1,#_EC do
  local _st=(_s0+_pi*2654435761)%4294967296
  local _enc=_EC[_pi]
  local _code={}
  for _j=1,#_enc do _st=(_st*1664525+1013904223)%4294967296; local _v=_bx(_enc[_j],math.floor(_st/16777216)); if _v>=2147483648 then _v=_v-4294967296 end; _code[_j]=_v end
  local _m=_M[_pi]
  _protos[_pi]={code=_code,nparams=_m[1],isvararg=(_m[2]==1),maxslots=_m[3]}
end
_EC=nil
local _geniter=function(_a,_b,_c)
  if type(_a)=="function" then return _a,_b,_c end
  if type(_a)=="table" or type(_a)=="userdata" then return pairs(_a) end
  error("attempt to iterate over a "..type(_a).." value")
end
local _run
local _vmf=setmetatable({},{__mode="k"})
local _cproto={}
local _cups={}
local _unpack=table.unpack
local _make=function(_proto,_ups)
  local _f=function(...)
    return _run(_proto,_ups,table.pack(...))
  end
  _vmf[_f]=true
  _cproto[_f]=_proto
  _cups[_f]=_ups
  return _f
end
_run=function(_proto,_ups,_args)
  local _code=_proto.code
  local _np=_proto.nparams
  local _na=_args.n
  local _locs={}
  for _i=1,_proto.maxslots do _locs[_i]={v=nil} end
  for _i=1,_np do _locs[_i]={v=_args[_i]} end
  local _va={}
  local _nva=0
  if _proto.isvararg then _nva=_na-_np; if _nva<0 then _nva=0 end; for _i=1,_nva do _va[_i]=_args[_np+_i] end end
  local _st={}
  local _sp=0
  local _ln=0
  local _ip=1
  while true do
    local _op=_code[_ip]
    _ip=_ip+1
    if _op==__OP_LOADK__ then
      local _x=_code[_ip]; _ip=_ip+1; _sp=_sp+1; _st[_sp]=_const(_x)
    elseif _op==__OP_LOADNIL__ then
      _sp=_sp+1; _st[_sp]=nil
    elseif _op==__OP_POP__ then
      _st[_sp]=nil; _sp=_sp-1
    elseif _op==__OP_GETLOCAL__ then
      local _x=_code[_ip]; _ip=_ip+1; _sp=_sp+1; local _b=_locs[_x]; if _b then _st[_sp]=_b.v end
    elseif _op==__OP_SETLOCAL__ then
      local _x=_code[_ip]; _ip=_ip+1; local _v=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; local _b=_locs[_x]; if _b then _b.v=_v else _locs[_x]={v=_v} end
    elseif _op==__OP_NEWBOX__ then
      local _x=_code[_ip]; _ip=_ip+1; local _v=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; _locs[_x]={v=_v}
    elseif _op==__OP_GETUP__ then
      local _x=_code[_ip]; _ip=_ip+1; _sp=_sp+1; local _b=_ups[_x]; if _b then _st[_sp]=_b.v end
    elseif _op==__OP_SETUP__ then
      local _x=_code[_ip]; _ip=_ip+1; local _v=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; local _b=_ups[_x]; if _b then _b.v=_v else _ups[_x]={v=_v} end
    elseif _op==__OP_GETGLOBAL__ then
      local _x=_code[_ip]; _ip=_ip+1; _sp=_sp+1; _st[_sp]=_env[_const(_x)]
    elseif _op==__OP_SETGLOBAL__ then
      local _x=_code[_ip]; _ip=_ip+1; local _v=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; _env[_const(_x)]=_v
    elseif _op==__OP_GETVARARG__ then
      local _x=_code[_ip]; _ip=_ip+1; _sp=_sp+1; _st[_sp]=_va[_x]
    elseif _op==__OP_GETVARARGALL__ then
      for _i=1,_nva do _sp=_sp+1; _st[_sp]=_va[_i] end; _ln=_nva
    elseif _op==__OP_NEWTABLE__ then
      _sp=_sp+1; _st[_sp]={}
    elseif _op==__OP_SETLIST__ then
      local _start=_code[_ip]; local _cnt=_code[_ip+1]; _ip=_ip+2
      if _cnt==-1 then _cnt=_ln end
      local _t=_st[_sp-_cnt]
      for _i=1,_cnt do _t[_start+_i-1]=_st[_sp-_cnt+_i]; _st[_sp-_cnt+_i]=nil end
      _sp=_sp-_cnt
    elseif _op==__OP_SETTABLE__ then
      local _v=_st[_sp]; local _k=_st[_sp-1]; _st[_sp]=nil; _st[_sp-1]=nil; _sp=_sp-2; _st[_sp][_k]=_v
    elseif _op==__OP_GETTABLE__ then
      local _k=_st[_sp]; local _t=_st[_sp-1]; _st[_sp]=nil; _st[_sp-1]=_t[_k]; _sp=_sp-1
    elseif _op==__OP_GETFIELD__ then
      local _x=_code[_ip]; _ip=_ip+1; local _t=_st[_sp]; _st[_sp]=_t[_const(_x)]
    elseif _op==__OP_SETFIELD__ then
      local _x=_code[_ip]; _ip=_ip+1; local _v=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; _st[_sp][_const(_x)]=_v
    elseif _op==__OP_CALL__ then
      local _nf=_code[_ip]; local _mr=_code[_ip+1]; local _nr=_code[_ip+2]; _ip=_ip+3
      local _na2=_nf+(_mr==1 and _ln or 0)
      local _fp=_sp-_na2
      local _f=_st[_fp]
      local _argv={}
      for _i=1,_na2 do _argv[_i]=_st[_fp+_i] end
      for _i=_fp,_sp do _st[_i]=nil end
      _sp=_fp-1
      local _res=table.pack(_f(_unpack(_argv,1,_na2)))
      if _nr==-1 then _ln=_res.n; for _i=1,_res.n do _sp=_sp+1; _st[_sp]=_res[_i] end
      elseif _nr>0 then for _i=1,_nr do _sp=_sp+1; _st[_sp]=_res[_i] end end
    elseif _op==__OP_TAILCALL__ then
      local _nf=_code[_ip]; local _mr=_code[_ip+1]; _ip=_ip+2
      local _na2=_nf+(_mr==1 and _ln or 0)
      local _fp=_sp-_na2
      local _f=_st[_fp]
      local _argv={}
      for _i=1,_na2 do _argv[_i]=_st[_fp+_i] end
      if _vmf[_f] then
        _proto=_cproto[_f]; _ups=_cups[_f]; _code=_proto.code; _np=_proto.nparams; _na=_na2
        _locs={}
        for _i=1,_proto.maxslots do _locs[_i]={v=nil} end
        for _i=1,_np do _locs[_i]={v=_argv[_i]} end
        _va={}; _nva=0
        if _proto.isvararg then _nva=_na-_np; if _nva<0 then _nva=0 end; for _i=1,_nva do _va[_i]=_argv[_np+_i] end end
        _st={}; _sp=0; _ln=0; _ip=1
      else
        local _res=table.pack(_f(_unpack(_argv,1,_na2)))
        return _unpack(_res,1,_res.n)
      end
    elseif _op==__OP_RETURN__ then
      local _nf=_code[_ip]; local _mr=_code[_ip+1]; _ip=_ip+2
      local _cnt=_nf+(_mr==1 and _ln or 0)
      local _res={}
      for _i=1,_cnt do _res[_i]=_st[_sp-_cnt+_i] end
      return _unpack(_res,1,_cnt)
    elseif _op==__OP_RETURNVARARG__ then
      return _unpack(_va,1,_nva)
    elseif _op==__OP_JMP__ then
      _ip=_code[_ip]
    elseif _op==__OP_JMPFALSE__ then
      local _addr=_code[_ip]; _ip=_ip+1; local _v=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; if not _v then _ip=_addr end
    elseif _op==__OP_JMPFALSEPOP__ then
      local _addr=_code[_ip]; _ip=_ip+1; if not _st[_sp] then _ip=_addr end
    elseif _op==__OP_JMPTRUEPOP__ then
      local _addr=_code[_ip]; _ip=_ip+1; if _st[_sp] then _ip=_addr end
    elseif _op==__OP_EQ__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=(_a==_b)
    elseif _op==__OP_NE__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=(_a~=_b)
    elseif _op==__OP_LT__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=(_a<_b)
    elseif _op==__OP_LE__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=(_a<=_b)
    elseif _op==__OP_ADD__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=_a+_b
    elseif _op==__OP_SUB__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=_a-_b
    elseif _op==__OP_MUL__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=_a*_b
    elseif _op==__OP_DIV__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=_a/_b
    elseif _op==__OP_MOD__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=_a%_b
    elseif _op==__OP_POW__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=_a^_b
    elseif _op==__OP_FLOORDIV__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=math.floor(_a/_b)
    elseif _op==__OP_UNM__ then
      _st[_sp]=-_st[_sp]
    elseif _op==__OP_NOT__ then
      _st[_sp]=not _st[_sp]
    elseif _op==__OP_LEN__ then
      _st[_sp]=#_st[_sp]
    elseif _op==__OP_CONCATN__ then
      local _n=_code[_ip]; _ip=_ip+1
      local _parts={}
      for _i=1,_n do _parts[_i]=_st[_sp-_n+_i]; _st[_sp-_n+_i]=nil end
      _sp=_sp-_n; _sp=_sp+1; _st[_sp]=table.concat(_parts,"")
    elseif _op==__OP_BITAND__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=bit32.band(_a,_b)
    elseif _op==__OP_BITOR__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=bit32.bor(_a,_b)
    elseif _op==__OP_BITXOR__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=bit32.bxor(_a,_b)
    elseif _op==__OP_SHL__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=bit32.lshift(_a,_b)
    elseif _op==__OP_SHR__ then
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=bit32.rshift(_a,_b)
    elseif _op==__OP_BITNOT__ then
      _st[_sp]=bit32.bnot(_st[_sp])
    elseif _op==__OP_FORPREP__ then
      local _addr=_code[_ip]; local _is=_code[_ip+1]; local _ls=_code[_ip+2]; local _ss=_code[_ip+3]; _ip=_ip+4
      local _ix=_locs[_is].v; local _lm=_locs[_ls].v; local _stp=_locs[_ss].v
      if (_stp>0 and _ix>_lm) or (_stp<=0 and _ix<_lm) then _ip=_addr end
    elseif _op==__OP_FORLOOP__ then
      local _addr=_code[_ip]; local _is=_code[_ip+1]; local _ls=_code[_ip+2]; local _ss=_code[_ip+3]; _ip=_ip+4
      local _bb=_locs[_is]; local _lm=_locs[_ls].v; local _stp=_locs[_ss].v
      _bb.v=_bb.v+_stp
      if not ((_stp>0 and _bb.v>_lm) or (_stp<=0 and _bb.v<_lm)) then _ip=_addr end
    elseif _op==__OP_GENITER__ then
      local _c=_st[_sp]; local _b=_st[_sp-1]; local _a=_st[_sp-2]
      local _f,_s2,_v=_geniter(_a,_b,_c)
      _st[_sp-2]=_f; _st[_sp-1]=_s2; _st[_sp]=_v
    elseif _op==__OP_TFORLOOP__ then
      local _addr=_code[_ip]; local _nv=_code[_ip+1]; local _sb=_code[_ip+2]; _ip=_ip+3
      local _res=table.pack(_st[_sp-2](_st[_sp-1],_st[_sp]))
      if _res[1]==nil then _ip=_addr else _st[_sp]=_res[1]; for _i=1,_nv do _locs[_sb+_i-1]={v=_res[_i]} end end
    elseif _op==__OP_MAKEFUNC__ then
      local _px=_code[_ip]; local _nu=_code[_ip+1]; _ip=_ip+2
      local _ups2={}
      for _i=1,_nu do local _k=_code[_ip]; local _x=_code[_ip+1]; _ip=_ip+2; if _k==0 then _ups2[_i]=_locs[_x] else _ups2[_i]=_ups[_x] end end
      _sp=_sp+1; _st[_sp]=_make(_protos[_px],_ups2)
    elseif _op==__OP_ADJUST__ then
      local _k=_code[_ip]; _ip=_ip+1
      if _ln>_k then for _i=1,(_ln-_k) do _st[_sp]=nil; _sp=_sp-1 end
      elseif _ln<_k then for _i=1,(_k-_ln) do _sp=_sp+1; _st[_sp]=nil end end
    elseif _op==__OP_TOSTR__ then
      local _v=_st[_sp]; local _tv=type(_v)
      if _tv=="string" then _st[_sp]=_v
      elseif _tv=="number" or _tv=="boolean" then _st[_sp]=tostring(_v)
      else error("attempt to interpolate a ".._tv.." value") end
    elseif _op==__OP_DUP__ then
      _sp=_sp+1; _st[_sp]=_st[_sp-1]
    elseif _op==__OP_ROT2__ then
      local _a=_st[_sp]; _st[_sp]=_st[_sp-1]; _st[_sp-1]=_a
    elseif _op==__OP_ROT3__ then
      local _a=_st[_sp-2]; _st[_sp-2]=_st[_sp-1]; _st[_sp-1]=_st[_sp]; _st[_sp]=_a
    else
      error("luavault 1.1 obf: bad instruction "..tostring(_op))
    end
  end
end
local _a=table.pack(...)
return _run(_protos[1],{},_a)
'''


def _build_enc_chunk(code):
    data = code.encode("utf-8")
    key = _secrets.token_bytes(16)
    # cyclic XOR in 8KB chunks (fast big-int xor in Python, simple loop in Lua)
    out = bytearray()
    klen = len(key)
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + 8192]
        ks = (key * ((len(chunk) // klen) + 1))[:len(chunk)]
        v = int.from_bytes(chunk, "little") ^ int.from_bytes(ks, "little")
        out += v.to_bytes(len(chunk), "little")
        pos += len(chunk)
    h = 5381
    for b in out:
        h = ((h * 33) + b) & 0xFFFFFFFF
    header = "-- luavault 1.1 obf\n-- build: ENC | luavault-auth\n"
    body = (
        "local _K={" + ",".join(str(b) for b in key) + "}\n"
        "local _d=\"" + _esc_bytes(bytes(out)) + "\"\n"
        "local _h=5381\n"
        "for _i=1,#_d do _h=(_h*33+string.byte(_d,_i))%4294967296 end\n"
        "if _h~=" + str(h) + " then error(\"luavault 1.1 obf: integrity check failed\") end\n"
        "local _env=(getgenv and getgenv()) or _G\n"
        "if _env==nil then return end\n"
        "if typeof and typeof(game)~=\"Instance\" then return end\n"
        "local _o={}; local _n=#_K\n"
        "for _i=1,#_d do _o[_i]=string.char(bit32.bxor(string.byte(_d,_i),_K[((_i-1)%_n)+1])) end\n"
        "local _s=table.concat(_o); _o=nil; _d=nil\n"
        "local _f=loadstring or (_env and _env.loadstring)\n"
        "if not _f then error(\"luavault 1.1 obf: loadstring unavailable\") end\n"
        "return _f(_s)(...)\n"
    )
    return header + body


_FORCE_ENC_TRIGGERS = (
    "coroutine", "debug.", "string.dump", "loadstring", "getfenv",
    "setfenv", "goto", "::", "task.wait", "task.spawn", "task.delay",
    "task.defer", "task.resume", "task.cancel",
)


def obfuscate_debug(code):
    """Returns (protected_chunk, mode) where mode is 'VM' or 'ENC'."""
    if len(code) > 1500000 or any(t in code for t in _FORCE_ENC_TRIGGERS):
        return _build_enc_chunk(code), "ENC"
    try:
        toks = _Lexer(code).tokenize()
        stmts = _Parser(toks).parse_chunk()
        obf = _Obfuscator()
        chunk_comp = _FuncCompiler(obf, None, [], True)
        chunk_comp.compile_block(stmts)
        chunk_comp.emit(_OPS["RETURN"], 0, 0)
        obf.protos[0] = {
            "nparams": 0,
            "isvararg": 1,
            "maxslots": max(chunk_comp.maxslots, 0),
            "code": chunk_comp.code,
        }
        if any(pr is None for pr in obf.protos):
            raise _CompileError("missing proto")
        return _build_vm_chunk(obf.protos, obf.pool), "VM"
    except Exception:
        return _build_enc_chunk(code), "ENC"


def obfuscate_code(code):
    try:
        text, _mode = obfuscate_debug(code)
        return text
    except Exception:
        return "-- luavault 1.1 obf\n" + code


# === luavault 1.1 obf END ===

_OBF_CACHE = {}


def obfuscate_cached(code: str) -> str:
    """تشفير luavault 1.1 obf مع كاش في الذاكرة — نفس الكود ما بيتصغرش مرتين."""
    try:
        digest = hashlib.sha256(code.encode("utf-8", "ignore")).hexdigest()[:16]
    except Exception:
        return obfuscate_code(code)
    hit = _OBF_CACHE.get(digest)
    if hit is not None:
        return hit
    out = obfuscate_code(code)
    if len(_OBF_CACHE) > 64:
        _OBF_CACHE.clear()
    _OBF_CACHE[digest] = out
    return out


# ============================================================
# luavault fake loader — الناتج الخارجي حروف بس (من غير أي رقم ومن غير math):
# لودر وهمي شكله بريء، جواه اللودر الحقيقي المشفر VM/ENC + XOR + checksum
# ضد التلاعب، وبيشتغل في بيئة روبلوكس بس (typeof game == Instance).
# ============================================================
_FAKE_ALPH = "abcdefghijklmnopqrstuvwxyzABCDEF"
_FAKE_TEMPLATE = r'''-- luavault obf fake loader
-- runtime only inside your game client
local xAlpha = "__ALPH__"
local xBlob = "__BLOB__"
local xDecoyOne = "please wait while your content is loading"
local xDecoyTwo = "something unexpected happened please try later"
local xDecoyFn = function() return "hello there nice to see you friend" end

local function xXorFn(xLeft, xRight)
  local xRes = #""
  local xPow = #"a"
  while xLeft > #"" or xRight > #"" do
    local xBitA = xLeft % #"aa"
    local xBitB = xRight % #"aa"
    if xBitA ~= xBitB then xRes = xRes + xPow end
    xLeft = xLeft // #"aa"
    xRight = xRight // #"aa"
    xPow = xPow * #"aa"
  end
  return xRes
end

local function xIdxFn(xCh)
  local xVal = string.find(xAlpha, xCh, #"a", true)
  return xVal
end

local function xByteFn(xPos)
  local xIa = xIdxFn(string.sub(xBlob, xPos, xPos))
  local xIb = xIdxFn(string.sub(xBlob, xPos + #"a", xPos + #"a"))
  return (xIa - #"a") * #xAlpha + (xIb - #"a")
end

local xState = #""
local xDone = false
local xFail = false
local xPlain = ""
local xExpect = #""
local xSeedA = #""
local xSeedB = #""
local xCursor = #"a"

while xDone == false do
  if xState == #"" then
    local xEnvOk = false
    if typeof(game) == "Instance" then
      local xHsOk, xHs = pcall(function() return game:GetService("HttpService") end)
      xEnvOk = xHsOk and xHs ~= nil
    end
    if xEnvOk then
      xState = xState + #"a"
    else
      xDone = true
      xFail = true
    end
  elseif xState == #"a" then
    local xMult = #xAlpha * #"aaaaaaaa"
    xCursor = #"a"
    xSeedA = xByteFn(xCursor)
    xCursor = xCursor + #"aa"
    xSeedB = xByteFn(xCursor)
    xCursor = xCursor + #"aa"
    for xK = #"a", #"aaaa" do
      xExpect = xExpect * xMult + xByteFn(xCursor)
      xCursor = xCursor + #"aa"
    end
    xState = xState + #"a"
  elseif xState == #"aa" then
    local xMult = #xAlpha * #"aaaaaaaa"
    local xModv = xMult * xMult * xMult * xMult
    local xStep = #xAlpha + #"a"
    local xParts = {}
    local xCount = #""
    local xHash = #""
    local xMax = #xAlpha * #"aaaaaaaa" - #"a"
    while xCursor <= #xBlob do
      local xEnc = xByteFn(xCursor)
      if xEnc > xMax then
        xHash = xExpect + #"a"
        break
      end
      local xKeyByte = (xSeedA + xCount * xSeedB) % xMult
      local xPlainByte = xXorFn(xEnc, xKeyByte)
      xParts[#xParts + #"a"] = string.char(xPlainByte)
      xHash = ((xHash * xStep) + xPlainByte) % xModv
      xCount = xCount + #"a"
      xCursor = xCursor + #"aa"
    end
    xPlain = table.concat(xParts)
    xBlob = ""
    if xHash == xExpect then
      xState = xState + #"a"
    else
      xDone = true
      xFail = true
    end
  elseif xState == #"aaa" then
    local xLoader = loadstring or load
    local xChunk = xLoader and xLoader(xPlain) or nil
    xPlain = ""
    if xChunk ~= nil then
      local xRunOk, xRunErr = pcall(xChunk)
      if xRunOk == false then warn(xDecoyTwo) end
    end
    xDone = true
  end
end

if xFail then
  warn(xDecoyOne)
  print(xDecoyTwo)
end
'''
_FAKE_NAMES = [
    "xAlpha", "xBlob", "xDecoyOne", "xDecoyTwo", "xDecoyFn", "xXorFn",
    "xLeft", "xRight", "xRes", "xPow", "xBitA", "xBitB", "xIdxFn",
    "xCh", "xVal", "xByteFn", "xPos", "xIa", "xIb", "xState", "xDone",
    "xFail", "xPlain", "xExpect", "xSeedA", "xSeedB", "xCursor",
    "xParts", "xCount", "xHash", "xMult", "xModv", "xStep", "xEnc",
    "xKeyByte", "xPlainByte", "xChunk", "xRunOk", "xRunErr", "xEnvOk",
    "xHsOk", "xHs", "xK", "xLoader", "xMax",
]
_FAKE_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "goto", "if", "in", "local", "nil", "not", "or",
    "repeat", "return", "then", "true", "until", "while", "continue",
}
_FAKE_BUILTINS = {
    "string", "table", "pcall", "warn", "print", "typeof", "game",
    "loadstring", "load", "workspace", "Instance",
}
_FAKE_LOWER = "abcdefghijklmnopqrstuvwxyz"
_FAKE_LETTERS = _FAKE_LOWER + _FAKE_LOWER.upper()


def _fake_rand_name(rng):
    while True:
        n = rng.randint(6, 11)
        name = rng.choice(_FAKE_LOWER) + "".join(
            rng.choice(_FAKE_LETTERS) for _ in range(n - 1)
        )
        low = name.lower()
        if "math" in low or low in _FAKE_KEYWORDS or name in _FAKE_BUILTINS:
            continue
        return name


def _fake_wrap(code: str) -> str:
    inner = obfuscate_cached(code).encode("utf-8")
    base_seed = hashlib.sha256(code.encode("utf-8", "ignore")).hexdigest()
    for attempt in range(80):
        rng = random.Random(base_seed + ":" + str(attempt))
        a = rng.randrange(256)
        b = rng.randrange(256)
        enc = bytes(inner[i] ^ ((a + i * b) % 256) for i in range(len(inner)))
        h = 0
        for by in inner:
            h = ((h * 33) + by) % (256 ** 4)
        payload = bytes([a, b]) + h.to_bytes(4, "big") + enc
        blob = "".join(_FAKE_ALPH[by // 32] + _FAKE_ALPH[by % 32] for by in payload)
        used = set()
        mapping = {}
        for canon in sorted(_FAKE_NAMES, key=len, reverse=True):
            while True:
                nm = _fake_rand_name(rng)
                if nm not in used and nm not in _FAKE_NAMES:
                    used.add(nm)
                    mapping[canon] = nm
                    break
        out = _FAKE_TEMPLATE
        for canon, nm in mapping.items():
            out = re.sub(rf"\b{canon}\b", nm, out)
        out = out.replace("__ALPH__", _FAKE_ALPH).replace("__BLOB__", blob)
        if re.search(r"\d", out):
            continue
        if "math" in out.lower():
            continue
        return out
    return obfuscate_cached(code)


_FAKE_CACHE = {}


def fake_wrap_cached(code: str) -> str:
    try:
        digest = hashlib.sha256(code.encode("utf-8", "ignore")).hexdigest()
    except Exception:
        return _fake_wrap(code)
    hit = _FAKE_CACHE.get(digest)
    if hit is not None:
        return hit
    out = _fake_wrap(code)
    if len(_FAKE_CACHE) > 64:
        _FAKE_CACHE.clear()
    _FAKE_CACHE[digest] = out
    return out


def payload_response(record: dict, request: Request):
    script = find_script(record["slug"])[1]
    if script is None:
        return PlainTextResponse(kick_lua(MSG_NOT_WHITELISTED))
    record["activations"] = int(record.get("activations", 0)) + 1
    return PlainTextResponse(fake_wrap_cached(script["code"]), headers={"Cache-Control": "no-store"})


@app.get("/api/hwid", response_class=PlainTextResponse)
def api_hwid(request: Request, key: str = "", hwid: str = ""):
    if (key or "").strip().upper() in BLACKLIST:
        return PlainTextResponse(kick_lua("luavault:owner blacklist you  u can’t access agin ask owner for rewhitelist you"))
    record = get_key_record(key)
    if record is not None and record.get("blacklisted"):
        return PlainTextResponse(kick_lua("luavault:owner blacklist you  u can’t access agin ask owner for rewhitelist you"))
    if record is None or key_expired(record) or not record.get("redeemed_by"):
        return PlainTextResponse(kick_lua(MSG_NOT_WHITELISTED))
    hw = (hwid or "").strip()
    if not hw or hw == "UNKNOWN":
        return PlainTextResponse(kick_lua(MSG_NOT_WHITELISTED))
    bound = record.get("hwid")
    if bound is None:
        record["hwid"] = hw
        return payload_response(record, request)
    if bound == hw:
        return payload_response(record, request)
    return PlainTextResponse(kick_lua(MSG_HWID_MISMATCH))


def build_loader_lua(safe_key: str, base: str) -> str:
    lines = [
        f'local _key = "{safe_key}"',
        'local _hwid = "UNKNOWN"',
        "pcall(function()",
        "    if gethwid then _hwid = gethwid() end",
        "end)",
        'if _hwid == "UNKNOWN" then',
        '    pcall(function() _hwid = game:GetService("RbxAnalyticsService"):GetClientId() end)',
        "end",
        f'local _url = "{base}/api/hwid?key=" .. _key .. "&hwid=" .. game.HttpService:UrlEncode(tostring(_hwid))',
        "local _res = game:HttpGet(_url)",
        "local _fn = loadstring(_res)",
        "if _fn then _fn() end",
        "",
    ]
    return "\n".join(lines)


# ============================================================
# بروتوكول auth آمن (v2): nonce + timestamp + توقيع HMAC-SHA256 على كل رد.
# اللودر بيتحقق من التوقيع والـ nonce والوقت قبل أي loadstring.
# ============================================================
_NONCES = {}  # nonce -> expiry epoch seconds (anti-replay) — بالذاكرة: بيتصفّر مع الـ cold starts


def _auth_sign(nonce, ts, hwid_hash, ok, msg, payload):
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    canonical = f"v1|{nonce}|{ts}|{hwid_hash}|{'1' if ok else '0'}|{msg}|{payload_hash}"
    return hmac.new(AUTH_HMAC_SECRET.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _auth_respond(nonce, hwid_hash, ok, msg, payload="", usage=0):
    ts_now = now_ts()
    sig = _auth_sign(nonce, ts_now, hwid_hash, ok, msg, payload)
    # دايماً 200: HttpGet في Roblox بيرمي خطأ على 4xx — النتيجة الحقيقية جوه الـ JSON الموقّع
    return JSONResponse(
        {"ok": ok, "msg": msg, "nonce": nonce, "ts": ts_now, "payload": payload, "usage": usage, "sig": sig},
        headers={"Cache-Control": "no-store"},
    )


@app.get("/api/auth")
def api_auth(key: str = "", hwid: str = "", nonce: str = "", ts: str = ""):
    now = now_ts()
    hwid_hash = (hwid or "").strip().lower()
    key = (key or "").strip().upper()
    nonce = nonce or ""

    def fail(msg):
        return _auth_respond(nonce, hwid_hash, False, msg)

    if len(_NONCES) > 5000:
        for _n, _exp in list(_NONCES.items()):
            if _exp <= now:
                del _NONCES[_n]
    try:
        ts_int = int(ts)
    except (TypeError, ValueError):
        return fail("luavault: invalid request")
    # الـ hwid لازم يكون هاش SHA-256 hex (64 حرف) — اللودر بيبعت الهاش بس مش القيم الخام
    if not key or len(hwid_hash) != 64 or any(c not in "0123456789abcdef" for c in hwid_hash) or not nonce or len(nonce) > 128:
        return fail("luavault: invalid request")
    # نافذة الوقت: طلب أقدم من دقيقتين (أو من المستقبل البعيد) مرفوض
    if abs(now - ts_int) > 120:
        return fail("luavault: stale request")
    # كل nonce يُستخدم مرة واحدة — وبيتسجل قبل فحص المفتاح عشان الـ replay يترفض دايماً
    if _NONCES.get(nonce, 0) > now:
        return fail("luavault: replay detected")
    _NONCES[nonce] = now + 300

    record = KEYS_DB.get(key)
    if record is None:
        return fail("luavault: invalid key")
    if record.get("blacklisted") or record["key"] in BLACKLIST:
        return fail("luavault:owner blacklist you  u can’t access agin ask owner for rewhitelist you")
    if key_expired(record):
        return fail("luavault: key expired")
    if not record.get("redeemed_by"):
        return fail("luavault: key not activated, redeem it first")
    script = find_script(record["slug"])[1]
    if script is None:
        return fail("luavault: invalid key")
    # ربط الـ HWID بالهاش: أول جهاز بيتسجل، أي جهاز تاني مرفوض
    bound = record.get("hwid_hash")
    if not bound:
        record["hwid_hash"] = hwid_hash
    elif bound != hwid_hash:
        return fail("luavault: HWID mismatch")
    record["activations"] = int(record.get("activations", 0)) + 1
    payload = fake_wrap_cached(script["code"])
    return _auth_respond(nonce, hwid_hash, True, "ok", payload, record["activations"])


@app.get("/loader", response_class=PlainTextResponse)
def loader_stub(request: Request, key: str = ""):
    denied = deny_browser(request)
    if denied is not None:
        return denied
    safe_key = (key or "").strip().upper().replace('"', "").replace("\n", "").replace("\r", "")
    return PlainTextResponse(
        build_loader_lua(safe_key, base_url(request)),
        headers={"Cache-Control": "no-store"},
    )


# قالب اللودر الآمن (v2) — بيتحقق من توقيع HMAC قبل loadstring، وبيتبني لكل مفتاح من /files/v1/loaders
_SECURE_LOADER_TEMPLATE = r'''
-- luavault secure loader (v2)
-- بروتوكول auth آمن: HWID مجمّع بـ SHA-256 + nonce + timestamp + توقيع HMAC على الرد قبل أي loadstring.
-- ملحوظة أمنية: التمويه (obfuscation) اللي تحت بيخفي النصوص عن العين بس، مش حماية حقيقية — الحماية الحقيقية في السيرفر.

-- ============================================================
-- SHA-256 نقي بـ Luau (من غير أي اعتماد على Executor)
-- ليه نقي؟ لأن executors كتير معندهاش مكتبة crypt، وbit32 موجودة في كل بيئات Roblox.
-- بنطبّع كل ناتج bitwise بـ % 4294967296 عشان النتائج تفضل unsigned 32-bit
-- سواء bit32 رجّعت signed أو unsigned حسب البيئة.
-- ============================================================
local _SHA_K = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function _rotr(x, n)
	return bit32.bor(bit32.rshift(x, n), bit32.lshift(x, 32 - n)) % 4294967296
end

local function _shr(x, n)
	return bit32.rshift(x, n) % 4294967296
end

local function _u32be(v)
	return string.char(
		math.floor(v / 16777216) % 256,
		math.floor(v / 65536) % 256,
		math.floor(v / 256) % 256,
		v % 256
	)
end

local function _sha256_raw(msg)
	local h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}
	local bitlen = #msg * 8
	local zeros = (56 - ((#msg + 1) % 64)) % 64
	local data = msg .. "\128" .. string.rep("\000", zeros)
		.. _u32be(math.floor(bitlen / 4294967296)) .. _u32be(bitlen % 4294967296)
	for blockStart = 1, #data, 64 do
		local w = {}
		for i = 1, 16 do
			local b1, b2, b3, b4 = string.byte(data, blockStart + (i - 1) * 4, blockStart + (i - 1) * 4 + 3)
			w[i] = b1 * 16777216 + b2 * 65536 + b3 * 256 + b4
		end
		for i = 17, 64 do
			local x = w[i - 15]
			local s0 = bit32.bxor(bit32.bxor(_rotr(x, 7), _rotr(x, 18)), _shr(x, 3)) % 4294967296
			local y = w[i - 2]
			local s1 = bit32.bxor(bit32.bxor(_rotr(y, 17), _rotr(y, 19)), _shr(y, 10)) % 4294967296
			w[i] = (w[i - 16] + s0 + w[i - 7] + s1) % 4294967296
		end
		local a, b, c, d, e, f, g, hh = h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]
		for i = 1, 64 do
			local S1 = bit32.bxor(bit32.bxor(_rotr(e, 6), _rotr(e, 11)), _rotr(e, 25)) % 4294967296
			local ne = bit32.bnot(e) % 4294967296
			local ch = bit32.bxor(bit32.band(e, f), bit32.band(ne, g)) % 4294967296
			local t1 = (hh + S1 + ch + _SHA_K[i] + w[i]) % 4294967296
			local S0 = bit32.bxor(bit32.bxor(_rotr(a, 2), _rotr(a, 13)), _rotr(a, 22)) % 4294967296
			local maj = bit32.bxor(bit32.bxor(bit32.band(a, b), bit32.band(a, c)), bit32.band(b, c)) % 4294967296
			local t2 = (S0 + maj) % 4294967296
			hh = g
			g = f
			f = e
			e = (d + t1) % 4294967296
			d = c
			c = b
			b = a
			a = (t1 + t2) % 4294967296
		end
		h[1] = (h[1] + a) % 4294967296
		h[2] = (h[2] + b) % 4294967296
		h[3] = (h[3] + c) % 4294967296
		h[4] = (h[4] + d) % 4294967296
		h[5] = (h[5] + e) % 4294967296
		h[6] = (h[6] + f) % 4294967296
		h[7] = (h[7] + g) % 4294967296
		h[8] = (h[8] + hh) % 4294967296
	end
	local out = {}
	for i = 1, 8 do
		out[i] = _u32be(h[i])
	end
	return table.concat(out)
end

local _HEX = "0123456789abcdef"

local function _hex(raw)
	local parts = {}
	for i = 1, #raw do
		local b = string.byte(raw, i)
		local hi = math.floor(b / 16) + 1
		local lo = (b % 16) + 1
		parts[#parts + 1] = string.sub(_HEX, hi, hi)
		parts[#parts + 1] = string.sub(_HEX, lo, lo)
	end
	return table.concat(parts)
end

local function _sha256_hex(msg)
	return _hex(_sha256_raw(msg))
end

-- HMAC-SHA256 (RFC 2104) — ده اللي بيوقّع بيه السيرفر الرد، واللودر بيتحقق منه قبل التنفيذ.
local function _hmac_sha256_hex(key, msg)
	if #key > 64 then
		key = _sha256_raw(key)
	end
	local ipad = {}
	local opad = {}
	for i = 1, 64 do
		local kb = string.byte(key, i) or 0
		ipad[i] = string.char(bit32.bxor(kb, 0x36))
		opad[i] = string.char(bit32.bxor(kb, 0x5c))
	end
	return _sha256_hex(table.concat(opad) .. _sha256_raw(table.concat(ipad) .. msg))
end

-- مقارنة ثابتة الوقت (constant-time) عشان ما تسرّبش معلومات عن التوقيع الصح بتسريب التوقيت.
local function _eq_const(a, b)
	if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
		return false
	end
	local d = 0
	for i = 1, #a do
		d = bit32.bxor(d, bit32.bxor(string.byte(a, i), string.byte(b, i)))
	end
	return d == 0
end

-- ============================================================
-- فك تمويه المفتاح والسيكريت (Obfuscation فقط — مش تشفير!)
-- أي حد معاه الملف ده يقدر يفكهم في ثواني. قيمتهم إن النصوص ما تظهرش
-- لما حد يفتح اللودر بسرعة، لكن الأمان الحقيقي = تحقق السيرفر من المفتاح والـ HWID.
-- ============================================================
local _KB = {__KB_BYTES__}
local _SB = {__SB_BYTES__}

local function _decode_obf(bytes, a, b)
	local parts = {}
	for i = 1, #bytes do
		parts[i] = string.char(bit32.bxor(bytes[i], (i * a + b) % 256))
	end
	return table.concat(parts)
end

local _ACT_KEY = _decode_obf(_KB, 97, 53)   -- مفتاح التفعيل (LV-...)
local _SECRET = _decode_obf(_SB, 57, 191)   -- سيكريت التحقق من توقيع السيرفر (لازم يطابق AUTH_HMAC_SECRET عند السيرفر)
_KB = nil
_SB = nil

-- ============================================================
-- HWID أقوى: بنجمع مصدرين مستقلين (gethwid من الإكزيكيوتر + ClientId من Roblox)
-- وبنهشهم SHA-256 ونبعت الهاش بس — السيرفر ما بيشوفش القيم الخام أبداً.
-- ملحوظة: في الإكزيكيوتر أي قيمة client-side ممكن تتزوّر بالـ hook، فده بيربط المفتاح بالجهاز ضد المشاركة العادية بس.
-- ============================================================
local function _raw_hwid_parts()
	local a = ""
	local b = ""
	pcall(function()
		if gethwid then
			a = tostring(gethwid())
		end
	end)
	pcall(function()
		local svc = game:GetService("RbxAnalyticsService")
		if svc then
			b = tostring(svc:GetClientId())
		end
	end)
	return a, b
end

-- ============================================================
-- سير التدفق الرئيسي — كل خطوة خطر عليها pcall، وأي فشل = كيك برسالة واضحة.
-- ============================================================
local _Players = nil
pcall(function()
	_Players = game:GetService("Players")
end)

local function _kick(msg)
	pcall(function()
		local plr = _Players and _Players.LocalPlayer
		if plr then
			plr:Kick(msg)
		end
	end)
end

local function _main()
	-- 1) خدمة HttpService لازمة للـ JSON والـ nonce والـ URL encoding.
	local HttpService = nil
	pcall(function()
		HttpService = game:GetService("HttpService")
	end)
	if not HttpService then
		_kick("luavault: http service unavailable")
		return
	end

	-- 2) استخراج الـ HWID وتهشيره. من غير أي مصدر HWID بنرفض من الأول.
	local rawA, rawB = _raw_hwid_parts()
	if rawA == "" and rawB == "" then
		_kick("luavault: no hwid available")
		return
	end
	local _hwid = _sha256_hex("lv-hwid-v1|" .. rawA .. "|" .. rawB)
	rawA = nil
	rawB = nil

	-- 3) nonce عشوائي + timestamp: السيرفر بيرفض أي طلب قديم أو مكرر (anti-replay).
	local _nonce = ""
	pcall(function()
		_nonce = tostring(HttpService:GenerateGUID(false))
	end)
	if _nonce == "" then
		_nonce = tostring(os.time()) .. "-" .. tostring(math.random(1, 2147483646)) .. "-" .. tostring(math.random(1, 2147483646))
	end
	local _ts = os.time()

	-- 4) بناء رابط الطلب. بنبعت الهاش مش الـ HWID الخام، والمفتاح بعد فك تمويهه.
	local _url = "https://luavalut-auth.vercel.app/api/auth"
		.. "?key=" .. HttpService:UrlEncode(_ACT_KEY)
		.. "&hwid=" .. HttpService:UrlEncode(_hwid)
		.. "&nonce=" .. HttpService:UrlEncode(_nonce)
		.. "&ts=" .. tostring(_ts)

	-- 5) طلب الشبكة: أي فشل اتصال = كيك، ممنوع نكمل من غير رد سيرفر.
	local _text = nil
	local _netOk = pcall(function()
		_text = game:HttpGet(_url)
	end)
	if not _netOk or type(_text) ~= "string" or _text == "" then
		_kick("luavault: connection error, rejoin")
		return
	end

	-- 6) فك JSON: بنتحقق من الأنواع بدقة قبل ما نثق في أي حقل.
	local _resp = nil
	local _jsonOk = pcall(function()
		_resp = HttpService:JSONDecode(_text)
	end)
	if not _jsonOk or type(_resp) ~= "table"
		or type(_resp.ok) ~= "boolean"
		or type(_resp.msg) ~= "string"
		or type(_resp.nonce) ~= "string"
		or type(_resp.ts) ~= "number"
		or type(_resp.payload) ~= "string"
		or type(_resp.sig) ~= "string" then
		_kick("luavault: bad server response")
		return
	end

	-- 7) anti-replay من ناحية الرد: الـ nonce لازم يطابق اللي بعناه، والوقت لازم يكون قريب.
	if _resp.nonce ~= _nonce then
		_kick("luavault: replay detected")
		return
	end
	if math.abs(os.time() - _resp.ts) > 180 then
		_kick("luavault: response expired, rejoin")
		return
	end

	-- 8) التحقق من توقيع HMAC قبل أي تنفيذ: أي تلاعب في الرد أثناء النقل بيكشفه هنا.
	-- الصيغة الكنسيّة (canonical) لازم تطابق السيرفر بالحرف:
	-- v1|nonce|ts|hwid|ok(1/0)|msg|sha256(payload)
	local _canonical = "v1|" .. _resp.nonce .. "|" .. tostring(_resp.ts) .. "|" .. _hwid
		.. "|" .. (_resp.ok and "1" or "0") .. "|" .. _resp.msg .. "|" .. _sha256_hex(_resp.payload)
	local _expected = _hmac_sha256_hex(_SECRET, _canonical)
	if not _eq_const(_expected, _resp.sig) then
		_kick("luavault: integrity check failed")
		return
	end

	-- 9) الرد موقّع وسليم. لو السيرفر رافض (مفتاح/هوية/انتهاء) بنعرض رسالته زي ما هي.
	if not _resp.ok then
		_kick(_resp.msg)
		return
	end

	-- 10) التنفيذ: بنحوّل النص لدلّة (chunk) الأول ونتحقق، وبعدين ننفذ.
	-- ملحوظة: ما حطّيناهوش جوه pcall هنا عشان السكربت يقدر يستخدم yield/task.wait براحته.
	if type(loadstring) ~= "function" then
		_kick("luavault: loadstring unavailable")
		return
	end
	local _fn = loadstring(_resp.payload)
	if not _fn then
		_kick("luavault: bad payload")
		return
	end
	_fn()
end

local _mainOk = pcall(_main)
if not _mainOk then
	_kick("luavault: auth error")
end
'''


def _obf_bytes(s, a, b):
    return ",".join(str(byte ^ (((i + 1) * a + b) % 256)) for i, byte in enumerate(s.encode("utf-8")))


@app.get("/files/v1/loaders/{key}", response_class=PlainTextResponse)
def loader_file(request: Request, key: str, t: str = "", e: str = ""):
    """رابط اللودر بصيغة: /files/v1/loaders/KEY.lua?t=TOKEN&e=EXPIRY — التوكن HMAC من الـ API_KEY."""
    denied = deny_browser(request)
    if denied is not None:
        return denied
    safe_key = (key or "").strip().upper()
    if safe_key.endswith(".LUA"):
        safe_key = safe_key[:-4]
    safe_key = safe_key.replace('"', "").replace("\n", "").replace("\r", "")
    if e:
        try:
            exp = int(e)
        except (TypeError, ValueError):
            exp = 0
        if exp and exp < now_ts():
            return PlainTextResponse(kick_lua("Expired"), headers={"Cache-Control": "no-store"})
        if t and exp:
            if not hmac.compare_digest(t.strip().lower(), loader_token(safe_key, exp)):
                return PlainTextResponse(kick_lua("Invalid token"), headers={"Cache-Control": "no-store"})
    # اللي بيروح لليوزر: stub صغير بس (url / keychain / script) —
    # وهو بينده المرحلة التانية المخفية /internal/secure/{key}
    _base = base_url(request)
    _stub = (
        "-- luavault auth\n"
        f'local url = "{_base}"\n'
        f'local keychain = "{safe_key}"\n'
        'local script = loadstring(game:HttpGet(url .. "/internal/secure/" .. keychain))\n'
        "script()\n"
    )
    return PlainTextResponse(_stub, headers={"Cache-Control": "no-store"})


@app.get("/internal/secure/{key}", response_class=PlainTextResponse)
def secure_loader_file(request: Request, key: str):
    """المرحلة التانية المخفية: الـ Secure Loader الحقيقي (v2) ملفوف Fake Loader حروف بس."""
    denied = deny_browser(request)
    if denied is not None:
        return denied
    safe_key = (key or "").strip().upper()
    if safe_key.endswith(".LUA"):
        safe_key = safe_key[:-4]
    safe_key = safe_key.replace('"', "").replace("\n", "").replace("\r", "")
    record = KEYS_DB.get(safe_key)
    if record is None:
        return PlainTextResponse(kick_lua("luavault: invalid key"), headers={"Cache-Control": "no-store"})
    if record.get("blacklisted") or safe_key in BLACKLIST:
        return PlainTextResponse(kick_lua("luavault:owner blacklist you  u can’t access agin ask owner for rewhitelist you"), headers={"Cache-Control": "no-store"})
    if key_expired(record):
        return PlainTextResponse(kick_lua("Expired"), headers={"Cache-Control": "no-store"})
    _lua = (
        _SECURE_LOADER_TEMPLATE
        .replace("__KB_BYTES__", _obf_bytes(safe_key, 97, 53))
        .replace("__SB_BYTES__", _obf_bytes(AUTH_HMAC_SECRET, 57, 191))
    )
    return PlainTextResponse(fake_wrap_cached(_lua), headers={"Cache-Control": "no-store"})

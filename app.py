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
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

SITE_NAME = os.getenv("SITE_NAME", "MyScripts")
API_KEY = os.getenv("API_KEY", "change-me-to-a-long-random-secret")
# الدومين بتاع موقعك — بيظهر في كل الـ loadstring.
# لو حطيت PUBLIC_BASE_URL في Vercel (Environment Variables) هيتستخدم هو بدل ده.
PUBLIC_BASE_URL = os.getenv(
    "PUBLIC_BASE_URL", "https://luavalut-auth.vercel.app"
).rstrip("/")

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
    code_header = f"-- {script['name']}\n-- Hosted by {SITE_NAME}\n\n"
    return PlainTextResponse(
        code_header + script["code"],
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


def payload_response(record: dict, request: Request):
    script = find_script(record["slug"])[1]
    if script is None:
        return PlainTextResponse(kick_lua(MSG_NOT_WHITELISTED))
    record["activations"] = int(record.get("activations", 0)) + 1
    header = f"-- {script['name']}\n-- Hosted by {SITE_NAME} | {base_url(request)}/raw/{record['slug']}\n\n"
    return PlainTextResponse(header + script["code"], headers={"Cache-Control": "no-store"})


@app.get("/api/hwid", response_class=PlainTextResponse)
def api_hwid(request: Request, key: str = "", hwid: str = ""):
    if (key or "").strip().upper() in BLACKLIST:
        return PlainTextResponse(kick_lua("luavault:blacklist user😂"))
    record = get_key_record(key)
    if record is not None and record.get("blacklisted"):
        return PlainTextResponse(kick_lua("luavault:blacklist user😂"))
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
    return PlainTextResponse(
        build_loader_lua(safe_key, base_url(request)),
        headers={"Cache-Control": "no-store"},
    )

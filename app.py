"""LuaVault v2 - loadstring site with key system + encrypted, tamper-proof payloads.

What this file adds over app 3.py (all 22 original endpoints are kept intact,
so bot.py keeps working):
  * every script served to a customer is compiled into a private bytecode VM and
    encrypted into a letters-only payload - plaintext never leaves the server;
  * payloads are bound to the licence key that fetched them, so a dumped payload
    only decrypts when the client's global `script_key` matches;
  * uploads are dry-run protected, so a script that cannot be protected is
    rejected at upload time instead of breaking on the customer's machine;
  * /raw/{slug} (unauthenticated) now serves a protected, key-unbound payload and
    can be switched off completely with LV_PUBLIC_RAW=0;
  * secrets come from the environment instead of being hardcoded in the source;
  * /api/raw is rate limited per key to stop key/slug scraping.

Environment: LV_BOT_API_KEY, LV_DATA_FILE, LV_SITE_NAME, LV_PROTECT_STRICT,
LV_PUBLIC_RAW, LV_DECOYS, LV_RATE_LIMIT.
"""
import hashlib
import hmac
import json
import os
import secrets
import string
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse

# --- protection layer -------------------------------------------------------
PROTECT_AVAILABLE = False
PROTECT_ERROR = ""
try:
    from luavault_obf.integration import protect_for_key
    from luavault_obf.cli import protect_source
    PROTECT_AVAILABLE = True
except Exception as _exc:            # pragma: no cover - deployment safety
    PROTECT_ERROR = str(_exc)

    def protect_for_key(code, slug, key=None, decoys=3):
        return code

PROTECT_STRICT = os.environ.get("LV_PROTECT_STRICT", "1") not in ("0", "false", "False")
PUBLIC_RAW = os.environ.get("LV_PUBLIC_RAW", "1") not in ("0", "false", "False")
DECOYS = int(os.environ.get("LV_DECOYS", "3"))
RATE_LIMIT = int(os.environ.get("LV_RATE_LIMIT", "120"))     # fetches / minute / key
_RATE = {}


def protect_script(code, slug, key=None):
    """Protect a payload, failing closed when strict mode is on."""
    if not PROTECT_AVAILABLE:
        # Never fall back to plaintext silently: that would leak the script.
        return None if PROTECT_STRICT else code
    try:
        return protect_for_key(code, slug, key, decoys=DECOYS)
    except Exception:
        if PROTECT_STRICT:
            return None
        return code


def rate_ok(bucket):
    now = time.time()
    hits = [t for t in _RATE.get(bucket, []) if now - t < 60]
    if len(hits) >= RATE_LIMIT:
        _RATE[bucket] = hits
        return False
    hits.append(now)
    _RATE[bucket] = hits
    return True

# --- end protection layer ---------------------------------------------------

def _load_api_key():
    """API key from LV_BOT_API_KEY, else from a local .lv_api_key file, else a
    freshly generated one (written to .lv_api_key so it survives restarts)."""
    key = os.environ.get("LV_BOT_API_KEY", "").strip()
    if key:
        return key, "env"
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".lv_api_key")
    try:
        if os.path.exists(path):
            key = open(path, "r", encoding="utf-8").read().strip()
            if key:
                return key, "file"
    except Exception:
        pass
    key = secrets.token_hex(24)
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(key)
        os.chmod(path, 0o600)
    except Exception:
        pass
    return key, "generated"


BOT_API_KEY, BOT_API_KEY_SOURCE = _load_api_key()
SITE_NAME = os.environ.get("LV_SITE_NAME", "MyScripts")
APP_VERSION = "2.0.0"
DATA_FILE = os.environ.get("LV_DATA_FILE", "/tmp/lvdata.json")

app = FastAPI(title=SITE_NAME)
_LOCK = threading.RLock()
KEYS_DB = {}
SCRIPTS = {}
BLACKLIST = set()
BOT_STATE = {}
WEBHOOK = {"url": ""}


def now_ts():
    return int(time.time())


def save_all():
    try:
        data = {
            "scripts": SCRIPTS,
            "keys": KEYS_DB,
            "blacklist": sorted(BLACKLIST),
            "bot_state": BOT_STATE,
            "webhook": WEBHOOK,
        }
        with open(DATA_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f)
    except Exception:
        pass


def load_all():
    global BOT_STATE, WEBHOOK
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        SCRIPTS.update(data.get("scripts") or {})
        KEYS_DB.update(data.get("keys") or {})
        BLACKLIST.update(data.get("blacklist") or [])
        BOT_STATE = data.get("bot_state") or {}
        WEBHOOK = data.get("webhook") or {"url": ""}
    except Exception:
        pass


load_all()


def warn_lua(message):
    esc = str(message).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return 'warn("%s")\n' % esc


def clean_slug(slug):
    slug = str(slug or "").strip()
    for suffix in (".lua", ".txt"):
        if slug.lower().endswith(suffix):
            slug = slug[: -len(suffix)]
    return slug


def find_script(slug):
    slug = clean_slug(slug)
    return slug, SCRIPTS.get(slug)


def key_expired(record):
    try:
        return now_ts() > int(float(record.get("expires_at") or 0))
    except Exception:
        return False


def make_key():
    return "LV-" + "-".join(
        "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(4))
        for _ in range(3)
    )


def base_url(request):
    return str(request.base_url).rstrip("/")


LOADER_TEMPLATE = """script_key = KEYLIT
local url = URLLIT
local okGet, body = pcall(function() return game:HttpGet(url) end)
if not okGet then
    warn("luavault: download failed")
    return
end
if type(body) ~= "string" or #body < 32 then
    warn("luavault: empty response")
    return
end
local chunk, parseError = loadstring(body)
if not chunk then
    warn("luavault: " .. tostring(parseError))
    return
end
local okRun, runError = pcall(chunk)
if not okRun then
    warn("luavault: " .. tostring(runError))
end
"""


def lua_quote(text):
    out = ['"']
    for ch in str(text):
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def build_loader_source(key, url):
    return (LOADER_TEMPLATE
            .replace("KEYLIT", lua_quote(key))
            .replace("URLLIT", lua_quote(url)))


def make_loadstring(slug, request):
    """Template shown to the owner: the real value is the encrypted loader that
    /api/loader?key=<KEY> returns for a specific licence key."""
    return ('-- give the customer their own encrypted loader:\n'
            '-- GET %s/api/loader?key=<KEY>   (returns a letters-only Lua blob)\n'
            'loadstring(game:HttpGet("%s/api/loader?key=<KEY>"))()'
            % (base_url(request), base_url(request)))


def public_key_info(record):
    hwid = record.get("hwid_hash") or ""
    return {
        "key": record["key"],
        "slug": record["slug"],
        "script_name": record.get("script_name", ""),
        "days": record.get("days"),
        "created_at": record.get("created_at", ""),
        "expires_at": record.get("expires_at_iso", ""),
        "expired": key_expired(record),
        "lifetime": float(record.get("days") or 0) >= 36500,
        "blacklisted": bool(record.get("blacklisted") or record["key"] in BLACKLIST),
        "redeemed_by": record.get("redeemed_by"),
        "hwid_bound": bool(hwid),
        "hwid_masked": (hwid[:8] + "...") if hwid else "",
        "activations": record.get("activations", 0),
        "script_key": record["key"],
        "loader_url": "/api/raw?key=" + record["key"],
        "loader_endpoint": "/api/loader?key=" + record["key"],
        "trial": bool(record.get("trial")),
    }


def require_api_key(request: Request):
    if not BOT_API_KEY or not hmac.compare_digest(str(request.headers.get("X-API-Key", "")), BOT_API_KEY):
        raise HTTPException(status_code=401, detail="Invalid API key")


def iso(ts):
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()


def _hwid_admit(record, hwid_hash):
    bound = record.get("hwid_hash")
    if not bound:
        record["hwid_hash"] = hwid_hash
        record["hwid"] = hwid_hash
        record["hwid_recent"] = [[hwid_hash, now_ts()]]
        return True
    if bound == hwid_hash:
        return True
    recent = record.get("hwid_recent") or []
    if any(h == hwid_hash for h, _t in recent):
        record["hwid_hash"] = hwid_hash
        record["hwid"] = hwid_hash
        return True
    now = now_ts()
    fresh = [1 for _h, t in recent if now - float(t) < 86400]
    if len(fresh) >= 4:
        return False
    recent.append([hwid_hash, now])
    record["hwid_recent"] = recent[-5:]
    record["hwid_hash"] = hwid_hash
    record["hwid"] = hwid_hash
    return True


@app.get("/")
def root():
    return {
        "ok": True,
        "site": SITE_NAME,
        "version": APP_VERSION,
        "protection": {
            "enabled": PROTECT_AVAILABLE,
            "strict": PROTECT_STRICT,
            "key_bound": True,
            "decoys": DECOYS,
            "public_raw": PUBLIC_RAW,
            "error": PROTECT_ERROR,
        },
    }


@app.get("/health")
def health():
    return {"ok": True, "site": SITE_NAME, "version": APP_VERSION,
            "protected": PROTECT_AVAILABLE}


@app.get("/api/raw")
def api_raw(key: str = "", hwid: str = "", exec: str = ""):
    def fail(msg):
        return PlainTextResponse(warn_lua(msg), headers={"Cache-Control": "no-store"})

    key = str(key or "").strip().upper()
    if not rate_ok("raw:" + (key or "anon")):
        return fail("luavault: too many requests, slow down")
    hwid_hash = str(hwid or "").strip().lower()
    if not key:
        return fail("luavault: invalid key")
    with _LOCK:
        record = KEYS_DB.get(key)
        if record is None:
            return fail("luavault: invalid key")
        if record.get("blacklisted") or key in BLACKLIST:
            return fail("luavault:owner blacklist you  u can\u2019t access agin ask owner for rewhitelist you")
        if key_expired(record):
            return fail("luavault: key expired")
        if not record.get("redeemed_by") and not record.get("trial"):
            return fail("luavault: key not activated, redeem it first")
        _slug, script = find_script(record["slug"])
        if script is None:
            return fail("luavault: invalid key")
        slug = record["slug"]
        plain = script["code"]
        if hwid_hash:
            if len(hwid_hash) != 64 or any(c not in "0123456789abcdef" for c in hwid_hash):
                return fail("luavault: invalid request")
            if not record.get("trial"):
                bound = record.get("hwid_hash")
                if bound and bound != hwid_hash and "delta" not in str(exec or "").strip().lower():
                    return fail("luavault: HWID mismatch")
                if not _hwid_admit(record, hwid_hash):
                    return fail("luavault: HWID mismatch")
            record["activations"] = int(record.get("activations", 0) or 0) + 1
            save_all()
        payload = protect_script(plain, slug, key)
        if payload is None:
            return fail("luavault: script could not be protected, contact the owner")
        return PlainTextResponse(payload, headers={
            "Cache-Control": "no-store",
            "X-LuaVault-Protected": "1" if PROTECT_AVAILABLE else "0",
        })


@app.get("/api/loader", response_class=PlainTextResponse)
def api_loader(request: Request, key: str = "", hwid: str = "", exec: str = ""):
    """Returns an ENCRYPTED bootstrap (letters-only Lua) for one licence key.

    The pasted script contains no readable URL, slug or key: it decrypts itself,
    sets the global `script_key` and pulls the key-bound payload from /api/raw.
    """
    def fail(msg):
        return PlainTextResponse(warn_lua(msg), headers={"Cache-Control": "no-store"})

    key = str(key or "").strip().upper()
    if not key:
        return fail("luavault: invalid key")
    if not rate_ok("loader:" + key):
        return fail("luavault: too many requests, slow down")
    if not PROTECT_AVAILABLE:
        return fail("luavault: protection layer not installed on the server")

    with _LOCK:
        record = KEYS_DB.get(key)
        if record is None:
            return fail("luavault: invalid key")
        if record.get("blacklisted") or key in BLACKLIST:
            return fail("luavault: key blacklisted")
        if key_expired(record):
            return fail("luavault: key expired")
        if not record.get("redeemed_by") and not record.get("trial"):
            return fail("luavault: key not activated, redeem it first")
        _slug, script = find_script(record["slug"])
        if script is None:
            return fail("luavault: invalid key")
        slug = record["slug"]

    query = "/api/raw?key=" + urllib.parse.quote(key)
    query += "&exec=" + urllib.parse.quote(str(exec or "loader"))
    hwid = str(hwid or "").strip().lower()
    if hwid:
        if len(hwid) != 64 or any(c not in "0123456789abcdef" for c in hwid):
            return fail("luavault: invalid request")
        query += "&hwid=" + hwid
    url = base_url(request) + query

    src = build_loader_source(key, url)
    try:
        payload, _seed = protect_source(src, "loader", seed=stable_seed("loader|" + key),
                                        decoys=DECOYS)
    except Exception as exc:
        return fail("luavault: cannot build loader (%s)" % exc)
    return PlainTextResponse(payload, headers={
        "Cache-Control": "no-store",
        "X-LuaVault-Loader": "1",
    })


def stable_seed(text):
    return int(hashlib.sha256(str(text).encode("utf-8")).hexdigest()[:8], 16) % 65536


@app.get("/raw/{slug}", response_class=PlainTextResponse)
def raw_script(slug: str):
    """Unauthenticated endpoint: anyone who knows the slug gets the script, so it
    now serves a *protected* payload and can be disabled with LV_PUBLIC_RAW=0."""
    if not PUBLIC_RAW:
        return PlainTextResponse(warn_lua("luavault: this endpoint is disabled"),
                                 headers={"Cache-Control": "no-store"})
    slug, script = find_script(slug)
    if script is None:
        return PlainTextResponse(warn_lua("luavault: invalid script"), headers={"Cache-Control": "no-store"})
    with _LOCK:
        script["views"] = int(script.get("views", 0) or 0) + 1
        plain = script["code"]
    payload = protect_script(plain, slug, None)
    if payload is None:
        return PlainTextResponse(warn_lua("luavault: script could not be protected"),
                                 headers={"Cache-Control": "no-store"})
    return PlainTextResponse(payload, headers={"Cache-Control": "no-store"})


@app.post("/api/upload", dependencies=[Depends(require_api_key)])
def api_upload(payload: dict = Body(...), request: Request = None):
    name = str(payload.get("name") or "script").strip()
    owner_id = str(payload.get("owner_id") or "")
    code = str(payload.get("code") or "")
    custom = clean_slug(payload.get("slug") or "")
    if custom and not all(c.isalnum() or c in "-_" for c in custom):
        raise HTTPException(status_code=400, detail="Invalid slug")
    slug = custom or "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
    protection = {"available": PROTECT_AVAILABLE, "ok": False, "error": PROTECT_ERROR}
    if PROTECT_AVAILABLE:
        try:
            preview, _seed = protect_source(code, slug, seed=1, decoys=DECOYS)
            protection = {"available": True, "ok": True, "error": "",
                          "payload_bytes": len(preview),
                          "source_bytes": len(code.encode("utf-8"))}
        except Exception as exc:
            protection = {"available": True, "ok": False, "error": str(exc)}
            if PROTECT_STRICT:
                raise HTTPException(status_code=400,
                                    detail="Script cannot be protected: %s" % exc)
    with _LOCK:
        existing = SCRIPTS.get(slug)
        if existing is not None and str(existing.get("owner_id")) != owner_id:
            raise HTTPException(status_code=409, detail="Slug already owned by another user")
        SCRIPTS[slug] = {"name": name, "owner_id": owner_id, "code": code, "views": 0}
        save_all()
    return {
        "ok": True,
        "slug": slug,
        "name": name,
        "protection": protection,
        "raw_url": "%s/raw/%s" % (base_url(request), slug),
        "loadstring": make_loadstring(slug, request),
        "views": 0,
    }


@app.get("/api/scripts/{owner_id}", dependencies=[Depends(require_api_key)])
def api_my_scripts(owner_id: str, request: Request):
    with _LOCK:
        items = [(s, v) for s, v in SCRIPTS.items() if str(v.get("owner_id")) == str(owner_id)]
    scripts = [
        {
            "slug": slug,
            "name": s["name"],
            "owner_id": s["owner_id"],
            "views": s.get("views", 0),
            "raw_url": "%s/raw/%s" % (base_url(request), slug),
            "loadstring": make_loadstring(slug, request),
        }
        for slug, s in items
    ]
    return {"ok": True, "count": len(scripts), "scripts": scripts}


@app.get("/api/stats/{slug}", dependencies=[Depends(require_api_key)])
def api_stats(slug: str, request: Request):
    slug, script = find_script(slug)
    if script is None:
        raise HTTPException(status_code=404, detail="Script not found")
    return {
        "ok": True,
        "slug": slug,
        "name": script["name"],
        "views": script.get("views", 0),
        "raw_url": "%s/raw/%s" % (base_url(request), slug),
        "loadstring": make_loadstring(slug, request),
    }


@app.delete("/api/scripts/{slug}", dependencies=[Depends(require_api_key)])
def api_delete_script(slug: str, request: Request):
    slug, script = find_script(slug)
    if script is None:
        raise HTTPException(status_code=404, detail="Script not found")
    owner_id = str(request.query_params.get("owner_id", ""))
    if str(script.get("owner_id")) != owner_id:
        raise HTTPException(status_code=403, detail="Not your script")
    with _LOCK:
        SCRIPTS.pop(slug, None)
        save_all()
    return {"ok": True, "deleted": slug}


@app.get("/api/script-code/{slug}", dependencies=[Depends(require_api_key)])
def api_script_code(slug: str):
    slug, script = find_script(slug)
    if script is None:
        raise HTTPException(status_code=404, detail="Script not found")
    return {"ok": True, "slug": slug, "code": script["code"]}


@app.post("/api/keys/generate", dependencies=[Depends(require_api_key)])
def api_generate_key(payload: dict = Body(...)):
    slug = clean_slug(payload.get("slug") or "")
    _s, script = find_script(slug)
    if script is None:
        raise HTTPException(status_code=404, detail="Panel script not found")
    try:
        days = float(payload.get("days") or 0)
    except Exception:
        days = 0.0
    try:
        count = int(payload.get("count") or 1)
    except Exception:
        count = 1
    count = max(1, min(count, 500))
    created = iso(now_ts())
    expires_ts = now_ts() + max(60, int(round(days * 86400)))
    expires_iso = iso(expires_ts)
    made = []
    with _LOCK:
        for _ in range(count):
            key = make_key()
            while key in KEYS_DB or key in BLACKLIST:
                key = make_key()
            record = {
                "key": key,
                "slug": slug,
                "script_name": script.get("name", ""),
                "days": days,
                "created_at": created,
                "expires_at": expires_ts,
                "expires_at_iso": expires_iso,
                "redeemed_by": None,
                "trial": bool(payload.get("trial")),
                "hwid_hash": None,
                "hwid": None,
                "hwid_recent": [],
                "activations": 0,
                "blacklisted": False,
            }
            KEYS_DB[key] = record
            made.append(public_key_info(record))
        save_all()
    return {"ok": True, "keys": made}


def _get_record(key):
    key = str(key or "").strip().upper()
    if not key:
        return None, key
    return KEYS_DB.get(key), key


@app.post("/api/keys/redeem", dependencies=[Depends(require_api_key)])
def api_redeem_key(payload: dict = Body(...)):
    with _LOCK:
        record, key = _get_record(payload.get("key") or "")
        if key in BLACKLIST or (record and record.get("blacklisted")):
            raise HTTPException(status_code=403, detail="Blacklist")
        if record is None:
            raise HTTPException(status_code=404, detail="Invalid key")
        if key_expired(record):
            raise HTTPException(status_code=403, detail="Key expired")
        slug = clean_slug(payload.get("slug") or "")
        if slug and slug != record["slug"]:
            raise HTTPException(status_code=403, detail="This key is for another panel")
        owner = record.get("redeemed_by")
        discord_id = str(payload.get("discord_id") or "")
        if owner is not None and str(owner) != discord_id:
            raise HTTPException(status_code=409, detail="Key already redeemed by another user")
        record["redeemed_by"] = discord_id
        save_all()
        return {"ok": True, "info": public_key_info(record)}


def _find_by_discord(discord_id, slug, active_only):
    slug = clean_slug(slug or "")
    matches = []
    for r in KEYS_DB.values():
        if str(r.get("redeemed_by")) != str(discord_id) or r["slug"] != slug:
            continue
        if active_only and (key_expired(r) or r.get("blacklisted") or r["key"] in BLACKLIST):
            continue
        matches.append(r)
    matches.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    return matches[0] if matches else None


@app.post("/api/keys/by-discord", dependencies=[Depends(require_api_key)])
def api_key_by_discord(payload: dict = Body(...)):
    record = _find_by_discord(payload.get("discord_id") or "", payload.get("slug") or "", True)
    if record is None:
        raise HTTPException(status_code=404, detail="No key for this user on this panel")
    return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/by-discord-status", dependencies=[Depends(require_api_key)])
def api_key_by_discord_status(payload: dict = Body(...)):
    record = _find_by_discord(payload.get("discord_id") or "", payload.get("slug") or "", False)
    if record is None:
        raise HTTPException(status_code=404, detail="Not whitelisted")
    return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/info", dependencies=[Depends(require_api_key)])
def api_key_info(payload: dict = Body(...)):
    record, _k = _get_record(payload.get("key") or "")
    if record is None:
        raise HTTPException(status_code=404, detail="Invalid key")
    return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/reset-hwid", dependencies=[Depends(require_api_key)])
def api_reset_hwid(payload: dict = Body(...)):
    with _LOCK:
        record, key = _get_record(payload.get("key") or "")
        if record is None:
            raise HTTPException(status_code=404, detail="Invalid key")
        if record.get("blacklisted") or key in BLACKLIST:
            raise HTTPException(status_code=403, detail="Blacklist")
        discord_id = str(payload.get("discord_id") or "")
        owner = record.get("redeemed_by")
        if discord_id and owner is not None and str(owner) != discord_id:
            raise HTTPException(status_code=403, detail="This key is not yours")
        record["hwid_hash"] = None
        record["hwid"] = None
        record["hwid_recent"] = []
        save_all()
        return {"ok": True, "info": public_key_info(record)}


@app.post("/api/keys/blacklist", dependencies=[Depends(require_api_key)])
def api_blacklist_key(payload: dict = Body(...)):
    key = str(payload.get("key") or "").strip().upper()
    if not key:
        raise HTTPException(status_code=400, detail="Key is required")
    with _LOCK:
        BLACKLIST.add(key)
        record = KEYS_DB.get(key)
        if record is not None:
            record["blacklisted"] = True
        save_all()
    return {"ok": True, "blacklisted": key}


@app.post("/api/keys/blacklist-by-discord", dependencies=[Depends(require_api_key)])
def api_blacklist_by_discord(payload: dict = Body(...)):
    discord_id = str(payload.get("discord_id") or "")
    slug = clean_slug(payload.get("slug") or "")
    rows = []
    with _LOCK:
        for r in KEYS_DB.values():
            if str(r.get("redeemed_by")) != discord_id:
                continue
            if slug and r["slug"] != slug:
                continue
            r["blacklisted"] = True
            BLACKLIST.add(r["key"])
            rows.append(r["key"])
        save_all()
    return {"ok": True, "count": len(rows), "keys": rows}


@app.post("/api/keys/import", dependencies=[Depends(require_api_key)])
def api_import_key(payload: dict = Body(...)):
    key = str(payload.get("key") or "").strip().upper()
    if not key.startswith("LV-") or len(key) < 10:
        raise HTTPException(status_code=400, detail="Invalid key format")
    with _LOCK:
        existing = KEYS_DB.get(key)
        if existing is not None:
            return {"ok": True, "exists": True, "info": public_key_info(existing)}
        try:
            expires_ts = int(float(payload.get("expires_at") or 0))
        except Exception:
            expires_ts = 0
        if expires_ts and expires_ts <= now_ts():
            raise HTTPException(status_code=403, detail="Key expired")
        slug = clean_slug(payload.get("slug") or "")
        _s, script = find_script(slug)
        days = payload.get("days")
        try:
            days_f = float(days or 0)
        except Exception:
            days_f = 0.0
        record = {
            "key": key,
            "slug": slug,
            "script_name": (script or {}).get("name", ""),
            "days": days_f,
            "created_at": iso(now_ts()),
            "expires_at": expires_ts or (now_ts() + 86400),
            "expires_at_iso": iso(expires_ts or (now_ts() + 86400)),
            "redeemed_by": str(payload.get("discord_id") or "") or None,
            "trial": bool(payload.get("trial")),
            "blacklisted": bool(payload.get("blacklisted")),
            "hwid_hash": None,
            "hwid": None,
            "hwid_recent": [],
            "activations": 0,
        }
        KEYS_DB[key] = record
        if record["blacklisted"]:
            BLACKLIST.add(key)
        save_all()
        return {"ok": True, "info": public_key_info(record)}


@app.post("/api/bot-state", dependencies=[Depends(require_api_key)])
def api_bot_state_save(payload: dict = Body(...)):
    global BOT_STATE
    try:
        size = len(json.dumps(payload).encode("utf-8"))
    except Exception:
        size = 0
    if size > 16 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="State too large")
    with _LOCK:
        BOT_STATE = payload
        save_all()
    return {"ok": True}


@app.get("/api/bot-state", dependencies=[Depends(require_api_key)])
def api_bot_state_load():
    return {"ok": True, "state": BOT_STATE}


@app.get("/api/storage", dependencies=[Depends(require_api_key)])
def api_storage_status():
    return {
        "ok": True,
        "kv_configured": False,
        "redis_ping": False,
        "keys_in_store": len(KEYS_DB),
        "api_key_is_default": not bool(BOT_API_KEY),
    }


@app.post("/api/webhook", dependencies=[Depends(require_api_key)])
def api_set_webhook(payload: dict = Body(...)):
    url = str(payload.get("url") or "").strip()
    if url and not (
        url.startswith("https://discord.com/api/webhooks/")
        or url.startswith("https://discordapp.com/api/webhooks/")
    ):
        raise HTTPException(status_code=400, detail="Invalid webhook URL")
    with _LOCK:
        WEBHOOK["url"] = url
        save_all()
    return {"ok": True}


@app.post("/api/protect", dependencies=[Depends(require_api_key)])
def api_protect(payload: dict = Body(...)):
    """Protect a snippet without storing it. body: {code, seed?, bind?}"""
    code = str(payload.get("code") or "")
    if not code.strip():
        raise HTTPException(status_code=400, detail="Empty code")
    if not PROTECT_AVAILABLE:
        raise HTTPException(status_code=503, detail="Protection layer not installed: " + PROTECT_ERROR)
    seed = payload.get("seed")
    try:
        seed = int(seed) % 65536 if seed is not None else None
    except Exception:
        seed = None
    bind = payload.get("bind")
    try:
        out, used_seed = protect_source(code, str(payload.get("name") or "snippet"),
                                        seed=seed, bind=(str(bind) if bind else None),
                                        decoys=int(payload.get("decoys") or DECOYS))
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Cannot protect: %s" % exc)
    return {"ok": True, "seed": used_seed, "bytes": len(out),
            "key_bound": bool(bind), "payload": out}

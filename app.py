# luavault v1.1 best panel bot
"""LuaVault v1 - simple plain loadstring site with key system (no encryption)."""
import hashlib
import hmac
import json
import os
import secrets
import string
import threading
import time
from datetime import datetime, timezone

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse

BOT_API_KEY = "c5b90e6b9565b603b1119aa4c28f5f1194a87553e1012a8d"
SITE_NAME = "MyScripts"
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


def make_loadstring(slug, request):
    return 'loadstring(game:HttpGet("%s/raw/%s"))()' % (base_url(request), slug)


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
    return {"ok": True, "site": SITE_NAME}


@app.get("/health")
def health():
    return {"ok": True, "site": SITE_NAME}


_LV_ALPHA = "abcdefghijklmnop"
_LV_NONCES = {}
_LV_TOKENS = {}
_LV_KW = {"and", "break", "do", "else", "elseif", "end", "false", "for", "function", "goto", "if", "in", "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while",
          "string", "table", "debug", "bit32", "loadstring", "warn", "game", "workspace", "_G", "getgenv", "gethwid", "identifyexecutor", "os", "task", "math", "pcall", "tostring", "tonumber", "type", "pairs", "ipairs", "print", "error", "select", "rawget", "rawset", "setmetatable", "Instance", "Enum", "UDim2", "tick", "typeof"}


def _lv_seed(key, hwid_hash, nonce=""):
    m = ("lvenc3|" + str(key or "") + "|" + str(hwid_hash or "") + "|" + str(nonce or "")).encode("utf-8", "ignore")
    return (int(hashlib.sha256(m).hexdigest()[:8], 16) | 1) & 0xFFFFFFFF


def _lv_mul32(a, b):
    return (int(a) * int(b)) & 0xFFFFFFFF


def _lv_seed2(seed):
    x = (int(seed) & 0xFFFFFFFF) ^ 0x85EBCA6B
    x = _lv_mul32(x, 0xC2B2AE35)
    x = ((x << 13) | (x >> 19)) & 0xFFFFFFFF
    x ^= x >> 16
    return (x | 1) & 0xFFFFFFFF


def _lv_enc1(data, seed):
    mask = 0xFFFFFFFF
    st = int(seed) & mask
    st2 = (st ^ 0x9E3779B9) & mask
    pc = ((st >> 13) ^ 90) & 0xFF
    pp = ((st >> 21) ^ 53) & 0xFF
    out = bytearray(len(data))
    for idx, p in enumerate(data):
        i = idx + 1
        st ^= (st << 13) & mask
        st ^= st >> 17
        st ^= (st << 5) & mask
        st &= mask
        st2 = _lv_mul32(st2, 1664525)
        st2 = (st2 + 1013904223 + pc * 257) & mask
        st2 ^= st >> 16
        st2 ^= (st2 << 13) & mask
        st2 ^= st2 >> 17
        st2 ^= (pc << 8) & mask
        st2 &= mask
        kb = ((st >> 16) ^ (st >> 8) ^ (st2 >> 24) ^ (st2 >> 3)) & 0xFF
        posb = (i * 61 + (i >> 4) + pp) & 0xFF
        r = (i % 7) + 1
        ad = (pc * 29 + 17) & 0xFF
        x = (p ^ kb ^ posb) & 0xFF
        x = (x * 197 + 73) & 0xFF
        x = ((x << r) | (x >> (8 - r))) & 0xFF
        x = (x + ad) & 0xFF
        x ^= pp
        c = x & 0xFF
        out[idx] = c
        pp = p
        pc = c
    return bytes(out)


def _lv_enc_bytes(data, seed):
    return _lv_enc1(_lv_enc1(bytes(data), seed), _lv_seed2(seed))


def _lv_letters(data):
    a = _LV_ALPHA
    return "".join(a[b >> 4] + a[b & 15] for b in data)


def _lv_expr(n):
    if n <= 0:
        return "(@@one@@-@@one@@)"
    terms = []
    bit = 0
    nn = int(n)
    while nn:
        if nn & 1:
            if bit == 0:
                terms.append('#"a"')
            elif bit == 1:
                terms.append("@@two@@")
            else:
                terms.append('@@Pw@@[#"' + ("a" * bit) + '"]')
        nn >>= 1
        bit += 1
    if len(terms) == 1:
        return terms[0]
    return "(" + "+".join(terms) + ")"


def _lv_names():
    rng = secrets.SystemRandom()
    need = ["one", "two", "Pw", "chr", "genv", "btt", "bx", "ls", "rs", "sub", "alpha", "lut", "st", "blob", "out", "n", "i", "byte", "f",
            "kb", "key", "ga", "gb", "gc", "svc", "plr", "sig", "non", "exname", "hsvc", "url", "resp", "nl", "head", "parts", "part", "pl", "isc", "di", "dbl", "okq", "sq", "okv", "srcv", "lsv", "bcn", "tok", "want", "hh", "al", "ah", "src", "bu",
            "cat", "bor", "mul", "decp", "decs", "s2f", "seed", "seedb", "tsd", "ssd", "ss", "oo", "tbl", "sd", "st2", "pc", "pp", "c", "posb", "r", "ad", "x", "p", "aa", "bb", "bl", "bh", "ll", "mid", "fn", "reason", "fnv0", "pml", "pmh",
            "m16", "m256", "m64k", "m32", "c61", "c29", "c17", "c73", "cinv", "c7", "c8", "s3", "s4", "s5", "s8", "s13", "s16", "s17", "s24", "lcgm", "lcgt", "m257",
            "strblk", "strwconn", "strwbad", "strwsess", "strwload", "strsvc", "strana", "strply", "strauth", "strbcnu", "strunk", "ptbl"]
    used = set(_LV_KW)
    out = {}
    for logical in need:
        for _try in range(300):
            ln = rng.randint(3, 9)
            nm = "".join(rng.choice(string.ascii_letters) for _ in range(ln))
            if nm not in used:
                used.add(nm)
                out[logical] = nm
                break
    return out


def _lv_apply(txt, names):
    for k, v in names.items():
        txt = txt.replace("@@" + k + "@@", v)
    return txt


_LV_STUB = """-- luavault v1.1 best panel bot
local @@one@@=#"a"
local @@two@@=@@one@@+@@one@@
local @@Pw@@={}@@Pw@@[@@one@@]=@@two@@
for @@i@@=@@two@@,#"@@A32@@" do @@Pw@@[@@i@@]=@@Pw@@[@@i@@-@@one@@]*@@two@@ end
local @@chr@@=string.char
local @@cat@@=table.concat
local @@genv@@=(getgenv and getgenv()) or _G
local @@btt@@=@@genv@@["bit"..@@chr@@(__C51__)..@@chr@@(__C50__)] or _G["bit"..@@chr@@(__C51__)..@@chr@@(__C50__)]
local @@bx@@=@@btt@@.bxor
local @@ls@@=@@btt@@.lshift
local @@rs@@=@@btt@@.rshift
local @@bor@@=@@btt@@.bor
local @@sub@@=string.sub
local @@lsv@@=loadstring
local @@m16@@=__M16__
local @@m256@@=__M256__
local @@m64k@@=__M65536__
local @@m32@@=__M4294967296__
local @@c61@@=__C61__
local @@c29@@=__C29__
local @@c17@@=__C17__
local @@c73@@=__C73__
local @@cinv@@=__CINV__
local @@c7@@=__C7__
local @@c8@@=__C8__
local @@s3@@=__S3__
local @@s4@@=__S4__
local @@s5@@=__S5__
local @@s8@@=__S8__
local @@s13@@=__S13__
local @@s16@@=__S16__
local @@s17@@=__S17__
local @@s24@@=__S24__
local @@lcgm@@=__LCGM__
local @@lcgt@@=__LCGT__
local @@m257@@=__M257__
local @@alpha@@="abcdefghijklmnop"
local @@lut@@={}
for @@i@@=@@one@@,#@@alpha@@ do @@lut@@[@@sub@@(@@alpha@@,@@i@@,@@i@@)]=@@i@@-@@one@@ end
local @@mul@@=function(@@aa@@,@@bb@@)
local @@al@@=@@aa@@%@@m64k@@
local @@ah@@=(@@aa@@-@@al@@)/@@m64k@@
local @@bl@@=@@bb@@%@@m64k@@
local @@bh@@=(@@bb@@-@@bl@@)/@@m64k@@
local @@ll@@=@@al@@*@@bl@@
local @@mid@@=(@@al@@*@@bh@@+@@ah@@*@@bl@@)%@@m64k@@
return (@@ll@@+@@mid@@*@@m64k@@)%@@m32@@
end
local @@decp@@=function(@@tbl@@,@@sd@@)
local @@st@@=@@sd@@
local @@st2@@=@@bx@@(@@sd@@,__C9E__)
local @@pc@@=@@bx@@(@@rs@@(@@sd@@,@@s13@@),__C90__)%@@m256@@
local @@pp@@=@@bx@@(@@rs@@(@@sd@@,__S21__),__C53__)%@@m256@@
local @@out@@={}
for @@i@@=@@one@@,#@@tbl@@ do
local @@c@@=@@tbl@@[@@i@@]
@@st@@=@@bx@@(@@st@@,@@ls@@(@@st@@,@@s13@@))
@@st@@=@@bx@@(@@st@@,@@rs@@(@@st@@,@@s17@@))
@@st@@=@@bx@@(@@st@@,@@ls@@(@@st@@,@@s5@@))
@@st2@@=@@mul@@(@@st2@@,@@lcgm@@)
@@st2@@=(@@st2@@+@@lcgt@@+@@pc@@*@@m257@@)%@@m32@@
@@st2@@=@@bx@@(@@st2@@,@@rs@@(@@st@@,@@s16@@))
@@st2@@=@@bx@@(@@st2@@,@@ls@@(@@st2@@,@@s13@@))
@@st2@@=@@bx@@(@@st2@@,@@rs@@(@@st2@@,@@s17@@))
@@st2@@=@@bx@@(@@st2@@,@@ls@@(@@pc@@,@@s8@@))
local @@kb@@=@@bx@@(@@bx@@(@@rs@@(@@st@@,@@s16@@),@@rs@@(@@st@@,@@s8@@)),@@bx@@(@@rs@@(@@st2@@,@@s24@@),@@rs@@(@@st2@@,@@s3@@)))%@@m256@@
local @@posb@@=(@@i@@*@@c61@@+@@rs@@(@@i@@,@@s4@@)+@@pp@@)%@@m256@@
local @@r@@=(@@i@@%@@c7@@)+@@one@@
local @@ad@@=(@@pc@@*@@c29@@+@@c17@@)%@@m256@@
local @@x@@=@@bx@@(@@c@@,@@pp@@)
@@x@@=(@@x@@-@@ad@@)%@@m256@@
@@x@@=@@bor@@(@@rs@@(@@x@@,@@r@@),@@ls@@(@@x@@,@@c8@@-@@r@@))%@@m256@@
@@x@@=((@@x@@-@@c73@@)*@@cinv@@)%@@m256@@
local @@p@@=@@bx@@(@@bx@@(@@x@@,@@kb@@),@@posb@@)%@@m256@@
@@out@@[@@i@@]=@@p@@
@@pp@@=@@p@@
@@pc@@=@@c@@
end
return @@out@@
end
local @@decs@@=function(@@ss@@)
local @@oo@@=""
for @@i@@=@@one@@,#@@ss@@,@@two@@ do @@oo@@=@@oo@@..@@chr@@(@@lut@@[@@sub@@(@@ss@@,@@i@@,@@i@@)]*@@m16@@+@@lut@@[@@sub@@(@@ss@@,@@i@@+@@one@@,@@i@@+@@one@@)]) end
return @@oo@@
end
local @@s2f@@=function(@@ssd@@)
local @@tsd@@=@@bx@@(@@ssd@@,__S2A__)
@@tsd@@=@@mul@@(@@tsd@@,__S2B__)
@@tsd@@=@@bor@@(@@ls@@(@@tsd@@,@@s13@@),@@rs@@(@@tsd@@,__S19__))
@@tsd@@=@@bx@@(@@tsd@@,@@rs@@(@@tsd@@,@@s16@@))
return @@bor@@(@@tsd@@,@@one@@)
end
local @@isc@@=function(@@fn@@)
if @@fn@@==nil then return true end
local @@di@@=(debug and debug.info) or (@@genv@@.debug and @@genv@@.debug.info)
if @@di@@==nil then return true end
local @@dbl@@=function() end
local @@okq@@,@@sq@@=pcall(@@di@@,@@dbl@@,"s")
if @@okq@@ and @@sq@@=="[C]" then return false end
local @@okv@@,@@srcv@@=pcall(@@di@@,@@fn@@,"s")
if not @@okv@@ or @@srcv@@==nil then return true end
return @@srcv@@=="[C]"
end
local @@strblk@@=@@decs@@("__STRBLK__")
local @@strwload@@=@@decs@@("__STRWLOAD__")
local @@seed@@=__SEED__
local @@seedb@@=@@s2f@@(@@seed@@)
local @@blob@@="__BLOB__"
local @@tbl@@={}
for @@i@@=@@one@@,#@@blob@@,@@two@@ do @@tbl@@[#@@tbl@@+@@one@@]=@@lut@@[@@sub@@(@@blob@@,@@i@@,@@i@@)]*@@m16@@+@@lut@@[@@sub@@(@@blob@@,@@i@@+@@one@@,@@i@@+@@one@@)] end
local @@mid@@=@@decp@@(@@tbl@@,@@seedb@@)
local @@ptbl@@=@@decp@@(@@mid@@,@@seed@@)
local @@out@@={}
for @@i@@=@@one@@,#@@ptbl@@ do @@out@@[@@i@@]=@@chr@@(@@ptbl@@[@@i@@]) end
if not @@isc@@(@@lsv@@) then warn(@@strblk@@) return end
if loadstring~=@@lsv@@ then warn(@@strblk@@) return end
local @@f@@=@@lsv@@(@@cat@@(@@out@@))
if @@f@@ then @@f@@() else warn(@@strwload@@) end
"""


_LV_LOADER = """-- luavault v1.1 best panel bot
local @@one@@=#"a"
local @@two@@=@@one@@+@@one@@
local @@Pw@@={}@@Pw@@[@@one@@]=@@two@@
for @@i@@=@@two@@,#"@@A32@@" do @@Pw@@[@@i@@]=@@Pw@@[@@i@@-@@one@@]*@@two@@ end
local @@chr@@=string.char
local @@cat@@=table.concat
local @@genv@@=(getgenv and getgenv()) or _G
local @@btt@@=@@genv@@["bit"..@@chr@@(__C51__)..@@chr@@(__C50__)] or _G["bit"..@@chr@@(__C51__)..@@chr@@(__C50__)]
local @@bx@@=@@btt@@.bxor
local @@ls@@=@@btt@@.lshift
local @@rs@@=@@btt@@.rshift
local @@bor@@=@@btt@@.bor
local @@sub@@=string.sub
local @@lsv@@=loadstring
local @@m16@@=__M16__
local @@m256@@=__M256__
local @@m64k@@=__M65536__
local @@m32@@=__M4294967296__
local @@c61@@=__C61__
local @@c29@@=__C29__
local @@c17@@=__C17__
local @@c73@@=__C73__
local @@cinv@@=__CINV__
local @@c7@@=__C7__
local @@c8@@=__C8__
local @@s3@@=__S3__
local @@s4@@=__S4__
local @@s5@@=__S5__
local @@s8@@=__S8__
local @@s13@@=__S13__
local @@s16@@=__S16__
local @@s17@@=__S17__
local @@s24@@=__S24__
local @@lcgm@@=__LCGM__
local @@lcgt@@=__LCGT__
local @@m257@@=__M257__
local @@alpha@@="abcdefghijklmnop"
local @@lut@@={}
for @@i@@=@@one@@,#@@alpha@@ do @@lut@@[@@sub@@(@@alpha@@,@@i@@,@@i@@)]=@@i@@-@@one@@ end
local @@mul@@=function(@@aa@@,@@bb@@)
local @@al@@=@@aa@@%@@m64k@@
local @@ah@@=(@@aa@@-@@al@@)/@@m64k@@
local @@bl@@=@@bb@@%@@m64k@@
local @@bh@@=(@@bb@@-@@bl@@)/@@m64k@@
local @@ll@@=@@al@@*@@bl@@
local @@mid@@=(@@al@@*@@bh@@+@@ah@@*@@bl@@)%@@m64k@@
return (@@ll@@+@@mid@@*@@m64k@@)%@@m32@@
end
local @@decp@@=function(@@tbl@@,@@sd@@)
local @@st@@=@@sd@@
local @@st2@@=@@bx@@(@@sd@@,__C9E__)
local @@pc@@=@@bx@@(@@rs@@(@@sd@@,@@s13@@),__C90__)%@@m256@@
local @@pp@@=@@bx@@(@@rs@@(@@sd@@,__S21__),__C53__)%@@m256@@
local @@out@@={}
for @@i@@=@@one@@,#@@tbl@@ do
local @@c@@=@@tbl@@[@@i@@]
@@st@@=@@bx@@(@@st@@,@@ls@@(@@st@@,@@s13@@))
@@st@@=@@bx@@(@@st@@,@@rs@@(@@st@@,@@s17@@))
@@st@@=@@bx@@(@@st@@,@@ls@@(@@st@@,@@s5@@))
@@st2@@=@@mul@@(@@st2@@,@@lcgm@@)
@@st2@@=(@@st2@@+@@lcgt@@+@@pc@@*@@m257@@)%@@m32@@
@@st2@@=@@bx@@(@@st2@@,@@rs@@(@@st@@,@@s16@@))
@@st2@@=@@bx@@(@@st2@@,@@ls@@(@@st2@@,@@s13@@))
@@st2@@=@@bx@@(@@st2@@,@@rs@@(@@st2@@,@@s17@@))
@@st2@@=@@bx@@(@@st2@@,@@ls@@(@@pc@@,@@s8@@))
local @@kb@@=@@bx@@(@@bx@@(@@rs@@(@@st@@,@@s16@@),@@rs@@(@@st@@,@@s8@@)),@@bx@@(@@rs@@(@@st2@@,@@s24@@),@@rs@@(@@st2@@,@@s3@@)))%@@m256@@
local @@posb@@=(@@i@@*@@c61@@+@@rs@@(@@i@@,@@s4@@)+@@pp@@)%@@m256@@
local @@r@@=(@@i@@%@@c7@@)+@@one@@
local @@ad@@=(@@pc@@*@@c29@@+@@c17@@)%@@m256@@
local @@x@@=@@bx@@(@@c@@,@@pp@@)
@@x@@=(@@x@@-@@ad@@)%@@m256@@
@@x@@=@@bor@@(@@rs@@(@@x@@,@@r@@),@@ls@@(@@x@@,@@c8@@-@@r@@))%@@m256@@
@@x@@=((@@x@@-@@c73@@)*@@cinv@@)%@@m256@@
local @@p@@=@@bx@@(@@bx@@(@@x@@,@@kb@@),@@posb@@)%@@m256@@
@@out@@[@@i@@]=@@p@@
@@pp@@=@@p@@
@@pc@@=@@c@@
end
return @@out@@
end
local @@decs@@=function(@@ss@@)
local @@oo@@=""
for @@i@@=@@one@@,#@@ss@@,@@two@@ do @@oo@@=@@oo@@..@@chr@@(@@lut@@[@@sub@@(@@ss@@,@@i@@,@@i@@)]*@@m16@@+@@lut@@[@@sub@@(@@ss@@,@@i@@+@@one@@,@@i@@+@@one@@)]) end
return @@oo@@
end
local @@s2f@@=function(@@ssd@@)
local @@tsd@@=@@bx@@(@@ssd@@,__S2A__)
@@tsd@@=@@mul@@(@@tsd@@,__S2B__)
@@tsd@@=@@bor@@(@@ls@@(@@tsd@@,@@s13@@),@@rs@@(@@tsd@@,__S19__))
@@tsd@@=@@bx@@(@@tsd@@,@@rs@@(@@tsd@@,@@s16@@))
return @@bor@@(@@tsd@@,@@one@@)
end
local @@isc@@=function(@@fn@@)
if @@fn@@==nil then return true end
local @@di@@=(debug and debug.info) or (@@genv@@.debug and @@genv@@.debug.info)
if @@di@@==nil then return true end
local @@dbl@@=function() end
local @@okq@@,@@sq@@=pcall(@@di@@,@@dbl@@,"s")
if @@okq@@ and @@sq@@=="[C]" then return false end
local @@okv@@,@@srcv@@=pcall(@@di@@,@@fn@@,"s")
if not @@okv@@ or @@srcv@@==nil then return true end
return @@srcv@@=="[C]"
end
local @@fnv0@@=__FNV0__
local @@pml@@=__PRIMELO__
local @@pmh@@=__PRIMEHI__
local @@strblk@@=@@decs@@("__STRBLK__")
local @@strwconn@@=@@decs@@("__STRWCONN__")
local @@strwbad@@=@@decs@@("__STRWBAD__")
local @@strwsess@@=@@decs@@("__STRWSESS__")
local @@strwload@@=@@decs@@("__STRWLOAD__")
local @@strsvc@@=@@decs@@("__STRSVC__")
local @@strana@@=@@decs@@("__STRANA__")
local @@strply@@=@@decs@@("__STRPLY__")
local @@strauth@@=@@decs@@("__STRAUTH__")
local @@strbcnu@@=@@decs@@("__STRBCNU__")
local @@strunk@@=@@decs@@("__STRUNK__")
local @@key@@=@@decs@@("__KEYBLOB__")
local @@hsvc@@=game:GetService(@@strsvc@@)
local @@ga@@=""
local @@gb@@=""
local @@gc@@=""
pcall(function() if gethwid then @@ga@@=tostring(gethwid()) end end)
pcall(function() local @@svc@@=game:GetService(@@strana@@) if @@svc@@ then @@gb@@=tostring(@@svc@@:GetClientId()) end end)
pcall(function() local @@plr@@=game:GetService(@@strply@@).LocalPlayer if @@plr@@ and @@plr@@.UserId then @@gc@@=tostring(@@plr@@.UserId) end end)
local @@sig@@=@@ga@@.."|"..@@gb@@.."|"..@@gc@@
local @@non@@=""
pcall(function() @@non@@=tostring(@@hsvc@@:GenerateGUID(false)) end)
if @@non@@=="" then @@non@@=@@sig@@..tostring(os.time())..tostring(os.clock()) end
local @@exname@@=@@strunk@@
pcall(function() if identifyexecutor then @@exname@@=tostring(identifyexecutor()) end end)
local @@url@@=@@strauth@@..@@key@@.."&hwid="..@@hsvc@@:UrlEncode(@@sig@@).."&nonce="..@@hsvc@@:UrlEncode(@@non@@).."&ts="..tostring(os.time()).."&exec="..@@hsvc@@:UrlEncode(@@exname@@)
local @@resp@@=""
pcall(function() @@resp@@=game:HttpGet(@@url@@) end)
if type(@@resp@@)~="string" or @@resp@@=="" then warn(@@strwconn@@) return end
local @@nl@@=string.find(@@resp@@,@@chr@@(__C10__),@@one@@,true)
if not @@nl@@ then warn(@@strwbad@@) return end
local @@head@@=@@sub@@(@@resp@@,@@one@@,@@nl@@-@@one@@)
local @@parts@@={}
for @@part@@ in string.gmatch(@@head@@,"[^|]+") do @@parts@@[#@@parts@@+@@one@@]=@@part@@ end
local @@pl@@=@@sub@@(@@resp@@,@@nl@@+@@one@@)
if @@parts@@[@@one@@]~=("LV"..@@chr@@(__C49__)) or @@parts@@[@@two@@+@@one@@]~=@@non@@ then warn(@@strwsess@@) return end
if @@parts@@[@@two@@]~=@@chr@@(__C49__) then warn(@@pl@@) return end
local @@seed@@=tonumber(@@parts@@[@@two@@+@@two@@+@@one@@])
local @@tok@@=@@parts@@[@@two@@+@@two@@+@@two@@]
local @@want@@=tonumber(@@parts@@[@@two@@+@@two@@+@@two@@+@@one@@])
local @@bcn@@=function(@@reason@@)
pcall(function() local @@bu@@=@@strbcnu@@..@@key@@.."&hwid="..@@hsvc@@:UrlEncode(@@sig@@).."&nonce="..@@hsvc@@:UrlEncode(@@non@@).."&ts="..tostring(os.time()).."&reason="..@@reason@@.."&token="..@@tok@@.."&exec="..@@hsvc@@:UrlEncode(@@exname@@) game:HttpGet(@@bu@@) end)
end
if not @@isc@@(@@lsv@@) then @@bcn@@("dump") warn(@@strblk@@) return end
local @@seedb@@=@@s2f@@(@@seed@@)
local @@tbl@@={}
for @@i@@=@@one@@,#@@pl@@,@@two@@ do @@tbl@@[#@@tbl@@+@@one@@]=@@lut@@[@@sub@@(@@pl@@,@@i@@,@@i@@)]*@@m16@@+@@lut@@[@@sub@@(@@pl@@,@@i@@+@@one@@,@@i@@+@@one@@)] end
local @@mid@@=@@decp@@(@@tbl@@,@@seedb@@)
local @@ptbl@@=@@decp@@(@@mid@@,@@seed@@)
local @@out@@={}
for @@i@@=@@one@@,#@@ptbl@@ do @@out@@[@@i@@]=@@chr@@(@@ptbl@@[@@i@@]) end
local @@src@@=@@cat@@(@@out@@)
local @@hh@@=@@fnv0@@
for @@i@@=@@one@@,#@@src@@ do
@@hh@@=@@bx@@(@@hh@@,string.byte(@@src@@,@@i@@))
local @@al@@=@@hh@@%@@m64k@@
local @@ah@@=@@hh@@-@@al@@
@@ah@@=@@ah@@/@@m64k@@
@@hh@@=(@@al@@*@@pml@@+((@@al@@*@@pmh@@+@@ah@@*@@pml@@)%@@m64k@@)*@@m64k@@)%@@m32@@
end
if @@hh@@~=@@want@@ then @@bcn@@("tamper") warn(@@strblk@@) return end
if loadstring~=@@lsv@@ then @@bcn@@("dump") warn(@@strblk@@) return end
local @@f@@=@@lsv@@(@@src@@)
if @@f@@ then @@f@@() else warn(@@strwload@@) end
"""


def _lv_consts(txt):
    return (txt
        .replace("__C51__", _lv_expr(51))
        .replace("__C50__", _lv_expr(50))
        .replace("__C10__", _lv_expr(10))
        .replace("__C49__", _lv_expr(49))
        .replace("__FNV0__", _lv_expr(2166136261))
        .replace("__PRIMELO__", _lv_expr(403))
        .replace("__PRIMEHI__", _lv_expr(256))
        .replace("__M65536__", _lv_expr(65536))
        .replace("__M4294967296__", _lv_expr(4294967296))
        .replace("__S13__", _lv_expr(13))
        .replace("__S17__", _lv_expr(17))
        .replace("__S5__", _lv_expr(5))
        .replace("__M16__", _lv_expr(16))
        .replace("__S16__", _lv_expr(16))
        .replace("__S8__", _lv_expr(8))
        .replace("__M256__", _lv_expr(256))
        .replace("__C9E__", _lv_expr(2654435769))
        .replace("__C90__", _lv_expr(90))
        .replace("__C53__", _lv_expr(53))
        .replace("__C61__", _lv_expr(61))
        .replace("__C29__", _lv_expr(29))
        .replace("__C17__", _lv_expr(17))
        .replace("__C73__", _lv_expr(73))
        .replace("__CINV__", _lv_expr(13))
        .replace("__C7__", _lv_expr(7))
        .replace("__C8__", _lv_expr(8))
        .replace("__S3__", _lv_expr(3))
        .replace("__S4__", _lv_expr(4))
        .replace("__S19__", _lv_expr(19))
        .replace("__S21__", _lv_expr(21))
        .replace("__S24__", _lv_expr(24))
        .replace("__M257__", _lv_expr(257))
        .replace("__LCGM__", _lv_expr(1664525))
        .replace("__LCGT__", _lv_expr(1013904223))
        .replace("__S2A__", _lv_expr(2246822507))
        .replace("__S2B__", _lv_expr(3266489909))
        .replace("__A32__", "a" * 32)
        .replace("@@A32@@", "a" * 32))


def _lv_present(code, key_str):
    code = str(code or "")
    lvl = 0
    while ("]" + ("=" * lvl) + "]") in code:
        lvl += 1
    ob = "[" + ("=" * lvl) + "["
    cb = "]" + ("=" * lvl) + "]"
    k = "".join(ch for ch in str(key_str or "") if ch.isalnum() or ch in "-_")
    q = chr(34)
    parts = ["local script = " + ob + code + cb,
             "local key = " + q + k + q,
             "local obf = " + q + "luavault v1.1" + q,
             "loadstring(script)()"]
    return chr(10).join(parts) + chr(10)


def _lv_strblob(s):
    return _lv_letters(str(s).encode("utf-8"))


def _lv_wrap(chunk, key_str):
    chunk = str(chunk or "")
    hdr = "-- luavault v1.1 best panel bot"
    if chunk.startswith(hdr):
        chunk = chunk[len(hdr):].lstrip("\n")
    else:
        chunk = chunk.lstrip("\n")
    lvl = 0
    while ("]" + ("=" * lvl) + "]") in chunk:
        lvl += 1
    ob = "[" + ("=" * lvl) + "["
    cb = "]" + ("=" * lvl) + "]"
    k = "".join(ch for ch in str(key_str or "") if ch.isalnum() or ch in "-_")
    q = chr(34)
    if not chunk.endswith("\n"):
        chunk += "\n"
    parts = [hdr,
             "local script = " + ob + chr(10) + chunk + cb,
             "local key = " + q + k + q,
             "local obf = " + q + "luavault v1.1" + q,
             "loadstring(script)()"]
    return chr(10).join(parts) + chr(10)


def _lv_fnv(data):
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def _lv_token(key, nonce, hwid_hash):
    secret = hashlib.sha256(("lvbeacon|" + BOT_API_KEY).encode("utf-8")).hexdigest()
    return hmac.new(secret.encode("utf-8"), (str(key) + "|" + str(nonce) + "|" + str(hwid_hash)).encode("utf-8"), hashlib.sha256).hexdigest()[:32]

def _lv_encrypt(code, key, hwid_hash, nonce=""):
    seed = _lv_seed(key, hwid_hash, nonce)
    enc = _lv_enc_bytes(_lv_present(code, key).encode("utf-8"), seed)
    txt = (_LV_STUB.replace("__SEED__", _lv_expr(seed)).replace("__BLOB__", _lv_letters(enc))
           .replace("__STRBLK__", _lv_strblob("https://blocked"))
           .replace("__STRWLOAD__", _lv_strblob("luavault: loadstring failed")))
    return _lv_wrap(_lv_apply(_lv_consts(txt), _lv_names()), key)



def _lv_loader(key):
    txt = (_LV_LOADER.replace("__KEYBLOB__", _lv_letters(str(key or "").encode("utf-8")))
           .replace("__STRBLK__", _lv_strblob("https://blocked"))
           .replace("__STRWCONN__", _lv_strblob("luavault: connection failed, run again"))
           .replace("__STRWBAD__", _lv_strblob("luavault: bad response, run again"))
           .replace("__STRWSESS__", _lv_strblob("luavault: session mismatch, run again"))
           .replace("__STRWLOAD__", _lv_strblob("luavault: loadstring failed"))
           .replace("__STRSVC__", _lv_strblob("HttpService"))
           .replace("__STRANA__", _lv_strblob("RbxAnalyticsService"))
           .replace("__STRPLY__", _lv_strblob("Players"))
           .replace("__STRAUTH__", _lv_strblob("https://luavalut-auth.vercel.app/api/auth?key="))
           .replace("__STRBCNU__", _lv_strblob("https://luavalut-auth.vercel.app/api/beacon?key="))
           .replace("__STRUNK__", _lv_strblob("unknown")))
    return _lv_wrap(_lv_apply(_lv_consts(txt), _lv_names()), key)



@app.get("/api/auth")
def api_auth(request: Request, key: str = "", hwid: str = "", nonce: str = "", ts: str = "", exec: str = ""):
    now = now_ts()
    key = str(key or "").strip().upper()
    nonce = str(nonce or "")
    signals = str(hwid or "")[:512]
    hwid_hash = hashlib.sha256(signals.encode("utf-8", "ignore")).hexdigest() if signals else ""

    def frame(ok, body, seed=0, token="0", csum=0):
        return PlainTextResponse("LV1|" + ("1" if ok else "0") + "|" + nonce + "|" + str(now) + "|" + str(int(seed)) + "|" + str(token) + "|" + str(int(csum)) + chr(10) + str(body), headers={"Cache-Control": "no-store"})

    def fail(msg):
        return frame(False, msg, 0)

    if len(nonce) < 8 or len(nonce) > 128:
        return fail("luavault: invalid request")
    try:
        ts_int = int(ts)
    except Exception:
        return fail("luavault: invalid request")
    if abs(now - ts_int) > 120:
        return fail("luavault: stale request")
    if len(_LV_NONCES) > 5000:
        for _n, _e in list(_LV_NONCES.items()):
            if _e <= now:
                del _LV_NONCES[_n]
    if _LV_NONCES.get(nonce, 0) > now:
        return fail("luavault: replay detected")
    _LV_NONCES[nonce] = now + 300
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
        if hwid_hash and not record.get("trial"):
            bound = record.get("hwid_hash")
            if bound and bound != hwid_hash and "delta" not in str(exec or "").strip().lower():
                return fail("luavault: HWID mismatch")
            if not _hwid_admit(record, hwid_hash):
                return fail("luavault: HWID mismatch")
        if hwid_hash:
            record["activations"] = int(record.get("activations", 0) or 0) + 1
            save_all()
    seed = _lv_seed(key, hwid_hash, nonce)
    _presented = _lv_present(script["code"], key)
    _csum = _lv_fnv(_presented.encode("utf-8"))
    _token = _lv_token(key, nonce, hwid_hash)
    _LV_TOKENS[_token] = (key, hwid_hash, now + 600)
    blob = _lv_letters(_lv_enc_bytes(_presented.encode("utf-8"), seed))
    return frame(True, blob, seed, _token, _csum)


@app.get("/api/beacon")
def api_beacon(key: str = "", hwid: str = "", nonce: str = "", ts: str = "", reason: str = "", token: str = "", exec: str = ""):
    now = now_ts()
    key = str(key or "").strip().upper()

    def no():
        return PlainTextResponse("no", headers={"Cache-Control": "no-store"})

    ent = _LV_TOKENS.get(str(token or ""))
    if not ent:
        return no()
    bkey, bhwid, exp = ent
    if exp <= now or bkey != key:
        return no()
    try:
        if abs(now - int(ts)) > 120:
            return no()
    except Exception:
        return no()
    signals = str(hwid or "")[:512]
    hh = hashlib.sha256(signals.encode("utf-8", "ignore")).hexdigest() if signals else ""
    if hh and bhwid and hh != bhwid:
        return no()
    if reason not in ("dump", "tamper"):
        return no()
    with _LOCK:
        record = KEYS_DB.get(key)
        if record is None or record.get("trial"):
            return no()
        if reason == "dump":
            record["blacklisted"] = True
            BLACKLIST.add(key)
        else:
            marks = [t for t in (record.get("tamper_marks") or []) if now - float(t) < 600]
            marks.append(now)
            record["tamper_marks"] = marks
            if len(marks) >= 3:
                record["blacklisted"] = True
                BLACKLIST.add(key)
        save_all()
    return PlainTextResponse("ok", headers={"Cache-Control": "no-store"})


@app.get("/api/raw")
def api_raw(key: str = "", hwid: str = "", exec: str = ""):
    def fail(msg):
        return PlainTextResponse(warn_lua(msg), headers={"Cache-Control": "no-store"})

    key = str(key or "").strip().upper()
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
        try:
            _body = _lv_loader(key)
        except Exception:
            _body = _lv_encrypt(script["code"], key, record.get("hwid_hash") or hwid_hash)
        return PlainTextResponse(_body, headers={"Cache-Control": "no-store"})


@app.get("/raw/{slug}", response_class=PlainTextResponse)
def raw_script(slug: str):
    _slug, script = find_script(slug)
    if script is None:
        return PlainTextResponse(warn_lua("luavault: invalid script"), headers={"Cache-Control": "no-store"})
    with _LOCK:
        script["views"] = int(script.get("views", 0) or 0) + 1
    try:
        _body = _lv_encrypt(script["code"], _slug, "")
    except Exception:
        _body = script["code"]
    return PlainTextResponse(_body, headers={"Cache-Control": "no-store"})


@app.post("/api/upload", dependencies=[Depends(require_api_key)])
def api_upload(payload: dict = Body(...), request: Request = None):
    name = str(payload.get("name") or "script").strip()
    owner_id = str(payload.get("owner_id") or "")
    code = str(payload.get("code") or "")
    custom = clean_slug(payload.get("slug") or "")
    if custom and not all(c.isalnum() or c in "-_" for c in custom):
        raise HTTPException(status_code=400, detail="Invalid slug")
    slug = custom or "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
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

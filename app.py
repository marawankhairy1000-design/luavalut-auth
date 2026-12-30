"""
موقع استضافة سكربتات Lua على Vercel — ملف واحد بس.

السكربت الأساسي بتاعك جوه الملف ده في BUILT_IN_SCRIPTS
وحط كودك مكان الكود التجريبي تحت.
رابطه الثابت:  https://luavalut-auth.vercel.app/raw/main
"""

import os
import secrets
import string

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
    code: str = Field(..., min_length=1, max_length=2_000_000)


def require_api_key(x_api_key: str = Header(default="")):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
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
    return make_loadstring("main", request)


@app.get("/raw/{slug}", response_class=PlainTextResponse)
def raw_script(slug: str, request: Request):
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
    slug = "".join(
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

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

import base64
import html
import ipaddress
import math
import random
import re
import secrets as _secrets
import zlib

from fastapi import Body, Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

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
    return 'script_key = "YOUR_KEY"\nloadstring(game:HttpGet("%s/api/raw?key=YOUR_KEY"))()' % (base_url(request),)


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


AUTH_HMAC_SECRET = "944040c5fb738972d5eff405b77cc042da4126754e1cc51a1cb9527e9157e00b"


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


_OP_N = max(_OPS.values())


_OP_ARITY = {
    1: 1, 2: 0, 3: 1, 4: 1, 5: 1, 6: 1, 7: 1, 8: 1, 9: 1, 10: 0,
    11: 1, 12: 0, 13: 2, 14: 0, 15: 0, 16: 1, 17: 1, 18: 3, 19: 2,
    20: 0, 21: 1, 22: 1, 23: 1, 24: 1, 25: 0, 26: 0, 27: 0, 28: 0,
    29: 0, 30: 0, 31: 0, 32: 0, 33: 0, 34: 0, 35: 0, 36: 0, 37: 0,
    38: 0, 39: 1, 40: 0, 41: 0, 42: 0, 43: 0, 44: 0, 45: 0, 46: 4,
    47: 4, 48: 3, 49: 0, 50: 2, 51: 1, 52: 0, 53: 0, 54: 0, 55: 0,
    56: 2, 57: 0,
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
            if _secrets.randbelow(100) < 50:
                _pick = _secrets.randbelow(100)
                if _pick < 45:
                    self.emit(_OPS["LOADK"], self.obf.const(("s", "")))
                elif _pick < 70:
                    self.emit(_OPS["LOADK"], self.obf.const(("s", _junk_word())))
                elif _pick < 85:
                    self.emit(_OPS["LOADK"], self.obf.const(("n", _secrets.randbelow(100000) / 7)))
                elif _pick < 95:
                    self.emit(_OPS["LOADK"], self.obf.const(("b", bool(_secrets.randbelow(2)))))
                else:
                    self.emit(_OPS["LOADNIL"])
                self.emit(_OPS["POP"])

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


def _xs32_step(st):
    # v2: splitmix-style nonlinear step with extra mixing rounds
    st = (st + 2654435769) & 0xFFFFFFFF
    st ^= st >> 16
    st = (st * 0x85EBCA6B) & 0xFFFFFFFF
    st ^= st >> 13
    st = (st * 0x27D4EB2F) & 0xFFFFFFFF
    st ^= st >> 15
    st = (st * 0xC2B2AE35) & 0xFFFFFFFF
    st ^= st >> 16
    st = (st * 0x165667B1) & 0xFFFFFFFF
    st ^= st >> 16
    return st & 0xFFFFFFFF


_JUNK_WORDS = [
    "alpha", "delta", "cache", "node", "buffer", "token", "stream", "index",
    "packet", "cipher", "vector", "signal", "orbit", "vertex", "phantom",
    "hidden", "module", "random", "secret", "velvet", "harbor", "quartz",
]


def _junk_word():
    if _secrets.randbelow(5) == 0:
        return "LV-" + "-".join("".join(_secrets.choice(string.ascii_uppercase + string.digits) for _ in range(4)) for _ in range(3))
    w = _secrets.choice(_JUNK_WORDS)
    suf = "".join(_secrets.choice(string.ascii_lowercase + string.digits) for _ in range(_secrets.randbelow(4)))
    return w + suf


def _fmix2(base, idx):
    return _xs32_step((_xs32_step(base & 0xFFFFFFFF) ^ idx) & 0xFFFFFFFF)


def _sbox_from(seed):
    v = _V3(seed & 0xFFFFFFFF)
    box = list(range(256))
    for i in range(255, 0, -1):
        j = v.step()[0] % (i + 1)
        box[i], box[j] = box[j], box[i]
    inv = [0] * 256
    for i, v in enumerate(box):
        inv[v] = i
    return box, inv


def _bind_derive(seed0, bs):
    s = seed0 & 0xFFFFFFFF
    for b in bs:
        s = _xs32_step((s ^ b) & 0xFFFFFFFF)
        s = _xs32_step((s ^ ((b * 31) & 0xFF)) & 0xFFFFFFFF)
        s = _xs32_step(s)
    for b in reversed(bs):
        s = _xs32_step((s ^ b) & 0xFFFFFFFF)
        s = _xs32_step((s ^ ((b * 31) & 0xFF)) & 0xFFFFFFFF)
        s = _xs32_step(s)
    return s


_RENAME_SKIP = {"_G", "_lv_hwid", "_lv_skey", "_lv_report"}


def _rename_map(src):
    toks = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", src)) - _RENAME_SKIP
    toks = {t for t in toks if (t.startswith("_") or any(ch.isdigit() for ch in t)) and not (t.startswith("__") and t.endswith("__"))}
    rng = _secrets.SystemRandom()
    mapping = {}
    used = set(toks)
    letters = string.ascii_letters
    for t in toks:
        while True:
            cand = "_" + "".join(rng.choice(letters) for _ in range(rng.randint(5, 9)))
            if cand not in used:
                used.add(cand)
                mapping[t] = cand
                break
    return mapping


def _apply_rename(src, mapping):
    if not mapping:
        return src
    pat = re.compile(r"\b(?:" + "|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)) + r")\b")
    return pat.sub(lambda mm: mapping[mm.group(0)], src)


def _rename_runtime(src):
    return _apply_rename(src, _rename_map(src))


def _rename_parts(parts):
    joined = "".join(t for c, t in parts if c)
    mapping = _rename_map(joined)
    return "".join(_apply_rename(t, mapping) if c else t for c, t in parts)


_M64 = (1 << 64) - 1


def _xs64_step(hi, lo):
    lo2 = lo + 0x7F4A7C15
    carry = 1 if lo2 > 0xFFFFFFFF else 0
    lo2 &= 0xFFFFFFFF
    hi2 = (hi + 0x9E3779B9 + carry) & 0xFFFFFFFF
    z = (hi2 << 32) | lo2
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    z ^= z >> 31
    return hi2, lo2, (z >> 32) & 0xFFFFFFFF, z & 0xFFFFFFFF


class _V3:
    """Byte/word stream mirroring the Lua _sxnext snippet exactly."""

    def __init__(self, seed32):
        self.hi = (seed32 ^ 2246822519) & 0xFFFFFFFF
        self.lo = ((seed32 ^ 3266489917) & 0xFFFFFFFF) ^ 668265263
        self.zb = []
        self.zi = 0

    def step(self):
        self.hi, self.lo, zh, zl = _xs64_step(self.hi, self.lo)
        return zh, zl

    def warmup(self, n):
        for _ in range(n):
            self.step()
        self.zb = []
        self.zi = 0

    def byte(self):
        if self.zi >= len(self.zb):
            zh, zl = self.step()
            self.zb = [(zh >> 24) & 255, (zh >> 16) & 255, (zh >> 8) & 255, zh & 255,
                       (zl >> 24) & 255, (zl >> 16) & 255, (zl >> 8) & 255, zl & 255]
            self.zi = 0
        b = self.zb[self.zi]
        self.zi += 1
        return b

    def reseed(self, ha, hb):
        self.hi = (self.hi ^ ha) & 0xFFFFFFFF
        self.lo = (self.lo ^ hb) & 0xFFFFFFFF
        self.step()
        self.step()
        self.zb = []
        self.zi = 0


_S64_LUA = 'local _mulx=function(ah,al,bh,bl)\nlocal aq=al%65536; local aw=(al-aq)/65536; local bq=bl%65536; local bw=(bl-bq)/65536\nlocal ae=ah%65536; local ar=(ah-ae)/65536; local be=bh%65536; local br=(bh-be)/65536\nlocal cq=aq*bq\nlocal cw=aq*bw+aw*bq+((cq/65536))//1\nlocal ce=aq*be+aw*bw+ae*bq+((cw/65536))//1\nlocal cr=aq*br+aw*be+ae*bw+ar*bq+((ce/65536))//1\nreturn (ce%65536)+(cr%65536)*65536,(cq%65536)+(cw%65536)*65536\nend\nlocal _xshr=function(hi,lo,n)\nif n<32 then return bit32.bxor(hi,bit32.rshift(hi,n)),bit32.bxor(lo,bit32.bor(bit32.rshift(lo,n),bit32.lshift(hi,32-n))) end\nreturn bit32.bxor(hi,bit32.rshift(lo,n-32)),lo\nend\nlocal _sxnext=function(_st)\nlocal lo=_st[2]+2135587861\nlocal hi=_st[1]+2654435769+((lo>=4294967296) and 1 or 0)\nlo=lo%4294967296; hi=hi%4294967296\n_st[1]=hi; _st[2]=lo\nlocal zh,zl=_xshr(hi,lo,30)\nzh,zl=_mulx(zh,zl,3210233709,484763065)\nzh,zl=_xshr(zh,zl,27)\nzh,zl=_mulx(zh,zl,2496678331,321982955)\nzh,zl=_xshr(zh,zl,31)\nreturn zh,zl\nend\n'


_LA16 = "abcdefghijklmnop"


def _enc_letters(bs):
    return "".join(_LA16[b >> 4] + _LA16[b & 15] for b in bs)


def _enc_words(ws):
    return "".join("".join(_LA16[(w >> s) & 15] for s in (28, 24, 20, 16, 12, 8, 4, 0)) for w in ws)


_DIGIT_PRE = (
    'local _ZkOne=#"a"\n'
    'local _ZkTwo=#"aa"\n'
    'local _ZkPw={}\n'
    '_ZkPw[_ZkOne]=_ZkTwo\n'
    'for _ZkI=_ZkTwo,#"' + "a" * 32 + '" do _ZkPw[_ZkI]=_ZkPw[_ZkI-_ZkOne]*_ZkTwo end\n'
)


def _const_expr(v):
    if v == 0:
        return '#""'
    if v == 1:
        return "_ZkOne"
    if v == 2:
        return "_ZkTwo"
    if v <= 31:
        return '#"' + "a" * v + '"'
    terms = []
    b = 0
    while (1 << b) <= v:
        if v & (1 << b):
            terms.append("_ZkOne" if b == 0 else '_ZkPw[#"' + "a" * b + '"]')
        b += 1
    return terms[0] if len(terms) == 1 else "(" + "+".join(terms) + ")"


def _digit_name(i):
    s = ""
    i += 1
    while i > 0:
        i, r = divmod(i - 1, 26)
        s = chr(97 + r) + s
    return s + "q"


_DIGIT_RE = re.compile(r"0[xX][0-9a-fA-F]+|\d+\.\d+(?:[eE][+-]?\d+)?|\d+(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?")


def _digitize(src):
    vals = {}
    order = []

    def _name(v):
        if v not in vals:
            vals[v] = _digit_name(len(order))
            order.append(v)
        return "_ZkC." + vals[v]

    def _num_expr(tok):
        if tok[:2].lower() == "0x":
            return _name(int(tok, 16))
        if "." in tok or "e" in tok or "E" in tok:
            from fractions import Fraction
            fr = Fraction(tok)
            return "(" + _name(fr.numerator) + "/" + _name(fr.denominator) + ")"
        return _name(int(tok))

    out = []
    i = 0
    n = len(src)
    prev = ""
    while i < n:
        c = src[i]
        if c == "-" and i + 1 < n and src[i + 1] == "-":
            j = i + 2
            if j < n and src[j] == "[":
                k = j + 1
                while k < n and src[k] == "=":
                    k += 1
                if k < n and src[k] == "[":
                    lvl = k - j - 1
                    endmark = "]" + "=" * lvl + "]"
                    e = src.find(endmark, k + 1)
                    i = n if e == -1 else e + len(endmark)
                    out.append(" ")
                    prev = " "
                    continue
            e = src.find("\n", i)
            i = n if e == -1 else e
            out.append(" ")
            prev = " "
            continue
        if c == "[":
            k = i + 1
            while k < n and src[k] == "=":
                k += 1
            if k < n and src[k] == "[":
                lvl = k - i - 1
                endmark = "]" + "=" * lvl + "]"
                e = src.find(endmark, k + 1)
                e = n if e == -1 else e + len(endmark)
                out.append(src[i:e])
                prev = "]"
                i = e
                continue
            out.append(c)
            prev = c
            i += 1
            continue
        if c == '"' or c == "'":
            q = c
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == q:
                    j += 1
                    break
                j += 1
            out.append(src[i:j])
            prev = q
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            if prev and (prev.isalnum() or prev == "_"):
                out.append(c)
                prev = c
                i += 1
                continue
            mm = _DIGIT_RE.match(src, i)
            if mm and not (mm.end() < n and src[mm.end()] == "." and src[mm.end() + 1].isdigit()) and not (mm.end() < n and src[mm.end():mm.end() + 2] == ".."):
                out.append(_num_expr(mm.group(0)))
                prev = "x"
                i = mm.end()
                continue
        out.append(c)
        prev = c
        i += 1
    body = "".join(out)
    if not order:
        return body
    pre = [_DIGIT_PRE]
    pre.append("local _ZkC={" + ",".join(vals[v] + "=" + _const_expr(v) for v in order) + "}\n")
    return "".join(pre) + body


def _build_vm_chunk(protos, pool, seed_extra=None):
    key = _secrets.token_bytes(16)
    seed0 = (int.from_bytes(key[:4], "little") ^ 0x9E3779B9) & 0xFFFFFFFF
    if seed_extra:
        seed0 = _bind_derive(seed0, seed_extra.encode("utf-8", "ignore"))
    _pool_sb, _ = _sbox_from(seed0 ^ 0x504F4F4C)
    _code_sb, _ = _sbox_from(seed0 ^ 0x434F4445)
    pool_enc = []
    pool_strs = []
    _order = list(range(len(pool)))
    _secrets.SystemRandom().shuffle(_order)
    _pmap = [0] * len(pool)
    for _phys, _log in enumerate(_order):
        _pmap[_log] = _phys + 1
    _pool_prev_h = 0
    for _phys, _log in enumerate(_order):
        entry = pool[_log]
        kind, val = entry
        if kind == "s":
            _rawb = val.encode("utf-8") if isinstance(val, str) else val
            _frags = []
            _pos = 0
            _rngf = _secrets.SystemRandom()
            while _pos < len(_rawb):
                _ln = min(_rngf.randint(1, 7), len(_rawb) - _pos)
                _frags.append(bytes([_ln]) + _rawb[_pos:_pos + _ln])
                _pos += _ln
            plain = b"s" + b"".join(_frags) + b"\x00"
        elif kind == "n":
            plain = b"n" + repr(val).encode("ascii")
        elif kind == "b":
            plain = b"t" if val else b"f"
        else:
            plain = b"N"
        seed = _fmix2((seed0 ^ _pool_prev_h ^ (((_phys + 1) * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF, _phys + 1)
        _v = _V3(seed & 0xFFFFFFFF)
        _v.warmup(21)
        _encb = bytearray()
        for _b in plain:
            _zh, _zl = _v.step()
            _xb = _b ^ (_zh >> 24) ^ ((_zl >> 8) & 0xFF) ^ ((_zh >> 16) & 0xFF) ^ (_zl >> 24)
            _xb = _pool_sb[_xb]
            _rr = ((_zl >> 16) % 7) + 1
            _encb.append(((_xb << _rr) | (_xb >> (8 - _rr))) & 0xFF)
        enc = bytes(_encb)
        pool_enc.append(enc)
        _pool_prev_h = 5381
        for _pb in enc:
            _pool_prev_h = ((_pool_prev_h * 33) + _pb) & 0xFFFFFFFF
        pool_strs.append('"' + _enc_letters(enc) + '"')
    code_enc_all = []
    _code_flat = []
    _meta_flat = []
    _ph = 5381
    for _encb in pool_enc:
        for _bb in _encb:
            _ph = ((_ph * 33) + _bb) & 0xFFFFFFFF
    _chain = seed0
    for pidx, pr in enumerate(protos):
        seed = _fmix2((_chain ^ _ph ^ (((pidx + 1) * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF, pidx + 1)
        _v = _V3(seed & 0xFFFFFFFF)
        _v.warmup(13)
        _perm_src = list(pr["code"])
        _pcode = list(_perm_src)
        _pv3 = _V3((seed ^ 0x4F5050) & 0xFFFFFFFF)
        _pvals = list(range(1, _OP_N + 1))
        for _pi2 in range(_OP_N - 1, 0, -1):
            _pj = _pv3.step()[0] % (_pi2 + 1)
            _pvals[_pi2], _pvals[_pj] = _pvals[_pj], _pvals[_pi2]
        _wi = 0
        while _wi < len(_perm_src):
            _opv = _perm_src[_wi]
            if _opv not in _OP_ARITY:
                raise _CompileError("bad opcode walk")
            if _opv == 50:
                _width = 3 + 2 * _perm_src[_wi + 2]
            else:
                _width = 1 + _OP_ARITY[_opv]
            _pcode[_wi] = _pvals[_opv - 1]
            _wi += _width
        if _wi != len(_perm_src):
            raise _CompileError("opcode walk desync")
        enc = []
        _prevw = 0
        _prevc = 0
        for _pos, raw in enumerate(_pcode, start=1):
            _rv = raw & 0xFFFFFFFF
            _zh, _zl = _v.step()
            _x = (_rv ^ _zh ^ _zl ^ _prevw ^ _prevc) & 0xFFFFFFFF
            _x = _code_sb[_x & 0xFF] | (_code_sb[(_x >> 8) & 0xFF] << 8) | (_code_sb[(_x >> 16) & 0xFF] << 16) | (_code_sb[(_x >> 24) & 0xFF] << 24)
            _rr = ((_zh >> 16) % 31) + 1
            _evw = ((_x << _rr) | (_x >> (32 - _rr))) & 0xFFFFFFFF
            enc.append(_evw)
            _prevc = _evw
            _prevw = _rv
        _chain = _V3((seed ^ _prevw) & 0xFFFFFFFF).step()[0]
        code_enc_all.append(enc)
        _code_flat.append(len(enc))
        _code_flat.extend(enc)
        _hh = 5381
        for _v in _pcode:
            _hh = ((_hh * 33) + (_v & 0xFFFFFFFF)) & 0xFFFFFFFF
        _mv3 = _V3((seed ^ 0x4D455441) & 0xFFFFFFFF)
        _m1 = _mv3.step()[0]
        _m2 = _mv3.step()[0]
        _m3 = _mv3.step()[0]
        _m4 = _mv3.step()[0]
        _meta_flat.append((pr["nparams"] ^ _m1) & 0xFFFFFFFF)
        _meta_flat.append((pr["isvararg"] ^ _m2) & 0xFFFFFFFF)
        _meta_flat.append((pr["maxslots"] ^ _m3) & 0xFFFFFFFF)
        _meta_flat.append((_hh ^ _m4) & 0xFFFFFFFF)
    h = 5381
    for enc in pool_enc:
        for b in enc:
            h = ((h * 33) + b) & 0xFFFFFFFF
    for enc in code_enc_all:
        for v in enc:
            h = ((h * 33) + v) & 0xFFFFFFFF
    h2 = 5381
    _n2 = 0
    for enc in pool_enc:
        for _bb in enc:
            _n2 += 1
            h2 = ((h2 * 131) + _bb + _n2) & 0xFFFFFFFF
    for enc in code_enc_all:
        for v in enc:
            _n2 += 1
            h2 = ((h2 * 131) + (v & 0xFFFFFFFF) + _n2) & 0xFFFFFFFF
    header = "-- luavalut-protect\n"
    _vals = list(_OPS.values())
    _secrets.SystemRandom().shuffle(_vals)
    _ops2 = dict(zip(_OPS.keys(), _vals))
    _perm = [0] * (max(_OPS.values()) + 1)
    for _nm, _canon in _OPS.items():
        _perm[_canon] = _ops2[_nm]
    runtime = _vm_runtime_template(_ops2)
    runtime = runtime.replace("__CHECKSUM__", str(h))
    runtime = runtime.replace("__CHECKSUM2__", str(h2))
    runtime = runtime.replace("__LVSHA__", _LV_SHA_LUA)
    runtime = runtime.replace("__BINDHASH__", ("2" if "|" in seed_extra else "1") if seed_extra else "0")
    runtime = runtime.replace("__BINDID__", str(_bind_derive(1819689577, ("lvbind|" + seed_extra.split("|")[0]).encode("utf-8", "ignore")) if seed_extra else 0))
    runtime = runtime.replace("bit32.", "_bxr.")
    runtime = _rename_runtime(runtime)
    runtime = runtime.replace("__OPREM__", _enc_words(_perm[1:]))
    runtime = runtime.replace("__OPLIST__", ",".join(str(x) for x in range(1, _OP_N + 1)))
    runtime = runtime.replace("__POOL__", ",".join(pool_strs))
    runtime = runtime.replace("__POOLPERM__", _enc_words(_pmap))
    runtime = runtime.replace("__CODE__", _enc_words(_code_flat))
    runtime = runtime.replace("__META__", _enc_words(_meta_flat))
    runtime = runtime.replace("__KEY__", _enc_letters(key))
    runtime = _digitize(runtime)
    return header + runtime


def _vm_runtime_template(ops=None):
    r = _VM_RUNTIME.replace("__S64LUA__", _S64_LUA)
    for name, num in (ops or _OPS).items():
        r = r.replace("__OP_" + name + "__", str(num))
    _used = set((ops or _OPS).values())
    _fakes = []
    while len(_fakes) < 3:
        _cand = _secrets.randbelow(1999100000) + 900000
        if _cand not in _used and _cand not in _fakes:
            _fakes.append(_cand)
    for _idx, _fv in enumerate(_fakes, start=1):
        r = r.replace("__OP_FAKE" + str(_idx) + "__", str(_fv))
    return r


_LV_SHA_LUA = r'''local _lv_rotr=function(x,n) return bit32.bor(bit32.rshift(x,n),bit32.lshift(x,32-n))%4294967296 end
local _lv_shr=function(x,n) return bit32.rshift(x,n)%4294967296 end
local _lv_u32be=function(v) return string.char(((v/16777216))//1%256,((v/65536))//1%256,((v/256))//1%256,v%256) end
local _lv_sha256_raw=function(msg)
local _lk={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2}
local h={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19}
local bitlen=#msg*8
local zeros=(56-((#msg+1)%64))%64
local data=msg..string.char(128)..string.rep(string.char(0),zeros).._lv_u32be(((bitlen/4294967296))//1).._lv_u32be(bitlen%4294967296)
for bs=1,#data,64 do
local w={}
for i=1,16 do local b1,b2,b3,b4=string.byte(data,bs+(i-1)*4,bs+(i-1)*4+3); w[i]=b1*16777216+b2*65536+b3*256+b4 end
for i=17,64 do local x=w[i-15]; local s0=bit32.bxor(bit32.bxor(_lv_rotr(x,7),_lv_rotr(x,18)),_lv_shr(x,3))%4294967296; local y=w[i-2]; local s1=bit32.bxor(bit32.bxor(_lv_rotr(y,17),_lv_rotr(y,19)),_lv_shr(y,10))%4294967296; w[i]=(w[i-16]+s0+w[i-7]+s1)%4294967296 end
local a,b,c,d,e,f,g,hh=h[1],h[2],h[3],h[4],h[5],h[6],h[7],h[8]
for i=1,64 do local S1=bit32.bxor(bit32.bxor(_lv_rotr(e,6),_lv_rotr(e,11)),_lv_rotr(e,25))%4294967296; local ne=bit32.bnot(e)%4294967296; local ch=bit32.bxor(bit32.band(e,f),bit32.band(ne,g))%4294967296; local t1=(hh+S1+ch+_lk[i]+w[i])%4294967296; local S0=bit32.bxor(bit32.bxor(_lv_rotr(a,2),_lv_rotr(a,13)),_lv_rotr(a,22))%4294967296; local maj=bit32.bxor(bit32.bxor(bit32.band(a,b),bit32.band(a,c)),bit32.band(b,c))%4294967296; local t2=(S0+maj)%4294967296; hh=g; g=f; f=e; e=(d+t1)%4294967296; d=c; c=b; b=a; a=(t1+t2)%4294967296 end
h[1]=(h[1]+a)%4294967296; h[2]=(h[2]+b)%4294967296; h[3]=(h[3]+c)%4294967296; h[4]=(h[4]+d)%4294967296; h[5]=(h[5]+e)%4294967296; h[6]=(h[6]+f)%4294967296; h[7]=(h[7]+g)%4294967296; h[8]=(h[8]+hh)%4294967296
end
local out={}
for i=1,8 do out[i]=_lv_u32be(h[i]) end
return table.concat(out)
end
local _lv_sha256_hex=function(msg)
local raw=_lv_sha256_raw(msg)
local hx=""; for _i=0,9 do hx=hx..string.char(48+_i) end; hx=hx.."abcdef"
local parts={}
for i=1,#raw do local b=string.byte(raw,i); local hi=((b/16))//1+1; local lo=(b%16)+1; parts[#parts+1]=string.sub(hx,hi,hi); parts[#parts+1]=string.sub(hx,lo,lo) end
return table.concat(parts)
end
local _lv_hwid_calc=function()
local _ga=""; local _gb=""; local _gc=string.char(48)
pcall(function() if gethwid then _ga=tostring(gethwid()) end end)
pcall(function() local _svc=game:GetService("RbxAnalyticsService"); if _svc then _gb=tostring(_svc:GetClientId()) end end)
pcall(function() local _plr=game:GetService("Players").LocalPlayer; if _plr and _plr.UserId then _gc=tostring(_plr.UserId) end end)
return _lv_sha256_hex("lv-hwid-v"..string.char(50).."|".._ga.."|".._gb.."|".._gc), (_ga~="" or _gb~=""), _ga
end
'''


_VM_RUNTIME = r'''
local _bxr=nil; do local _e=(getgenv and getgenv()) or _G; if _e then _bxr=_e["bit"..string.char(51)..string.char(50)] end end; if _bxr==nil then _bxr=_G["bit"..string.char(51)..string.char(50)] end
local _Ks="__KEY__"
local _P={__POOL__}
local _ECs="__CODE__"
local _Ms="__META__"
local _pps="__POOLPERM__"
local _ors="__OPREM__"
local _lvLA={}
local _laa="abcdefghijklmnop"
for _i=1,#_laa do _lvLA[string.sub(_laa,_i,_i)]=_i-1 end
local _lvDecB=function(_s) local _o={}; for _i=1,#_s,2 do _o[#_o+1]=string.char(_lvLA[string.sub(_s,_i,_i)]*16+_lvLA[string.sub(_s,_i+1,_i+1)]) end; return table.concat(_o) end
local _lvDecW=function(_s) local _t={}; for _i=1,#_s,8 do local _w=0; for _j=0,7 do _w=_w*16+_lvLA[string.sub(_s,_i+_j,_i+_j)] end; _t[#_t+1]=_w end; return _t end
for _i=1,#_P do _P[_i]=_lvDecB(_P[_i]) end
local _K={string.byte(_lvDecB(_Ks),1,16)}
local _allw=_lvDecW(_ECs); local _EC={}; local _pos=1; while _pos<=#_allw do local _ln=_allw[_pos]; _pos=_pos+1; local _c={}; for _j=1,_ln do _c[_j]=_allw[_pos]; _pos=_pos+1 end; _EC[#_EC+1]=_c end; _allw=nil; _ECs=nil
local _Mf=_lvDecW(_Ms); local _M={}; for _i=1,#_Mf,4 do _M[#_M+1]={_Mf[_i],_Mf[_i+1],_Mf[_i+2],_Mf[_i+3]} end; _Mf=nil; _Ms=nil
local _poolperm=_lvDecW(_pps)
local _oprem=_lvDecW(_ors)
local _bx=_bxr.bxor
local _bor=_bxr.bor
local _rsh=_bxr.rshift
local _lsh=_bxr.lshift
local _m32=function(a,b) local al=a%65536; local ah=(a-al)/65536; local bl=b%65536; local bh=(b-bl)/65536; return (al*bl+(((al*bh+ah*bl)%65536)*65536))%4294967296 end
local _s32g=function(x) x=(x+2654435769)%4294967296; x=_bx(x,((x/65536))//1)%4294967296; x=_m32(x,2246822507)%4294967296; x=_bx(x,((x/8192))//1)%4294967296; x=_m32(x,668265263)%4294967296; x=_bx(x,((x/32768))//1)%4294967296; x=_m32(x,3266489909)%4294967296; x=_bx(x,((x/65536))//1)%4294967296; x=_m32(x,374761393)%4294967296; x=_bx(x,((x/65536))//1)%4294967296; return x end
__S64LUA__
local _sxinit=function(_sd) return {bit32.bxor(_sd,2246822519),bit32.bxor(bit32.bxor(_sd,3266489917),668265263)} end
__LVSHA__
local _s0=_K[1]+_K[2]*256+_K[3]*65536+_K[4]*16777216
_s0=_bx(_s0,2654435769)
if _s0<0 then _s0=_s0+4294967296 end
local _bind=__BINDHASH__
if _bind>=1 then
  local _xh=(getgenv and getgenv()._lv_hwid) or ""
  local _xs=(getgenv and getgenv()._lv_skey) or ""
  if _bind==2 and _xs=="" then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"session_missing") end return end
  local _calcOk,_calc,_calcConf,_rawA=pcall(_lv_hwid_calc); if not _calcOk then _calc=""; _calcConf=false; _rawA="" end
  if _xh=="" and _xs=="" then _xh=_calc elseif _xh~="" and _calcConf and _calc~=_xh and _xh~=_rawA then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end return end
  local _bid=1819689577; local _bm="lvbind|".._xh; for _i=1,#_bm do local _bb=string.byte(_bm,_i); _bid=_bx(_bid,_bb)%4294967296; _bid=_s32g(_bid); _bid=_bx(_bid,(_bb*31)%256)%4294967296; _bid=_s32g(_bid); _bid=_s32g(_bid) end; for _i=#_bm,1,-1 do local _bb=string.byte(_bm,_i); _bid=_bx(_bid,_bb)%4294967296; _bid=_s32g(_bid); _bid=_bx(_bid,(_bb*31)%256)%4294967296; _bid=_s32g(_bid); _bid=_s32g(_bid) end; if _bid~=__BINDID__ then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end return end
  if _xs~="" then if _xh~="" then _xh=_xh.."|".._xs else _xh=_xs end end
  for _i=1,#_xh do local _bb=string.byte(_xh,_i); _s0=_bx(_s0,_bb)%4294967296; _s0=_s32g(_s0); _s0=_bx(_s0,(_bb*31)%256)%4294967296; _s0=_s32g(_s0); _s0=_s32g(_s0) end for _i=#_xh,1,-1 do local _bb=string.byte(_xh,_i); _s0=_bx(_s0,_bb)%4294967296; _s0=_s32g(_s0); _s0=_bx(_s0,(_bb*31)%256)%4294967296; _s0=_s32g(_s0); _s0=_s32g(_s0) end
end
local _h=5381
for _i=1,#_P do local _s=_P[_i]; for _j=1,#_s do _h=(_h*33+string.byte(_s,_j))%4294967296 end end
for _i=1,#_EC do local _c=_EC[_i]; for _j=1,#_c do _h=(_h*33+_c[_j])%4294967296 end end
local _h2=5381
local _n2=0
for _i=1,#_P do local _s=_P[_i]; for _j=1,#_s do _n2=_n2+1; _h2=(_h2*131+string.byte(_s,_j)+_n2)%4294967296 end end
for _i=1,#_EC do local _c=_EC[_i]; for _j=1,#_c do _n2=_n2+1; _h2=(_h2*131+_c[_j]+_n2)%4294967296 end end
if _h~=__CHECKSUM__ or _h2~=__CHECKSUM2__ then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end return end
local _env=(getgenv and getgenv()) or _G
if _env==nil then return end
if typeof and typeof(game)~="Instance" then return end
if string.char(65)~="A" or string.byte("A",1)~=65 or bit32.bxor(5,3)~=6 or table.concat({"a","b"})~="ab" or ((7/2))//1~=3 or string.rep("a",3)~="aaa" or string.format("%d",42)~=string.char(52,50) or ((1>9) and 1 or 9)~=9 or table.concat({1,2},",")~=string.char(49,44,50) then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"env_sanity") end return end
local _lvSb={}; local _lvSbst=_sxinit(_bx(_s0,1347374924)%4294967296); for _i=0,255 do _lvSb[_i]=_i end; for _i=255,1,-1 do local _zh,_zl=_sxnext(_lvSbst); local _j=(_zh%(_i+1))+1; local _lvT=_lvSb[_i]; _lvSb[_i]=_lvSb[_j-1]; _lvSb[_j-1]=_lvT end; local _lvIsb={}; for _i=0,255 do _lvIsb[_lvSb[_i]]=_i end
local _lvCsb={}; local _lvCsbst=_sxinit(_bx(_s0,1129268293)%4294967296); for _i=0,255 do _lvCsb[_i]=_i end; for _i=255,1,-1 do local _zh,_zl=_sxnext(_lvCsbst); local _j=(_zh%(_i+1))+1; local _lvT=_lvCsb[_i]; _lvCsb[_i]=_lvCsb[_j-1]; _lvCsb[_j-1]=_lvT end; local _lvIcsb={}; for _i=0,255 do _lvIcsb[_lvCsb[_i]]=_i end
local _lvRc1=string.char; local _lvRc2=string.byte; local _lvRc3=table.concat; local _lvRc5=bit32.bxor; local _lvRc6=loadstring; local _lvRc8=(function() local _t=(_G and _G["utf"..string.char(56)]) if _t then return _t.char end return nil end)()
local _lvIsC=function(f) if f==nil then return true end local _di=(debug and debug.info) local _gi=(_G and _G.debug and _G.debug.info) if _di==nil and _gi==nil then return true end local _dbl=function() end local _chk=function(_info) if _info==nil then return nil end local _okq,_sq=pcall(_info,_dbl,"s") if _okq and _sq=="[C]" then return false end local _ok,_src=pcall(_info,f,"s") if not _ok or _src==nil then return true end return _src=="[C]" end local _ca=_chk(_di) if _ca==false then return false end local _cb=_chk(_gi) if _cb==false then return false end return true end
if not _lvIsC(_lvRc1) or not _lvIsC(_lvRc2) or not _lvIsC(_lvRc3) or not _lvIsC(_lvRc5) then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end end
local _poolcache={}
local _protos={}
local _chain=_s0
local _ph=5381
for _i=1,#_P do local _s=_P[_i]; for _j=1,#_s do _ph=(_ph*33+string.byte(_s,_j))%4294967296 end end
for _pi=1,#_EC do
  local _st=_s32g(_bx(_s32g(_bx(_bx(_chain,_ph)%4294967296,(_pi*2654435761)%4294967296)%4294967296)%4294967296,_pi)%4294967296)
  local _seedp=_st
  local _enc=_EC[_pi]
  local _code={}
  local _prevw=0
  local _prevc=0
  local _cs=_sxinit(_seedp)
  for _rj=1,13 do _sxnext(_cs) end
  for _j=1,#_enc do local _zh,_zl=_sxnext(_cs); local _rr=(((_zh/65536))//1%31)+1; local _ev=_enc[_j]; local _x=_bor(_rsh(_ev,_rr),_lsh(_ev,32-_rr))%4294967296; do local _b0=_x%256; local _b1=((_x/256))//1%256; local _b2=((_x/65536))//1%256; local _b3=((_x/16777216))//1%256; _x=_lvIcsb[_b0]+_lvIcsb[_b1]*256+_lvIcsb[_b2]*65536+_lvIcsb[_b3]*16777216 end; local _v=_bx(_bx(_bx(_bx(_x,_zh),_zl),_prevw),_prevc); if _v>=2147483648 then _v=_v-4294967296 end; _prevw=_v; _prevc=_ev%4294967296; _code[_j]=_v end
  do local _cst=_sxinit(_bx(_seedp,_prevw)%4294967296); local _czh,_czl=_sxnext(_cst); _chain=_czh end
  local _lvOpl={__OPLIST__}
  local _lvOpst=_sxinit(_bx(_seedp,5197904)%4294967296)
  local _lvPv={}; for _i=1,#_lvOpl do _lvPv[_i]=_lvOpl[_i] end
  for _i=#_lvPv,2,-1 do local _zh,_zl=_sxnext(_lvOpst); local _j=(_zh%_i)+1; local _t=_lvPv[_i]; _lvPv[_i]=_lvPv[_j]; _lvPv[_j]=_t end
  local _lvOpmap={}; for _i=1,#_lvOpl do _lvOpmap[_lvPv[_i]]=_oprem[_lvOpl[_i]] end
  local _m=_M[_pi]
  local _lvMk=_sxinit(_bx(_seedp,1296389185)%4294967296)
  local _zh,_zl=_sxnext(_lvMk); local _lvMp=_bx(_m[1],_zh); _zh,_zl=_sxnext(_lvMk); local _lvMv=_bx(_m[2],_zh); _zh,_zl=_sxnext(_lvMk); local _lvMs=_bx(_m[3],_zh); _zh,_zl=_sxnext(_lvMk); local _lvMc=_bx(_m[4],_zh)
  _protos[_pi]={code=_code,nparams=_lvMp,isvararg=(_lvMv==1),maxslots=_lvMs,chk=_lvMc,opmap=_lvOpmap}
  local _vh=5381; for _j=1,#_code do _vh=(_vh*33+(_code[_j]%4294967296))%4294967296 end; if _vh~=_lvMc then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end return end
end
_EC=nil; _M=nil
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
  local _tick=0
  local _ychk=0
  local _ylast=0
  local _expchk=_proto.chk
  while true do
    local _op=_proto.opmap[_code[_ip]]
    _ip=_ip+1
    _tick=_tick+1
    if _tick>=4096 then _tick=0; _ychk=_ychk+1; if _ychk>=16 then _ychk=0; if string.char~=_lvRc1 or string.byte~=_lvRc2 or table.concat~=_lvRc3  or bit32.bxor~=_lvRc5 or loadstring~=_lvRc6 or not _lvIsC(_lvRc1) then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end end; local _h=5381; for _j=1,#_code do _h=(_h*33+_code[_j])%4294967296 end; if _h~=_expchk then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end return end end; local _now=os.clock(); if _now-_ylast>=0.05 then _ylast=_now; pcall(function() if task and task.wait then task.wait() end end) end end
    if _op==__OP_LOADK__ then
      local _x=_code[_ip]; _ip=_ip+1; local _cv=nil; do local _pi=_poolperm[_x]; _cv=_poolcache[_pi]; if _cv==nil then local _php=0; if _pi>1 then _php=5381; local _spv=_P[_pi-1]; for _k=1,#_spv do _php=(_php*33+string.byte(_spv,_k))%4294967296 end end; local _bs=_s32g(_bx(_s32g(_bx(_bx(_s0,_php)%4294967296,(_pi*2654435761)%4294967296)%4294967296)%4294967296,_pi)%4294967296); local _st=_sxinit(_bs); for _rj=1,21 do _sxnext(_st) end; local _s=_P[_pi]; local _o={}; for _j=1,#_s do local _zh,_zl=_sxnext(_st); local _eb=string.byte(_s,_j); local _rr=(((_zl/65536))//1%7)+1; local _pw=2^_rr; local _xb=(((_eb/_pw))//1+(_eb%_pw)*(256/_pw))%256; _o[_j]=string.char(_bx(_bx(_bx(_lvIsb[_xb],((_zh/16777216))//1),((_zl/256))//1%256),_bx(((_zh/65536))//1%256,((_zl/16777216))//1%256))) end; local _raw=""; if #_o>4096 then _raw=table.concat(_o) else for _j=1,#_o do _raw=_raw.._o[_j] end end; local _t=string.byte(_raw,1); if _t==115 then local _parts={}; local _pos=2; while true do local _ln=string.byte(_raw,_pos); if _ln==nil or _ln==0 then break end; local _fr=""; for _k=_pos+1,_pos+_ln do _fr=_fr..string.char(string.byte(_raw,_k)); string.char(1) end; _parts[#_parts+1]=_fr; string.char(1); _pos=_pos+_ln+1 end; _cv=""; if #_parts>64 then _cv=table.concat(_parts) else for _j=1,#_parts do _cv=_cv.._parts[_j] end end elseif _t==110 then local _ns=""; for _k=2,#_raw do _ns=_ns..string.char(string.byte(_raw,_k)); string.char(1) end; _cv=tonumber(_ns) elseif _t==116 then _cv=true elseif _t==102 then _cv=false end; _poolcache[_pi]=_cv end end; _sp=_sp+1; _st[_sp]=_cv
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
      local _x=_code[_ip]; _ip=_ip+1; local _cv=nil; do local _pi=_poolperm[_x]; _cv=_poolcache[_pi]; if _cv==nil then local _php=0; if _pi>1 then _php=5381; local _spv=_P[_pi-1]; for _k=1,#_spv do _php=(_php*33+string.byte(_spv,_k))%4294967296 end end; local _bs=_s32g(_bx(_s32g(_bx(_bx(_s0,_php)%4294967296,(_pi*2654435761)%4294967296)%4294967296)%4294967296,_pi)%4294967296); local _st=_sxinit(_bs); for _rj=1,21 do _sxnext(_st) end; local _s=_P[_pi]; local _o={}; for _j=1,#_s do local _zh,_zl=_sxnext(_st); local _eb=string.byte(_s,_j); local _rr=(((_zl/65536))//1%7)+1; local _pw=2^_rr; local _xb=(((_eb/_pw))//1+(_eb%_pw)*(256/_pw))%256; _o[_j]=string.char(_bx(_bx(_bx(_lvIsb[_xb],((_zh/16777216))//1),((_zl/256))//1%256),_bx(((_zh/65536))//1%256,((_zl/16777216))//1%256))) end; local _raw=""; if #_o>4096 then _raw=table.concat(_o) else for _j=1,#_o do _raw=_raw.._o[_j] end end; local _t=string.byte(_raw,1); if _t==115 then local _parts={}; local _pos=2; while true do local _ln=string.byte(_raw,_pos); if _ln==nil or _ln==0 then break end; local _fr=""; for _k=_pos+1,_pos+_ln do _fr=_fr..string.char(string.byte(_raw,_k)); string.char(1) end; _parts[#_parts+1]=_fr; string.char(1); _pos=_pos+_ln+1 end; _cv=""; if #_parts>64 then _cv=table.concat(_parts) else for _j=1,#_parts do _cv=_cv.._parts[_j] end end elseif _t==110 then local _ns=""; for _k=2,#_raw do _ns=_ns..string.char(string.byte(_raw,_k)); string.char(1) end; _cv=tonumber(_ns) elseif _t==116 then _cv=true elseif _t==102 then _cv=false end; _poolcache[_pi]=_cv end end; _sp=_sp+1; _st[_sp]=_env[_cv]
    elseif _op==__OP_SETGLOBAL__ then
      local _x=_code[_ip]; _ip=_ip+1; local _pv=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; local _cv=nil; do local _pi=_poolperm[_x]; _cv=_poolcache[_pi]; if _cv==nil then local _php=0; if _pi>1 then _php=5381; local _spv=_P[_pi-1]; for _k=1,#_spv do _php=(_php*33+string.byte(_spv,_k))%4294967296 end end; local _bs=_s32g(_bx(_s32g(_bx(_bx(_s0,_php)%4294967296,(_pi*2654435761)%4294967296)%4294967296)%4294967296,_pi)%4294967296); local _st=_sxinit(_bs); for _rj=1,21 do _sxnext(_st) end; local _s=_P[_pi]; local _o={}; for _j=1,#_s do local _zh,_zl=_sxnext(_st); local _eb=string.byte(_s,_j); local _rr=(((_zl/65536))//1%7)+1; local _pw=2^_rr; local _xb=(((_eb/_pw))//1+(_eb%_pw)*(256/_pw))%256; _o[_j]=string.char(_bx(_bx(_bx(_lvIsb[_xb],((_zh/16777216))//1),((_zl/256))//1%256),_bx(((_zh/65536))//1%256,((_zl/16777216))//1%256))) end; local _raw=""; if #_o>4096 then _raw=table.concat(_o) else for _j=1,#_o do _raw=_raw.._o[_j] end end; local _t=string.byte(_raw,1); if _t==115 then local _parts={}; local _pos=2; while true do local _ln=string.byte(_raw,_pos); if _ln==nil or _ln==0 then break end; local _fr=""; for _k=_pos+1,_pos+_ln do _fr=_fr..string.char(string.byte(_raw,_k)); string.char(1) end; _parts[#_parts+1]=_fr; string.char(1); _pos=_pos+_ln+1 end; _cv=""; if #_parts>64 then _cv=table.concat(_parts) else for _j=1,#_parts do _cv=_cv.._parts[_j] end end elseif _t==110 then local _ns=""; for _k=2,#_raw do _ns=_ns..string.char(string.byte(_raw,_k)); string.char(1) end; _cv=tonumber(_ns) elseif _t==116 then _cv=true elseif _t==102 then _cv=false end; _poolcache[_pi]=_cv end end; _env[_cv]=_pv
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
      local _x=_code[_ip]; _ip=_ip+1; local _pv=_st[_sp]; local _cv=nil; do local _pi=_poolperm[_x]; _cv=_poolcache[_pi]; if _cv==nil then local _php=0; if _pi>1 then _php=5381; local _spv=_P[_pi-1]; for _k=1,#_spv do _php=(_php*33+string.byte(_spv,_k))%4294967296 end end; local _bs=_s32g(_bx(_s32g(_bx(_bx(_s0,_php)%4294967296,(_pi*2654435761)%4294967296)%4294967296)%4294967296,_pi)%4294967296); local _st=_sxinit(_bs); for _rj=1,21 do _sxnext(_st) end; local _s=_P[_pi]; local _o={}; for _j=1,#_s do local _zh,_zl=_sxnext(_st); local _eb=string.byte(_s,_j); local _rr=(((_zl/65536))//1%7)+1; local _pw=2^_rr; local _xb=(((_eb/_pw))//1+(_eb%_pw)*(256/_pw))%256; _o[_j]=string.char(_bx(_bx(_bx(_lvIsb[_xb],((_zh/16777216))//1),((_zl/256))//1%256),_bx(((_zh/65536))//1%256,((_zl/16777216))//1%256))) end; local _raw=""; if #_o>4096 then _raw=table.concat(_o) else for _j=1,#_o do _raw=_raw.._o[_j] end end; local _t=string.byte(_raw,1); if _t==115 then local _parts={}; local _pos=2; while true do local _ln=string.byte(_raw,_pos); if _ln==nil or _ln==0 then break end; local _fr=""; for _k=_pos+1,_pos+_ln do _fr=_fr..string.char(string.byte(_raw,_k)); string.char(1) end; _parts[#_parts+1]=_fr; string.char(1); _pos=_pos+_ln+1 end; _cv=""; if #_parts>64 then _cv=table.concat(_parts) else for _j=1,#_parts do _cv=_cv.._parts[_j] end end elseif _t==110 then local _ns=""; for _k=2,#_raw do _ns=_ns..string.char(string.byte(_raw,_k)); string.char(1) end; _cv=tonumber(_ns) elseif _t==116 then _cv=true elseif _t==102 then _cv=false end; _poolcache[_pi]=_cv end end; _st[_sp]=_pv[_cv]
    elseif _op==__OP_SETFIELD__ then
      local _x=_code[_ip]; _ip=_ip+1; local _pv=_st[_sp]; _st[_sp]=nil; _sp=_sp-1; local _cv=nil; do local _pi=_poolperm[_x]; _cv=_poolcache[_pi]; if _cv==nil then local _php=0; if _pi>1 then _php=5381; local _spv=_P[_pi-1]; for _k=1,#_spv do _php=(_php*33+string.byte(_spv,_k))%4294967296 end end; local _bs=_s32g(_bx(_s32g(_bx(_bx(_s0,_php)%4294967296,(_pi*2654435761)%4294967296)%4294967296)%4294967296,_pi)%4294967296); local _st=_sxinit(_bs); for _rj=1,21 do _sxnext(_st) end; local _s=_P[_pi]; local _o={}; for _j=1,#_s do local _zh,_zl=_sxnext(_st); local _eb=string.byte(_s,_j); local _rr=(((_zl/65536))//1%7)+1; local _pw=2^_rr; local _xb=(((_eb/_pw))//1+(_eb%_pw)*(256/_pw))%256; _o[_j]=string.char(_bx(_bx(_bx(_lvIsb[_xb],((_zh/16777216))//1),((_zl/256))//1%256),_bx(((_zh/65536))//1%256,((_zl/16777216))//1%256))) end; local _raw=""; if #_o>4096 then _raw=table.concat(_o) else for _j=1,#_o do _raw=_raw.._o[_j] end end; local _t=string.byte(_raw,1); if _t==115 then local _parts={}; local _pos=2; while true do local _ln=string.byte(_raw,_pos); if _ln==nil or _ln==0 then break end; local _fr=""; for _k=_pos+1,_pos+_ln do _fr=_fr..string.char(string.byte(_raw,_k)); string.char(1) end; _parts[#_parts+1]=_fr; string.char(1); _pos=_pos+_ln+1 end; _cv=""; if #_parts>64 then _cv=table.concat(_parts) else for _j=1,#_parts do _cv=_cv.._parts[_j] end end elseif _t==110 then local _ns=""; for _k=2,#_raw do _ns=_ns..string.char(string.byte(_raw,_k)); string.char(1) end; _cv=tonumber(_ns) elseif _t==116 then _cv=true elseif _t==102 then _cv=false end; _poolcache[_pi]=_cv end end; _st[_sp][_cv]=_pv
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
        _st={}; _sp=0; _ln=0; _ip=1; _expchk=_proto.chk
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
      local _b=_st[_sp]; local _a=_st[_sp-1]; _st[_sp]=nil; _sp=_sp-1; _st[_sp]=((_a/_b))//1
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
    elseif _op==__OP_FAKE1__ then
      local _d1=(_ip*1103515245)%4294967296; _d1=_s32g(_d1); _ip=_ip+1
    elseif _op==__OP_FAKE2__ then
      local _d2=(_ip*22695477)%4294967296; _d2=_s32g(_d2); _ip=_ip+2
    elseif _op==__OP_FAKE3__ then
      local _d3=(_ip*1566083941)%4294967296; _d3=_s32g(_d3); _ip=_ip+3
    else
      if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end return
    end
  end
end
local _a=table.pack(...)
return _run(_protos[1],{},_a)
'''


def _build_enc_chunk(code, seed_extra=None):
    data = code.encode("utf-8")
    seed = int.from_bytes(_secrets.token_bytes(4), "little") or 2654435769
    st = _bind_derive(seed, seed_extra.encode("utf-8", "ignore")) if seed_extra else seed
    _bidv = _bind_derive(1819689577, ("lvbind|" + seed_extra.split("|")[0]).encode("utf-8", "ignore")) if seed_extra else 0
    out = bytearray()
    prev = 0
    prev_plain = 0
    _v = _V3(st & 0xFFFFFFFF)
    _v.warmup(13)
    _sbx = _sbox_from(st ^ 0x534F4258)[0]
    for _bi, b in enumerate(data, start=1):
        _zh, _zl = _v.step()
        _xb = b ^ (_zh >> 24) ^ ((_zl >> 8) & 0xFF) ^ ((_zh >> 16) & 0xFF) ^ ((_zl >> 24) & 0xFF) ^ prev ^ prev_plain
        _xb = _sbx[_xb]
        _rr = ((_bi * 5) % 7) + 1
        eb = ((_xb << _rr) | (_xb >> (8 - _rr))) & 0xFF
        out.append(eb)
        prev = eb
        prev_plain = b
    h = 5381
    for b in out:
        h = ((h * 33) + b) & 0xFFFFFFFF
    h2 = 5381
    for _i2, b in enumerate(out, start=1):
        h2 = ((h2 * 131) + b + _i2) & 0xFFFFFFFF
    header = "-- luavalut-protect\n"
    _encd = _enc_letters(bytes(out))
    _seedw = _enc_words([seed])
    body = (
        "local _bxr=nil; do local _e=(getgenv and getgenv()) or _G; if _e then _bxr=_e[\"bit\"..string.char(51)..string.char(50)] end end; if _bxr==nil then _bxr=_G[\"bit\"..string.char(51)..string.char(50)] end\n"
        "local _lvLA={}\n"
        "local _laa=\"abcdefghijklmnop\"\n"
        "for _i=1,#_laa do _lvLA[string.sub(_laa,_i,_i)]=_i-1 end\n"
        "local _lvDecB=function(_s) local _o={}; for _i=1,#_s,2 do _o[#_o+1]=string.char(_lvLA[string.sub(_s,_i,_i)]*16+_lvLA[string.sub(_s,_i+1,_i+1)]) end; return table.concat(_o) end\n"
        "local _lvDecW=function(_s) local _t={}; for _i=1,#_s,8 do local _w=0; for _j=0,7 do _w=_w*16+_lvLA[string.sub(_s,_i+_j,_i+_j)] end; _t[#_t+1]=_w end; return _t end\n"
        "local _K=_lvDecW(\"" + _seedw + "\")[1]\n"
        "local _d=_lvDecB(\"" + _encd + "\")\n"
        "local _h=5381\n"
        "for _i=1,#_d do _h=(_h*33+string.byte(_d,_i))%4294967296 end\n"
        "local _h2=5381\n"
        "for _i=1,#_d do _h2=(_h2*131+string.byte(_d,_i)+_i)%4294967296 end\n"
        "if _h~=" + str(h) + " or _h2~=" + str(h2) + " then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,\"integrity\") end return end\n"
        "local _env=(getgenv and getgenv()) or _G\n"
        "if _env==nil then return end\n"
        "if typeof and typeof(game)~=\"Instance\" then return end\n"
        "if string.char(65)~=\"A\" or string.byte(\"A\",1)~=65 or bit32.bxor(5,3)~=6 or table.concat({\"a\",\"b\"})~=\"ab\" or ((7/2))//1~=3 or string.rep(\"a\",3)~=\"aaa\" or string.format(\"%d\",42)~=string.char(52,50) or ((1>9) and 1 or 9)~=9 or table.concat({1,2},\",\")~=string.char(49,44,50) then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,\"env_sanity\") end return end\n"
        "local _bx=bit32.bxor\n"
        "local _m32=function(a,b) local al=a%65536; local ah=(a-al)/65536; local bl=b%65536; local bh=(b-bl)/65536; return (al*bl+(((al*bh+ah*bl)%65536)*65536))%4294967296 end\n"
        "local _s32g=function(x) x=(x+2654435769)%4294967296; x=_bx(x,((x/65536))//1)%4294967296; x=_m32(x,2246822507)%4294967296; x=_bx(x,((x/8192))//1)%4294967296; x=_m32(x,668265263)%4294967296; x=_bx(x,((x/32768))//1)%4294967296; x=_m32(x,3266489909)%4294967296; x=_bx(x,((x/65536))//1)%4294967296; x=_m32(x,374761393)%4294967296; x=_bx(x,((x/65536))//1)%4294967296; return x end\n"
        + _S64_LUA
        + "local _sxinit=function(_sd) return {bit32.bxor(_sd,2246822519),bit32.bxor(bit32.bxor(_sd,3266489917),668265263)} end\n"
        + _LV_SHA_LUA
        + "local _bind=" + (("2" if "|" in seed_extra else "1") if seed_extra else "0") + "\n"
        + "local _bidv=" + str(_bidv) + "\n"
        "if _bind>=1 then\n"
        "  local _xh=(getgenv and getgenv()._lv_hwid) or \"\"\n"
        "  local _xs=(getgenv and getgenv()._lv_skey) or \"\"\n"
        "  if _bind==2 and _xs==\"\" then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,\"session_missing\") end return end\n"
        "  local _calcOk,_calc,_calcConf,_rawA=pcall(_lv_hwid_calc); if not _calcOk then _calc=\"\"; _calcConf=false; _rawA=\"\" end\n"
        "  if _xh==\"\" and _xs==\"\" then _xh=_calc elseif _xh~=\"\" and _calcConf and _calc~=_xh and _xh~=_rawA then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,\"integrity\") end return end\n"
        "  local _bid=1819689577; local _bm=\"lvbind|\".._xh; for _i=1,#_bm do local _bb=string.byte(_bm,_i); _bid=_bx(_bid,_bb)%4294967296; _bid=_s32g(_bid); _bid=_bx(_bid,(_bb*31)%256)%4294967296; _bid=_s32g(_bid); _bid=_s32g(_bid) end; for _i=#_bm,1,-1 do local _bb=string.byte(_bm,_i); _bid=_bx(_bid,_bb)%4294967296; _bid=_s32g(_bid); _bid=_bx(_bid,(_bb*31)%256)%4294967296; _bid=_s32g(_bid); _bid=_s32g(_bid) end; if _bid~=_bidv then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,\"integrity\") end return end\n"
        "  if _xs~=\"\" then if _xh~=\"\" then _xh=_xh..\"|\".._xs else _xh=_xs end end\n"
        "  for _i=1,#_xh do local _bb=string.byte(_xh,_i); _K=_bx(_K,_bb)%4294967296; _K=_s32g(_K); _K=_bx(_K,(_bb*31)%256)%4294967296; _K=_s32g(_K); _K=_s32g(_K) end for _i=#_xh,1,-1 do local _bb=string.byte(_xh,_i); _K=_bx(_K,_bb)%4294967296; _K=_s32g(_K); _K=_bx(_K,(_bb*31)%256)%4294967296; _K=_s32g(_K); _K=_s32g(_K) end\n"
        "end\n"
        "local _sbx={}; local _sbst=_sxinit(_bx(_K,1397703256)%4294967296); for _i=0,255 do _sbx[_i]=_i end; for _i=255,1,-1 do local _zh,_zl=_sxnext(_sbst); local _j=(_zh%(_i+1))+1; local _t=_sbx[_i]; _sbx[_i]=_sbx[_j-1]; _sbx[_j-1]=_t end; local _isb={}; for _i=0,255 do _isb[_sbx[_i]]=_i end\n"
        "local _st=_sxinit(_K); for _rj=1,13 do _sxnext(_st) end; local _prev=0; local _pprev=0; local _o={}\n"
        "for _i=1,#_d do local _zh,_zl=_sxnext(_st); local _eb=string.byte(_d,_i); local _rr=((_i*5)%7)+1; local _pw=2^_rr; local _xb=(((_eb/_pw))//1+(_eb%_pw)*(256/_pw))%256; local _pb=_bx(_bx(_bx(_isb[_xb],((_zh/16777216))//1),_bx(((_zl/256))//1%256,_bx(((_zh/65536))//1%256,((_zl/16777216))//1%256))),_bx(_prev,_pprev)); _o[_i]=string.char(_pb); _pprev=_pb; _prev=_eb end\n"
        "local _s; if #_o>4096 then _s=table.concat(_o) else _s=\"\"; for _i=1,#_o do _s=_s.._o[_i] end end; _o=nil; _d=nil\n"
        "local _lvIsC=function(f) if f==nil then return true end local _di=(debug and debug.info) local _gi=(_G and _G.debug and _G.debug.info) if _di==nil and _gi==nil then return true end local _dbl=function() end local _chk=function(_info) if _info==nil then return nil end local _okq,_sq=pcall(_info,_dbl,\"s\") if _okq and _sq==\"[C]\" then return false end local _ok,_src=pcall(_info,f,\"s\") if not _ok or _src==nil then return true end return _src==\"[C]\" end local _ca=_chk(_di) if _ca==false then return false end local _cb=_chk(_gi) if _cb==false then return false end return true end\n"
        "local _lvUt=(_G and _G[\"utf\"..string.char(56)])\n"
        "local _f=loadstring or (_env and _env.loadstring)\n"
        "if not _lvIsC(string.char) or not _lvIsC(string.byte) then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,\"integrity\") end end\n"
        "if not _f then error(\"luavalut-protect: loadstring unavailable\") end\n"
        "return _f(_s)(...)\n"
    )
    body = body.replace("bit32.", "_bxr.")
    _di = body.index(_encd, body.index("local _d="))
    body = _rename_parts([(True, body[:_di]), (False, _encd), (True, body[_di + len(_encd):])])
    body = _digitize(body)
    return header + body


_FORCE_ENC_TRIGGERS = (
    "::", "string.dump", "debug.getinfo", "debug.getupvalue",
    "debug.setupvalue", "debug.upvalueid", "debug.upvaluejoin",
)


_FORCE_ENC_RE = re.compile(r"\bgoto\b")


def obfuscate_debug(code, seed_extra=None):
    """Returns (protected_chunk, mode) where mode is 'VM' or 'ENC'."""
    if len(code) > 1500000 or any(t in code for t in _FORCE_ENC_TRIGGERS) or _FORCE_ENC_RE.search(code):
        return _build_enc_chunk(code, seed_extra), "ENC"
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
        return _build_vm_chunk(obf.protos, obf.pool, seed_extra), "VM"
    except Exception:
        return _build_enc_chunk(code, seed_extra), "ENC"


def obfuscate_code(code, seed_extra=None):
    try:
        text, _mode = obfuscate_debug(code, seed_extra)
        return text
    except Exception:
        return _build_enc_chunk(code, seed_extra)


_OBF_CACHE = {}


def obfuscate_cached(code: str, seed_extra=None) -> str:
    """luavault."""
    try:
        digest = hashlib.sha256(code.encode("utf-8", "ignore")).hexdigest()[:16] + ":" + (seed_extra or "")
    except Exception:
        return obfuscate_code(code, seed_extra)
    hit = _OBF_CACHE.get(digest)
    if hit is not None:
        return hit
    out = obfuscate_code(code, seed_extra)
    if len(_OBF_CACHE) > 64:
        _OBF_CACHE.clear()
    _OBF_CACHE[digest] = out
    return out


_FAKE_NAME_POOL = [
    "Flickr", "Harbor", "Velvet", "Quartz", "Orbit", "Atlas", "Echo", "Onyx",
    "Marble", "Cedar", "Fable", "Glacier", "Pixel", "Nova", "Zenith", "Willow",
    "Basalt", "Cobalt", "Sable", "Tundra", "Umber", "Vesper", "Wicket", "Yarrow",
    "Zephyr", "Mason", "Rowan", "Sorrel", "Talon", "Vireo", "Lumen", "Juniper",
]


_DECOY_GREETINGS = [
    "Welcome back, valued customer",
    "Welcome! Your session is ready",
    "Welcome to the service",
]


_DECOY_STRINGS = ["main-menu", "settings-panel", "asset-bundle", "user-profile", "content-pack", "session-data", "interface-vx", "atlas-pack"]


def _fake_cuts(seed, n):
    if n < 96:
        return [(0, n)]
    q = max(1, n // 5)
    v = _V3(seed & 0xFFFFFFFF)
    r = v.step()[0]
    c1 = q + (r % q)
    r2 = v.step()[0]
    c2 = c1 + q + (r2 % q)
    return [(0, c1), (c1, c2), (c2, n)]


def _fake_seg_encrypt(inner, seed, exp, keyxor=0):
    n = len(inner)
    eff = (seed ^ keyxor) & 0xFFFFFFFF
    v = _V3(eff)
    idx = list(range(n))
    for i in range(n - 1, 0, -1):
        j = v.step()[0] % (i + 1)
        idx[i], idx[j] = idx[j], idx[i]
    transposed = bytes(inner[idx[k]] for k in range(n))
    idx2 = list(range(n))
    for i in range(n - 1, 0, -1):
        j = v.step()[0] % (i + 1)
        idx2[i], idx2[j] = idx2[j], idx2[i]
    transposed = bytes(transposed[idx2[k]] for k in range(n))
    _sbx = _sbox_from((eff ^ 0x534547) & 0xFFFFFFFF)[0]
    v2 = _V3(eff)
    v2.warmup(11)
    enc = bytearray()
    prev_plain = b""
    for pi, (a, b) in enumerate(_fake_cuts(eff, n)):
        if pi > 0:
            ha = 5381
            hb = 0
            for ii, bb in enumerate(prev_plain):
                ha = ((ha * 33) + bb) & 0xFFFFFFFF
                hb = ((hb * 131) + bb + (ii + 1)) & 0xFFFFFFFF
            v2.reseed(ha, hb)
        prev = 0
        part_plain = transposed[a:b]
        for tb in part_plain:
            _zh, _zl = v2.step()
            eb = tb ^ ((_zh >> 24) & 0xFF) ^ ((_zl >> 8) & 0xFF) ^ ((_zh >> 16) & 0xFF) ^ ((_zl >> 24) & 0xFF) ^ prev
            eb = _sbx[eb]
            enc.append(eb)
            prev = eb
        prev_plain = part_plain
    h1 = 0
    h2 = 0
    for i, bb in enumerate(inner):
        h1 = ((h1 * 33) + bb) & 0xFFFFFFFF
        h2 = ((h2 * 131) + bb + (i + 1)) & 0xFFFFFFFF
    return (
        seed.to_bytes(4, "big")
        + int(exp).to_bytes(8, "big")
        + h1.to_bytes(4, "big")
        + h2.to_bytes(4, "big")
        + bytes(enc)
    )


def _fake_decoy_inner(rng):
    _g = rng.choice(_DECOY_GREETINGS)
    _n = rng.randint(5, 15)
    return (
        f'local greeting = "{_g}"\n'
        "print(greeting)\n"
        'print("license check passed")\n'
        "local total = 0\n"
        f"for i = 1, {_n} do total += i end\n"
        'print("total", total)\n'
        'print("session started")\n'
        'warn("please wait while your content is loading")\n'
    )


def _fake_decoy2_inner(rng):
    _g = rng.choice(_DECOY_GREETINGS)
    return (
        'warn("luavault: invalid key")\n'
        f'print("{_g}")\n'
        'print("invalid key")\n'
    )


def _fake_chain(bs):
    h = 5381
    for bb in bs:
        h = ((h * 33) + bb) & 0xFFFFFFFF
    return h


def _fake_wrap(code: str, ttl: int = 0, seed_extra=None) -> str:
    inner = obfuscate_cached(code, seed_extra).encode("utf-8")
    exp = int(time.time()) + int(ttl) if ttl else 0
    base_seed = _secrets.token_hex(16) + ":" + str(int(ttl))
    for attempt in range(20):
        rng = random.Random(base_seed + ":" + str(attempt))
        try:
            seed_r = rng.randrange(1, 2 ** 32)
            seed_d = rng.randrange(1, 2 ** 32)
            seed_d2 = rng.randrange(1, 2 ** 32)
            seg_r = _fake_seg_encrypt(inner, seed_r, exp)
            _chr = _fake_chain(inner)
            seg_d = _fake_seg_encrypt(obfuscate_cached(_fake_decoy_inner(rng)).encode("utf-8"), seed_d, 0, _chr)
            seg_d2 = _fake_seg_encrypt(obfuscate_cached(_fake_decoy2_inner(rng)).encode("utf-8"), seed_d2, 0, _chr)
        except Exception:
            continue
        _blob_b = bytearray()
        for _bi in range(max(len(seg_r), len(seg_d), len(seg_d2))):
            if _bi < len(seg_r):
                _blob_b.append(seg_r[_bi])
            if _bi < len(seg_d):
                _blob_b.append(seg_d[_bi])
            if _bi < len(seg_d2):
                _blob_b.append(seg_d2[_bi])
        blob = _enc_letters(bytes(_blob_b))
        pieces = [blob[i:i + 512] for i in range(0, len(blob), 512)]
        order = list(range(1, len(pieces) + 1))
        rng.shuffle(order)
        names = rng.sample(_FAKE_NAME_POOL, 15)
        (cfg_n, getcfg_n, ui_n, data_n, order_n, decoyarr_n, decoystr_n, bxor_n,
         lmul_n, xshr_n, next_n, init_n, dec_n, env_n, asm_n) = names
        retries = rng.randint(2, 5)
        timeout = rng.randint(8, 20)
        decoy_nums = ", ".join(str(rng.randint(100, 9899)) for _ in range(16))
        decoy_strs = ", ".join('"' + rng.choice(_DECOY_STRINGS) + '"' for _ in range(6))
        _snip = (_S64_LUA
                 .replace("_mulx", lmul_n)
                 .replace("_xshr", xshr_n)
                 .replace("_sxnext", next_n)
                 .replace("bit32.", "_bxr."))
        lines = []
        lines.append("-- luavalut-protect")
        lines.append('local _bxr=nil; do local _e=(getgenv and getgenv()) or _G; if _e then _bxr=_e["bit"..string.char(51)..string.char(50)] end end; if _bxr==nil then _bxr=_G["bit"..string.char(51)..string.char(50)] end')
        lines.append('local _UD=_G["UDim"..string.char(50)]')
        lines.append(f"local {cfg_n} = {{ enabled = true, retries = {retries}, timeout = {timeout}, label = \"asset-service\", mode = \"standard\" }}")
        lines.append(f"local function {getcfg_n}() return {cfg_n} end")
        lines.append(f"local function {ui_n}()")
        lines.append('  local gui = Instance.new("ScreenGui")')
        lines.append('  gui.Name = "Interface"')
        lines.append('  local frame = Instance.new("Frame")')
        lines.append('  frame.Size = _UD.new(0, 200, 0, 80)')
        lines.append('  return gui')
        lines.append('end')
        lines.append(f"local {decoyarr_n} = {{ {decoy_nums} }}")
        lines.append(f"local {decoystr_n} = {{ {decoy_strs} }}")
        stored = [None] * len(pieces)
        for _pos, _o in enumerate(order, start=1):
            stored[_o - 1] = pieces[_pos - 1]
        lines.append(f"local {data_n} = {{")
        for pc in stored:
            lines.append('  "' + pc + '",')
        lines.append("}")
        lines.append(f"local {order_n} = {{ {', '.join(str(x) for x in order)} }}")
        lines.append(f"local {bxor_n} = _bxr.bxor")
        lines.append('local _lvIsC=function(f) if f==nil then return true end local _di=(debug and debug.info) local _gi=(_G and _G.debug and _G.debug.info) if _di==nil and _gi==nil then return true end local _dbl=function() end local _chk=function(_info) if _info==nil then return nil end local _okq,_sq=pcall(_info,_dbl,"s") if _okq and _sq=="[C]" then return false end local _ok,_src=pcall(_info,f,"s") if not _ok or _src==nil then return true end return _src=="[C]" end local _ca=_chk(_di) if _ca==false then return false end local _cb=_chk(_gi) if _cb==false then return false end return true end')
        lines.append('local _lvUt=(_G and _G["utf"..string.char(56)])')
        lines.append('if not _lvIsC(string.char) or not _lvIsC(string.byte) or not _lvIsC(table.concat) then if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report,"integrity") end end')
        lines.append(_snip.rstrip("\n"))
        lines.append(f"local function {init_n}(_sd) return {{{bxor_n}(_sd, 2246822519), {bxor_n}({bxor_n}(_sd, 3266489917), 668265263)}} end")
        lines.append(f"local function {dec_n}(data, seedxor)")
        lines.append("  local function rd(pos) return data[pos] end")
        lines.append("  local seed = rd(1) * 16777216 + rd(2) * 65536 + rd(3) * 256 + rd(4)")
        lines.append(f"  seed = {bxor_n}(seed, seedxor)")
        lines.append("  local exp = 0")
        lines.append("  for i = 5, 12 do exp = exp * 256 + rd(i) end")
        lines.append("  local wantA = rd(13) * 16777216 + rd(14) * 65536 + rd(15) * 256 + rd(16)")
        lines.append("  local wantB = rd(17) * 16777216 + rd(18) * 65536 + rd(19) * 256 + rd(20)")
        lines.append("  if exp > 0 and os.time() > exp then return nil end")
        lines.append("  local n = #data - 20")
        lines.append("  if n <= 0 then return nil end")
        lines.append("  local _isb = {}")
        lines.append(f"  local _sbst = {init_n}({bxor_n}(seed, 5457223) % 4294967296)")
        lines.append("  local _sbx = {}")
        lines.append("  for i = 0, 255 do _sbx[i] = i end")
        lines.append(f"  for i = 255, 1, -1 do local _zh, _zl = {next_n}(_sbst); local j = (_zh % (i + 1)) + 1; local t = _sbx[i]; _sbx[i] = _sbx[j - 1]; _sbx[j - 1] = t end")
        lines.append("  for i = 0, 255 do _isb[_sbx[i]] = i end")
        lines.append(f"  local _shst = {init_n}(seed)")
        lines.append("  local idx = {}")
        lines.append("  for i = 1, n do idx[i] = i end")
        lines.append(f"  for i = n, 2, -1 do local _zh, _zl = {next_n}(_shst); local j = (_zh % i) + 1; local t = idx[i]; idx[i] = idx[j]; idx[j] = t end")
        lines.append("  local idxB = {}")
        lines.append("  for i = 1, n do idxB[i] = i end")
        lines.append(f"  for i = n, 2, -1 do local _zh, _zl = {next_n}(_shst); local j = (_zh % i) + 1; local t = idxB[i]; idxB[i] = idxB[j]; idxB[j] = t end")
        lines.append(f"  local _st = {init_n}(seed)")
        lines.append(f"  for i = 1, 11 do {next_n}(_st) end")
        lines.append("  local ca, cb")
        lines.append("  if n < 96 then ca = n; cb = n else local _cst = " + init_n + "(seed); local _zh, _zl = " + next_n + "(_cst); local q = ((n / 5))//1; local r = _zh; ca = q + (r % q); local _zhb, _zlb = " + next_n + "(_cst); local rb = _zhb; cb = ca + q + (rb % q) end")
        lines.append("  local enc = {}")
        lines.append("  for i = 1, n do enc[i] = rd(20 + i) end")
        lines.append("  local trans = {}")
        lines.append("  local prevPlain = {}")
        lines.append("  local ranges = { {1, ca}, {ca + 1, cb}, {cb + 1, n} }")
        lines.append("  for p = 1, 3 do")
        lines.append("    local aa = ranges[p][1]")
        lines.append("    local bb = ranges[p][2]")
        lines.append("    if aa <= bb then")
        lines.append("      if p > 1 then")
        lines.append("        local ha = 5381")
        lines.append("        local hb = 0")
        lines.append("        for k = 1, #prevPlain do")
        lines.append("          local bbb = prevPlain[k]")
        lines.append("          ha = (ha * 33 + bbb) % 4294967296")
        lines.append("          hb = (hb * 131 + bbb + k) % 4294967296")
        lines.append("        end")
        lines.append(f"        _st[1] = {bxor_n}(_st[1], ha)")
        lines.append(f"        _st[2] = {bxor_n}(_st[2], hb)")
        lines.append(f"        {next_n}(_st)")
        lines.append(f"        {next_n}(_st)")
        lines.append("      end")
        lines.append("      local prev = 0")
        lines.append("      local thisPlain = {}")
        lines.append("      for i = aa, bb do")
        lines.append(f"        local _zh, _zl = {next_n}(_st)")
        lines.append("        local eb = enc[i]")
        lines.append(f"        local tb = {bxor_n}({bxor_n}({bxor_n}({bxor_n}(_isb[eb], ((_zh / 16777216))//1), ((_zl / 256))//1 % 256), {bxor_n}(((_zh / 65536))//1 % 256, ((_zl / 16777216))//1 % 256)), prev)")
        lines.append("        trans[i] = tb")
        lines.append("        thisPlain[#thisPlain + 1] = tb")
        lines.append("        prev = eb")
        lines.append("      end")
        lines.append("      prevPlain = thisPlain")
        lines.append("    end")
        lines.append("  end")
        lines.append("  local stageA = {}")
        lines.append("  for k = 1, n do stageA[idxB[k]] = trans[k] end")
        lines.append("  local plainBytes = {}")
        lines.append("  for k = 1, n do plainBytes[idx[k]] = stageA[k] end")
        lines.append("  local ha = 0")
        lines.append("  local hb = 0")
        lines.append("  for k = 1, n do")
        lines.append("    local bb = plainBytes[k]")
        lines.append("    ha = (ha * 33 + bb) % 4294967296")
        lines.append("    hb = (hb * 131 + bb + k) % 4294967296")
        lines.append("  end")
        lines.append("  if ha ~= wantA or hb ~= wantB then return nil end")
        lines.append("  local chars = {}")
        lines.append("  for k = 1, n do chars[k] = string.char(plainBytes[k]) end")
        lines.append("  return table.concat(chars)")
        lines.append("end")
        lines.append(f"local function {env_n}()")
        lines.append("  if typeof(game) ~= \"Instance\" then return false end")
        lines.append("  local okHs, hs = pcall(function() return game:GetService(\"HttpService\") end)")
        lines.append("  if not okHs or hs == nil then return false end")
        lines.append("  if string.byte(\"A\", 1) ~= 65 or string.char(65) ~= \"A\" then return false end")
        lines.append("  if table.concat({ \"ab\", \"cd\" }) ~= \"abcd\" then return false end")
        lines.append("  if ((7 / 2))//1 ~= 3 then return false end")
        lines.append(f"  if {bxor_n}(5, 3) ~= 6 then return false end")
        lines.append("  local score = 0")
        lines.append("  if type(game.PlaceId) == \"number\" then score = score + 1 end")
        lines.append("  local okPl, pl = pcall(function() return game:GetService(\"Players\") end)")
        lines.append("  if okPl and pl ~= nil and pl.LocalPlayer ~= nil then score = score + 1 end")
        lines.append("  if task ~= nil and task.wait ~= nil then score = score + 1 end")
        lines.append("  if workspace ~= nil then score = score + 1 end")
        lines.append("  if typeof(workspace) == \"Instance\" then score = score + 1 end")
        lines.append("  local okLd, ld = pcall(function() return game:IsLoaded() end)")
        lines.append("  if okLd and ld == true then score = score + 1 end")
        lines.append("  if Enum ~= nil then score = score + 1 end")
        lines.append("  if _UD ~= nil and _UD.new ~= nil then score = score + 1 end")
        lines.append("  if task ~= nil and task.defer ~= nil then score = score + 1 end")
        lines.append("  if type(tick) == \"function\" then local _tk = tick(); if type(_tk) == \"number\" then score = score + 1 end end")
        lines.append("  local okCc, cc = pcall(function() return workspace.CurrentCamera end)")
        lines.append("  if okCc and cc ~= nil then score = score + 1 end")
        lines.append("  local okSg, sg = pcall(function() return game:GetService(\"StarterGui\") end)")
        lines.append("  if okSg and sg ~= nil then score = score + 1 end")
        lines.append("  return score >= 4")
        lines.append("end")
        lines.append(f"local function {asm_n}(sa, sb, sc)")
        lines.append("  local ordered = {}")
        lines.append(f"  for i = 1, #{order_n} do ordered[i] = {data_n}[{order_n}[i]] end")
        lines.append("  local joined = table.concat(ordered)")
        lines.append("  local _lut = {}")
        lines.append("  local _alpha = \"abcdefghijklmnop\"")
        lines.append("  for _i = 1, 16 do _lut[string.sub(_alpha, _i, _i)] = _i - 1 end")
        lines.append("  local bytes = {}")
        lines.append("  for _i = 1, #joined, 2 do bytes[#bytes + 1] = _lut[string.sub(joined, _i, _i)] * 16 + _lut[string.sub(joined, _i + 1, _i + 1)] end")
        lines.append("  local ga, gb, gc = {}, {}, {}")
        lines.append("  local pos = 1")
        lines.append("  local mx = sa")
        lines.append("  if sb > mx then mx = sb end")
        lines.append("  if sc > mx then mx = sc end")
        lines.append("  for i = 1, mx do")
        lines.append("    if i <= sa then ga[i] = bytes[pos]; pos = pos + 1 end")
        lines.append("    if i <= sb then gb[i] = bytes[pos]; pos = pos + 1 end")
        lines.append("    if i <= sc then gc[i] = bytes[pos]; pos = pos + 1 end")
        lines.append("  end")
        lines.append("  return ga, gb, gc")
        lines.append("end")
        lines.append(f"local segA, segB, segC = {asm_n}({len(seg_r)}, {len(seg_d)}, {len(seg_d2)})")
        lines.append(f"local envOk = {env_n}()")
        lines.append("local chosen = nil")
        lines.append(f"if envOk then chosen = {dec_n}(segA, 0) end")
        lines.append(f"if chosen == nil and envOk then chosen = {dec_n}(segB, 0) end")
        lines.append(f"if chosen == nil and envOk then chosen = {dec_n}(segC, 0) end")
        lines.append("if chosen ~= nil then")
        lines.append("  local chunkFn, chunkErr = loadstring(chosen)")
        lines.append("  if chunkFn ~= nil then")
        lines.append("    local okRun, runErr = pcall(chunkFn)")
        lines.append("    if not okRun then")
        lines.append("      if getgenv and getgenv()._lv_report then pcall(getgenv()._lv_report, \"integrity\") end")
        lines.append("      warn(\"luavault: script error: \" .. tostring(runErr))")
        lines.append("    end")
        lines.append("  else")
        lines.append("    warn(\"luavault: loadstring error: \" .. tostring(chunkErr))")
        lines.append("  end")
        lines.append("end")
        lines.append("if not envOk then")
        lines.append("  warn(\"luavault: env check failed\")")
        lines.append("end")
        lines.append("if chosen == nil then")
        lines.append("  warn(\"luavault: decode failed\")")
        lines.append("end")
        out = _digitize("\n".join(lines) + "\n")
        if "TOPSECRET" in out:
            continue
        return out
    return obfuscate_cached(code, seed_extra)


_FAKE_CACHE = {}


def fake_wrap_cached(code: str, ttl: int = 0, seed_extra=None) -> str:
    try:
        digest = hashlib.sha256(code.encode("utf-8", "ignore")).hexdigest() + ":" + str(int(ttl)) + ":" + (seed_extra or "")
    except Exception:
        return _fake_wrap(code, ttl, seed_extra)
    _now = time.time()
    hit = _FAKE_CACHE.get(digest)
    if hit is not None:
        if isinstance(hit, tuple):
            if not hit[1] or hit[1] > _now:
                return hit[0]
        else:
            return hit
    out = _fake_wrap(code, ttl, seed_extra)
    if len(_FAKE_CACHE) > 64:
        _FAKE_CACHE.clear()
    _FAKE_CACHE[digest] = (out, (_now + int(ttl)) if ttl else 0)
    return out


def _key_secret(key):
    return hmac.new(AUTH_HMAC_SECRET.encode("utf-8"), f"lsk|{key}".encode("utf-8"), hashlib.sha256).hexdigest()


def _auth_sign(nonce, ts, hwid_hash, ok, msg, payload, sk="", key=""):
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    sk_hash = hashlib.sha256(sk.encode("utf-8")).hexdigest()
    canonical = f"v2|{nonce}|{ts}|{hwid_hash}|{'1' if ok else '0'}|{msg}|{payload_hash}|{sk_hash}"
    _secret = _key_secret(key) if key else AUTH_HMAC_SECRET
    return hmac.new(_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _sess_derive(key, nonce, ts, hwid_hash):
    canonical = f"sess|{nonce}|{ts}|{key}|{hwid_hash}"
    return hmac.new(_key_secret(key).encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


_SECURE_LOADER_TEMPLATE = r'''
-- luavalut-protect v1.1



-- ============================================================




-- ============================================================
local _lvref1 = string.char
local _lvref2 = string.byte
local _lvref3 = table.concat
local _lvref5 = bit32.bxor
local _lvref6 = loadstring
local _lvExecReq = request or (syn and syn.request) or http_request
local _lvExecName = "unknown"
pcall(function() if identifyexecutor then _lvExecName = tostring(identifyexecutor()) end end)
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
		((v / 16777216))//1 % 256,
		((v / 65536))//1 % 256,
		((v / 256))//1 % 256,
		v % 256
	)
end

local function _sha256_raw(msg)
	local h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}
	local bitlen = #msg * 8
	local zeros = (56 - ((#msg + 1) % 64)) % 64
	local data = msg .. "\128" .. string.rep("\000", zeros)
		.. _u32be(((bitlen / 4294967296))//1) .. _u32be(bitlen % 4294967296)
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
		local hi = ((b / 16))//1 + 1
		local lo = (b % 16) + 1
		parts[#parts + 1] = string.sub(_HEX, hi, hi)
		parts[#parts + 1] = string.sub(_HEX, lo, lo)
	end
	return table.concat(parts)
end

local _native_sha = nil
pcall(function()
	local _c = (getgenv and getgenv().crypt) or crypt
	if _c and type(_c.sha256) == "function" then
		local _t = _c.sha256("abc")
		if type(_t) == "string" and _t == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" then _native_sha = _c.sha256 end
	end
end)
local function _sha256_hex(msg)
	if _native_sha then
		local _ok, _r = pcall(_native_sha, msg)
		if _ok and type(_r) == "string" and #_r == 64 then return _r end
	end
	return _hex(_sha256_raw(msg))
end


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



-- ============================================================
local _B64L = {}
do
	local _alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for _i = 1, 64 do
		_B64L[string.sub(_alpha, _i, _i)] = _i - 1
	end
end

local function _b64dec(s)
	local out = {}
	local i = 1
	while i <= #s do
		local va = _B64L[string.sub(s, i, i)] or 0
		local vb = _B64L[string.sub(s, i + 1, i + 1)] or 0
		local vc = _B64L[string.sub(s, i + 2, i + 2)]
		local vd = _B64L[string.sub(s, i + 3, i + 3)]
		local n = va * 262144 + vb * 4096 + (vc or 0) * 64 + (vd or 0)
		out[#out + 1] = string.char(((n / 65536))//1 % 256)
		if vc then
			out[#out + 1] = string.char(((n / 256))//1 % 256)
		end
		if vd then
			out[#out + 1] = string.char(n % 256)
		end
		i = i + 4
	end
	return table.concat(out)
end

local _KB = {__KB_BYTES__}
local _SB = {__SB_BYTES__}

local function _m32(a, b)
	local al = a % 65536
	local ah = (a - al) / 65536
	local bl = b % 65536
	local bh = (b - bl) / 65536
	return (al * bl + (((al * bh + ah * bl) % 65536) * 65536)) % 4294967296
end

local function _s32g(x)
	x = (x + 2654435769) % 4294967296
	x = bit32.bxor(x, ((x / 65536))//1) % 4294967296
	x = _m32(x, 2246822507) % 4294967296
	x = bit32.bxor(x, ((x / 8192))//1) % 4294967296
	x = _m32(x, 668265263) % 4294967296
	x = bit32.bxor(x, ((x / 32768))//1) % 4294967296
	x = _m32(x, 3266489909) % 4294967296
	x = bit32.bxor(x, ((x / 65536))//1) % 4294967296
	x = _m32(x, 374761393) % 4294967296
	x = bit32.bxor(x, ((x / 65536))//1) % 4294967296
	return x
end

__S64LUA__
local function _sxinit(_sd) return {bit32.bxor(_sd, 2246822519), bit32.bxor(bit32.bxor(_sd, 3266489917), 668265263), {}, 9} end
local function _sxbyte(_st)
	if _st[4] > 8 then local _zh, _zl = _sxnext(_st); _st[3] = {((_zh / 16777216))//1, ((_zh / 65536))//1 % 256, ((_zh / 256))//1 % 256, _zh % 256, ((_zl / 16777216))//1, ((_zl / 65536))//1 % 256, ((_zl / 256))//1 % 256, _zl % 256}; _st[4] = 1 end
	local _r = _st[3][_st[4]]; _st[4] = _st[4] + 1; return _r
end
local function _decode_obf(bytes, a, b)
	local parts = {}
	local _seed = bit32.bxor(bit32.bxor((a * 2654435761) % 4294967296, (b * 974711) % 4294967296), 2166136261) % 4294967296
	local _st = _sxinit(_seed)
	for _i = 1, 7 do _sxnext(_st) end
	for i = 1, #bytes do
		parts[i] = string.char(bit32.bxor(bytes[i], _sxbyte(_st)))
	end
	return table.concat(parts)
end

local _ACT_KEY = _decode_obf(_KB, __KAA__, __KBB__)
local _SECRET = _decode_obf(_SB, __SBA__, __SBB__)
_KB = nil
_SB = nil

-- ============================================================



-- ============================================================
local function _raw_hwid_parts()
	local a = ""
	local b = ""
	local c = "0"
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
	pcall(function()
		local plr = game:GetService("Players").LocalPlayer
		if plr and plr.UserId then
			c = tostring(plr.UserId)
		end
	end)
	return a, b, c
end

-- ============================================================

-- ============================================================
local _Players = nil
pcall(function()
	_Players = game:GetService("Players")
end)

local function _kick(msg)
	warn(msg)
end

warn("luavault: loading...")
local function _main_once(_allowRetry)

	local HttpService = nil
	pcall(function()
		HttpService = game:GetService("HttpService")
	end)
	if not HttpService then
		warn("luavault: http unavailable")
		return
	end


	local rawA, rawB, rawC = _raw_hwid_parts()
	if rawA == "" and rawB == "" then
		warn("luavault: no hwid available")
		return
	end
	local _hwid = _sha256_hex("lv-hwid-v2|" .. rawA .. "|" .. rawB .. "|" .. rawC)
	rawA = nil
	rawB = nil
	rawC = nil


	local _nonce = ""
	pcall(function()
		_nonce = tostring(HttpService:GenerateGUID(false))
	end)
	if _nonce == "" then
		local _nseed = 2166136261
		local _nstr = tostring(os.time())
		pcall(function() _nstr = _nstr .. tostring(tick()) end)
		pcall(function() _nstr = _nstr .. tostring(os.clock()) end)
		for _ni = 1, #_nstr do _nseed = _s32g(bit32.bxor(_nseed, (string.byte(_nstr, _ni) or 0) * 2654435761 % 4294967296)) end
		local _nd = function() _nseed = _s32g(_nseed) return 1 + (_nseed % 2147483646) end
		_nonce = tostring(os.time()) .. "-" .. tostring(_nd()) .. "-" .. tostring(_nd()) .. "-" .. tostring(_nd())
	end
	local _ts = os.time()


	local _resp = nil
	local _sk = ""
	local _newNonce = function()
		local _n = ""
		pcall(function() _n = tostring(HttpService:GenerateGUID(false)) end)
		if _n == "" then
			local _seed = 2166136261
			local _str = tostring(os.time())
			pcall(function() _str = _str .. tostring(tick()) end)
			pcall(function() _str = _str .. tostring(os.clock()) end)
			for _i = 1, #_str do _seed = _s32g(bit32.bxor(_seed, (string.byte(_str, _i) or 0) * 2654435761 % 4294967296)) end
			local _nd = function() _seed = _s32g(_seed) return 1 + (_seed % 2147483646) end
			_n = tostring(os.time()) .. "-" .. tostring(_nd()) .. "-" .. tostring(_nd()) .. "-" .. tostring(_nd())
		end
		return _n
	end
	local _race = function(_fn, _secs)
		local _done = false
		local _out = nil
		task.spawn(function()
			local _okR, _rR = pcall(_fn)
			if _okR then _out = _rR end
			_done = true
		end)
		local _tR = os.clock()
		while not _done and os.clock() - _tR < _secs do task.wait(0.05) end
		return _out, _done
	end
	local _authUrl = function()
		return "https://luavalut-auth.vercel.app/api/auth" .. "?key=" .. HttpService:UrlEncode(_ACT_KEY) .. "&hwid=" .. HttpService:UrlEncode(_hwid) .. "&nonce=" .. HttpService:UrlEncode(_nonce) .. "&ts=" .. tostring(_ts) .. "&exec=" .. HttpService:UrlEncode(_lvExecName)
	end
	local _authBody = function()
		return HttpService:JSONEncode({ key = _ACT_KEY, hwid = _hwid, nonce = _nonce, ts = _ts, exec = _lvExecName })
	end
	warn("luavault: verifying key...")
	local _text = nil
	local _slowWarned = false
	local _slowMsg = function()
		if not _slowWarned then warn("luavault: network slow, trying another way..."); _slowWarned = true else warn("luavault: network still slow, trying another way...") end
	end
	if _lvExecReq and _text == nil then
		_nonce = _newNonce(); _ts = os.time()
		local _outA, _doneA = _race(function() local _r = _lvExecReq({ Url = "https://luavalut-auth.vercel.app/api/auth", Method = "POST", Headers = { ["Content-Type"] = "application/json" }, Body = _authBody() }); if type(_r) == "table" then return _r.Body end end, 120)
		if not _doneA then _slowMsg() elseif type(_outA) == "string" and _outA ~= "" then _text = _outA end
	end
	if _text == nil then
		_nonce = _newNonce(); _ts = os.time()
		local _outC, _doneC = _race(function() local _r = HttpService:RequestAsync({ Url = "https://luavalut-auth.vercel.app/api/auth", Method = "POST", Headers = { ["Content-Type"] = "application/json" }, Body = _authBody() }); if type(_r) == "table" then return _r.Body end end, 120)
		if not _doneC then _slowMsg() elseif type(_outC) == "string" and _outC ~= "" then _text = _outC end
	end
	if _text == nil then
		_nonce = _newNonce(); _ts = os.time()
		local _outD, _doneD = _race(function() return game:HttpGet(_authUrl()) end, 120)
		if not _doneD then _slowMsg() elseif type(_outD) == "string" and _outD ~= "" then _text = _outD end
	end
	if type(_text) ~= "string" or _text == "" then
		if _allowRetry then return false end
		warn("luavault: connection failed, run again")
		return
	end
	local _jsonOk = pcall(function() _resp = HttpService:JSONDecode(_text) end)
	if not _jsonOk or type(_resp) ~= "table"
		or type(_resp.ok) ~= "boolean"
		or type(_resp.msg) ~= "string"
		or type(_resp.nonce) ~= "string"
		or type(_resp.ts) ~= "number"
		or type(_resp.payload) ~= "string"
		or type(_resp.sig) ~= "string" then
		if _allowRetry then return false end
		warn("luavault: bad response, run again")
		return
	end
	if _resp.nonce ~= _nonce then
		if _allowRetry then return false end
		warn("luavault: session mismatch, run again")
		return
	end
	local _dts = os.time() - _resp.ts
	if (_dts < 0 and -_dts or _dts) > 120 then
		if _allowRetry then return false end
		warn("luavault: response expired, run again")
		return
	end
	if type(_resp.payload_b64) == "string" and _resp.payload_b64 ~= "" then
		local _decOk, _dec = pcall(_b64dec, _resp.payload_b64)
		if _decOk and type(_dec) == "string" and #_dec > 0 then _resp.payload = _dec end
	end
	local _ph = _sha256_hex(_resp.payload)
	_sk = _hmac_sha256_hex(_SECRET, "sess|" .. _nonce .. "|" .. tostring(_resp.ts) .. "|" .. _ACT_KEY .. "|" .. _hwid)
	local _canonical = "v2|" .. _resp.nonce .. "|" .. tostring(_resp.ts) .. "|" .. _hwid .. "|" .. (_resp.ok and "1" or "0") .. "|" .. _resp.msg .. "|" .. _ph .. "|" .. _sha256_hex(_sk)
	local _expected = _hmac_sha256_hex(_SECRET, _canonical)
	if not _eq_const(_expected, _resp.sig) then
		local _sigOk = false
		local _tsVars = {tostring(_resp.ts)}
		pcall(function() _tsVars[#_tsVars + 1] = string.format("%d", _resp.ts) end)
		pcall(function() _tsVars[#_tsVars + 1] = string.format("%.0f", _resp.ts) end)
		for _vi = 1, #_tsVars do
			local _tss = _tsVars[_vi]
			local _skTwo = _hmac_sha256_hex(_SECRET, "sess|" .. _resp.nonce .. "|" .. _tss .. "|" .. _ACT_KEY .. "|" .. _hwid)
			local _canTwo = "v2|" .. _resp.nonce .. "|" .. _tss .. "|" .. _hwid .. "|" .. (_resp.ok and "1" or "0") .. "|" .. _resp.msg .. "|" .. _ph .. "|" .. _sha256_hex(_skTwo)
			if _eq_const(_hmac_sha256_hex(_SECRET, _canTwo), _resp.sig) then _sk = _skTwo; _sigOk = true; break end
		end
		if not _sigOk then
			warn("luavault: integrity check failed")
			if _allowRetry then return false end
			return
		end
	end
	if not _resp.ok then
		if _allowRetry and (string.find(_resp.msg, "invalid key", 1, true) or string.find(_resp.msg, "replay", 1, true)) then return false end
		_kick(_resp.msg)
		return
	end
	if #_sk < 32 then
		warn("luavault: integrity check failed")
		return
	end


	local _repbusy = false
	local _beacon = function(reason)
		if _repbusy then return end
		_repbusy = true
		pcall(function() if string.char ~= _lvref1 then string.char = _lvref1 end end)
		pcall(function() if string.byte ~= _lvref2 then string.byte = _lvref2 end end)
		pcall(function() if table.concat ~= _lvref3 then table.concat = _lvref3 end end)
		pcall(function() if bit32.bxor ~= _lvref5 then bit32.bxor = _lvref5 end end)
		pcall(function() if loadstring ~= _lvref6 then loadstring = _lvref6 end end)
		local _bts = os.time()
		local _bsig = ""
		pcall(function() _bsig = _hmac_sha256_hex(_SECRET, "beacon|" .. _nonce .. "|" .. tostring(_bts) .. "|" .. _ACT_KEY .. "|" .. _hwid .. "|" .. reason) end)
		local _sent = false
		pcall(function()
			local _body = HttpService:JSONEncode({key = _ACT_KEY, hwid = _hwid, nonce = _nonce, ts = _bts, reason = reason, sig = _bsig, exec = _lvExecName})
			if _lvExecReq then
				local _okB = pcall(_lvExecReq, {Url = "https://luavalut-auth.vercel.app/api/beacon", Method = "POST", Headers = {["Content-Type"] = "application/json"}, Body = _body})
				_sent = _okB
			else
				HttpService:RequestAsync({Url = "https://luavalut-auth.vercel.app/api/beacon", Method = "POST", Headers = {["Content-Type"] = "application/json"}, Body = _body})
				_sent = true
			end
		end)
		if not _sent then
			local _burl = "https://luavalut-auth.vercel.app/api/beacon?key=" .. HttpService:UrlEncode(_ACT_KEY) .. "&hwid=" .. HttpService:UrlEncode(_hwid) .. "&nonce=" .. HttpService:UrlEncode(_nonce) .. "&ts=" .. tostring(_bts) .. "&reason=" .. HttpService:UrlEncode(reason) .. "&sig=" .. _bsig .. "&exec=" .. HttpService:UrlEncode(_lvExecName)
			pcall(function() game:HttpGet(_burl) end)
		end
		_repbusy = false
	end
	if type(loadstring) ~= "function" then
		warn("luavault: loadstring unavailable")
		return
	end
	pcall(function()
		if getgenv then
			getgenv()._lv_hwid = _hwid; getgenv()._lv_skey = _sk; getgenv()._lv_report = _beacon
		end
	end)
	if string.char ~= _lvref1 or string.byte ~= _lvref2 or table.concat ~= _lvref3 or bit32.bxor ~= _lvref5 or loadstring ~= _lvref6 then
		pcall(function() _beacon("dump") end)
		warn("luavault: integrity check failed")
		return
	end
	if string.char(65) ~= "A" or string.byte("A", 1) ~= 65 or bit32.bxor(5, 3) ~= 6 or ((7 / 2))//1 ~= 3 then
		pcall(function() _beacon("integrity") end)
		warn("luavault: integrity check failed")
		return
	end
	warn("luavault: key OK, running script...")
	local _fn, _le = loadstring(_resp.payload)
	if not _fn then
		warn("luavault: script loadstring error: " .. tostring(_le))
		return
	end
	local _runOk, _runErr = pcall(_fn)
	if not _runOk then
		local _es = tostring(_runErr)
		if string.find(_es, "integrity", 1, true) or string.find(_es, "bad instruction", 1, true) then
			pcall(function() _beacon("integrity") end)
		end
		warn("luavault: script error: " .. tostring(_runErr))
		return
	end
end

local function _main()
	for _try = 1, 2 do
		if _main_once(_try < 2) ~= false then return end
		pcall(function() task.wait(0.3) end)
	end
end

local _mainOk = pcall(_main)
if not _mainOk then
	warn("luavault: failed, run again")
end'''


def _obf_bytes(s, a, b):
    seed = ((a * 2654435761) ^ (b * 974711) ^ 2166136261) & 0xFFFFFFFF
    v = _V3(seed)
    v.warmup(7)
    return ",".join(str(byte ^ v.byte()) for byte in s.encode("utf-8"))


def _api_configured():
    return bool(BOT_API_KEY) and BOT_API_KEY != "change-me-to-a-long-random-secret"


def _req_ip(request):
    try:
        return request.client.host if request.client else "unknown"
    except Exception:
        return "unknown"


@app.get("/api/raw")
def api_raw(key: str = ""):
    """Protected delivery: returns the wrapped Secure Loader for this key."""
    def fail(msg):
        return PlainTextResponse(warn_lua(msg), headers={"Cache-Control": "no-store"})

    key = str(key or "").strip().upper()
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
    try:
        _kaa = secrets.randbelow(255) + 1
        _kbb = secrets.randbelow(255) + 1
        _sba = secrets.randbelow(255) + 1
        _sbb = secrets.randbelow(255) + 1
        _lua = (
            _SECURE_LOADER_TEMPLATE
            .replace("__KB_BYTES__", _obf_bytes(key, _kaa, _kbb))
            .replace("__SB_BYTES__", _obf_bytes(_key_secret(key), _sba, _sbb))
            .replace("__KAA__", str(_kaa))
            .replace("__KBB__", str(_kbb))
            .replace("__SBA__", str(_sba))
            .replace("__SBB__", str(_sbb))
            .replace("__S64LUA__", _S64_LUA)
        )
        return PlainTextResponse(fake_wrap_cached(_lua, ttl=300), headers={"Cache-Control": "no-store"})
    except Exception:
        return fail("luavault: server error, try again later")


_NONCES = {}
_BEACON_STRIKES = {}
_RATE = {}


def _rate_hit(bucket, limit, window, now):
    lst = [t for t in _RATE.get(bucket, []) if t > now - window]
    if len(lst) >= limit:
        _RATE[bucket] = lst
        return True
    lst.append(now)
    _RATE[bucket] = lst
    return False


def _auth_core(request, key, hwid, nonce, ts, exec_name=""):
    now = now_ts()
    hwid_hash = str(hwid or "").strip().lower()
    key = str(key or "").strip().upper()
    nonce = str(nonce or "")
    exec_l = str(exec_name or "").strip().lower()

    def respond(ok, msg, payload="", usage=0, ts_r=None, sk=None):
        if ts_r is None:
            ts_r = now_ts()
        if sk is None:
            sk = _sess_derive(key, nonce, ts_r, hwid_hash) if (ok and key) else ""
        body = {
            "ok": ok,
            "msg": msg,
            "nonce": nonce,
            "ts": ts_r,
            "payload": payload,
            "usage": usage,
            "sig": _auth_sign(nonce, ts_r, hwid_hash, ok, msg, payload, sk, key),
        }
        return JSONResponse(body, headers={"Cache-Control": "no-store"})

    def fail(msg):
        return respond(False, msg)

    if not _api_configured():
        return fail("luavault: server misconfigured")
    if len(_NONCES) > 5000:
        for _n, _exp in list(_NONCES.items()):
            if _exp <= now:
                del _NONCES[_n]
    try:
        ts_int = int(ts)
    except Exception:
        return fail("luavault: invalid request")
    if not key or len(hwid_hash) != 64 or any(c not in "0123456789abcdef" for c in hwid_hash) or len(nonce) < 8 or len(nonce) > 128:
        return fail("luavault: invalid request")
    if abs(now - ts_int) > 120:
        return fail("luavault: stale request")
    _ip = _req_ip(request)
    if _rate_hit("k:" + key, 20, 60, now) or _rate_hit("i:" + _ip, 60, 60, now):
        return fail("luavault: too many requests")
    if _NONCES.get(nonce, 0) > now:
        return fail("luavault: replay detected")
    _NONCES[nonce] = now + 300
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
        if not record.get("trial"):
            bound = record.get("hwid_hash")
            if bound and bound != hwid_hash and "delta" not in exec_l:
                return fail("luavault: HWID mismatch")
            if not _hwid_admit(record, hwid_hash):
                return fail("luavault: HWID mismatch")
        record["activations"] = int(record.get("activations", 0) or 0) + 1
        usage = record["activations"]
        save_all()
    _NONCES[nonce] = now + 600
    ts_r = now_ts()
    sk = _sess_derive(key, nonce, ts_r, hwid_hash)
    seed_extra = hwid_hash + "|" + sk
    payload = obfuscate_cached(script["code"], seed_extra) if len(script["code"]) > 100000 else fake_wrap_cached(script["code"], ttl=300, seed_extra=seed_extra)
    return respond(True, "ok", payload, usage, ts_r=ts_r, sk=sk)


@app.get("/api/auth")
def api_auth(request: Request, key: str = "", hwid: str = "", nonce: str = "", ts: str = "", exec: str = ""):
    return _auth_core(request, key, hwid, nonce, ts, exec)


@app.post("/api/auth")
async def api_auth_post(request: Request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}
    return _auth_core(request, body.get("key", ""), body.get("hwid", ""), body.get("nonce", ""), body.get("ts", ""), body.get("exec", ""))


def _beacon_core(request, key, hwid, nonce, ts, reason, sig, exec_name=""):
    def no():
        return JSONResponse({"ok": False}, headers={"Cache-Control": "no-store"})

    reason = str(reason or "").strip()
    if reason not in ("env_sanity", "integrity", "session_missing", "dump"):
        return no()
    key = str(key or "").strip().upper()
    hwid_hash = str(hwid or "").strip().lower()
    nonce = str(nonce or "")
    now = now_ts()
    try:
        ts_int = int(ts)
    except Exception:
        return no()
    if abs(now - ts_int) > 120 or not key or len(hwid_hash) != 64 or not nonce:
        return no()
    if len(_NONCES) > 5000:
        for _n, _exp in list(_NONCES.items()):
            if _exp <= now:
                del _NONCES[_n]
    issued = _NONCES.get(nonce)
    if not issued or issued <= now:
        return no()
    if _rate_hit("bc:" + key, 10, 60, now) or _rate_hit("bci:" + _req_ip(request), 30, 60, now):
        return no()
    expected = hmac.new(_key_secret(key).encode("utf-8"), f"beacon|{nonce}|{ts_int}|{key}|{hwid_hash}|{reason}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(sig or "").strip().lower()):
        return no()
    del _NONCES[nonce]
    exec_l = str(exec_name or "").strip().lower()
    with _LOCK:
        record = KEYS_DB.get(key)
        if record is None:
            return JSONResponse({"ok": True, "strikes": 0, "blacklisted": False}, headers={"Cache-Control": "no-store"})
        if reason == "dump":
            record["blacklisted"] = True
            BLACKLIST.add(key)
            save_all()
            return JSONResponse({"ok": True, "strikes": 999, "blacklisted": True}, headers={"Cache-Control": "no-store"})
        if "delta" in exec_l and reason in ("integrity", "env_sanity"):
            return JSONResponse({"ok": True, "strikes": 0, "blacklisted": False}, headers={"Cache-Control": "no-store"})
        if record.get("trial"):
            return JSONResponse({"ok": True, "strikes": 0, "blacklisted": False}, headers={"Cache-Control": "no-store"})
        _id = key + "|" + hwid_hash
        lst = [t for t in _BEACON_STRIKES.get(_id, []) if t > now - 600]
        _w = 2 if reason == "integrity" else 1
        for _ in range(_w):
            lst.append(now)
        _BEACON_STRIKES[_id] = lst
        blacklisted = False
        if len(lst) >= 3:
            record["blacklisted"] = True
            BLACKLIST.add(key)
            blacklisted = True
        save_all()
        return JSONResponse({"ok": True, "strikes": len(lst), "blacklisted": blacklisted}, headers={"Cache-Control": "no-store"})


@app.get("/api/beacon")
def api_beacon(request: Request, key: str = "", hwid: str = "", nonce: str = "", ts: str = "", reason: str = "", sig: str = "", exec: str = ""):
    return _beacon_core(request, key, hwid, nonce, ts, reason, sig, exec)


@app.post("/api/beacon")
async def api_beacon_post(request: Request):
    try:
        body = await request.json()
        if not isinstance(body, dict):
            body = {}
    except Exception:
        body = {}
    return _beacon_core(request, body.get("key", ""), body.get("hwid", ""), body.get("nonce", ""), body.get("ts", ""), body.get("reason", ""), body.get("sig", ""), body.get("exec", ""))


@app.get("/raw/{slug}", response_class=PlainTextResponse)
def raw_script(slug: str, key: str = ""):
    def fail(msg):
        return PlainTextResponse(warn_lua(msg), headers={"Cache-Control": "no-store"})

    key = str(key or "").strip().upper()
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
        slug_clean, script = find_script(slug)
        if script is None or clean_slug(record["slug"]) != slug_clean:
            return fail("luavault: invalid key")
        script["views"] = int(script.get("views", 0) or 0) + 1
        save_all()
        return PlainTextResponse(script["code"], headers={"Cache-Control": "no-store"})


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

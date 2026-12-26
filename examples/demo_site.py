"""Standalone demo website on :9000 that authenticates users via KeksAuth (OIDC + PKCE).

Run with:
    .venv\\Scripts\\python.exe examples/demo_site.py
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import os
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

AUTH_PUBLIC_URL = os.getenv("KEKSAUTH_PUBLIC_URL", "http://localhost:5173").rstrip("/")
AUTH_INTERNAL_URL = os.getenv("KEKSAUTH_INTERNAL_URL", "http://127.0.0.1:8000").rstrip("/")
AUTH_ISSUER = os.getenv("KEKSAUTH_ISSUER", "http://localhost:8000").rstrip("/")
CLIENT_ID = os.getenv("DEMO_CLIENT_ID", "keksauth-demo")
CLIENT_SECRET = os.getenv("DEMO_CLIENT_SECRET", "keksauth-demo-secret")
CALLBACK_URL = os.getenv("DEMO_CALLBACK_URL", "http://localhost:9000/callback")

app = FastAPI(title="Demo Site (KeksAuth Client)")

# In-memory demo stores (use Redis / DB / signed cookies in real apps).
_pending_flows: dict[str, dict[str, str]] = {}
_site_sessions: dict[str, dict] = {}

_DEMO_COOKIE = "demo_site_session"


def _make_pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def _render_page(title: str, body_html: str) -> HTMLResponse:
    page = f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%230284c7'/%3E%3Ccircle cx='16' cy='16' r='7' fill='none' stroke='white' stroke-width='2.5'/%3E%3C/svg%3E" />
  <title>{html.escape(title)}</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      font-family: system-ui, -apple-system, sans-serif;
      background: #f1f5f9;
      color: #0f172a;
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 1.5rem;
    }}
    .card {{
      background: #fff;
      border: 1px solid #e2e8f0;
      border-radius: 16px;
      padding: 2rem;
      max-width: 560px;
      width: 100%;
      box-shadow: 0 10px 30px rgba(15, 23, 42, 0.06);
    }}
    .badge {{
      display: inline-block;
      padding: 4px 10px;
      border-radius: 999px;
      background: #e0f2fe;
      color: #0369a1;
      font-size: 12px;
      font-weight: 600;
      margin-bottom: 12px;
    }}
    h1 {{ margin: 0 0 8px; font-size: 1.5rem; }}
    p {{ color: #475569; line-height: 1.5; }}
    .btn {{
      display: inline-block;
      background: #4f46e5;
      color: #fff;
      text-decoration: none;
      font-weight: 600;
      padding: 10px 18px;
      border-radius: 10px;
      margin-right: 8px;
      margin-top: 8px;
    }}
    .btn-secondary {{
      background: #fff;
      color: #334155;
      border: 1px solid #cbd5e1;
    }}
    pre {{
      background: #0f172a;
      color: #e2e8f0;
      padding: 12px;
      border-radius: 10px;
      overflow-x: auto;
      font-size: 12px;
    }}
  </style>
</head>
<body>
  <div class="card">{body_html}</div>
</body>
</html>"""
    return HTMLResponse(page)


@app.get("/")
async def home(request: Request) -> HTMLResponse:
    sid = request.cookies.get(_DEMO_COOKIE)
    session = _site_sessions.get(sid or "")
    if not session:
        return _render_page(
            "Demo Site — не авторизован",
            """
            <span class="badge">Внешний сайт · порт 9000</span>
            <h1>Демо-сайт (клиент KeksAuth)</h1>
            <p>Вы сейчас <strong>не авторизованы</strong> на этом сайте.
            Нажмите кнопку ниже, чтобы перейти на KeksAuth, войти/зарегистрироваться
            и автоматически вернуться обратно по OAuth 2.0 + OIDC (Authorization Code + PKCE).</p>
            <a class="btn" href="/login">Войти через KeksAuth</a>
            """,
        )

    userinfo = session["userinfo"]
    id_claims = session["id_claims"]
    return _render_page(
        "Demo Site — авторизован",
        f"""
        <span class="badge">Вы авторизованы через KeksAuth!</span>
        <h1>Привет, {html.escape(str(userinfo.get("preferred_username", "user")))}!</h1>
        <p>Email: <strong>{html.escape(str(userinfo.get("email", "")))}</strong>
        (email_verified: <code>{html.escape(str(userinfo.get("email_verified")))}</code>)</p>
        <p><strong>Ответ /oauth/userinfo:</strong></p>
        <pre>{html.escape(json.dumps(userinfo, indent=2, ensure_ascii=False))}</pre>
        <p><strong>Проверенный EdDSA (Ed25519) id_token:</strong></p>
        <pre>{html.escape(json.dumps(id_claims, indent=2, ensure_ascii=False))}</pre>
        <a class="btn" href="/logout">Выйти</a>
        """,
    )


@app.get("/login")
async def start_login() -> RedirectResponse:
    verifier, challenge = _make_pkce_pair()
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    _pending_flows[state] = {"verifier": verifier, "nonce": nonce}

    query = urlencode(
        {
            "client_id": CLIENT_ID,
            "redirect_uri": CALLBACK_URL,
            "response_type": "code",
            "scope": "openid profile email offline_access",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )
    return RedirectResponse(url=f"{AUTH_PUBLIC_URL}/oauth/authorize?{query}", status_code=302)


@app.get("/callback")
async def callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> Response:
    if error:
        return _render_page("Ошибка входа", f"<h1>Ошибка OAuth</h1><p>{html.escape(error)}</p>")
    if not code or not state or state not in _pending_flows:
        return _render_page(
            "Ошибка state",
            "<h1>Недействительный state или code</h1><a class='btn' href='/'>На главную</a>",
        )

    flow = _pending_flows.pop(state)
    async with httpx.AsyncClient(timeout=10) as client:
        token_resp = await client.post(
            f"{AUTH_INTERNAL_URL}/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": CALLBACK_URL,
                "client_id": CLIENT_ID,
                "client_secret": CLIENT_SECRET,
                "code_verifier": flow["verifier"],
            },
        )
        if token_resp.status_code != 200:
            return _render_page(
                "Ошибка обмена токена",
                f"<h1>Ошибка /oauth/token</h1><pre>{html.escape(token_resp.text)}</pre>",
            )
        tokens = token_resp.json()

        jwks_resp = await client.get(f"{AUTH_INTERNAL_URL}/.well-known/jwks.json")
        jwks_data = jwks_resp.json()
        jwk_set = jwt.PyJWKSet.from_dict(jwks_data)
        try:
            header = jwt.get_unverified_header(tokens["id_token"])
            signing_key = next(
                (k for k in jwk_set.keys if k.key_id == header.get("kid")),
                None,
            )
            if signing_key is None:
                return _render_page(
                    "Ошибка подписи",
                    "<h1>Не найден ключ подписи (kid) в JWKS</h1>",
                )
            id_claims = jwt.decode(
                tokens["id_token"],
                signing_key.key,
                algorithms=["EdDSA"],
                audience=CLIENT_ID,
                issuer=AUTH_ISSUER,
            )
        except jwt.PyJWTError as exc:
            return _render_page(
                "Ошибка проверки токена",
                f"<h1>Недействительный id_token</h1><pre>{html.escape(str(exc))}</pre>",
            )
        if id_claims.get("nonce") != flow["nonce"]:
            return _render_page("Ошибка nonce", "<h1>Несовпадение nonce в id_token</h1>")

        userinfo_resp = await client.get(
            f"{AUTH_INTERNAL_URL}/oauth/userinfo",
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        userinfo = userinfo_resp.json()

    sid = secrets.token_urlsafe(32)
    _site_sessions[sid] = {"userinfo": userinfo, "id_claims": id_claims}
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(_DEMO_COOKIE, sid, httponly=True, samesite="lax", path="/")
    return response


@app.get("/logout")
async def local_logout(request: Request) -> RedirectResponse:
    sid = request.cookies.get(_DEMO_COOKIE)
    if sid:
        _site_sessions.pop(sid, None)
    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie(_DEMO_COOKIE, path="/")
    return response


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=9000)

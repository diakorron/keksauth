"""Playwright end-to-end & browser security verification script (webapp-testing).

Run against live local servers (:5173, :8000, :9000):
    .venv\\Scripts\\python.exe scripts\\verify_webapp_playwright.py
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

AUTH_URL = "http://localhost:5173"
API_URL = "http://localhost:8000"
DEMO_URL = "http://localhost:9000"
OUT_DIR = Path(__file__).resolve().parent.parent / "data" / "playwright"


def _find_cached_chromium() -> str | None:
    cache_root = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if not cache_root.exists():
        return None
    for pattern in (
        "chromium_headless_shell-*/chrome-headless-shell-win64/chrome-headless-shell.exe",
        "chromium-*/chrome-win64/chrome.exe",
    ):
        matches = sorted(cache_root.glob(pattern), reverse=True)
        if matches:
            return str(matches[0])
    return None


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []
    console_errors: list[str] = []
    unexpected_4xx_5xx: list[str] = []

    def check(condition: bool, label: str) -> None:
        status = "PASS" if condition else "FAIL"
        print(f"[{status}] {label}")
        if not condition:
            failures.append(label)

    with sync_playwright() as p:
        launch_kwargs: dict = {"headless": True}
        try:
            browser = p.chromium.launch(**launch_kwargs)
        except PlaywrightError:
            cached = _find_cached_chromium()
            if not cached:
                raise
            browser = p.chromium.launch(headless=True, executable_path=cached)
        context = browser.new_context(
            viewport={"width": 1280, "height": 800},
            color_scheme="light",
            locale="ru-RU",
        )
        page = context.new_page()

        def set_theme_and_check(target_page, expected: str, label: str) -> None:
            meta_content = target_page.locator('meta[name="color-scheme"]').get_attribute("content")
            if expected == "dark":
                is_dark_now = meta_content == "dark"
                if not is_dark_now:
                    target_page.locator(".theme-toggle").first.click()
                    target_page.wait_for_timeout(150)
                meta_after = target_page.locator('meta[name="color-scheme"]').get_attribute(
                    "content"
                )
                bg = target_page.evaluate("() => getComputedStyle(document.body).backgroundColor")
                check(
                    meta_after == "dark" and bg == "rgb(9, 9, 11)",
                    f"{label} (meta={meta_after}, bg={bg})",
                )
            else:
                if meta_content == "dark":
                    target_page.locator(".theme-toggle").first.click()
                    target_page.wait_for_timeout(150)
                meta_after = target_page.locator('meta[name="color-scheme"]').get_attribute(
                    "content"
                )
                bg = target_page.evaluate("() => getComputedStyle(document.body).backgroundColor")
                check(
                    meta_after in ("light", "light dark") and bg == "rgb(255, 255, 255)",
                    f"{label} (meta={meta_after}, bg={bg})",
                )

        def attach_monitors(target_page) -> None:
            target_page.on(
                "console",
                lambda msg: (
                    console_errors.append(f"{msg.text}")
                    if msg.type == "error"
                    and "401 (Unauthorized)" not in msg.text
                    and "404 (Not Found)" not in msg.text
                    and "Failed to fetch" not in msg.text
                    and "net::ERR_FAILED" not in msg.text
                    and "CORS" not in msg.text
                    else None
                ),
            )
            target_page.on(
                "response",
                lambda res: (
                    unexpected_4xx_5xx.append(f"{res.status} {res.url}")
                    if res.status >= 400
                    and not (res.status == 401 and "/api/v1/auth/me" in res.url)
                    and not (res.status == 403 and "/api/v1/clients" in res.url)
                    and not (res.status == 404 and "/oauth/logout" in res.url)
                    else None
                ),
            )

        attach_monitors(page)

        # 1. Unknown route redirects to /login when logged out.
        resp_404_redir = page.goto(f"{AUTH_URL}/nonexistent-route-check")
        page.wait_for_load_state("networkidle")
        check("/login" in page.url, "Unknown route redirects to /login when unauthenticated")
        if resp_404_redir is not None:
            hdrs = {k.lower(): v for k, v in resp_404_redir.headers.items()}
            check(
                hdrs.get("x-content-type-options") == "nosniff",
                "Security header X-Content-Type-Options: nosniff present via proxy",
            )
            check(
                hdrs.get("x-frame-options", "").upper() == "DENY",
                "Security header X-Frame-Options: DENY present via proxy",
            )
            check(
                "frame-ancestors 'none'" in hdrs.get("content-security-policy", ""),
                "Security header CSP frame-ancestors 'none' present via proxy",
            )

        # 2. Check Swagger /docs loads with all 5 OpenAPI tags.
        docs_page = context.new_page()
        attach_monitors(docs_page)
        docs_page.goto(f"{API_URL}/docs")
        docs_page.wait_for_load_state("networkidle")
        docs_text = docs_page.inner_text("body")
        for tag in ("discovery", "oauth", "auth", "admin-users", "clients"):
            check(tag in docs_text, f"Swagger /docs contains tag '{tag}'")
        docs_page.close()

        # 3. Demo site -> KeksAuth login (light/dark check) -> Consent -> Demo site authorized.
        page.goto(DEMO_URL)
        page.wait_for_load_state("networkidle")
        check("не авторизованы" in page.inner_text("body"), "Demo site starts unauthorized")
        page.get_by_role("link", name="Войти через KeksAuth").click()
        page.wait_for_load_state("networkidle")
        check(
            "/login" in page.url and "Demo Site" in page.inner_text("body"),
            "Demo site redirects to /login showing Demo Site badge",
        )
        set_theme_and_check(page, "light", "Login page renders light theme")
        page.screenshot(path=str(OUT_DIR / "login_light.png"), full_page=True)
        set_theme_and_check(page, "dark", "Login page toggles to dark theme")
        page.reload()
        page.wait_for_load_state("networkidle")
        reloaded_meta = page.locator('meta[name="color-scheme"]').get_attribute("content")
        reloaded_bg = page.evaluate("() => getComputedStyle(document.body).backgroundColor")
        check(
            reloaded_meta == "dark" and reloaded_bg == "rgb(9, 9, 11)",
            f"Dark theme persists across reload (meta={reloaded_meta}, bg={reloaded_bg})",
        )
        page.screenshot(path=str(OUT_DIR / "login_dark.png"), full_page=True)

        page.fill("#login", "admin")
        page.fill("#password", "admin")
        page.get_by_role("button", name="Войти").click()
        page.wait_for_url("**/consent**")
        page.wait_for_load_state("networkidle")
        consent_text = page.inner_text("body")
        check("Аутентификация в сервисе" in consent_text, "Consent screen heading rendered")
        check(
            "Прочитать ваш email" in consent_text and "admin@admin.com" in consent_text,
            "Consent screen lists permissions and user account",
        )
        page.screenshot(path=str(OUT_DIR / "consent_dark.png"), full_page=True)
        set_theme_and_check(page, "light", "Consent page toggles back to light theme")
        page.screenshot(path=str(OUT_DIR / "consent_light.png"), full_page=True)

        page.get_by_role("button", name="Разрешить и войти").click()
        page.wait_for_url(f"{DEMO_URL}/")
        page.wait_for_load_state("networkidle")
        demo_text = page.inner_text("body")
        check("Привет, admin!" in demo_text, "Returned authorized to Demo Site as admin")
        check('"email_verified": false' in demo_text, "Demo Site renders pretty JSON userinfo")

        # 4. Cross-origin CSRF attack test from Demo Site (:9000) -> KeksAuth API (:5173).
        csrf_result = page.evaluate(
            """async () => {
                try {
                    const r = await fetch("http://localhost:5173/api/v1/clients", {
                        method: "POST",
                        credentials: "include",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            name: "CSRF Evil",
                            redirect_uris: ["http://evil.example/cb"]
                        })
                    });
                    return { ok: false, status: r.status };
                } catch (err) {
                    return { ok: true, blocked: String(err) };
                }
            }"""
        )
        csrf_blocked = csrf_result.get("ok") is True or csrf_result.get("status") in (401, 403)
        check(csrf_blocked, f"Cross-origin CSRF POST from :9000 blocked ({csrf_result})")

        # 5. External site only logs out locally; /oauth/logout is completely removed.
        page.get_by_role("link", name="Выйти").click()
        page.wait_for_url(f"{DEMO_URL}/")
        page.wait_for_load_state("networkidle")
        check("не авторизованы" in page.inner_text("body"), "Demo site logged out locally")

        # Open /oauth/logout directly -> returns 404 (feature removed).
        removed_res = page.goto(f"{AUTH_URL}/oauth/logout")
        check(
            removed_res is not None and removed_res.status == 404,
            "GET /oauth/logout returns 404 (RP-initiated logout removed)",
        )

        # Open /account in Tab 1 -> center SSO session is untouched, Demo Site listed!
        page.goto(f"{AUTH_URL}/account")
        page.wait_for_load_state("networkidle")
        account_text = page.inner_text("body")
        check("/account" in page.url, "KeksAuth SSO session stayed alive after Demo Site logout")
        check(
            "Mozilla/5.0" in account_text,
            "Account page displays full User-Agent string",
        )
        check(
            "Мои подключённые приложения (1)" in account_text and "Demo Site" in account_text,
            "Account page lists Demo Site under connected apps",
        )
        page.screenshot(path=str(OUT_DIR / "account_light.png"), full_page=True)
        set_theme_and_check(page, "dark", "Account page toggles to dark theme")
        page.screenshot(path=str(OUT_DIR / "account_dark.png"), full_page=True)

        # Open Reka UI confirmation dialog for revoking Demo Site.
        page.get_by_role("button", name="Отозвать доступ").click()
        page.wait_for_selector('[role="dialog"]')
        check(
            "Отозвать доступ?" in page.locator('[role="dialog"]').inner_text(),
            "Reka UI revoke confirmation dialog opens",
        )
        page.get_by_role("button", name="Подтвердить отзыв").click()
        page.wait_for_timeout(450)
        check(
            "Мои подключённые приложения (0)" in page.inner_text("body"),
            "Revoking Demo Site via dialog removes it from connected apps",
        )

        # 5b. Admin page: Reka UI Tabs & Create Client Dialog (light & dark screenshots).
        page.goto(f"{AUTH_URL}/admin/clients")
        page.wait_for_load_state("networkidle")
        check(
            "Администрирование" in page.inner_text("body"),
            "Admin clients page rendered",
        )
        page.screenshot(path=str(OUT_DIR / "admin_clients_dark.png"), full_page=True)

        page.get_by_role("tab", name="Пользователи").click()
        page.wait_for_timeout(200)
        check(
            "admin@admin.com" in page.inner_text("body"),
            "Reka UI Tabs switches to Users tab",
        )
        page.screenshot(path=str(OUT_DIR / "admin_users_dark.png"), full_page=True)

        page.get_by_role("tab", name="Приложения").click()
        page.wait_for_timeout(200)
        set_theme_and_check(page, "light", "Admin page toggles to light theme")
        page.screenshot(path=str(OUT_DIR / "admin_clients_light.png"), full_page=True)

        page.get_by_role("button", name="Новое приложение").click()
        page.wait_for_selector('[role="dialog"]')
        check(
            "Серверное приложение (Confidential)" in page.locator('[role="dialog"]').inner_text(),
            "Reka UI Create Client dialog opens with Switch controls",
        )
        page.screenshot(path=str(OUT_DIR / "admin_dialog_light.png"), full_page=True)
        page.keyboard.press("Escape")
        page.wait_for_timeout(200)
        check(
            page.locator('[role="dialog"]').count() == 0,
            "Reka UI Create Client dialog closes on Escape",
        )

        # Return to /account for cross-tab BroadcastChannel logout sync test.
        page.goto(f"{AUTH_URL}/account")
        page.wait_for_load_state("networkidle")

        # 6. Two-tab BroadcastChannel logout sync (no F5 required!).
        tab2 = context.new_page()
        attach_monitors(tab2)
        tab2.goto(f"{AUTH_URL}/account")
        tab2.wait_for_load_state("networkidle")
        check("/account" in tab2.url, "Second tab opened /account while logged in")

        page.get_by_role("button", name="Выйти").click()
        page.wait_for_url("**/login**")
        tab2.wait_for_url("**/login**", timeout=5000)
        check(
            "/login" in page.url and "/login" in tab2.url,
            "Logout in Tab 1 instantly logged out Tab 2 without F5",
        )
        tab2.close()

        # 7. Verify clickjacking iframe protection on /login.
        frame_page = context.new_page()
        frame_page.set_content(
            f'<html><body><iframe id="f" src="{AUTH_URL}/login"></iframe></body></html>'
        )
        frame_page.wait_for_timeout(1000)
        framed_login_text = ""
        try:
            framed_login_text = frame_page.frame_locator("#f").locator("body").inner_text(
                timeout=1500
            )
        except PlaywrightError:
            framed_login_text = ""
        check(
            "Вход в аккаунт" not in framed_login_text,
            "Clickjacking iframe embedding of /login blocked by headers",
        )
        frame_page.close()

        # 8. Confirm zero unexpected console/network errors.
        check(len(console_errors) == 0, f"Zero unexpected console errors ({console_errors})")
        check(
            len(unexpected_4xx_5xx) == 0,
            f"Zero unexpected 4xx/5xx responses ({unexpected_4xx_5xx})",
        )

        browser.close()

    if failures:
        print(f"\nFAILED ({len(failures)}): {failures}")
        return 1
    print("\nALL PLAYWRIGHT CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

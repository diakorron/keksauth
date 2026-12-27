# KeksAuth — Спецификация сервиса

Живая техническая спецификация централизованного сервиса аутентификации и SSO **KeksAuth**.
Поддерживается в актуальном состоянии при любом изменении архитектуры, модели данных, эндпоинтов, правил безопасности или конфигурации.

## 1. Назначение
KeksAuth — self-hosted Identity Provider (IdP) на **OAuth 2.0 + OpenID Connect (Authorization Code + PKCE)**, позволяющий подключать собственные сайты и приложения к единой системе входа:
- Регистрация по `login` (уникальный, регистронезависимый), `email` (обязателен, без проверки и без уникальности), `password`.
- Вход по `login` и `password`.
- Единая браузерная SSO-сессия (`HttpOnly` cookie на домене KeksAuth).
- Экран согласия (`/consent`) **по умолчанию для всех новых и демо-приложений** (`is_trusted=false`).
- Внешние сервисы **не могут** запрашивать или выполнять выход из центра KeksAuth — RP-initiated logout полностью отсутствует; выход из SSO выполняется только из личного кабинета KeksAuth (`POST /api/v1/auth/logout`).

## 2. Стек и компоненты
- **Backend:** Python 3.13, FastAPI, Uvicorn, SQLAlchemy 2.0 (Async), Alembic, Pydantic v2, `pwdlib[argon2]`, `PyJWT[crypto]`.
- **База данных:** PostgreSQL 18 (локальный сервис или `postgres:18-alpine` из `docker-compose.yml`).
- **Frontend:** Vue 3 (`<script setup lang="ts">`), TypeScript, Vite, Reka UI (`reka-ui`), Native CSS (без Tailwind CSS, `@layer`, `light-dark()` + светлая/тёмная темы), Pinia, Vue Router, `lucide-vue-next`.
- **Демо-клиент:** `examples/demo_site.py` (отдельный сервис на `:9000`).
- **Swagger / OpenAPI:** `/docs` и `/openapi.json` (теги `discovery`, `oauth`, `auth`, `admin-users`, `clients`).

## 3. Архитектура потоков

### 3.1 Вход / регистрация через внешний сайт (`Authorization Code + PKCE`)
1. Сайт генерирует `state`, `nonce`, PKCE-пару (`code_verifier`, `code_challenge = S256`) и делает `302` на `GET /oauth/authorize?...`.
2. KeksAuth проверяет `client_id`, точное совпадение `redirect_uri`, `response_type=code`, `scope` и PKCE.
3. Если нет SSO-сессии (или `prompt=login`) → редирект на `/login?...` (переключение на `/register?...` сохраняет OAuth-параметры).
4. После входа/регистрации выставляется `HttpOnly` cookie `keksauth_sso_session`, а старая сессия из cookie того же браузера удаляется.
5. Если `is_trusted=false` и пользователь ещё не одобрил запрашиваемые `scope` → редирект на **`/consent?...`** (*«Аутентификация в сервисе «X». Он получит доступ к следующим данным…»*).
   - «Разрешить и войти» сохраняет согласие в `user_consents` и возвращает `redirect_to` с одноразовым `code` (TTL `60 сек`).
   - «Отмена» возвращает `error=access_denied`.
6. Сайт в фоне вызывает `POST /oauth/token` (`authorization_code` + `code_verifier` + `client_secret` для confidential-клиентов), получает `access_token`, `id_token` (`EdDSA` / `Ed25519`), `refresh_token`.
7. Сайт проверяет подпись `id_token` через `/.well-known/jwks.json` и/или запрашивает профиль в `GET /oauth/userinfo`.

### 3.2 Выход из аккаунта
- Внешние сайты завершают только **свою локальную сессию** (например, `/logout` в `examples/demo_site.py`) и не имеют эндпоинта для выхода из KeksAuth.
- Выход из центра KeksAuth выполняется только пользователем из личного кабинета через `POST /api/v1/auth/logout`, который удаляет запись из `sso_sessions`, очищает cookie и шлёт событие `BroadcastChannel("keksauth_auth")` для мгновенного выхода во всех соседних вкладках того же origin.

### 3.3 Навигация SPA
- Любой несуществующий маршрут (`/:pathMatch(.*)*`) перенаправляется на `/` → `/account` (если авторизован) или `/login` (если нет).
- Авторизованный пользователь при заходе на `/login` или `/register` без OAuth-параметров перенаправляется на `/account`.

## 4. Модель данных (PostgreSQL)

| Таблица | Назначение | Ключевые поля и ограничения |
| :--- | :--- | :--- |
| `users` | Учётные записи | `id` (UUID PK), `login`, `login_lower` (UNIQUE), `email` (NOT NULL, без UNIQUE и без верификации), `password_hash` (Argon2id), `is_admin`, `is_active`, `created_at`, `updated_at` |
| `oauth_clients` | Подключённые сайты/приложения | `id` (UUID PK), `client_id` (UNIQUE), `client_secret_hash` (SHA-256, nullable для public PKCE), `name`, `redirect_uris` (JSONB), `allowed_scopes`, `is_confidential`, `is_trusted` (default `false`), `is_active`, `created_by_id` (FK → `users`) |
| `sso_sessions` | Активные браузерные SSO-сессии | `id` (UUID PK), `user_id` (FK → `users`), `token_hash` (SHA-256 UNIQUE), `user_agent` (полная строка), `ip_address`, `created_at`, `last_used_at`, `expires_at` |
| `authorization_codes` | Одноразовые коды авторизации | `id` (UUID PK), `code_hash` (UNIQUE), `client_id` (FK), `user_id` (FK), `redirect_uri`, `scope`, `code_challenge`, `code_challenge_method`, `nonce`, `auth_time`, `used_at`, `expires_at` |
| `refresh_tokens` | Ротируемые refresh-токены | `id` (UUID PK), `token_hash` (UNIQUE), `client_id` (FK), `user_id` (FK), `scope`, `auth_time` (время исходного интерактивного входа), `family_id` (для replay-отзыва), `revoked_at`, `replaced_by_id` (FK self), `expires_at` |
| `user_consents` | Запомненные согласия пользователя | `id` (UUID PK), `user_id` (FK), `client_id` (FK), `scope`, `UNIQUE (user_id, client_id)` |

Миграции: `backend/alembic/versions/0001_initial_schema.py`, `0002_drop_post_logout_uris.py`, `0003_refresh_token_auth_time.py`.

## 5. API Эндпоинты

### Discovery (`discovery`)
- `GET /.well-known/openid-configuration` — метаданные OIDC Discovery.
- `GET /.well-known/jwks.json` — публичный ключ Ed25519 (`kty: OKP`, `crv: Ed25519`, `alg: EdDSA`, RFC 7517 / RFC 8037).
- `GET /api/v1/health` — проверка API и БД (`SELECT 1`).

### OAuth 2.0 / OIDC (`oauth`)
- `GET /oauth/authorize` — проверка запроса, редирект на `/login`, `/consent` или callback с `code`.
- `POST /oauth/token` — обмен `authorization_code` или `refresh_token` (`Cache-Control: no-store`).
- `GET /oauth/userinfo` — профиль пользователя по `Bearer access_token`.
- `POST /oauth/revoke` — отзыв цепочки `refresh_token` (RFC 7009).
- `GET /api/v1/oauth/client-preview` — публичное имя/описание клиента для экранов входа и регистрации.
- `GET /api/v1/oauth/consent-info` — данные для `/consent`.
- `POST /api/v1/oauth/consent` — одобрение или отказ доступа.

### Аккаунт и сессии (`auth`)
- `GET /api/v1/auth/config` — публичная конфигурация UI формы входа (`turnstile_enabled`, `turnstile_site_key` без секретов).
- `POST /api/v1/auth/register` — регистрация (`login`, `email`, `password`, опц. `turnstile_token`) + SSO-cookie.
- `POST /api/v1/auth/login` — вход (`login`, `password`, опц. `turnstile_token`) + замена прошлой сессии в том же браузере.
- `POST /api/v1/auth/logout` — выход из текущей SSO-сессии (для собственного UI KeksAuth).
- `GET /api/v1/auth/me` — профиль текущего пользователя.
- `PATCH /api/v1/auth/me` — обновление `email`.
- `POST /api/v1/auth/change-password` — смена пароля с полной заменой/ротацией текущей SSO-сессии (удалением всех старых сессий), гашением неиспользованных `authorization_codes` и отзывом **всех** `refresh_token` пользователя.
- `GET /api/v1/auth/sessions` — список активных SSO-сессий (полный `user_agent`).
- `DELETE /api/v1/auth/sessions/{session_id}` — завершение конкретной сессии.
- `GET /api/v1/auth/connected-apps` — список подключённых приложений (по `user_consents` и активным `refresh_token`).
- `DELETE /api/v1/auth/connected-apps/{client_id}` — отзыв доступа у приложения (удаляет `user_consents` и гасит все `refresh_token` для этого `client_id`).

### Администрирование (`clients`, `admin-users` — только `is_admin=true`)
- `GET /api/v1/clients`, `POST /api/v1/clients`, `GET /api/v1/clients/{client_pk}`, `PATCH /api/v1/clients/{client_pk}`, `POST /api/v1/clients/{client_pk}/rotate-secret`, `DELETE /api/v1/clients/{client_pk}`.
- `GET /api/v1/admin/users`, `PATCH /api/v1/admin/users/{user_id}`.

## 6. Инварианты безопасности
- **Пароли и ключи:** пароли хэшируются **Argon2id** (параметры `m=8 KiB, t=1, p=1` — минимум по RFC 9106 для экономии RAM/CPU на shared-хостинге Alwaysdata; старые хэши `m=65536` продолжают проверяться); минимальная длина пароля при регистрации и смене — **8 символов**, запрет пустых/пробельных паролей. `sso_sessions`, `authorization_codes`, `refresh_tokens`, `client_secret` хранятся только как **SHA-256** хэши. Ключи подписи JWT генерируются на кривой **Ed25519** (`alg: EdDSA`, RFC 8037, `kty: OKP`, `crv: Ed25519`) и записываются атомарно через временный файл с правами `0o600` (`O_EXCL | O_NOFOLLOW`, `fsync`, `os.replace`).
- **Токены и OAuth/OIDC:**
  - Точный посимвольный allowlist `redirect_uri`.
  - PKCE разрешён только с методом `S256` (обязателен для публичных клиентов); `code_challenge` проверяется строгим regex `^[A-Za-z0-9\-_]{43}$`, `code_verifier` — RFC 7636 `[A-Za-z0-9\-._~]{43,128}`; передача `code_challenge_method` без `code_challenge` запрещена.
  - По RFC 9700 §2.1.1 передача неожиданного `code_verifier` при обмене кода без `code_challenge` отклоняется (`invalid_grant`).
  - `access_token` выпускается с RFC 9068 заголовком `typ: at+jwt` (проверяется при декодировании на `/oauth/userinfo`), что исключает cross-JWT confusion с `id_token` (`typ: JWT`).
  - `GET /oauth/userinfo` проверяет активность не только пользователя, но и OAuth-клиента (`is_active=true`).
  - `refresh_tokens` сохраняет исходный `auth_time` интерактивного входа и переносит его в обновляемые `id_token` без подмены на `now` (OIDC Core §2 / §12.2).
  - При обновлении токена (`exchange_refresh_token`) и обмене кода (`exchange_authorization_code`) проверяется пересечение с актуальными `client.allowed_scopes`; при сужении `allowed_scopes`, смене `is_confidential` или отключении клиента все его `refresh_tokens` и неиспользованные `authorization_codes` отзываются.
  - Атомарное сгорание `authorization_code` (`UPDATE ... WHERE used_at IS NULL RETURNING`) и `refresh_token` (`UPDATE ... WHERE revoked_at IS NULL RETURNING`).
  - При повторном использовании отозванного `refresh_token` аннулируется вся семья (`family_id`).
  - Ограничения длины всех строковых полей в `ConsentDecisionRequest` (`client_id ≤ 80`, `redirect_uri ≤ 2048`, `scope ≤ 255`, `state/nonce ≤ 512`, `code_challenge = 43`).
  - Унифицированный текст ошибки `invalid_client` на `/oauth/token` и `/oauth/revoke` исключает перечисление `client_id` и типов клиентов.
  - Проверка `client_id` по regex `^[a-zA-Z0-9._-]+$`.
- **Сессии, CSRF и транспорт:**
  - `COOKIE_SECURE` по умолчанию `true` (в локальной HTTP-разработке переопределяется в `.env`); конфигурация с `COOKIE_SAMESITE=none` и `COOKIE_SECURE=false` отклоняется на старте.
  - При `COOKIE_SECURE=true` выставляется заголовок `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
  - `CORS_ORIGINS` по умолчанию `[]`; `CORSMiddleware` подключается только при непустом списке и с явными `allow_methods` / `allow_headers`.
  - CSRF-guard на изменяющих методах (`POST`/`PUT`/`PATCH`/`DELETE`) защищённых `/api/v1/*` маршрутов: строгое сравнение **scheme + host + port** заголовка `Origin` с `allowed_origins` или `request.url.scheme://Host`; при отсутствии `Origin` проверяются `Sec-Fetch-Site: same-origin`, затем `Referer`; если отсутствуют все три заголовка, требуется `X-KeksAuth-CSRF: 1` (иначе `403`). Для запросов с телом требуется `Content-Type: application/json` (иначе `415`).
  - Ответы `/api/v1/auth/*`, `/api/v1/admin/*`, `/api/v1/clients/*`, `/api/v1/oauth/*` отдаются с `Cache-Control: no-store, no-cache, must-revalidate`.
  - Защитные HTTP-заголовки на всех ответах FastAPI и Vite dev/preview (`vite.config.ts`): `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Content-Security-Policy: frame-ancestors 'none'`.
  - При смене пароля удаляются **все** старые `sso_sessions` (для текущего браузера выдаётся новая сессия и новая cookie), гасятся неиспользованные `authorization_codes` и отзываются все `refresh_token`. При отзыве подключённого приложения и при блокировке пользователя (`is_active=false`) также гасятся неиспользованные `authorization_codes`.
- **Rate limiting, Turnstile и DoS:**
  - Встроенный in-memory `SlidingWindowRateLimiter` полностью удалён (не защищает от распределённого DDoS). Защита от DDoS и лимитирование трафика должны выноситься на внешний уровень (Cloudflare / reverse proxy / firewall).
  - Поддерживается опциональный секретный заголовок `ORIGIN_SECRET` (`X-Origin-Secret`): если задан, middleware в `main.py` до CORS/роутеров/БД проверяет заголовок через `hmac.compare_digest()` и возвращает `403 {"detail": "Forbidden"}` при отсутствии или несовпадении (исключение — `/.well-known/acme-challenge/` для продления Let's Encrypt).
  - Поддерживается настройка **`DB_SSL_MODE`** (`prefer` / `require` / `verify-ca` / `verify-full` / `disable`) для `asyncpg` и Alembic-миграций (`build_asyncpg_connect_args` в `database.py`); в продакшне на Alwaysdata включён **`verify-full`** (`TLSv1.3` с проверкой сертификата и hostname).
  - Поддерживается опциональный **Cloudflare Turnstile** (`TURNSTILE_ENABLED=true`) на `POST /api/v1/auth/login` и `POST /api/v1/auth/register`: фронтенд динамически получает публичный `site_key` из `GET /api/v1/auth/config` и подгружает скрипт Turnstile только на страницах `/login` и `/register`; бэкенд проверяет токен через `POST https://challenges.cloudflare.com/turnstile/v0/siteverify` переиспользуемым `httpx.AsyncClient(timeout=5)` из `lifespan` до вызова `AuthService` (fail-closed, проверка `expected_hostnames`, HTTP `403` при ошибке).
  - Поддержка `FORWARDED_ALLOW_IPS` (по умолчанию `127.0.0.1`, в `Dockerfile` передаётся в `uvicorn --proxy-headers --forwarded-allow-ips`); при значении `*` выводится предупреждение в лог.
  - Во всех сборках/запусках Uvicorn (`Dockerfile`, `README.md`, прод на Alwaysdata) выставлены защитные лимиты `--limit-concurrency 64 --backlog 128` (при перегрузке лишние запросы получают `503 Service Unavailable` до вызова FastAPI и БД).
- **Прочее:**
  - Выравнивание времени ответа при входе с несуществующим логином (dummy Argon2id check) и обработка гонок `IntegrityError` → `409 Conflict`.
  - В `examples/demo_site.py` добавлена проверка `issuer` у `id_token` и безопасная обработка отсутствующего `kid`.
  - В личном кабинете `/account` пользователь может самостоятельно отозвать доступ у любого подключённого приложения (даже если сайт не вызвал `/oauth/revoke`).
  - `email_verified` всегда честно возвращается как `false`.
  - Внешние приложения по умолчанию создаются с `is_trusted=false` (экран `/consent` обязателен при первом входе или расширении `scope`).
  - Контейнер `Dockerfile` запускается от непривилегированного пользователя `keksauth` с `KEKSAUTH_PROJECT_ROOT=/app`; в `docker-compose.yml` PostgreSQL привязан к `127.0.0.1` и требует `POSTGRES_PASSWORD`.

## 7. Переменные окружения (`.env`)
| Переменная | Назначение | По умолчанию |
| :--- | :--- | :--- |
| `DATABASE_URL` | Строка подключения PostgreSQL (`postgresql+asyncpg://...`) | `postgresql+asyncpg://127.0.0.1:5432/keksauth` |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` | Размер пула соединений SQLAlchemy (для shared/Alwaysdata `2`/`3`) | `5` / `10` |
| `DB_SSL_MODE` | Режим TLS для PostgreSQL (`prefer` / `require` / `verify-ca` / `verify-full` / `disable`) | `prefer` |
| `ISSUER_URL` | Значение `iss` в JWT и OIDC Discovery | `http://localhost:8000` |
| `CORS_ORIGINS` | Разрешённые origins (JSON-массив) | `[]` |
| `FORWARDED_ALLOW_IPS` | Доверенные IP/CIDR reverse proxy для `X-Forwarded-For` | `127.0.0.1` |
| `COOKIE_NAME` | Имя `HttpOnly` SSO-cookie | `keksauth_sso_session` |
| `COOKIE_SECURE` | Флаг `Secure` для HTTPS и HSTS (`false` только для локального HTTP) | `true` |
| `COOKIE_SAMESITE` | `lax` / `strict` / `none` (`none` требует `COOKIE_SECURE=true`) | `lax` |
| `SIGNING_PRIVATE_KEY_PATH` | Путь к приватному ключу Ed25519 (автогенерация, mode `0o600`) | `keys/ed25519_private.pem` |
| `KEKSAUTH_PROJECT_ROOT` | Переопределение корня проекта (в Docker задаётся `/app`) | автоопределение |
| `BOOTSTRAP_ADMIN_LOGIN` / `_PASSWORD` / `_EMAIL` | Идемпотентный seed администратора (закомментировано в `.env.example`) | `None` |
| `SEED_DEMO_CLIENT` / `DEMO_CLIENT_SECRET` | Создавать ли тестовый клиент `keksauth-demo` (секрет обязателен при `true`) | `false` / `""` |
| `ORIGIN_SECRET` | Секретное значение заголовка `X-Origin-Secret` от reverse proxy / Cloudflare Transform Rule (если пусто — проверка отключена) | `""` |
| `TURNSTILE_ENABLED` | Включение Cloudflare Turnstile на `/api/v1/auth/login` и `/register` | `false` |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | Публичный и секретный ключи Turnstile (обязательны при `true`) | `""` / `""` |
| `TURNSTILE_EXPECTED_HOSTNAMES` | Allowlist hostname в ответе `siteverify` (JSON-массив) | `[]` |

## 8. Журнал изменений
- **2026-12-27 (v0.1.17):** Добавлена настройка **`DB_SSL_MODE`** (`prefer` / `require` / `verify-ca` / `verify-full` / `disable`) в `config.py`, `database.py` (`build_asyncpg_connect_args`), `main.py` и `alembic/env.py`; добавлены юнит-тесты `test_db_ssl.py`. В продакшне на Alwaysdata включён `DB_SSL_MODE=verify-full` (`TLSv1.3`).
- **2026-12-26 (v0.1.16):** Добавлена опциональная проверка заголовка `X-Origin-Secret` (`ORIGIN_SECRET` в `config.py` / `.env`, `hmac.compare_digest` в `security_and_csrf_middleware`, HTTP `403 {"detail": "Forbidden"}` до CORS и роутеров, исключение для `/.well-known/acme-challenge/`) для защиты от обхода Cloudflare WAF/Rate Limit прямым обращением к origin IP.
- **2026-12-26 (v0.1.15):** Добавлены лимиты перегрузки Uvicorn `--limit-concurrency 64 --backlog 128` в `Dockerfile`, `README.md` и prod-конфигурацию Alwaysdata (лишние запросы получают `503` без падения процесса по RAM). На Alwaysdata фронтенд (`frontend/dist`) вынесен на отдельный `static`-сайт (Apache с SPA rewrite, защитными заголовками и `Cache-Control: immutable` для `/assets/*`), а FastAPI переведён в режим `SERVE_FRONTEND_DIST=false` на путях `/api`, `/oauth`, `/.well-known`, `/docs`, `/openapi.json`, `/redoc`.
- **2026-12-26 (v0.1.14):** Добавлена опциональная интеграция **Cloudflare Turnstile** (`TURNSTILE_ENABLED`, по умолчанию `false`): хелпер `verify_turnstile_token` (fail-closed, `expected_hostnames`), общий `httpx.AsyncClient(timeout=5)` в `lifespan` (`httpx` перенесён в runtime-зависимости `pyproject.toml`), эндпоинт `GET /api/v1/auth/config`, защита `POST /api/v1/auth/login` и `/register` (HTTP `403` до вызова `AuthService`), компонент `TurnstileWidget.vue` с динамической загрузкой `api.js?render=explicit` и синхронизацией темы/языка (`RU`/`EN`).
- **2026-12-26 (v0.1.13):** Полностью удалён встроенный `SlidingWindowRateLimiter` и переменные `RATE_LIMIT_*` (защита от DDoS и лимитирование вынесены на внешний уровень). Подпись JWT и экспорт JWKS переведены с `RS256` (RSA) на **`EdDSA` (`Ed25519`, RFC 8037, `kty: OKP`, `crv: Ed25519`)**; ключ по умолчанию — `SIGNING_PRIVATE_KEY_PATH=keys/ed25519_private.pem` (атомарная запись `0o600`). Обновлены `examples/demo_site.py`, `.env.example`, `README.md` и тесты.
- **2026-12-26 (v0.1.12):** Закрыты все подтверждённые находки аудита безопасности Cloudflare и Semgrep: ограниченный по памяти LRU/TTL `SlidingWindowRateLimiter`, трёхуровневый rate-limit на `/login` + лимиты на `/change-password` и `/oauth/revoke`, строгий CSRF middleware (scheme+host, `Sec-Fetch-Site`, `Referer`, `X-KeksAuth-CSRF`, `Content-Type: application/json`), `COOKIE_SECURE=true` и `CORS_ORIGINS=[]` по умолчанию + `HSTS`, валидация `COOKIE_SAMESITE=none`, отказ на неожиданный `code_verifier` (RFC 9700 §2.1.1), пересечение с `client.allowed_scopes` и отзыв токенов/кодов при сужении/отключении клиента, сохранение `auth_time` в `refresh_tokens` (миграция `0003_refresh_token_auth_time`), проверка `client.is_active` на `/oauth/userinfo`, ротация SSO-сессии и отзыв pending `authorization_codes` при смене пароля/отзыве/блокировке, ограничения полей `ConsentDecisionRequest` и regex для `code_challenge`, `min_length=8` + запрет пробельных паролей, заголовок `typ: at+jwt` (RFC 9068) для `access_token`, атомарная запись RSA-3072 ключа с mode `0o600`, безопасные `.env.example` / `docker-compose.yml` (`127.0.0.1` + обязательный `POSTGRES_PASSWORD`), non-root `USER keksauth` + `KEKSAUTH_PROJECT_ROOT=/app` + `FORWARDED_ALLOW_IPS` в `Dockerfile`.
- **2026-12-25 (v0.1.11):** Параметры Argon2id снижены до минимума RFC 9106 (`m=8, t=1, p=1`, ~0.2 мс и 8 KiB на хэш вместо 64 MiB) для снижения нагрузки на RAM/CPU на shared-хостинге Alwaysdata (ранее сохранённые хэши продолжают проверяться).
- **2026-12-25 (v0.1.10):** Параметры пула БД вынесены в переменные окружения `DB_POOL_SIZE` (`5`) и `DB_MAX_OVERFLOW` (`10`) для корректной работы на shared PostgreSQL (Alwaysdata, локальный Postgres с `max_connections=20`). В `.gitignore` добавлена маска `*creds*.txt`.
- **2026-12-25 (v0.1.9):** Подготовлена production-сборка: добавлен `.dockerignore` (исключает `.env`, `keys/`, `data/`, `.venv/`, `node_modules/`), в `Dockerfile` включены `npm ci` и `HEALTHCHECK` на `/api/v1/health`.
- **2026-12-25 (v0.1.8):** Добавлен переключатель языка `RU / EN` в правом верхнем углу (`frontend/src/components/LanguageToggle.vue`) и типизированный словарь/стор (`frontend/src/i18n/messages.ts`, `frontend/src/stores/locale.ts`) с сохранением в `localStorage("locale")`, автоопределением по `navigator.languages`, синхронизацией между вкладками, обновлением `<html lang>`, `document.title` и `Intl.DateTimeFormat`. Фокус-кольца переведены на монохромные (`#52525b` / `#a1a1aa`).
- **2026-12-25 (v0.1.7):** Полный рефакторинг фронтенда на **Vue 3 + TypeScript + Reka UI + Native CSS** (Tailwind CSS v4 удалён). Реализованы светлая и тёмная темы (3-state: `system`/`light`/`dark`, FOUC-free `<meta name="color-scheme">` + `localStorage("color-scheme")`, CSS `light-dark()` с fallback через `prefers-color-scheme`, синхронизация между вкладками), доступные примитивы Reka UI (`Label`, `Tabs`, `Switch`, `Dialog` для создания приложения и подтверждения деструктивных действий, `Toast` для уведомлений) и отображение ошибок создания клиента прямо внутри модального окна.
- **2026-12-25 (v0.1.6):** Добавлен раздел «Мои подключённые приложения» в `/account` (`GET /api/v1/auth/connected-apps`, `DELETE /api/v1/auth/connected-apps/{client_id}`) — удаляет согласие `user_consents` и отзывает все `refresh_token` выбранного приложения (показывает также trusted-клиенты с активными refresh-токенами). При смене пароля и блокировке пользователя все его `refresh_token` теперь отзываются автоматически.
- **2026-12-24 (v0.1.5):** Полностью удалена функция RP-initiated global logout (`/oauth/logout`, `/api/v1/oauth/logout-info`, `/api/v1/oauth/logout-confirm`, экран `/logout`, `end_session_endpoint`, колонка `post_logout_redirect_uris` миграцией `0002_drop_post_logout_uris`, кнопка в `examples/demo_site.py`). Выход из центра KeksAuth возможен только из личного кабинета KeksAuth (`POST /api/v1/auth/logout`).
- **2026-12-24 (v0.1.4):** Комплексный аудит безопасности и расширение тестов (unit + security/attack + Playwright e2e): атомарный `consume_refresh_token`, RFC 7636 regex для PKCE, dummy Argon2id check, `IntegrityError` → `409`, rate limiting, CSRF `Origin` guard и сужение `CORS_ORIGINS`, защитные HTTP-заголовки (`DENY`/`nosniff`/`no-referrer`/`frame-ancestors 'none'`), `require_sso_session` на `logout-confirm`, `issuer` check в `demo_site.py`.
- **2026-12-24 (v0.1.3):** Защита `GET /oauth/logout` от скрытого разлогинивания (добавлены экран `/logout`, `GET /api/v1/oauth/logout-info`, `POST /api/v1/oauth/logout-confirm`); `is_trusted=false` по умолчанию для новых клиентов и `Demo Site`, обновлён текст экрана согласия `/consent`; создана спецификация `docs/SPEC.md` и локальное правило её ведения (`GEMINI.md`).
- **2026-12-24 (v0.1.2):** Добавлены OpenAPI-описания всех эндпоинтов в `/docs`, `Cache-Control: no-store` на auth/admin API, `BroadcastChannel` для мгновенного выхода между вкладками; возвращено отображение полного `User-Agent` в списке сессий.
- **2026-12-24 (v0.1.1):** Замена старой SSO-сессии при повторном входе/регистрации в том же браузере; редирект несуществующих маршрутов на `/`.
- **2026-12-24 (v0.1.0):** Первичная реализация KeksAuth (FastAPI + PostgreSQL 18 + Alembic + Vue 3 + Tailwind CSS v4 + `examples/demo_site.py`).

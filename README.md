# KeksAuth

Self-hosted сервер единой аутентификации и SSO (**OAuth 2.0 + OpenID Connect**, `Authorization Code + PKCE`) на **FastAPI, SQLAlchemy 2.0 Async, PostgreSQL 18, Argon2id, EdDSA (Ed25519) JWT** и **Vue 3 + TypeScript + Reka UI + Native CSS** (без Tailwind).

Подробная живая техническая спецификация: [docs/SPEC.md](docs/SPEC.md).

## Production

```yaml
prod_url: https://auth.clckr.bond/
swagger_api: /docs
openid_conf: /.well-known/openid-configuration
website: /
```

## Возможности

### Для пользователей
- Регистрация по уникальному `login` (без учёта регистра), `email` (обязателен, без подтверждения письмом) и `password` (минимум 8 символов, запрет пробельных паролей).
- Единая браузерная `HttpOnly` SSO-сессия (`keksauth_sso_session`) между всеми подключёнными приложениями.
- Личный кабинет `/account`:
  - обновление `email` и смена пароля (с ротацией текущей сессии, удалением остальных сессий и отзывом всех `refresh_token` и неиспользованных `authorization_codes`);
  - просмотр и завершение активных SSO-сессий (полный `User-Agent`, IP, время активности);
  - раздел **«Мои подключённые приложения»** с отзывом доступа (удаляет `user_consents` и гасит все `refresh_token` выбранного приложения);
  - мгновенная синхронизация выхода между вкладками через `BroadcastChannel`.
- Переключатель языка **RU / EN** и **светлая / тёмная тема** (`system` / `light` / `dark`, без FOUC).

### Для внешних приложений (OAuth 2.0 + OIDC)
- Стандартный поток **Authorization Code + PKCE (`S256`)** для двух типов клиентов:
  - **Confidential** (серверные приложения с `client_secret`: `client_secret_basic` / `client_secret_post`);
  - **Public / PKCE** (SPA, мобильные и десктопные клиенты без секрета).
- Подпись `id_token` и `access_token` алгоритмом **`EdDSA` (`Ed25519`, RFC 8037, `kty: OKP`, `crv: Ed25519`)**; приватный ключ генерируется автоматически и сохраняется атомарно с правами `0o600`.
- `access_token` с заголовком `typ: at+jwt` (RFC 9068) для защиты от cross-JWT confusion.
- Ротация `refresh_token` с сохранением исходного `auth_time` и детекцией replay (при повторном использовании аннулируется вся цепочка `family_id`).
- Экран подтверждения доступа `/consent` включён **по умолчанию** для всех новых клиентов (`is_trusted=false`).
- Внешние сайты не могут выполнять глобальный выход из центра KeksAuth (выход на сайте — только локальный).

### Для администратора
- Веб-панель `/admin/clients`:
  - создание, редактирование, отключение и удаление OAuth-клиентов;
  - белый список точных `redirect_uris`, настройка `allowed_scopes`, переключение *Confidential / Public* и *Trusted SSO*;
  - однократный показ и ротация `client_secret` (в БД хранится только SHA-256 хэш);
  - управление пользователями (выдача/снятие роли администратора, блокировка/разблокировка с отзывом сессий, кодов и refresh-токенов).
- Автоматический Swagger / OpenAPI: `/docs` и `/openapi.json`.

### Безопасность
- Хэширование паролей **Argon2id** (`pwdlib[argon2]`); непрозрачные токены, коды и `client_secret` хранятся как SHA-256 хэши.
- Атомарное сгорание одноразовых `authorization_codes` и ротируемых `refresh_tokens` (`UPDATE ... RETURNING`).
- Строгая проверка `redirect_uri` (точное совпадение), RFC 9700 §2.1.1 (отклонение неожиданного `code_verifier`), проверка `client.is_active` на `/oauth/userinfo` и пересечения с актуальными `client.allowed_scopes`.
- CSRF-защита изменяющих `/api/v1/*` запросов (`Origin` по scheme+host, fallback `Sec-Fetch-Site` / `Referer` / `X-KeksAuth-CSRF: 1`, `Content-Type: application/json`), строгие заголовки (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP: frame-ancestors 'none'`, `HSTS` при `COOKIE_SECURE=true`, `Cache-Control: no-store`).

## Эндпоинты OAuth 2.0 / OIDC

| Метод и путь | Назначение |
| :--- | :--- |
| `GET /.well-known/openid-configuration` | Метаданные OpenID Connect Discovery |
| `GET /.well-known/jwks.json` | Публичный ключ Ed25519 (RFC 7517 / RFC 8037) |
| `GET /oauth/authorize` | Инициация входа (Authorization Code + PKCE) |
| `POST /oauth/token` | Обмен `authorization_code` или `refresh_token` |
| `GET /oauth/userinfo` | Профиль пользователя по `Bearer access_token` |
| `POST /oauth/revoke` | Отзыв цепочки `refresh_token` (RFC 7009) |
| `GET /api/v1/auth/config` | Публичная конфигурация формы входа (флаг Turnstile и `site_key`) |
| `GET /api/v1/health` | Проверка готовности сервиса и соединения с БД |

## Стек

- **Backend:** Python 3.12+ (Docker: 3.13), FastAPI, Uvicorn, SQLAlchemy 2.0 Async, `asyncpg`, Alembic, Pydantic v2, `pwdlib[argon2]`, `PyJWT[crypto]`.
- **Database:** PostgreSQL 18.
- **Frontend:** Vue 3, TypeScript, Vite, Reka UI, Pinia, Vue Router, Native CSS.

## Структура проекта

```text
backend/
  alembic/             # Миграции БД (PostgreSQL)
  src/keksauth/
    api/               # Роутеры FastAPI (auth, oauth, clients, well_known)
    models/            # SQLAlchemy-модели
    repositories/      # Работа с БД
    schemas/           # Pydantic-схемы
    security/          # Ed25519/JWKS, JWT, PKCE, Argon2id
    services/          # Бизнес-логика и OIDC-потоки
  tests/               # Unit-, integration- и security-тесты
frontend/
  src/                 # Vue 3 + TypeScript + Reka UI + Native CSS
examples/
  demo_site.py         # Пример внешнего сайта-клиента (:9000)
scripts/
  verify_webapp_playwright.py  # Сквозная E2E-проверка (Playwright)
docs/
  SPEC.md              # Живая спецификация сервиса
Dockerfile
docker-compose.yml
.env.example
```

## Установка и запуск

### Вариант 1: Docker Compose (быстрый prod-like запуск)

1. Создайте `.env` из шаблона и обязательно задайте надёжный `POSTGRES_PASSWORD` (и при необходимости `BOOTSTRAP_ADMIN_*`, `ISSUER_URL`, `COOKIE_SECURE`):
   ```bash
   cp .env.example .env
   ```
   В PowerShell:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Поднимите PostgreSQL и KeksAuth (образ собирает фронтенд, применяет миграции `alembic upgrade head` и запускается от непривилегированного пользователя `keksauth`):
   ```bash
   docker compose --profile full up -d --build
   ```
3. Откройте http://localhost:8000 (Swagger: http://localhost:8000/docs).

> **Примечание:** для локального HTTP в `.env` задайте `COOKIE_SECURE=false`. В продакшне обязательно ставьте KeksAuth за HTTPS reverse proxy (Nginx / Caddy / Cloudflare) с `COOKIE_SECURE=true` и точным `FORWARDED_ALLOW_IPS`.

### Вариант 2: Локальная разработка

1. **Конфиг и база данных:**
   ```powershell
   Copy-Item .env.example .env
   # Задайте POSTGRES_PASSWORD и DATABASE_URL в .env (для локального HTTP — COOKIE_SECURE=false)
   docker compose up -d postgres
   ```
2. **Backend (`.venv` через `uv` или стандартный `venv`):**
   ```powershell
   uv venv .venv
   uv pip install --python .venv\Scripts\python.exe -e "backend[dev]"
   ```
3. **Миграции БД:**
   ```powershell
   Set-Location backend
   ..\.venv\Scripts\alembic.exe upgrade head
   Set-Location ..
   ```
4. **Запуск backend:**
   ```powershell
   .venv\Scripts\uvicorn.exe keksauth.main:app --app-dir backend\src --host 0.0.0.0 --port 8000 --limit-concurrency 64 --backlog 128 --reload
   ```
5. **Запуск frontend (проксирует `/api`, `/oauth`, `/.well-known` на `:8000`):**
   ```powershell
   Set-Location frontend
   npm ci
   npm run dev
   ```
6. **Опциональный демо-клиент (`:9000`):**
   Задайте `SEED_DEMO_CLIENT=true` и `DEMO_CLIENT_SECRET=<секрет>` в `.env`, перезапустите backend и выполните:
   ```powershell
   .venv\Scripts\python.exe examples\demo_site.py
   ```

## Основные переменные окружения

Полный список с дефолтами — в [.env.example](.env.example) и [docs/SPEC.md](docs/SPEC.md):

| Переменная | Назначение | По умолчанию |
| :--- | :--- | :--- |
| `DATABASE_URL` | Строка подключения PostgreSQL (`postgresql+asyncpg://...`) | `postgresql+asyncpg://127.0.0.1:5432/keksauth` |
| `DB_SSL_MODE` | Режим TLS для PostgreSQL (`prefer` / `require` / `verify-ca` / `verify-full` / `disable`) | `prefer` |
| `ISSUER_URL` | `iss` в JWT и OIDC Discovery | `http://localhost:8000` |
| `CORS_ORIGINS` | Разрешённые origins (JSON-массив, пустой для same-origin) | `[]` |
| `FORWARDED_ALLOW_IPS` | Доверенные IP/CIDR reverse proxy для `X-Forwarded-For` | `127.0.0.1` |
| `COOKIE_SECURE` | Флаг `Secure` на SSO-cookie и `HSTS` | `true` |
| `COOKIE_SAMESITE` | `lax` / `strict` / `none` (`none` требует `COOKIE_SECURE=true`) | `lax` |
| `SIGNING_PRIVATE_KEY_PATH` | Путь к приватному ключу Ed25519 (автогенерация, `0o600`) | `keys/ed25519_private.pem` |
| `BOOTSTRAP_ADMIN_LOGIN` / `_PASSWORD` / `_EMAIL` | Идемпотентное создание первого админа (в `.env.example` закомментировано) | `None` |
| `SEED_DEMO_CLIENT` / `DEMO_CLIENT_SECRET` | Создание демо-клиента `keksauth-demo` | `false` / `""` |
| `TURNSTILE_ENABLED` | Включает Cloudflare Turnstile на `/api/v1/auth/login` и `/register` | `false` |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` | Ключи Turnstile (обязательны при `TURNSTILE_ENABLED=true`) | `""` / `""` |
| `TURNSTILE_EXPECTED_HOSTNAMES` | Разрешённые hostname для проверки `siteverify` (JSON-массив) | `[]` |

## Подключение внешнего сайта

1. Войдите под администратором в `/admin/clients` и создайте приложение, указав точные `redirect_uris`.
2. Сохраните `client_id` (и `client_secret`, если выбран режим `Confidential`).
3. Перенаправьте пользователя на:
   ```text
   <KEKSAUTH_URL>/oauth/authorize?client_id=<ID>&redirect_uri=<CALLBACK>&response_type=code&scope=openid+profile+email+offline_access&state=<RANDOM>&nonce=<RANDOM>&code_challenge=<S256>&code_challenge_method=S256
   ```
4. В обработчике `/callback` обменяйте `code` через `POST <KEKSAUTH_URL>/oauth/token` (с `code_verifier` и, для `Confidential`, с `client_secret`).
5. Проверьте `EdDSA` (`Ed25519`)-подпись `id_token` по `/.well-known/jwks.json` (`algorithms=["EdDSA"]`, проверка `iss`, `aud`, `exp`, `nonce`) и/или запросите профиль через `GET /oauth/userinfo`.

Полный рабочий пример: [examples/demo_site.py](examples/demo_site.py) *(для продакшн-клиента переиспользуйте один `httpx.AsyncClient` с keep-alive и кешируйте JWKS по `kid`)*.

## Важные замечания перед продакшном

- **Rate limiting / DDoS:** встроенный in-memory rate limiter намеренно удалён — защита от DDoS и лимитирование трафика (включая `/api/v1/auth/login`, `/register`, `/change-password`, `/oauth/token`, `/oauth/revoke`) должны быть настроены на внешнем уровне (Cloudflare / Nginx / Caddy / фаервол). Для защиты браузерного входа и регистрации от ботов и перебора через `curl` поддерживается опциональный **Cloudflare Turnstile** (`TURNSTILE_ENABLED=true`, проверка на бэкенде с fail-closed).
- **Argon2id:** в [passwords.py](backend/src/keksauth/security/passwords.py) выставлены минимальные параметры RFC 9106 (`m=8 KiB, t=1, p=1`) для экономии RAM на слабых shared-хостингах. Если сервер располагает памятью, увеличьте параметры (например, `m=19456` или `65536`, `t=2`, `p=1`).
- **Секреты:** никогда не коммитьте `.env`, папку `keys/` и дампы БД (они уже добавлены в `.gitignore`).

## Тесты и проверки

```powershell
# Линтер
.venv\Scripts\ruff.exe check backend examples\demo_site.py

# Unit-, integration- и security-тесты (нужен запущенный PostgreSQL и .env)
.venv\Scripts\pytest.exe -q backend

# Проверка типов и сборка фронтенда
Set-Location frontend; npm run build

# Сквозные Playwright E2E-проверки (при запущенных :5173, :8000, :9000)
.venv\Scripts\python.exe scripts\verify_webapp_playwright.py
```

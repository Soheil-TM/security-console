# تحویل اتصال پورتال به Security Console

تاریخ بررسی: 2026-11-16  
منبع: کد، Compose و README همین repository.  
این سند رفتار سامانه را تغییر نمی‌دهد. هیچ اسکنر، job، cache، credential یا گزارش حذف نشده است.

هر جا قابلیت در کد نیست، عبارت **موجود نیست** آمده است. بخش «نیازمند توسعه (Proposed)» قرارداد فعلی نیست و نباید به‌عنوان API موجود پیاده‌سازی شود.

مقادیر میزبان سازمان (آدرس GitLab، Registry، پورتال و نام DNS عمومی کنسول) در repository نیستند و با **ناشناخته** مشخص شده‌اند.

OpenAPI سرویس‌شده توسط برنامه **موجود نیست**. تصویر دستیِ فقط مسیرهای پیاده‌شده اینجاست:

`docs/openapi/security-console-ci.existing.openapi.yaml`

---

## ۰. نتیجه برای شروع اتصال

کنسول یک سرویس Flask است. اسکن روی worker جدا اجرا می‌شود. GitLab Runner در معماری فعلی فقط باید HTTP بزند و Trivy یا دیتابیس آسیب‌پذیری را نگه ندارد.

مسیر ماشین‌به‌ماشین موجود:

- ایجاد: `POST /api/ci/scans` با `Authorization: Bearer <CI_SCAN_TOKEN>`
- ایجاد تازه: **202** و بدنهٔ کامل اسکن، شامل `id`
- مشاهده: `GET /api/ci/scans/{id}`
- فیلد وضعیت اجرا: `status` با مقدار `queued` | `running` | `done` | `failed`
- فیلد جدا از شدت: `policy.passed` (تا پایان `null` است)

`status: done` یعنی اجرای اسکن تمام شده است. وجود High یا Critical `status` را `failed` نمی‌کند، ولی `policy.passed` را `false` می‌کند. نمونهٔ `examples/gitlab-ci-scan.yml` در این حالت پایپلاین را Fail می‌کند. این با سیاست report-only موردنظر پورتال یکی نیست. پورتال باید `status` و `tool_results` را معیار سلامت اجرا بداند و `policy.passed` را سیاست blocking فعلی کنسول بداند، نه تصمیم انتشار خودش.

فیلد `status_url` در پاسخ **موجود نیست**. آدرس وضعیت را خود کلاینت می‌سازد: `{CONSOLE_URL}/api/ci/scans/{id}`.

گزارش خام Trivy JSON و SARIF **موجود نیست**. پاسخ، یافتهٔ نرمال‌شده است. برای شناسه‌های `trivy-fs` و `trivy-image` و برای SARIF، adapter سمت پورتال لازم است.

---

## ۱. معماری موجود

| جزء | پیاده‌سازی | فایل |
| --- | --- | --- |
| Backend وب | Flask 3.1.2، Python 3.12، پروسهٔ `console`، پورت داخل کانتینر 8080 | `app.py`, `Dockerfile`, `docker-compose.yml` سرویس `console` |
| پایگاه کنسول | PostgreSQL 17، دیتابیس `security_console_db`، کاربر `console`. پورت روی میزبان منتشر نمی‌شود | `docker-compose.yml` سرویس `db`، اسکیما در `security_console/db.py` |
| پایگاه SonarQube | PostgreSQL 17 جدا، دیتابیس `sonar` | سرویس `sonar-db` |
| صف | جدول `scans` با `status=queued` به‌اضافهٔ map درون‌حافظه. صف پیام (Redis، RabbitMQ، Celery) **موجود نیست** | `security_console/queue.py`, `security_console/db.py` تابع claim |
| Dispatcher | نخ پس‌زمینه در پروسهٔ console؛ هر بار یک ردیف را claim می‌کند و تا پایان poll همان اسکن بلوکه می‌ماند | `security_console/queue.py` `start_dispatcher` |
| Worker | پروسهٔ جدا `python -m security_console.worker`، پورت 8092، فقط health و `/v1/jobs` | `security_console/worker.py` |
| Docker | سوکت فقط روی `docker-proxy` (Tecnativa `docker-socket-proxy:0.3.0`). console سوکت ندارد. Worker از `DOCKER_HOST=tcp://docker-proxy:2375` استفاده می‌کند | `docker-compose.yml` |
| ابزارها | کانتینر کوتاه‌عمر از روی image پین‌شده. باینری Semgrep/Checkov/Trivy/Sonar داخل image کنسول نصب نیست | `security_console/runtime.py`, `security_console/runner.py` |
| UI مدیریتی | قالب `templates/index.html` روی `/` و `/scans/<id>` | `app.py` |
| UI دوم | React/Vite در build image کپی می‌شود؛ پوستهٔ عملیاتی همان قالب Flask است | `Dockerfile`, `frontend/` |

جریان اجرا:

1. `POST /api/ci/scans` ردیف را `queued` می‌کند و 202 برمی‌گرداند.
2. Dispatcher یک اسکن را `running` می‌کند.
3. Console job را با `POST http://scanner:8092/v1/jobs` و Bearer توکن داخلی `SCANNER_TOKEN` می‌فرستد.
4. Worker فقط یک job همزمان قبول می‌کند. دومی **409** با متن `A scan is already running.`
5. Console تا سقف `SCANNER_DEADLINE` (پیش‌فرض 3600 ثانیه، بازهٔ مجاز 60 تا 7200) هر ۲ ثانیه `GET /v1/jobs/{id}` می‌کند.
6. نتیجه در Postgres و فایل `{DATA_DIR}/scans/{id}.json` ذخیره می‌شود. `DATA_DIR` داخل کانتینر `/data` است.

کش Trivy volume داکر `security-console-trivy-cache` روی worker است، نه روی Runner. به‌روزرسانی DB از mirrorهای رسمی قبل از اسکن Trivy انجام می‌شود (`security_console/trivy_db.py`). شکست refresh، اسکن را Failed نمی‌کند و متن آن از فیلد `error` حذف می‌شود (`runner.py` تابع `_public_error`).

---

## ۲. ابزارها

### نسخهٔ واقعاً پین‌شده

| نام در API | تصویر | نقش | از API اجرا می‌شود؟ |
| --- | --- | --- | --- |
| `semgrep` | `semgrep/semgrep:1.179.0` | SAST روی سورس با `semgrep scan --config auto --json` | بله، اگر در `tools` باشد |
| `checkov` | `bridgecrew/checkov:3.3.26` | IaC. Entrypoint دقیقاً `checkov` با `-d /src -o json --quiet` | بله |
| `trivy` | `aquasec/trivy:0.75.0` | `fs` برای ریپو و `image` برای کانتینر. اسکنرها: `vuln,misconfig,secret` | بله |
| `sonar` | اسکنر `sonarsource/sonar-scanner-cli:12.2` در برابر سرور `sonarqube:26.9.0.129388-community` | کیفیت و بخشی از امنیت، فقط سورس | بله، اگر توکن Sonar موجود باشد؛ وگرنه همان ابزار `failed` می‌شود |

ابزار جداگانه‌ای به نام `check` **موجود نیست**. `checkov` همان Checkov شرکت Bridgecrew است. فیلد JSON به نام `check` شناسهٔ قانون است (rule id / CVE / check id)، نه نام یک اسکنر پنجم.

ابزار دیگری (Gitleaks، Bandit، Grype، Syft) در این مسیر **موجود نیست**.

هر چهار ابزار به worker وصل‌اند. هیچ‌کدام «فقط نصب شده و از API غیرقابل‌فراخوانی» نیستند. اگر `SONAR_TOKEN` خالی باشد، SonarQube در همان اسکن خطا می‌دهد و بقیهٔ ابزارها حذف نمی‌شوند.

### نوع اسکن

| نوع | پشتیبانی واقعی |
| --- | --- |
| سورس / SAST | Semgrep با ruleset `auto`. نسخهٔ ruleset در پاسخ ذخیره نمی‌شود |
| وابستگی | Trivy filesystem روی قفل‌فایل‌ها و فایل‌های موجود در clone. Sonar SCA با `-Dsonar.sca.disabled=true` خاموش است |
| Secret | اسکنر secret خود Trivy. مقدار Match راز در یافته کپی نمی‌شود. Semgrep ممکن است قانون secret هم بیاورد، ولی Gitleaks نیست |
| IaC | Checkov روی درخت سورس، به‌اضافهٔ misconfiguration ترivy |
| کانتینر | فقط Trivy image. ابزار دیگر روی image رد می‌شود |
| کیفیت کد | SonarQube Community Build. شاخص‌ها جدا در شیء `sonar` هستند و همزمان issueها وارد آرایهٔ `findings` می‌شوند |

### SonarQube

- Edition: **Community Build**، تگ image `26.9.0.129388-community`.
- UI فقط از مسیر کنسول `/sonar/` و فقط برای نقش `super_admin`. پورت 9000 منتشر نمی‌شود.
- کلید پروژه برای هر URL ریپو: `sc-` + ۴۰ کاراکتر اول SHA-256 آدرس نرمال‌شده (`security_console/sonar_keys.py`). در دیتابیس جدول `sonar_repo_keys`.
- دستور اسکنر `sonar.sources=.` است. `sonar.branch.name` و `sonar.pullrequest.*` **موجود نیست**.
- Branch analysis و تزئین Merge Request در Community Build و در این فراخوانی **موجود نیست**. هر اسکن جدید همان پروژهٔ Sonar را overwrite می‌کند. کپی خلاصهٔ همان اجرا در ردیف scan کنسول می‌ماند؛ سرور Sonar تاریخچهٔ per-commit نگه نمی‌دارد.
- Quality Gate با `-Dsonar.qualitygate.wait=true` و timeout ۴۸۰ ثانیه خوانده می‌شود. وضعیت ERROR، `status` اسکن را خراب نمی‌کند؛ فقط `policy` را رد می‌کند.
- سقف لیست: ۵۰۰ issue صفحهٔ اول و ۲۰۰ hotspot. شمارنده‌های `bugs` / `vulnerabilities` / `code_smells` / `security_hotspots` از API measures هستند و می‌توانند از طول لیست بیشتر باشند.

### ورودی لازم برای هر زبان

Clone سورس (یا image برای Trivy image) کافیِ مسیر فعلی است. Build، binary، coverage و artifact جدا **درخواست یا تولید نمی‌شود**.

نتیجه: زبان‌های تفسیری و فایل‌های IaC/lockfile پوشش ابزارهای بالا را می‌گیرند. تحلیل Java/C# و مشابه در Sonar بدون `sonar.java.binaries` و بدون build ناقص است. Coverage به Sonar داده نمی‌شود.

---

## ۳. آدرس و شبکه

### آدرس‌هایی که در کد ثابت‌اند

| مورد | مقدار |
| --- | --- |
| Base URL عمومی | **ناشناخته**. CI باید متغیر `CONSOLE_URL` را داشته باشد. در Compose نوشته نشده |
| Prefix نسخهٔ API کنسول | **موجود نیست**. مسیرها `/api/...` هستند |
| API داخلی worker | `http://scanner:8092` با prefix `/v1`. این آدرس برای پورتال و Runner نیست |
| OpenAPI / Swagger | **موجود نیست**. نه route، نه UI |
| Health | `GET /health` → `{"ok": true}` بدون احراز هویت، روی console و worker |
| Readiness (بررسی Postgres) | **موجود نیست**. `/health` دیتابیس را چک نمی‌کند |
| HTTPS داخل برنامه | برنامه HTTP است. `COOKIE_SECURE` را از `X-Forwarded-Proto` روشن نمی‌کند |
| گواهی کنسول در repo | **موجود نیست**. README یک نمونهٔ nginx روی 443 می‌دهد؛ فایل nginx در repo نیست |
| Production bind | `127.0.0.1:8091` → کانتینر `8080` (`docker-compose.production.yml`) |
| Development bind | `8091:8080` روی همهٔ اینترفیس‌ها (`docker-compose.override.yml`) |
| UI | `{CONSOLE_URL}/` و لینک یک اسکن `{CONSOLE_URL}/scans/{id}` که `id` دقیقاً ۱۲ رقم hex است |
| دادهٔ همان صفحه | مرورگر واردشده `GET /api/scans/{id}` با کوکی نشست. توکن CI این مسیر را باز نمی‌کند |

TLS را پروکسی جلوی کنسول باید تمام کند. `TRUSTED_PROXIES` باید آدرس همان پروکسی باشد. CA سفارشی فقط برای اتصال **به GitLab** پشتیبانی می‌شود: PEM در integration، فیلد `ca_cert`، نه برای خود کنسول.

### جدول مسیرهای ارتباطی

| مسیر | مبدأ | مقصد | پورت | TLS | پیش‌نیاز |
| --- | --- | --- | --- | --- | --- |
| پورتال → API اسکن | میزبان پورتال، **ناشناخته** | کنسول. Prod فقط loopback و بعد پروکسی؛ Dev پورت 8091 | 443 اگر پروکسی باشد؛ وگرنه 8091. پورت عمومی واقعی **ناشناخته** | تا پروکسی؛ بین پروکسی و کنسول HTTP | مسیر شبکه تا `CONSOLE_URL`، توکن CI، GitLab Integration از قبل ذخیره‌شده |
| GitLab Runner → API اسکن | Runner، شبکه **ناشناخته** | همان `CONSOLE_URL` | همان | همان | معماری به این مسیر نیاز دارد چون نمونهٔ CI از Runner پول می‌کند. Runner اسکنر اجرا نمی‌کند و به سوکت Docker یا کش Trivy نیاز ندارد |
| سرور اسکن → GitLab خصوصی | دو مبدأ: پروسهٔ console برای `GET /api/v4/projects/...` و worker برای `git fetch` | host داخل `base_url` اینتگریشن و `http_url_to_repo` | پورت داخل URL؛ پیش‌فرض 443 برای https و 80 برای http. host واقعی **ناشناخته** | اگر scheme برابر https باشد. CA اختیاری integration | egress از شبکهٔ Compose `security-console`؛ توکن Integration؛ آدرس loopback و metadata رد می‌شود؛ RFC1918 مجاز است |
| سرور اسکن → Registry خصوصی | worker. اگر رمز integration باشد Docker pull؛ وگرنه Trivy با `--image-src remote` | host داخل image ref | پورت داخل ref، وگرنه پورت پیش‌فرض registry. host **ناشناخته** | TLS رجیستری. CA سفارشی رجیستری در کد clone استفاده نمی‌شود و برای registry **موجود نیست** | در حالت slug، image باید target پروژه یا digest متعلق به رجیستری همان پروژهٔ GitLab باشد. رمز در payload CI نیست |
| سرور اسکن → پورتال (push نتیجه) | — | **موجود نیست** | — | — | تحویل فقط با polling از طرف پورتال یا Runner |

مسیرهای داخلی که پورتال نباید به آن‌ها وصل شود:

| مسیر | پورت | TLS |
| --- | --- | --- |
| console → scanner | 8092، منتشر نمی‌شود | HTTP + Bearer `SCANNER_TOKEN` |
| scanner → docker-proxy | 2375، شبکهٔ internal | HTTP داخل Compose |
| console/worker → Postgres | 5432، منتشر نمی‌شود | داخل شبکه |
| console/worker → SonarQube | 9000 مسیر `/sonar` | HTTP داخل شبکه |

---

## ۴. احراز هویت و جداسازی

### روش‌ها

| مصرف‌کننده | روش | محل صدور | نگهداری سمت سرور |
| --- | --- | --- | --- |
| ماشین CI / پورتال برای اسکن | Bearer یا هدر `X-CI-Scan-Token` | ادمین در UI: `POST /api/ci/tokens` | فقط SHA-256 در `ci_api_tokens.token_hash`. متن کامل یک‌بار در پاسخ ساخت برمی‌گردد. پیشوند `csc_` + ۸ hex + `_` + secret |
| Fallback فایلی | همان هدر، اگر `CI_SCAN_FILE_TOKEN` برابر `0` نباشد (پیش‌فرض روشن) | `./scripts/init-secrets.sh` → `secrets/ci_scan_token.txt`، env `CI_SCAN_TOKEN_FILE` | فایل روی دیسک. این توکن gate نیست |
| مرورگر مدیریتی | کوکی `access_token` (JWT HS256، حدود ۲۰ دقیقه) و `refresh_token` (هش در DB، مسیر `/api/auth`، حداکثر ۷ روز، سقف مطلق ۱۲ ساعت) | `POST /api/auth/login` | رمز با Argon2. کوکی HttpOnly و SameSite=Strict. در production `COOKIE_SECURE=1` |
| تغییر وضعیت مرورگر | هدر `X-CSRF-Token` برابر کوکی `csrf_token` | هنگام صدور نشست | — |
| Push gate | Bearer یا `X-Gate-Token` | فایل `secrets/gate_token.txt`، env `GATE_TOKEN_FILE` | این توکن روی `/api/ci/scans` قبول **نمی‌شود** |
| Worker | Bearer `SCANNER_TOKEN` | `secrets/scanner_token.txt` | فقط بین console و worker |

توکن CI روی مسیرهای دیگر (از جمله `/api/scans` و `/api/security/gate`) قبول نمی‌شود. کوکی نشست روی `/api/ci/scans` قبول نمی‌شود.

### صدور Service Account

مسیر موجود: ادمین (`admin` یا `super_admin`) با نشست مرورگر:

```http
POST /api/ci/tokens
Content-Type: application/json
X-CSRF-Token: <csrf-from-browser>

{"name":"portal-scan","expires_at":"2027-02-01T00:00:00Z"}
```

اگر `expires_at` نیاید، انقضا ۹۰ روز است. `{"name":"portal-scan","never":true}` بدون انقضا می‌سازد. پاسخ 201 فیلد `token` را یک‌بار دارد. بعد از آن فقط `prefix` قابل دیدن است.

حداقل دسترسی واقعی **موجود نیست**. کاربر درخواست CI در کد نقش `super_admin` می‌گیرد (`security_console/auth.py` تابع `_ci_scan_guard`). Scopeی مثل `scan:write` یا `project:read` **موجود نیست**.

ستون `gitlab_path_prefix` در جدول هست، ولی:

- `POST /api/ci/tokens` آن را از کلاینت نمی‌خواند و همیشه خالی ذخیره می‌کند.
- گارد اسکن آن را چک نمی‌کند.

پس این ستون امروز محدودیت دسترسی نیست.

| عمل | مسیر | رفتار |
| --- | --- | --- |
| فهرست | `GET /api/ci/tokens` | بدون secret |
| صدور | `POST /api/ci/tokens` | 201، secret یک‌بار |
| لغو | `POST /api/ci/tokens/{id}/revoke` | فوری؛ تمدید خودکار **موجود نیست** |
| حذف | `DELETE /api/ci/tokens/{id}` | فقط بعد از revoke |
| چرخش | **موجود نیست** | توکن تازه بسازید و قبلی را revoke کنید |
| تمدید همان secret | **موجود نیست** | — |

### نگهداری سمت مصرف‌کننده

توکن را در متغیر CI/CD یا secret store پورتال بگذارید. نام مورد انتظار نمونه: `CI_SCAN_TOKEN` (masked). داخل git، image، یا payload اسکن نگذارید. در مثال‌ها فقط از `<CI_SCAN_TOKEN>` استفاده شود.

توکن GitLab و Registry هم نباید در body اسکن CI باشد. آن‌ها در جدول `integrations` (ستون `secret`، متن، نه hash) می‌مانند و موقع اجرا به worker چسبانده می‌شوند. API عمومی integration، secret را برنمی‌گرداند.

### جداسازی سازمان و پروژه

`organization_id` **موجود نیست**. فرستادن آن نادیده گرفته می‌شود. با عوض کردن `organization_id` به دادهٔ سازمان دیگر نمی‌رسید، چون مرزی به نام سازمان پیاده نشده است.

مرز واقعی:

- برای مرورگر: گروه (`project_groups`) و عضویت. `super_admin` و capabilityهای `projects.manage_all` / `groups.manage_all` همه‌چیز را می‌بینند.
- برای توکن CI: **مرز پروژه اعمال نمی‌شود.** هر توکن معتبر می‌تواند:
  - هر `gitlab_project_id` که توکن Integration گیت‌لب می‌بیند را اسکن کند.
  - با دانستن `id` دوازده‌hex، `GET /api/ci/scans/{id}` هر اسکن، از جمله پروژهٔ دیگر، را بخواند. `ci_token_id` روی ردیف اسکن ذخیره نمی‌شود.

`project_id` در JSON، شناسهٔ عددی **کنسول** است. شناسهٔ عددی GitLab در `ci_meta.gitlab_project_id` و `gitlab.project_id` است. این دو را یکی نگیرید.

Slug خودکار: `gl-` + ۸ hex از SHA-256 آدرس GitLab + `-` + شناسهٔ عددی پروژهٔ GitLab. مثال شکل: `gl-0123abcd-42`. این شناسهٔ پورتال نیست.

---

## ۵. قرارداد API موجود برای اجرای اسکن

احراز: `Authorization: Bearer <CI_SCAN_TOKEN>` یا `X-CI-Scan-Token`.  
بدنه حداکثر ۲۵۶ KiB (`MAX_CONTENT_LENGTH` در `app.py`). فیلد ناشناس نادیده گرفته می‌شود.

### فهرست ابزار

Endpoint کاتالوگ **موجود نیست**. فهرست مجاز در کد:

`semgrep`, `checkov`, `sonar`, `trivy`

ابزار نامعتبر: **400** `One or more tools are invalid.`  
Image با ابزاری غیر از فقط `trivy`: **400** `Image scans run with Trivy only.`  
ریپو با لیست خالی: **400** `Select at least one tool.`  
اگر `tools` نیاید: ریپو هر چهار ابزار؛ image فقط `trivy`.

روشن/خاموش کردن مرحله **به‌ازای پروژه و ذخیره‌شده** **موجود نیست**. هر درخواست لیست `tools` خودش را می‌فرستد. زمان‌بندی ادمین (`/api/schedules`) برای ریپو Trivy را حذف می‌کند و پیش‌فرضش `semgrep+checkov+sonar` است؛ این مسیر CI نیست.

### ایجاد اسکن

`POST /api/ci/scans`

دو شکل واقعی. اگر `gitlab_project_id` یا `gitlab_base_url` باشد، حالت GitLab است و URL کلاینت برای clone استفاده نمی‌شود.

حالت GitLab (ترجیح README):

```json
{
  "gitlab_base_url": "https://gitlab.example",
  "gitlab_project_id": 42,
  "requested_sha": "0123456789abcdef0123456789abcdef01234567",
  "ref": "feature/login",
  "pipeline_id": "1001",
  "pipeline_url": "https://gitlab.example/group/app/-/pipelines/1001",
  "trigger": "push",
  "tools": ["semgrep", "checkov", "sonar", "trivy"],
  "force": true
}
```

کنسول با توکن Integration همان `base_url` پروژه و commit را از GitLab API چک می‌کند، پروژهٔ کنسول را می‌سازد یا دوباره استفاده می‌کند، و `http_url_to_repo` خود GitLab را clone می‌کند. SHA باید ۴۰ رقم hex باشد. خالی یا کوتاه: **400**.

حالت slug (پروژه باید از قبل در کنسول باشد):

```json
{
  "project": "my-app",
  "target": "repo",
  "requested_sha": "0123456789abcdef0123456789abcdef01234567",
  "tools": ["semgrep", "checkov"],
  "force": true
}
```

`target` برابر `repo` یا `image`. برای image فیلد `image` باید عین target ذخیره‌شده باشد. پروژهٔ متصل به GitLab به ثبت قبلی نیاز ندارد: ref باید `name@sha256:<64hex>` بدون tag باشد و زیر `container_registry_image_prefix` همان پروژه در GitLab قرار بگیرد. این digest به targetهای پروژه اضافه نمی‌شود. اگر GitLab در دسترس نباشد پاسخ ۴۰۳ است. برای image، `requested_sha` نباید پر باشد. اگر `repo`/`image` نیاید، اولین target همان نوع انتخاب می‌شود.

فیلدهای اختیاری متادیتا، فقط اگر طول مجاز باشد ذخیره می‌شوند: `ref` تا ۲۰۰، `pipeline_id` تا ۶۴، `pipeline_url` تا ۵۰۰ و باید `://` داشته باشد، `trigger` تا ۶۴.

پاسخ ایجاد تازه **202**. بدنه همان شیء اسکن است، نه پاکت کوچک. `id` همان run است. `status` معمولاً `queued` است. هدر `Location` و فیلد `status_url` **موجود نیست**.

اگر اسکن قابل استفادهٔ مجدد پیدا شود: **200** با `reused: true` و `reuse_reason` یکی از `queued` | `running` | `recent`.

خطاهای واقعی:

| کد | معنی |
| --- | --- |
| 400 | بدنه، SHA، ابزار، target، یا نبودن target روی پروژه |
| 401 | توکن نیست یا غلط. متن: `You are not signed in.` |
| 403 | GitLab در allowlist نیست، توکن Integration رد شده، پروژه/commit پیدا نشده، یا DNS/SSRF. متن ثابت: `Project not available for scanning.` جزئیات فقط در لاگ سرور |
| 404 | در حالت slug پروژه نیست، یا GET اسکن نیست |
| 429 | نرخ یا پر بودن صف. `Retry-After` **موجود نیست** |
| 503 | دیتابیس یا bind نشدن API. متن عمومی |

### وضعیت، خلاصه، یافته

همه در **یک** مسیر هستند:

`GET /api/ci/scans/{id}`

- خلاصهٔ جدا، pagination یافته، و دانلود گزارش اصلی **موجود نیست**.
- `finding_count` طول آرایهٔ `findings` در همین پاسخ است، نه یک total جدا از صفحه.
- Issueهای Sonar تا سقف بالا داخل `findings` باز می‌شوند. شیء `sonar` در پاسخ CI لیست issue را ندارد و این فیلدها را دارد: `project_key`, `quality_gate`, `url`, `bugs`, `vulnerabilities`, `code_smells`, `security_hotspots`, `error`.
- `url` داخل `sonar` آدرس داخلی `SONAR_URL` است (پیش‌فرض `http://sonarqube:9000/sonar/...`) مگر استقرار عوض شده باشد. برای کاربر نهایی قابل اتکا نیست. لینک UI کنسول: `{CONSOLE_URL}/scans/{id}` که داده را فقط با نشست مرورگر مجاز نشان می‌دهد.

نمونهٔ پاک‌سازی‌شدهٔ 202 / 200:

```json
{
  "id": "a1b2c3d4e5f6",
  "target": "repo",
  "repo": "https://gitlab.example/group/app.git",
  "image": "",
  "owner": "ci",
  "tools": ["semgrep", "checkov", "sonar", "trivy"],
  "status": "queued",
  "phase": "",
  "error": "",
  "requested_sha": "0123456789abcdef0123456789abcdef01234567",
  "commit_sha": "",
  "failure_reason": "",
  "created_at": "2026-11-16 12:00:00 UTC",
  "started_at": "",
  "finished_at": "",
  "finding_count": 0,
  "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
  "tool_results": [],
  "sonar": null,
  "project_id": 7,
  "project_slug": "gl-0123abcd-42",
  "project_name": "group / app",
  "project_ref": "gl-0123abcd-42",
  "class_overrides_available": true,
  "queue_position": 1,
  "ci_meta": {
    "ref": "feature/login",
    "pipeline_id": "1001",
    "pipeline_url": "https://gitlab.example/group/app/-/pipelines/1001",
    "trigger": "push",
    "gitlab_project_id": 42,
    "gitlab_base_url": "https://gitlab.example",
    "gitlab_path": "group/app"
  },
  "gitlab": {
    "base_url": "https://gitlab.example",
    "project_id": 42,
    "path": "group/app"
  },
  "policy": {"pending": true, "passed": null, "reasons": []}
}
```

بعد از اتمام موفق با یافتهٔ High، `status` همچنان می‌تواند `done` باشد و `policy.passed` برابر `false` با reason `severity_high`. `commit_sha` باید همان SHA درخواستی باشد؛ وگرنه اسکن با `failure_reason=sha_mismatch` شکست می‌خورد.

یافتهٔ نمونه (راز داخل message نیست):

```json
{
  "tool": "trivy",
  "severity": "HIGH",
  "check": "CVE-2024-00000",
  "path": "package-lock.json",
  "line": null,
  "message": "Example issue title (example-package)",
  "trivy_kind": "vulnerability",
  "finding_class": "security",
  "classification_source": "auto",
  "classifier_version": 1
}
```

`finding_key` پایدار در پاسخ **موجود نیست**. تابع داخلی `finding_key` این رشته است: `tool|check|path|line` (`security_console/risk.py`). خط خالی به رشتهٔ خالی تبدیل می‌شود. تغییر شمارهٔ خط کلید را عوض می‌کند.

### لغو و retry

| عمل | وضعیت |
| --- | --- |
| لغو اسکن | **موجود نیست** |
| Retry به‌عنوان endpoint | **موجود نیست** |
| نزدیک‌ترین رفتار | `POST` دوباره با `"force": true`. اسکن `done`/`failed` تازه ساخته می‌شود. اگر هنوز `queued` یا `running` باشد، حتی با `force` همان ردیف برمی‌گردد (`reuse_reason` برابر `queued` یا `running`) |

### ناهمگام بودن

ایجاد، کار را در صف می‌گذارد و بلافاصله برمی‌گردد. شکل `202 + run_id + status_url` عیناً **موجود نیست**. شکل موجود: **202 + بدنهٔ اسکن شامل `id`**. کلاینت باید خودش status URL را بسازد و poll کند.

### Idempotency و صف

هدر Idempotency-Key **موجود نیست**. `pipeline_id` و `correlation_id` در کلید reuse نیستند.

Reuse (`security_console/access.py`، `REUSE_HOURS = 24`):

- همان هدف (URL ریپو یا نام image)، همان مجموعهٔ ابزار (پوشش ابزارها)، همان SHA.
- اسکن فعال (`queued`/`running`) همیشه برمی‌گردد، حتی با `force: true`. متادیتای پایپلاین دوم روی ردیف اول نوشته نمی‌شود.
- اسکن `done` جوان‌تر از ۲۴ ساعت بدون `failure_reason` برابر `clone_failed` یا `sha_mismatch`، اگر `force` نباشد، با `reuse_reason=recent` برمی‌گردد. این یعنی درخواست تازه می‌تواند نتیجهٔ اجرای قبلی را ببیند.
- نمونهٔ `examples/gitlab-ci-scan.yml` همیشه `force: true` می‌فرستد تا بعد از اتمام، اجرای جدید ساخته شود. همزمانی دو پایپلاین روی همان SHA هنوز به یک `id` می‌چسبد.

صف: حداکثر ۲۰ اسکن `queued` (`QUEUE_CAP`). بیشتر از آن **429**. همزمانی اجرا: یک اسکن در worker. اولویت فیلد `priority` هست و CI آن را 0 می‌گذارد. صف چندسازمانی **موجود نیست**. Rate limit در حافظهٔ یک پروسه است و با چند replica مشترک نیست:

- ۳۰ درخواست در ۶۰ ثانیه برای کل پروسه
- ۲۰ در ۶۰ ثانیه برای هر توکن
- ۱۰ در ۶۰ ثانیه برای هر زوج `(gitlab_base_url, gitlab_project_id)` در حالت GitLab

### Timeout و اندازه

| مورد | مقدار |
| --- | --- |
| Semgrep و Trivy fs | ۶۰۰ ثانیه هر کدام |
| Checkov | ۱۲۰۰ ثانیه |
| Trivy image | ۹۰۰ ثانیه |
| Sonar scanner | ۹۰۰ ثانیه، به‌اضافهٔ انتظار Quality Gate تا ۴۸۰ ثانیه |
| Clone | ۶۰۰ ثانیه؛ clone بدون SHA تا ۳ بار |
| مهلت کلی console | پیش‌فرض ۳۶۰۰ ثانیه، env `SCANNER_DEADLINE` |
| ریپو | پیش‌فرض ۱ GiB، env `SCANNER_MAX_REPO_MB` از ۳۲ تا ۸۱۹۲ |
| Image | پیش‌فرض ۲ GiB، env `SCANNER_MAX_IMAGE_MB` همان بازه |
| آپلود archive | **موجود نیست**. سقف بدنهٔ JSON کنسول ۲۵۶ KiB است |
| Timeout ابزار | `status=failed`، `failure_reason=tool_failed` یا برای مهلت کلی `deadline` |

### چندابزار با شکست جزئی

اگر Checkov، Sonar، یا exception یک ابزار شکست بخورد، یافته‌های ابزارهای قبلی حفظ می‌شوند، `tool_results` وضعیت هر کدام را دارد، و `status` کل اسکن `failed` می‌شود (`failure_reason=tool_failed`). وضعیت `partial` در دیتابیس **موجود نیست**. برچسب UI به نام `done_partial` فقط وقتی است که `status` هنوز `done` باشد ولی همهٔ ابزارها `ok` نباشند (`security_console/execution_math.py`). این برچسب در JSON سیاست CI فیلد جدا نیست.

استثناهای مهم که می‌توانند شبیه اسکن تمیز دیده شوند:

- شکست refresh دیتابیس Trivy: اسکن Failed نمی‌شود و جمله از `error` حذف می‌شود. کش قبلی استفاده می‌شود. سن دیتابیس در پاسخ **موجود نیست**.
- خروجی غیر JSON یا exit غیرمنتظرهٔ Semgrep/Trivy: در `_record` فقط note می‌شود و `tool_results.status` برابر `ok` می‌ماند. Checkov در همین حالت `failed` است.
- Checkov با `coverage=no_targets` و `status=ok`: سیاست CI آن را شکست ابزار حساب **نمی‌کند** (`policy.passed` می‌تواند true باشد).

---

## ۶. دریافت سورس و image

| روش | وضعیت |
| --- | --- |
| GitLab خصوصی با commit SHA | بله، حالت `gitlab_base_url` + `gitlab_project_id` + `requested_sha`. Commit باید روی همان پروژه باشد. SHA فورک دیگر رد می‌شود |
| Clone بدون SHA | فقط حالت slug اگر `requested_sha` خالی باشد: `git clone --depth 1` از HEAD شاخهٔ پیش‌فرض. این به branch متحرک وابسته است. حالت GitLab SHA را اجباری کرده |
| آپلود archive | **موجود نیست** |
| دانلود artifact از URL دلخواه | **موجود نیست** |
| Image از registry با digest | قالب `name@sha256:<64hex>` در `valid_image_ref` قبول است، و درخواست باید slug باشد. یا همان رشته target پروژه است، یا GitLab مالکیت آن را تأیید می‌کند. سرور digest را resolve نمی‌کند و فیلد جدا برنمی‌گرداند. اگر tag بفرستید، پاسخ همان tag است نه digest قطعی |
| چند image در یک پایپلاین | هر image یک `POST` و یک `id`. وضعیت‌ها مستقل‌اند. API جستجو بر اساس `pipeline_id` **موجود نیست**. حالت GitLab image را اسکن نمی‌کند |
| مرجع credential به‌جای رمز در payload | برای CI، رمز GitLab/Registry در body نیست. اتصال از روی host با ردیف Integration انجام می‌شود. فیلد `credential_id` **موجود نیست**. اگر integration مطابق نباشد، clone/pull بدون آن رمز است |
| جلوگیری از URL غیرمجاز | `security_console/repos.py` و `images.py`. فقط http/https. رد: userinfo داخل URL، `file`/`ssh`/`git`، loopback، link-local، `100.64.0.0/10`، نام metadata، IPv6 metadata ابری. RFC1918 مجاز است. redirect گیت خاموش است. `clone_pins` آدرس را برای libcurl پین می‌کند؛ README می‌گوید این پین در برابر Git بدون libcurl کامل نیست |

نتیجهٔ ریپو `requested_sha` و `commit_sha` را دارد. برای image، `commit_sha` خالی می‌ماند و digest واقعی در پاسخ **موجود نیست**.

نگهداری اعتبارنامه: Settings → Connections، `POST /api/integrations` با نشست ادمین و capability `connections.manage`. `kind` برابر `gitlab` | `github` | `registry`. توکن GitLab با هدر `PRIVATE-TOKEN` هم برای API و هم برای clone استفاده می‌شود. Registry: `username` + `secret` فقط وقتی Docker image محلی نیست. حداکثر ۱۰ connection.

---

## ۷. شناسه‌ها

| شناسهٔ درخواستی پورتال | در این سامانه |
| --- | --- |
| `organization_id` | **موجود نیست** |
| `portal_project_id` | **موجود نیست** |
| `application_id` | **موجود نیست** |
| `gitlab_instance_id` | **موجود نیست**. هویت instance رشتهٔ `gitlab_base_url` است |
| `gitlab_project_id` | بله، عدد GitLab در `ci_meta` و `gitlab.project_id` |
| `project_id` پاسخ | عدد داخلی کنسول. برابر GitLab نیست |
| `project_slug` | شناسهٔ رشته‌ای کنسول، از جمله فرم `gl-<8hex>-<gitlab_project_id>` |
| `pipeline_id` | رشتهٔ آزاد تا ۶۴ در `ci_meta`، نه عدد اعتبارسنجی‌شده |
| `commit_sha` / `requested_sha` | بله |
| `ref` | اختیاری در `ci_meta` |
| `merge_request_iid` | **موجود نیست** |
| image repository + digest | یک رشتهٔ `image`. تجزیه و echo جدا **موجود نیست** |
| `requested_tools` | نام فیلد `tools` است |
| `scan_profile` و نسخه‌اش | **موجود نیست** |
| `correlation_id` | **موجود نیست** |
| `run_id` | نام فیلد `id` است؛ ۱۲ hex. نام `run_id` **موجود نیست** |

نگاشت لازم سمت پورتال: شناسه‌های خودش را کنار `id` اسکن، `requested_sha`/`commit_sha`، `ci_meta.pipeline_id` و در صورت image رشتهٔ `image` ذخیره کند. گزارش دیرهنگام را با همان `id` بخواند. اگر `force` نباشد، تا ۲۴ ساعت ممکن است `id` اجرای قبلی برگردد؛ `ci_meta.pipeline_id` آن ردیف مال اولین درخواست است. برای نچسبیدن نتیجهٔ قبلی، امروز فقط `force: true` بعد از اتمام کار می‌کند و هنوز همزمانی را جدا نمی‌کند.

Disposition (false positive و accepted risk) روی پاسخ CI نیست. API آن `PUT /api/security/dispositions` با نشست کاربر است، نه توکن CI.

---

## ۸. وضعیت اجرا و ساختار گزارش

وضعیت ذخیرهٔ اسکن فقط این‌هاست (CHECK دیتابیس): `queued`, `running`, `done`, `failed`.

| وضعیت موردنظر | نگاشت موجود |
| --- | --- |
| queued | `status=queued`. `queue_position` از ۱ |
| running | `status=running`. `phase` یکی از `clone`, `Semgrep`, `Checkov`, `Trivy`, `Trivy database`, `SonarQube`, `Pull` |
| completed | API: `status=done` و همهٔ `tool_results.status=ok`. فیلد `completed` **موجود نیست**. UI این را `completed` می‌نامد |
| partial | **موجود نیست** به‌عنوان status. نزدیک‌ترین: `failed` به‌همراه findings ابزارهای موفق، یا برچسب UI `done_partial` |
| failed | `status=failed`. `failure_reason` می‌تواند `clone_failed`, `sha_mismatch`, `tool_failed`, `deadline` یا خالی باشد |
| canceled | **موجود نیست** برای اسکن. `cancelled` فقط وضعیت task انسانی است |
| timed_out | status جدا **موجود نیست**. متن timeout داخل `error` / `tool_results.error` و گاهی `failure_reason=deadline` |
| skipped | **موجود نیست**. نبود IaC در Checkov برابر `coverage=no_targets` و status ابزار `ok` است |

High/Critical یعنی `policy.passed=false` در صورت اتمام، نه `status=failed`.  
`failed` را نباید clean/passed دانست: `policy.passed` هم false است با reason `scan_failed`.  
`coverage=no_targets` امروز passed حساب می‌شود؛ برای پورتال این «بدون یافتهٔ امنیتی» نیست و باید ناقص دیده شود، هرچند سرور آن را رد نمی‌کند.

زمان‌ها: `created_at`, `started_at`, `finished_at`. مدت صف و مدت اجرا فیلد جدا **موجود نیست**؛ از همین سه‌تا قابل محاسبه‌اند. تا قبل از شروع `started_at` خالی است.

نسخهٔ ابزار در پاسخ: فقط اگر Checkov داخل summary فیلد `checkov_version` بگذارد. نسخهٔ Semgrep/Trivy/Sonar و تازگی DB آسیب‌پذیری در payload **موجود نیست** (فقط تگ image در `security_console/runtime.py`).

شمارش severity: `critical`, `high`, `medium`, `low`, `info`. نگاشت در `severity_bucket`: BLOCKER/CRITICAL → critical؛ HIGH/MAJOR/ERROR → high. به همین دلیل code smell با شدت MAJOR سونار هم `severity_high` می‌سازد.

سیاست blocking فعلی CI (`evaluate_ci_policy` در `security_console/ci_scans.py`) اگر هر کدام باشد `passed=false`:

- `scan_failed`
- `tool_failed:<tool>`
- `severity_critical`
- `severity_high`
- `sonar_quality_gate_error`

Medium/Low/Info به‌تنهایی `passed` را false نمی‌کنند. این سیاست report-only نیست.

سیاست دوم، جدا: `GET /api/security/gate?project=<slug>&commit=<sha>` با توکن gate. `approved_for_push` فقط بعد از پذیرش ریسک دستی در UI، و فقط یک‌بار (`executed_at`). Quality در این gate بلوکه نمی‌کند؛ security و operational تا triage بلوکه می‌کنند. این تصمیم انتشار است، نه نتیجهٔ اسکن CI.

### فیلدهای گزارش

| مورد | موجود؟ |
| --- | --- |
| وضعیت مستقل ابزار | بله، `tool_results[]` با `tool`, `status` (`ok`/`failed`), `error`, و برای Checkov `coverage` و `summary` |
| زمان ایجاد/شروع/پایان | بله. مدت صف/اجرا را کلاینت حساب می‌کند |
| نسخهٔ ابزار، ruleset، سن DB | به‌جز `checkov_version` احتمالی، **موجود نیست** |
| شمارش severity | بله، شیء `severity` |
| total مستقل از pagination | pagination **موجود نیست**. `finding_count` همان طول لیست است. شمارندهٔ Sonar measures می‌تواند بزرگ‌تر از لیست باشد |
| fingerprint | در پاسخ نیست؛ الگوریتم `tool\|check\|path\|line` هست |
| نوع و ابزار | `tool` به‌اضافهٔ `trivy_kind` یا `sonar_type` / `check_type` |
| rule id / CVE | فیلد `check`. CVE برای Trivy vuln همان VulnerabilityID است. CWE **موجود نیست** |
| فایل و خط | `path`, `line` |
| package، نسخهٔ نصب، نسخهٔ رفع | فیلد جدا **موجود نیست**. نام پکیج ممکن است ته `message` داخل پرانتز باشد. InstalledVersion و FixedVersion دور ریخته می‌شوند |
| توضیح و راه‌حل | `message` توضیح کوتاه است. لینک راهنما و remediation ساخت‌یافته **موجود نیست** |
| false positive / accepted risk | در مدل دیتابیس و API نشست هست (`false_positive`, `accepted_risk`, `resolved`, …). در پاسخ توکن CI **موجود نیست** |
| لینک UI | `{CONSOLE_URL}/scans/{id}` |
| فرمت/اندازه/checksum فایل گزارش | **موجود نیست**. stdout ابزار بعد از parse دور ریخته می‌شود |

کلاس یافته روی همان ردیف هست: `finding_class` برابر `security` | `quality` | `operational`. Sonar از نوع BUG و CODE_SMELL کلاس `quality` می‌گیرد. VULNERABILITY و SECURITY_HOTSPOT با `security_review=true` کلاس `security` است. Misconfiguration ترivy کلاس `operational` است. سیاست CI این کلاس را نادیده می‌گیرد و فقط severity را می‌بیند. پورتال نباید همهٔ quality را vulnerability ذخیره کند؛ منبع جدا `sonar.quality_gate` و شمارنده‌های `sonar` است.

مقدار Secret در parser ترivy از فیلد Match خوانده نمی‌شود. در لاگ و مثال هم نباید آورده شود.

---

## ۹. Webhook

اعلام push به پورتال **موجود نیست**.

| مورد | وضعیت |
| --- | --- |
| event | **موجود نیست** |
| payload امضاشده | **موجود نیست** |
| timestamp / event_id / ضد replay | **موجود نیست** |
| retry و backoff تحویل | **موجود نیست** |
| callback allowlist | **موجود نیست**. فیلد `pipeline_url` فقط ذخیره می‌شود و کنسول به آن POST نمی‌زند |
| بازیابی | polling `GET /api/ci/scans/{id}` تا `status` برابر `done` یا `failed`. رویداد از دست‌رفته معنی ندارد چون state روی همان id می‌ماند |

نمونهٔ امضا قابل ارائه نیست چون مکانیزم امضا وجود ندارد.

---

## ۱۰. سازگاری با پورتال فعلی

| انتظار پورتال | این سرویس |
| --- | --- |
| Trivy JSON خام | **مستقیم نمی‌دهد**. یافتهٔ نرمال‌شده با `tool=trivy` و `trivy_kind`. Adapter لازم است اگر پورتال schema خود Trivy را می‌خواهد. گزارش اصلی همزمان **موجود نیست** |
| Semgrep و Checkov به صورت SARIF 2.1.0 | **موجود نیست**. هر دو JSON داخلی ابزار parse می‌شوند. Adapter لازم است |
| شناسه `trivy-fs` | وقتی `tool=trivy` و `target=repo` |
| شناسه `trivy-image` | وقتی `tool=trivy` و `target=image` |
| شناسه `semgrep` / `checkov` | همان نام‌ها |
| SonarQube | شیء جدا + findings با `tool=sonar`. Adapter و تغییر schema پورتال لازم است، همان‌طور که خود پورتال گفته |
| گزارش از artifact گیت‌لب | این مسیر دیگر لازم نیست اگر پورتال poll کند. کنسول artifact گیت‌لب نمی‌سازد |

تفکیک اجرا:

| حالت | نشانهٔ موجود |
| --- | --- |
| تمام‌شده و بدون یافته | `status=done`، ابزارها `ok`، `finding_count=0`، `error` خالی. هنوز ممکن است Checkov `no_targets` باشد یا DB ترivy کهنه باشد |
| دارای Critical/High | `status` می‌تواند `done` بماند، `severity.critical` یا `severity.high` > 0، `policy.passed=false` |
| ناقص | `status=failed` و بعضی `tool_results` برابر `ok` و findings غیرخالی؛ یا `coverage=no_targets` |
| ناموفق | `status=failed` یا هر `tool_results.status=failed`. این را passed نگیرید |

تصمیم مسدود کردن انتشار باید جدا بماند.

سیاست‌های blocking که امروز هستند و باید موقع اتصال تعیین تکلیف شوند:

1. `policy` روی `GET /api/ci/scans/{id}`: High، Critical، شکست ابزار، شکست کل اسکن، Quality Gate برابر ERROR. نمونهٔ YAML پایپلاین را در این حالت exit 1 می‌کند. پیش‌فرض report-only پورتال با این نمونه جور نیست. خود سرور job گیت‌لب را Fail نمی‌کند؛ اسکریپت Runner این کار را می‌کند.
2. Push gate `GET /api/security/gate`: تأیید یک‌باره بعد از پذیرش ریسک انسان. برای report-only نباید شرط سبز شدن پایپلاین باشد.
3. Quality Gate سونار داخل همان `policy` دلیل `sonar_quality_gate_error` است، حتی اگر یافتهٔ High امنیتی نباشد.

---

## ۱۱. curl با placeholder

ایجاد اسکن سورس:

```bash
curl -sS -D - -X POST "$CONSOLE_URL/api/ci/scans" \
  -H "Authorization: Bearer $CI_SCAN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "gitlab_base_url": "https://gitlab.example",
    "gitlab_project_id": 42,
    "requested_sha": "0123456789abcdef0123456789abcdef01234567",
    "ref": "main",
    "pipeline_id": "1001",
    "pipeline_url": "https://gitlab.example/group/app/-/pipelines/1001",
    "tools": ["semgrep", "checkov", "trivy", "sonar"],
    "force": true
  }'
```

ایجاد اسکن image. پروژهٔ بدون اتصال GitLab باید از قبل target دقیقاً برابر همین ref داشته باشد. پروژهٔ متصل به GitLab به ثبت قبلی نیاز ندارد: ref باید `name@sha256:<64hex>` بدون tag باشد و زیر `container_registry_image_prefix` همان پروژه در GitLab قرار بگیرد. حالت GitLab بالا image نمی‌سازد. Digest در پاسخ به‌صورت فیلد جدا برنمی‌گردد.

```bash
curl -sS -D - -X POST "$CONSOLE_URL/api/ci/scans" \
  -H "Authorization: Bearer $CI_SCAN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "project": "my-app",
    "target": "image",
    "image": "registry.example/group/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "tools": ["trivy"],
    "force": true
  }'
```

وضعیت، خلاصه و یافته (همان GET):

```bash
curl -sS -H "Authorization: Bearer $CI_SCAN_TOKEN" \
  "$CONSOLE_URL/api/ci/scans/a1b2c3d4e5f6"
```

گزارش خام جدا **موجود نیست**. همان GET یافته‌ها را دارد. لینک UI:

```text
$CONSOLE_URL/scans/a1b2c3d4e5f6
```

لغو: **موجود نیست**. درخواستی نفرستید که اسکن را حذف کند.

---

## ۱۲. قابلیت موجود در برابر نیازمند توسعه

### موجود و قابل استفاده

- صف و worker جدا از Runner؛ کش Trivy روی سرور اسکن.
- `POST/GET /api/ci/scans` ناهمگام با 202.
- `POST /api/ci/decisions`: ثبت تصمیم‌های پورتال روی یافته‌ها، فقط با توکن‌هایی که در `CI_DECISION_TOKEN_NAMES` نام برده شده‌اند.
- `GET /api/ci/decisions?after=&after_class=`: خواندن تصمیم‌هایی که افراد در خود کنسول گرفته‌اند، با همان توکن‌ها. آنچه پورتال نوشته برنمی‌گردد.
- پین SHA برای حالت GitLab و رد clone اگر HEAD جور نباشد.
- چهار ابزار بالا، با وضعیت per-tool.
- توکن CI قابل revoke، پیش‌فرض ۹۰ روز، نمایش یک‌بار.
- Integration برای نذاشتن رمز GitLab/Registry در payload.
- UI مدیریتی `/` و `/scans/{id}`.
- جدا بودن `status` از `policy` (شدت، status را failed نمی‌کند).
- کلاس `security` / `quality` / `operational` روی یافته.
- Quality Gate و شمارنده‌های Sonar در شیء جدا.
- حذف Match راز ترivy از یافته.

### نیازمند توسعه (Proposed)

این فهرست API موجود نیست. پیاده‌سازی نشده و نباید در کلاینت به‌عنوان مسیر زنده فرض شود.

1. پاسخ ایجاد به‌شکل کوچک: `run_id`, `status_url`, echo شناسه‌های پورتال. امروز 202 بدنهٔ کامل می‌دهد و `status_url` ندارد.
2. ذخیره و برگرداندن `organization_id`, `portal_project_id`, `application_id`, `gitlab_instance_id`, `merge_request_iid`, `correlation_id`, `scan_profile` و نسخهٔ پروفایل.
3. Scope واقعی توکن، از جمله اعمال `gitlab_path_prefix`، و بستن `GET` به اسکن‌های همان توکن/سازمان. امروز توکن هم‌ارز super admin روی API اسکن است.
4. Service account با حداقل دسترسی، نه نقش `super_admin`.
5. پروفایل per-project برای روشن/خاموش کردن مرحله، جدا از لیست `tools` هر درخواست. پیش‌فرض پیشنهادی report-only: `policy` شدت High/Critical و Quality Gate را برای Fail پایپلاین استفاده نکند. سیاست انتشار پورتال جدا بماند.
6. وضعیت‌های `partial`, `canceled`, `timed_out`, `skipped` به‌جای قاطی شدن با `failed`/`done`.
7. شکست صریح وقتی DB ترivy تازه نشده، JSON ابزار خراب است، یا Checkov هیچ target نداشته. این‌ها امروز می‌توانند `ok` یا حتی `policy.passed=true` باشند.
8. نگه‌داشتن stdout اصلی و endpoint دانلود: Trivy JSON و SARIF 2.1.0 برای Semgrep و Checkov، با `format`, `size`, `checksum`. خروجی نرمال‌شده همزمان بماند. شناسهٔ `trivy-fs` / `trivy-image` در خود payload.
9. Pagination یافته با `total` واقعی. فیلدهای package، installed، fixed، CWE، fingerprint از پیش محاسبه‌شده، و remediation بدون متن راز.
10. Webhook با مقصد allowlist، امضای HMAC، `event_id`, timestamp، ضد replay، retry با backoff. Polling به‌عنوان fallback بماند.
11. `Idempotency-Key` که `pipeline_id` را هم شامل شود تا اجرای قبلی به پایپلاین جدید نسبت داده نشود و دو پایپلاین همزمان یکی نشوند.
12. `POST` لغو و retry صریح.
13. Image چندتایی در یک درخواست، وضعیت مستقل هر digest، و برگرداندن digest واقعی حتی اگر tag آمده باشد. ممنوعیت tagهای متحرک مثل `latest` اگر پورتال digest اجباری بخواهد. امروز tag قانونی است.
14. آپلود archive و URL artifact allowlist. امروز نیستند.
15. `credential_id` به‌جای اتکای ضمنی به یک Integration سراسری.
16. Readiness که Postgres و worker را چک کند. OpenAPI زنده‌روی سرور.
17. `Retry-After` برای 429.
18. Branch و Merge Request سونار. روی Community Build و بدون پارامتر اسکنر ممکن نیست؛ نیاز به edition و تغییر اسکنر دارد.
19. نشکستن پایپلاین از داخل مثال CI. تغییر `examples/gitlab-ci-scan.yml` رفتار فعلی را عوض می‌کند و در این بررسی انجام نشده است.

---

## ۱۳. آنچه باید از مدیر سامانه گرفته شود

این‌ها در repository نیستند:

1. مقدار واقعی `CONSOLE_URL` (داخلی و در صورت وجود خارجی) و اینکه TLS جلوی کدام پروکسی است.
2. آدرس، پورت و CA گیت‌لب خصوصی، و اینکه Integration `kind=gitlab` با همان `base_url` ساخته شده است یا نه.
3. آدرس Registry، پورت، و اینکه آیا CA خصوصی دارد (کد فعلی CA رجیستری را جداگانه سوار نمی‌کند).
4. آیا `CI_SCAN_FILE_TOKEN=0` شده یا fallback فایلی هنوز قبول است.
5. نام توکن صادرشده برای پورتال (نه خود secret در این سند)، تاریخ انقضا، و اینکه چند توکن فعال هم‌زمان هست.
6. اینکه اسکن image برای پایپلاین لازم است یا نه. برای پروژهٔ متصل به GitLab ثبت دستی ref لازم نیست.
7. تصمیم صریح دربارهٔ سه سیاست blocking بخش ۱۰: آیا پورتال `policy.passed` را نادیده می‌گیرد (report-only) یا مثال YAML را نگه می‌دارد.
8. آیا Sonar Community برای زبان‌های کامپایل شونده کافی است، چون build و branch/MR پشتیبانی نشده.
9. شبکه: egress از VM اسکن به GitLab و Registry و به mirrorهای DB ترivy (`ghcr.io` / `public.ecr.aws` / `mirror.gcr.io`). بدون آن، اسکن با کش کهنه یا Failed ادامه پیدا می‌کند.
10. اینکه کنسول تک‌نسخه است یا نه. Rate limit و صف در حافظهٔ یک پروسه است و worker فقط یک اسکن همزمان دارد.

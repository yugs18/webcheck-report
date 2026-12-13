import os
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
SECRET_KEY = os.getenv("WEBCHECK_SECRET", "")
if not SECRET_KEY and os.getenv("WEBCHECK_LOCAL") == "1":
    SECRET_KEY = (BASE / ".dev-key").read_text().strip()
if len(SECRET_KEY) < 50:
    raise ValueError("Generate at least 50 random characters")
LOCAL = os.getenv("WEBCHECK_LOCAL") == "1"
ALLOWED_HOSTS = ["localhost", "127.0.0.1"] if LOCAL else [os.environ["WEBCHECK_HOST"]]
DEBUG = False
ROOT_URLCONF = "agency.urls"
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "agency",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "agency.views.Policy",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.contrib.auth.context_processors.auth",
                "django.template.context_processors.request",
                "django.contrib.messages.context_processors.messages",
            ]
        },
    }
]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": os.getenv("WEBCHECK_DB", str(BASE / "agency.sqlite3")),
        "OPTIONS": {"transaction_mode": "IMMEDIATE", "timeout": 8},
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"
TIME_ZONE = "UTC"
SESSION_COOKIE_SECURE = CSRF_COOKIE_SECURE = SECURE_SSL_REDIRECT = not LOCAL
SESSION_COOKIE_AGE = 28800
SESSION_COOKIE_SAMESITE = CSRF_COOKIE_SAMESITE = "Strict"
SECURE_HSTS_SECONDS = 0 if LOCAL else 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = SECURE_HSTS_PRELOAD = False
SECURE_REFERRER_POLICY = "same-origin"
DATA_UPLOAD_MAX_MEMORY_SIZE = 256000
FILE_UPLOAD_MAX_MEMORY_SIZE = 200000
DATA_UPLOAD_MAX_NUMBER_FILES = 1
FILE_UPLOAD_HANDLERS = ["django.core.files.uploadhandler.MemoryFileUploadHandler"]
AUTH_PASSWORD_VALIDATORS = [
    {
        "NAME": "django.contrib.auth.password_validation." + name,
        "OPTIONS": {"min_length": 14} if name == "MinimumLengthValidator" else {},
    }
    for name in (
        "MinimumLengthValidator",
        "CommonPasswordValidator",
        "UserAttributeSimilarityValidator",
        "NumericPasswordValidator",
    )
]

if os.getenv("PGDATABASE"):
    DATABASES["default"] = {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ["PGDATABASE"],
        "USER": os.getenv("PGUSER", ""),
        "PASSWORD": os.getenv("PGPASSWORD", ""),
        "HOST": os.getenv("PGHOST", ""),
        "PORT": os.getenv("PGPORT", "5432"),
        "OPTIONS": {"connect_timeout": 5},
    }
elif not LOCAL:
    raise ValueError("PostgreSQL required outside local mode")
RUNNER_SOCKET = os.getenv("WEBCHECK_RUNNER", "")
if not LOCAL and (not RUNNER_SOCKET or not ALLOWED_HOSTS[0] or "*" in ALLOWED_HOSTS[0]):
    raise ValueError("Explicit hostname and isolated runner required")
SHARING = os.getenv("WEBCHECK_SHARING") == "1"
SIGNUP = os.getenv("WEBCHECK_SIGNUP") == "1"
EMAIL_BACKEND = (
    "django.core.mail.backends.filebased.EmailBackend"
    if LOCAL
    else "django.core.mail.backends.smtp.EmailBackend"
)
EMAIL_FILE_PATH = BASE / "private" / "mail"
EMAIL_HOST = os.getenv("SMTP_HOST", "localhost")
EMAIL_PORT = int(os.getenv("SMTP_PORT", "587"))
EMAIL_USE_TLS = True
EMAIL_HOST_USER = os.getenv("SMTP_USER", "")
EMAIL_HOST_PASSWORD = os.getenv("SMTP_PASSWORD", "")
EMAIL_TIMEOUT = 6
DEFAULT_FROM_EMAIL = os.getenv("SMTP_FROM", "webcheck@localhost")
if not LOCAL and SIGNUP and not os.getenv("SMTP_HOST"):
    raise ValueError("Signup needs SMTP")
PASSWORD_RESET_TIMEOUT = 3600
if not LOCAL and os.getenv("WEBCHECK_TRUST_EDGE") == "1":
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
STATIC_URL = "/static/"

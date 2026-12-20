"""Falaj Delivery, a fictional delivery company in Dubai: its teams, repositories, services, keys and
what those keys open. All people, networks and numbers are invented."""

from dataclasses import dataclass, field

from app.engine.blast import Door

NAME = "Falaj Delivery"
TEAMS = ("Orders", "Dispatch", "Payments", "Apps", "Data", "Platform", "Support")

PEOPLE: dict[str, tuple[str, ...]] = {
    "Orders": ("Huda Karim", "Yusuf Rahman", "Priya Menon"),
    "Dispatch": ("Rashid Khalfan", "Lina Barakat", "Arjun Nair"),
    "Payments": ("Mariam Saleh", "Daniel Costa"),
    "Apps": ("Aisha Rahimi", "Joel Fernandes", "Nadia Farouk"),
    "Data": ("Vikram Iyer", "Leila Hamdan"),
    "Platform": ("Bilal Shah", "Sofia Petrova", "Samir Jaber"),
    "Support": ("Grace Mensah", "Karim Mansour"),
}


@dataclass(frozen=True)
class RepoSpec:
    name: str
    team: str
    language: str
    is_public: bool = False
    share: float = 1.0  # how busy it is


REPOS = (
    RepoSpec("orders-api", "Orders", "python", share=1.5),
    RepoSpec("merchant-portal", "Orders", "typescript", share=1.2),
    RepoSpec("dispatch-engine", "Dispatch", "go", share=1.3),
    RepoSpec("live-tracking", "Dispatch", "typescript", share=0.7),
    RepoSpec("payments-gateway", "Payments", "python", share=0.9),
    RepoSpec("courier-app", "Apps", "dart", share=1.2),
    RepoSpec("customer-app", "Apps", "dart", share=1.3),
    RepoSpec("data-pipelines", "Data", "python", share=0.9),
    RepoSpec("infrastructure", "Platform", "terraform", share=0.8),
    RepoSpec("support-tools", "Support", "python", share=0.6),
    RepoSpec("falaj-sdk-js", "Apps", "typescript", is_public=True, share=0.5),
    RepoSpec("falaj-sdk-python", "Orders", "python", is_public=True, share=0.4),
    RepoSpec("developer-docs", "Platform", "yaml", is_public=True, share=0.5),
    RepoSpec("status-page", "Platform", "typescript", is_public=True, share=0.2),
)

# What an hour without the service costs on an average hour, AED, and how its day looks.
SERVICES: dict[str, tuple[float, str]] = {
    "orders-api": (5200, "meals"),
    "dispatch": (4300, "meals"),
    "payments": (6100, "meals"),
    "customer-app": (3800, "meals"),
    "courier-app": (2600, "meals"),
    "live-tracking": (1500, "meals"),
    "merchant-portal": (900, "office"),
    "notifications": (700, "meals"),
    "support-desk": (160, "office"),
    "data-pipelines": (90, "night"),
    "deployments": (120, "office"),
}
DAY_SHAPE: dict[str, tuple[float, ...]] = {
    "meals": (
        0.35, 0.20, 0.10, 0.06, 0.05, 0.07, 0.15, 0.35, 0.60, 0.80, 0.95, 1.20,
        1.60, 1.70, 1.30, 1.10, 1.10, 1.25, 1.50, 1.90, 2.00, 1.70, 1.20, 0.70,
    ),
    "office": (
        0.10, 0.06, 0.05, 0.05, 0.05, 0.08, 0.20, 0.70, 1.60, 2.10, 2.20, 2.10,
        1.60, 1.50, 2.00, 2.10, 1.90, 1.40, 0.80, 0.50, 0.40, 0.30, 0.20, 0.15,
    ),
    "night": (
        1.80, 2.60, 3.10, 3.00, 2.20, 1.20, 0.70, 0.50, 0.50, 0.60, 0.60, 0.60,
        0.60, 0.60, 0.60, 0.60, 0.60, 0.60, 0.60, 0.60, 0.60, 0.70, 0.90, 1.20,
    ),
}  # fmt: skip
WEEKEND = {"meals": 1.2, "office": 0.3, "night": 0.9}  # Saturday and Sunday


@dataclass(frozen=True)
class Place:
    en: str
    ar: str
    value: float  # what its loss would cost, AED
    kind: str = "data"  # data | system


PLACES: dict[str, Place] = {
    "customer-records": Place("Customer names, phones and addresses", "أسماء العملاء وهواتفهم وعناوينهم", 1_400_000),
    "order-history": Place("Order history", "سجل الطلبات", 350_000),
    "payment-account": Place("Payment account", "حساب المدفوعات", 900_000),
    "courier-documents": Place("Courier identity documents", "وثائق هوية السائقين", 520_000),
    "merchant-contracts": Place("Merchant contracts", "عقود التجار", 260_000),
    "proof-photos": Place("Proof of delivery photos", "صور إثبات التسليم", 120_000),
    "source-code": Place("Source code", "الشيفرة المصدرية", 380_000),
    "app-releases": Place("Signed app releases", "إصدارات التطبيق الموقعة", 600_000),
    "package-registry": Place("Published packages", "الحزم المنشورة", 450_000),
    "cloud-account": Place("Cloud account", "حساب السحابة", 650_000, "system"),
    "cluster": Place("Server cluster", "مجموعة الخوادم", 240_000, "system"),
    "settings-store": Place("Settings store with other keys", "مخزن الإعدادات وفيه مفاتيح أخرى", 0, "system"),
    "deployments": Place("Deployment system", "نظام النشر", 60_000, "system"),
    "message-sender": Place("Text messages in the company's name", "رسائل نصية باسم الشركة", 90_000),
    "email-sender": Place("Emails in the company's name", "رسائل بريد باسم الشركة", 70_000),
    "analytics": Place("Sales reports", "تقارير المبيعات", 110_000),
    "maps-quota": Place("Paid map requests", "طلبات الخرائط المدفوعة", 25_000),
    "ai-quota": Place("Paid AI requests", "طلبات الذكاء الاصطناعي المدفوعة", 45_000),
    "team-chat": Place("Team chat", "محادثات الفريق", 140_000),
    "monitoring": Place("Monitoring data", "بيانات المراقبة", 40_000),
    "domain-names": Place("Domain names", "أسماء النطاقات", 300_000, "system"),
    "test-data": Place("Test data without real people", "بيانات اختبار بلا أشخاص حقيقيين", 3_000),
}  # fmt: skip

HOW: dict[str, tuple[str, str]] = {
    "direct": ("The key opens it", "المفتاح يفتحه مباشرة"),
    "reads": ("The key may read it", "المفتاح يسمح بقراءته"),
    "acts": ("The key may act in its name", "المفتاح يسمح بالتصرف باسمه"),
    "stored_keys": ("Other keys are stored there", "مفاتيح أخرى محفوظة هناك"),
    "passwords": ("Its password is in the settings store", "كلمة مروره في مخزن الإعدادات"),
    "builds": ("Changes can be slipped into a release", "يمكن دس تغييرات في إصدار"),
    "admin": ("Administrators can open it", "يستطيع المدير فتحه"),
    "talk": ("People paste keys into messages", "يلصق الناس المفاتيح في الرسائل"),
    "reset": ("Passwords can be reset by email", "يمكن إعادة تعيين كلمات المرور بالبريد"),
}

LINKS: dict[str, tuple[Door, ...]] = {
    "cloud-account": (
        Door("settings-store", 0.55, "stored_keys"),
        Door("proof-photos", 0.9, "admin"),
        Door("courier-documents", 0.75, "admin"),
        Door("cluster", 0.6, "admin"),
    ),
    "cluster": (Door("settings-store", 0.8, "stored_keys"),),
    "deployments": (
        Door("source-code", 0.9, "reads"),
        Door("settings-store", 0.45, "stored_keys"),
        Door("app-releases", 0.3, "builds"),
    ),
    "settings-store": (
        Door("customer-records", 0.6, "passwords"),
        Door("order-history", 0.6, "passwords"),
        Door("payment-account", 0.35, "passwords"),
        Door("message-sender", 0.7, "passwords"),
    ),
    "source-code": (Door("deployments", 0.15, "builds"),),
    "team-chat": (Door("settings-store", 0.06, "talk"),),
    "domain-names": (Door("email-sender", 0.5, "acts"), Door("team-chat", 0.2, "reset")),
}


@dataclass(frozen=True)
class KeySpec:
    """A machine credential: who uses it, how much, and which doors it opens."""

    key: str
    name: str
    rule: str
    provider: str
    team: str
    services: tuple[str, ...]
    calls: float  # per average hour, all services together
    doors: tuple[Door, ...]
    mb_per_call: float = 0.002
    can_overlap: bool = True
    environment: str = "production"
    languages: tuple[str, ...] = field(default=("python", "typescript"))


def _d(**doors: float) -> tuple[Door, ...]:
    return tuple(Door(k.replace("_", "-"), p, "direct") for k, p in doors.items())


KEYS: tuple[KeySpec, ...] = (
    KeySpec("orders-db", "Orders database", "database_url", "PostgreSQL", "Orders", ("orders-api", "merchant-portal"), 42_000, _d(order_history=0.98, customer_records=0.9), 0.004, can_overlap=False),
    KeySpec("orders-replica", "Orders database, read only", "database_url", "PostgreSQL", "Data", ("data-pipelines", "support-desk"), 3_000, _d(order_history=0.95, customer_records=0.85), 0.03),
    KeySpec("dispatch-db", "Dispatch database", "database_url", "PostgreSQL", "Dispatch", ("dispatch", "live-tracking"), 30_000, _d(order_history=0.5, courier_documents=0.4), 0.002, can_overlap=False),
    KeySpec("couriers-db", "Couriers database", "database_url", "PostgreSQL", "Apps", ("courier-app",), 9_000, _d(courier_documents=0.95), 0.003),
    KeySpec("sessions-cache", "Sign-in sessions", "database_url", "Redis", "Apps", ("customer-app",), 55_000, _d(customer_records=0.25), 0.0005, can_overlap=False),
    KeySpec("warehouse-db", "Data warehouse", "database_url", "PostgreSQL", "Data", ("data-pipelines",), 900, _d(analytics=0.95, customer_records=0.5), 0.4),
    KeySpec("staging-db", "Test database", "database_url", "PostgreSQL", "Orders", ("deployments",), 1_200, _d(test_data=0.98), 0.002, environment="staging"),
    KeySpec("payments-stripe", "Card payments", "stripe_live_key", "Stripe", "Payments", ("payments",), 1_900, _d(payment_account=0.95, customer_records=0.3), 0.003),
    KeySpec("payments-webhook", "Payment notices", "stripe_webhook_secret", "Stripe", "Payments", ("payments",), 1_800, _d(payment_account=0.12), 0.002),
    KeySpec("aws-deploy", "Cloud deployments", "aws_access_key", "AWS", "Platform", ("deployments",), 260, _d(cloud_account=0.9, cluster=0.8), 0.01, languages=("terraform", "yaml", "python")),
    KeySpec("aws-photos", "Photo storage", "aws_access_key", "AWS", "Apps", ("courier-app", "support-desk"), 5_200, _d(proof_photos=0.98), 0.8, languages=("dart", "typescript", "python")),
    KeySpec("aws-exports", "Nightly exports", "aws_access_key", "AWS", "Data", ("data-pipelines",), 400, _d(order_history=0.7, analytics=0.9), 2.5),
    KeySpec("aws-documents", "Document storage", "aws_access_key", "AWS", "Orders", ("merchant-portal", "courier-app"), 600, _d(courier_documents=0.9, merchant_contracts=0.9), 0.6),
    KeySpec("maps", "Maps and routes", "google_api_key", "Google", "Dispatch", ("customer-app", "live-tracking"), 14_000, _d(maps_quota=0.98), 0.01, languages=("dart", "typescript")),
    KeySpec("gcp-analytics", "Reports export", "gcp_service_account", "Google Cloud", "Data", ("data-pipelines",), 300, _d(analytics=0.95), 1.2),
    KeySpec("gcp-push", "Push messages", "gcp_service_account", "Google Cloud", "Apps", ("notifications",), 4_000, _d(message_sender=0.5), 0.001),
    KeySpec("github-bot", "Build robot", "github_pat", "GitHub", "Platform", ("deployments",), 700, _d(source_code=0.95, deployments=0.5), 0.05, languages=("yaml", "python")),
    KeySpec("github-release", "Release robot", "github_pat", "GitHub", "Apps", ("deployments",), 40, _d(source_code=0.6, app_releases=0.35), 0.2, languages=("yaml", "dart")),
    KeySpec("npm-publish", "Package publishing (npm)", "npm_token", "npm", "Apps", ("deployments",), 12, _d(package_registry=0.9), 0.3, languages=("typescript", "yaml")),
    KeySpec("pypi-publish", "Package publishing (PyPI)", "pypi_token", "PyPI", "Orders", ("deployments",), 6, _d(package_registry=0.5), 0.3, languages=("python", "yaml")),
    KeySpec("docker-pull", "Image downloads", "dockerhub_pat", "Docker Hub", "Platform", ("deployments",), 350, _d(source_code=0.2), 3.0, languages=("yaml",)),
    KeySpec("cluster-admin", "Cluster administration", "jwt", "Kubernetes", "Platform", ("deployments",), 500, _d(cluster=0.95), 0.01, can_overlap=False, languages=("yaml", "python")),
    KeySpec("dns", "Domain names", "cloudflare_token", "Cloudflare", "Platform", ("deployments",), 30, _d(domain_names=0.95), 0.002, languages=("terraform", "yaml")),
    KeySpec("terraform", "Infrastructure state", "terraform_token", "Terraform", "Platform", ("deployments",), 60, _d(cloud_account=0.6), 0.2, languages=("terraform", "yaml")),
    KeySpec("slack-alerts", "Alert messages", "slack_webhook", "Slack", "Platform", ("notifications", "data-pipelines"), 90, _d(team_chat=0.05), 0.001),
    KeySpec("slack-bot", "Support robot", "slack_bot_token", "Slack", "Support", ("support-desk",), 240, _d(team_chat=0.9), 0.01),
    KeySpec("twilio-sms", "Text messages", "twilio_auth_token", "Twilio", "Apps", ("notifications",), 3_400, _d(message_sender=0.95), 0.001, can_overlap=True),
    KeySpec("sendgrid-mail", "Emails", "sendgrid_key", "SendGrid", "Orders", ("notifications", "merchant-portal"), 2_600, _d(email_sender=0.95, customer_records=0.1), 0.02),
    KeySpec("telegram-ops", "Dispatcher messages", "telegram_bot_token", "Telegram", "Dispatch", ("dispatch",), 120, _d(team_chat=0.15), 0.001, can_overlap=False),
    KeySpec("monitoring", "Monitoring agent", "datadog_api_key", "Datadog", "Platform", ("orders-api", "dispatch", "payments"), 9_000, _d(monitoring=0.7), 0.02),
    KeySpec("azure-backup", "Offsite backups", "azure_storage_key", "Azure", "Data", ("data-pipelines",), 80, _d(order_history=0.6, customer_records=0.6), 25.0, can_overlap=True),
    KeySpec("support-ai", "Support assistant", "anthropic_key", "Anthropic", "Support", ("support-desk",), 350, _d(ai_quota=0.95), 0.02),
    KeySpec("search-ai", "Menu search", "openai_key", "OpenAI", "Orders", ("merchant-portal",), 500, _d(ai_quota=0.9), 0.02, languages=("typescript", "python")),
    KeySpec("partner-api", "Partner connection", "generic_api_key", "Falaj", "Orders", ("orders-api",), 2_100, _d(merchant_contracts=0.3, order_history=0.2), 0.01),
    KeySpec("server-login", "Server login", "private_key", "SSH", "Platform", ("deployments",), 20, _d(cluster=0.5), 0.05, languages=("yaml", "python")),
    KeySpec("support-admin", "Support admin page", "basic_auth_url", "Falaj", "Support", ("support-desk",), 150, _d(customer_records=0.5), 0.05, can_overlap=False),
)  # fmt: skip
KEY_BY_NAME = {k.key: k for k in KEYS}

# Secrets that the vault does not know: personal tokens, test accounts, tools somebody tried out.
LOOSE_RULES = (
    "github_pat", "gitlab_pat", "slack_webhook", "sendgrid_key", "huggingface_token", "openai_key",
    "generic_password", "generic_api_key", "database_url", "telegram_bot_token", "google_api_key",
    "private_key", "npm_token", "basic_auth_url",
)  # fmt: skip

MESSAGES = (
    "Retry courier assignment after a timeout", "Round delivery fees to 25 fils", "Add pickup photos",
    "Speed up the order search", "Show late orders first", "Fix the map on small phones",
    "Validate phone numbers on sign-up", "Move settings to one file", "Clean up old feature flags",
    "Handle refunds for split orders", "Update dependencies", "Add Arabic labels to the receipt",
    "Log slow requests", "Test the new address form", "Support delivery windows",
    "Use the new push service", "Fix time zone of the daily report", "Cache restaurant menus",
    "Add health check", "Limit login attempts", "Export merchant invoices", "Tidy the README",
    "Script to copy test data", "Connect the new warehouse", "Try the assistant on old tickets",
    "Fix flaky courier tests", "Prepare release", "Rename zones after the map update",
    "Merge branch 'main'", "Add load test", "Quick fix for the demo", "Debug the payment callback",
)  # fmt: skip

# Networks of thieves and of our own people, all invented.
HOSTING = ("Northgate Hosting", "BlueRack VPS", "Kestrel Servers", "Halden Cloud VPS")
HIDDEN = ("Tor exit", "Shadewind VPN", "Anon proxy 14")
FAR = ("NL", "DE", "US", "SG", "FR", "CA", "SE")
THIEF_AGENTS = ("python-requests/2.32", "aws-cli/2.17", "curl/8.9", "Go-http-client/2.0", "sqlmap")
CLOUD = "Cloud region Dubai"

"""Everything the scanner says, in English and Arabic.

The English sentences live in kashif.py, because that file also works alone as a command line tool. A
reason has two sentences, one for each direction, so that what people read is always true: "The file
is not a test" speaks for a real secret, "The file is a test" against it.
"""

from app.scanner import kashif

Pair = tuple[str, str]  # English, Arabic

_RULES_AR = {
    "aws_access_key": "مفتاح وصول AWS",
    "aws_secret_key": "المفتاح السري لـ AWS",
    "gcp_service_account": "حساب خدمة Google Cloud",
    "google_api_key": "مفتاح Google API",
    "google_oauth_secret": "سر عميل Google OAuth",
    "azure_storage_key": "مفتاح تخزين Azure",
    "azure_client_secret": "سر تطبيق Azure",
    "github_pat": "رمز GitHub",
    "gitlab_pat": "رمز GitLab",
    "npm_token": "رمز npm",
    "pypi_token": "رمز PyPI",
    "dockerhub_pat": "رمز Docker Hub",
    "cloudflare_token": "رمز Cloudflare",
    "terraform_token": "رمز Terraform Cloud",
    "vault_token": "رمز Vault",
    "stripe_live_key": "مفتاح Stripe للدفع الفعلي",
    "stripe_test_key": "مفتاح Stripe للاختبار",
    "stripe_webhook_secret": "سر إشعارات Stripe",
    "database_url": "عنوان قاعدة بيانات مع كلمة المرور",
    "slack_bot_token": "رمز Slack",
    "slack_app_token": "رمز تطبيق Slack",
    "slack_webhook": "عنوان إشعارات Slack",
    "telegram_bot_token": "رمز بوت Telegram",
    "twilio_auth_token": "رمز Twilio",
    "sendgrid_key": "مفتاح SendGrid",
    "mailgun_key": "مفتاح Mailgun",
    "datadog_api_key": "مفتاح Datadog",
    "sentry_dsn_secret": "عنوان Sentry مع السر",
    "sentry_auth_token": "رمز Sentry",
    "grafana_token": "رمز Grafana",
    "anthropic_key": "مفتاح Anthropic",
    "openai_key": "مفتاح OpenAI",
    "huggingface_token": "رمز Hugging Face",
    "digitalocean_token": "رمز DigitalOcean",
    "mapbox_token": "رمز Mapbox السري",
    "firebase_key": "مفتاح خادم Firebase",
    "supabase_key": "مفتاح Supabase السري",
    "databricks_token": "رمز Databricks",
    "postman_key": "مفتاح Postman",
    "linear_key": "مفتاح Linear",
    "age_key": "مفتاح age الخاص",
    "private_key": "مفتاح خاص",
    "jwt": "رمز دخول موقّع (JWT)",
    "basic_auth_url": "عنوان موقع مع كلمة المرور",
    "generic_password": "كلمة مرور",
    "generic_api_key": "مفتاح API أو سر",
}

# For a real secret, against it.
_REASONS_AR: dict[str, Pair] = {
    "random": ("يبدو عشوائيًا وليس كلمات", "أقل عشوائية من مفتاح مولّد"),
    "mixed": (
        "الحروف والأرقام مختلطة كما في المفاتيح المولّدة",
        "الحروف والأرقام غير مختلطة كما في المفاتيح المولّدة",
    ),
    "words": ("يكاد يخلو من الكلمات العادية", "يحتوي على كلمات عادية"),
    "sequence": (
        "لا يحتوي على تسلسل مثل 1234 أو abcd",
        "يحتوي على تسلسل مثل 1234 أو abcd",
    ),
    "repeats": ("لا يتكرر فيه أي نمط", "يكرر الأحرف نفسها"),
    "checksum": ("رمز التحقق داخله صحيح", "لا يوجد داخله رمز تحقق صحيح"),
    "known_format": (
        "له شكل نوع معروف من الأسرار",
        "ليس له شكل نوع معروف من الأسرار",
    ),
    "length": ("طوله كافٍ لمفتاح مولّد", "قصير بالنسبة إلى مفتاح مولّد"),
    "placeholder": ("ليس قيمة مؤقتة ولا مثالًا منشورًا", "قيمة مؤقتة أو مثال منشور"),
    "test_mode": ("لا شيء يدل على أنه مفتاح للاختبار", "مفتاح مخصص للاختبار"),
    "public": ("لا شيء يدل على أنه يجوز نشره", "هذا النوع من المفاتيح يجوز نشره"),
    "code": ("قيمة ثابتة وليست اسمًا في الكود", "اسم أو مسار في الكود وليس قيمة ثابتة"),
    "reference": (
        "القيمة نفسها موجودة هنا وليست إشارة إلى مكان آمن",
        "مجرد إشارة إلى سر محفوظ في مكان آخر",
    ),
    "encrypted": ("لا شيء يدل على أنه مشفّر", "قيمة مشفّرة"),
    "hash": (
        "لا شيء يدل على أنه بصمة (hash)",
        "مذكور على أنه بصمة (hash) أو رقم commit",
    ),
    "hash_length": (
        "اسمه أو طوله يدل على أنه ليس بصمة (hash)",
        "له طول بصمة (hash) أو رقم commit ولا يحمل اسمًا يدل على سر",
    ),
    "identifier": ("لا شيء يدل على أنه مجرد معرّف", "معرّف أو إعداد وليس سرًا"),
    "file_data": (
        "ليس صورة ولا ملفًا ولا نصًا بترميز base64",
        "صورة أو ملف أو نص بترميز base64",
    ),
    "secret_name": (
        "اسمه أو الكلمات التي قبله تدل على أنه سر",
        "لا اسمه ولا الكلمات التي قبله تدل على أنه سر",
    ),
    "other_name": ("لا يدل اسمه على أنه شيء آخر", "اسمه يدل على أنه شيء آخر"),
    "example_words": (
        "لا توجد قربه كلمات مثل example أو dummy",
        "توجد قربه كلمات مثل example أو dummy",
    ),
    "revoked_words": ("لا شيء قربه يقول إنه أُلغي", "النص القريب منه يقول إنه أُلغي"),
    "admission": (
        "ملاحظة قربه تعترف بأن مكانه ليس هنا",
        "لا توجد قربه ملاحظة عن سر داخل الكود",
    ),
    "production": (
        "توجد قربه كلمات مثل production أو live",
        "لا شيء قربه يشير إلى بيئة الإنتاج",
    ),
    "test_path": ("الملف ليس ملف اختبار", "الملف ملف اختبار"),
    "example_path": ("الملف ليس مثالًا ولا قالبًا", "الملف مثال أو قالب"),
    "docs_path": ("الملف ليس من الوثائق", "الملف من الوثائق"),
    "generated_path": ("الملف لم تنشئه أداة", "الملف أنشأته أداة"),
    "config_path": ("الملف يحتوي على إعدادات", "الملف لا يحتوي على إعدادات"),
    "hidden": ("كان مرمّزًا أو مقسّمًا، وهذا يخفيه", "لم يكن مرمّزًا ولا مقسّمًا"),
    "partner": (
        "بجانبه اسم مستخدم أو عنوان أو نصفه الثاني",
        "لا يوجد بجانبه اسم مستخدم ولا عنوان",
    ),
    "local_host": ("ليس لخادم على جهاز المطوّر", "لخادم على جهاز المطوّر"),
}

_LAYERS_AR = {
    "base64": "ترميز base64",
    "hex": "ترميز سداسي عشري",
    "percent": "ترميز بعلامة %",
    "joined_string": "نص مقسّم إلى أجزاء",
    "kubernetes_secret": "سر Kubernetes",
    "docker_config": "ملف دخول Docker",
    "npmrc": "ملف إعدادات npm",
    "basic_auth": "ترويسة دخول أساسية",
    "escaped": "فواصل أسطر مكتوبة كرموز",
}

_FACTS_AR = {
    "checksum": "رمز التحقق",
    "aws_account": "حساب AWS",
    "has_secret_half": "النصف السري بجانبه",
    "gcp_project": "مشروع Google Cloud",
    "stripe_mode": "وضع Stripe",
    "jwt_expires": "ينتهي في",
    "jwt_issuer": "جهة الإصدار",
    "key_encrypted": "محمي بعبارة مرور",
    "host": "الخادم",
    "host_scope": "مكان الخادم",
    "environment": "البيئة",
}

RULE_TEXT: dict[str, Pair] = {
    key: (rule.name, _RULES_AR[key]) for key, rule in kashif.RULES.items()
}
# key -> (when it speaks for a real secret, when it speaks against one)
REASON_TEXT: dict[str, tuple[Pair, Pair]] = {
    key: ((yes, _REASONS_AR[key][0]), (no, _REASONS_AR[key][1]))
    for key, (yes, no) in kashif.REASONS.items()
}
LAYER_TEXT: dict[str, Pair] = {key: (text, _LAYERS_AR[key]) for key, text in kashif.LAYERS.items()}
FACT_TEXT: dict[str, Pair] = {key: (text, _FACTS_AR[key]) for key, text in kashif.FACTS.items()}
# The facts with a fixed set of values. Accounts, projects, servers and dates are shown as they are.
FACT_VALUE_TEXT: dict[str, Pair] = {
    "valid": ("right", "صحيح"),
    "invalid": ("wrong", "غير صحيح"),
    "yes": ("yes", "نعم"),
    "no": ("no", "لا"),
    "live": ("live", "فعلي"),
    "test": ("test", "اختبار"),
    "internal": ("inside the company network", "داخل شبكة الشركة"),
    "external": ("on the internet", "على الإنترنت"),
    "local": ("on the developer's computer", "على جهاز المطوّر"),
    "production": ("production", "الإنتاج"),
    "staging": ("staging", "ما قبل الإنتاج"),
    "never": ("never", "لا ينتهي"),
}


def reason_text(key: str, weight: float) -> Pair:
    """The sentence of a reason in the direction that its weight has."""
    speaks_for, speaks_against = REASON_TEXT[key]
    return speaks_for if weight >= 0 else speaks_against

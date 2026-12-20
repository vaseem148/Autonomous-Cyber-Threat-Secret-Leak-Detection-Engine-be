"""Every sentence that Kashif writes into a case, in English and in Arabic.

The numbers come from the engines; nothing here is written by a model. Short sentences, so that
somebody who is woken up at three in the morning understands them."""

from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta

from app.core.schemas import Text

KASHIF = "kashif"


def ltr(value: str) -> str:
    """An address or a path inside an Arabic sentence, isolated so that it keeps its own order."""
    return f"\u2068{value}\u2069"


def count_ar(n: int, one: str, two: str, few: str, many: str) -> str:
    if n == 1:
        return one
    if n == 2:
        return two
    return f"{n:,} {few if 3 <= n % 100 <= 10 else many}"


def aed(value: float) -> Text:
    """Money without decimals; large sums are rounded, because they are estimates."""
    if value >= 100_000:
        value = round(value, -3)
    elif value >= 1000:
        value = round(value, -1)
    return Text(en=f"AED {value:,.0f}", ar=f"{value:,.0f} درهم")


def odds(log_odds: float) -> str:
    """4.2 -> "15,800 to 1"; only the first digits mean anything."""
    value = 10 ** min(max(log_odds, 0.0), 15)
    digits = 10 ** max(0, len(str(int(value))) - 2)
    return f"{round(value / digits) * digits:,.0f}"


def duration(span: timedelta) -> Text:
    minutes = max(1, round(span.total_seconds() / 60))
    if minutes < 90:
        return Text(
            en=f"{minutes} minute{'s' * (minutes != 1)}",
            ar=count_ar(minutes, "دقيقة واحدة", "دقيقتين", "دقائق", "دقيقة"),
        )
    hours = round(minutes / 60)
    if hours < 48:
        return Text(
            en=f"{hours} hours", ar=count_ar(hours, "ساعة واحدة", "ساعتين", "ساعات", "ساعة")
        )
    days = round(hours / 24)
    return Text(en=f"{days} days", ar=count_ar(days, "يوم واحد", "يومين", "أيام", "يوما"))


def clock(at: datetime, offset_minutes: int) -> str:
    return (at + timedelta(minutes=offset_minutes)).strftime("%H:%M")


def joined(names: Sequence[str]) -> Text:
    if len(names) < 2:
        return Text(en="".join(names), ar="".join(names))
    return Text(
        en=f"{', '.join(names[:-1])} and {names[-1]}", ar=f"{'، '.join(names[:-1])} و{names[-1]}"
    )


def found(repo: str, path: str, author: str, public: bool, age: timedelta) -> Text:
    ago = duration(age)
    fresh = age < timedelta(minutes=2)
    return Text(
        en=f"Found in {repo}, file {path}, written by {author} "
        + ("a moment ago. " if fresh else f"{ago.en} ago. ")
        + (
            "The repository is public: anybody can read it."
            if public
            else "The repository is private."
        ),
        ar=f"وجد في {ltr(repo)}، الملف {ltr(path)}، كتبه {author} "
        + ("قبل لحظات. " if fresh else f"قبل {ago.ar}. ")
        + ("المستودع عام: يستطيع أي شخص قراءته." if public else "المستودع خاص."),
    )


def found_again(repo: str, path: str, public: bool) -> Text:
    return Text(
        en=f"Found again in {repo}, file {path}."
        + (" This repository is public." if public else ""),
        ar=f"وجد مرة أخرى في {ltr(repo)}، الملف {ltr(path)}."
        + (" هذا المستودع عام." if public else ""),
    )


def judged(probability: float, reasons: Sequence[Text]) -> Text:
    percent = f"{min(probability, 0.999) * 100:.1f}".removesuffix(".0")
    return Text(
        en=f"It is real with a probability of {percent} %. "
        + " ".join(f"{r.en}." for r in reasons),
        ar=f"احتمال أن يكون حقيقيا {percent} %. " + " ".join(f"{r.ar}." for r in reasons),
    )


def used_by(services: Sequence[str], calls_per_hour: float) -> Text:
    if not services:
        return Text(
            en="Nothing has used it in the last seven days.",
            ar="لم يستخدمه شيء في الأيام السبعة الماضية.",
        )
    names = joined(services)
    return Text(
        en=f"Used by {names.en}, about {calls_per_hour:,.0f} calls an hour.",
        ar=f"يستخدمه {names.ar}، نحو {calls_per_hour:,.0f} طلب في الساعة.",
    )


UNKNOWN_KEY = Text(
    en="The vault does not know this secret, so nobody can say who uses it.",
    ar="الخزنة لا تعرف هذا السر، لذلك لا يستطيع أحد أن يقول من يستخدمه.",
)
NO_STRANGER = Text(
    en="Everybody who uses it is known. No stranger so far.",
    ar="كل من يستخدمه معروف. لا يوجد غريب حتى الآن.",
)


def newcomer(network: str, log_odds: float, line: float) -> Text:
    return Text(
        en=f"A new user from {network} is on it. The evidence for a stranger is "
        f"{odds(log_odds)} to 1. An alarm needs {odds(line)} to 1.",
        ar=f"مستخدم جديد من {ltr(network)} يستخدمه. الأدلة على أنه غريب {odds(log_odds)} إلى 1. "
        f"يحتاج الإنذار إلى {odds(line)} إلى 1.",
    )


def alarm(network: str, log_odds: float, calls: int, probes: int, denied: int) -> Text:
    return Text(
        en=f"A stranger is using the key from {network}: {calls:,} calls, {probes:,} of them to look "
        f"around, {denied:,} refused. The evidence is {odds(log_odds)} to 1.",
        ar=f"غريب يستخدم المفتاح من {ltr(network)}: {calls:,} طلب، منها {probes:,} للاستطلاع، "
        f"ورفض {denied:,}. الأدلة {odds(log_odds)} إلى 1.",
    )


def marked(by: str, network: str) -> Text:
    return Text(
        en=f"{by} says that {network} is a stranger.", ar=f"يقول {by} إن {ltr(network)} غريب."
    )


def opens(places: Sequence[Text], total: float) -> Text:
    names = Text(
        en=joined([p.en[0].lower() + p.en[1:] for p in places]).en,
        ar=joined([p.ar for p in places]).ar,
    )
    cost = aed(total)
    return Text(
        en=f"It opens {names.en}. A thief could do damage of up to {cost.en}.",
        ar=f"يفتح {names.ar}. قد يصل الضرر إلى {cost.ar}.",
    )


TITLES: dict[str, Text] = {
    "revoke": Text(en="Revoke now", ar="إلغاء الآن"),
    "rotate": Text(en="Switch over, then revoke", ar="التبديل ثم الإلغاء"),
    "wait": Text(en="Revoke at a quiet hour", ar="الإلغاء في ساعة هادئة"),
}


def option_detail(kind: str, services: Sequence[str], hours: float, at: str) -> Text:
    names = joined(services) if services else Text(en="no service", ar="لا خدمة")
    span = duration(timedelta(hours=hours))
    if kind == "revoke":
        return Text(
            en=f"The key dies at once. Standing still until they get a new one: {names.en}.",
            ar=f"يتوقف المفتاح فورا. تتوقف حتى تحصل على مفتاح جديد: {names.ar}.",
        )
    if kind == "rotate":
        return Text(
            en=f"A second key is made, {names.en} move to it one by one, then the old key dies. "
            f"Takes {span.en}.",
            ar=f"ينشأ مفتاح ثان، وتنتقل إليه {names.ar} واحدة تلو الأخرى، ثم يتوقف القديم. "
            f"يستغرق {span.ar}.",
        )
    return Text(
        en=f"The key dies at {at}, when the fewest people notice. Until then it stays alive.",
        ar=f"يتوقف المفتاح الساعة {at}، حين يلاحظ أقل عدد من الناس. وحتى ذلك الوقت يبقى حيا.",
    )


def compared(costs: Mapping[str, float], best: str) -> Text:
    """One sentence per option, the recommended one first."""
    order = [best, *(k for k in costs if k != best)]
    en, ar = [], []
    for kind in order:
        cost, title = aed(costs[kind]), TITLES[kind]
        en.append(f"{title.en}: {cost.en}")
        ar.append(f"{title.ar}: {cost.ar}")
    return Text(
        en=f"Expected cost. {'. '.join(en)}. The first one is the cheapest.",
        ar=f"التكلفة المتوقعة. {'. '.join(ar)}. الأول هو الأرخص.",
    )


WHY_ASK: dict[str, Text] = {
    "unknown_users": Text(
        en="Nobody knows who uses it, so a person has to decide.",
        ar="لا أحد يعرف من يستخدمه، لذلك يجب أن يقرر شخص.",
    ),
    "costs_more": Text(
        en="The downtime costs more than Kashif may decide alone.",
        ar="تكلفة التوقف أكبر مما يسمح لكاشف أن يقرره وحده.",
    ),
    "policy_rotate": Text(
        en="The policy wants a person's yes before keys are replaced.",
        ar="السياسة تطلب موافقة شخص قبل استبدال المفاتيح.",
    ),
    "no_hurry": Text(
        en="No stranger is on it, so there is time to ask before something stops.",
        ar="لا غريب يستخدمه، لذلك هناك وقت للسؤال قبل إيقاف أي شيء.",
    ),
    "visitor": Text(
        en="You started this attack, so the decision is yours.",
        ar="أنت من بدأ هذا الهجوم، لذلك القرار لك.",
    ),
    "policy_revoke": Text(
        en="The policy wants a person's yes before a key is switched off.",
        ar="السياسة تطلب موافقة شخص قبل إيقاف أي مفتاح.",
    ),
}


def asked(kind: str, why: str) -> Text:
    title, reason = TITLES[kind], WHY_ASK[why]
    return Text(
        en=f"Waiting for a person's yes to: {title.en}. {reason.en}",
        ar=f"في انتظار موافقة شخص على: {title.ar}. {reason.ar}",
    )


def decided(kind: str, by: str) -> Text:
    title = TITLES[kind]
    if by == KASHIF:
        return Text(
            en=f"Decided: {title.en}. The policy allows it without asking.",
            ar=f"القرار: {title.ar}. السياسة تسمح به دون سؤال.",
        )
    return Text(en=f"{by} decided: {title.en}.", ar=f"قرر {by}: {title.ar}.")


def refused(by: str) -> Text:
    return Text(
        en=f"{by} said no. The key stays alive and stays watched.",
        ar=f"رفض {by}. يبقى المفتاح حيا وتحت المراقبة.",
    )


def waits_until(at: str, why_quiet: bool = True) -> Text:
    return Text(
        en=f"The key will be switched off at {at}" + (", the quiet hour." if why_quiet else "."),
        ar=f"سيتوقف المفتاح الساعة {at}" + ("، الساعة الهادئة." if why_quiet else "."),
    )


NEW_KEY = Text(
    en="A second key was made. Both work for now.", ar="أنشئ مفتاح ثان. كلاهما يعمل الآن."
)
AUTHOR_TOLD = Text(
    en="The author was asked to revoke it at the provider.",
    ar="طلب من الكاتب أن يلغيه لدى المزود.",
)
NOBODY_TOLD = Text(
    en="No webhook is set, so no system was told. Do it at the provider, then close the case.",
    ar="لا يوجد عنوان تنبيهات، لذلك لم يبلغ أي نظام. نفذوا ذلك لدى المزود ثم أغلقوا القضية.",
)
COMPANY_TOLD = Text(
    en="Your systems were told through the webhook. Close the case when it is done.",
    ar="أبلغت أنظمتكم عبر عنوان التنبيهات. أغلقوا القضية عند الانتهاء.",
)


def moved(service: str, left: int) -> Text:
    return Text(
        en=f"{service} now uses the new key."
        + (f" {left} left." if left else " That was the last one."),
        ar=f"{service} تستخدم المفتاح الجديد الآن."
        + (f" بقي {left}." if left else " كانت الأخيرة."),
    )


def revoked(prepared: bool, services: Sequence[str]) -> Text:
    if prepared or not services:
        return Text(
            en="The old key is dead. No service lost a minute.",
            ar="توقف المفتاح القديم. لم تتوقف أي خدمة.",
        )
    names = joined(services)
    return Text(
        en=f"The key is dead. {names.en} stand still until the new key is in place.",
        ar=f"توقف المفتاح. {names.ar} متوقفة حتى يوضع المفتاح الجديد.",
    )


def locked_out(after: timedelta) -> Text:
    span = duration(after)
    return Text(
        en=f"The stranger is locked out, {span.en} after the first call.",
        ar=f"أغلق الباب أمام الغريب بعد {span.ar} من أول طلب.",
    )


def knocked(calls: int, network: str) -> Text:
    return Text(
        en=f"{network} tried the old key {calls:,} more times. All refused.",
        ar=f"حاول {ltr(network)} استخدام المفتاح القديم {calls:,} مرة أخرى. رفضت كلها.",
    )


def closed(reason: str, by: str, alive: timedelta | None, case: str = "leak") -> Text:
    if reason == "false_alarm":
        en, ar = {
            "stranger": ("this was no stranger", "ليس غريبا"),
            "decoy": ("this was harmless", "لا ضرر منه"),
        }.get(case, ("this is not a secret", "ليس سرا"))
        if by == KASHIF:
            return Text(en=f"{en[0].upper()}{en[1:]}. Closed.", ar=f"{ar}. أغلقت القضية.")
        return Text(en=f"{by} looked at it: {en}. Closed.", ar=f"نظر {by} فيه: {ar}. أغلقت القضية.")
    if case == "decoy":
        return Text(en="Closed. The decoy stays where it is.", ar="أغلقت القضية. يبقى الطعم مكانه.")
    if alive is None:
        return Text(
            en="Closed. The key has a new value that nobody else knows.",
            ar="أغلقت القضية. للمفتاح قيمة جديدة لا يعرفها أحد غيركم.",
        )
    span = duration(alive)
    return Text(
        en=f"Closed. The secret was alive for {span.en} after it leaked.",
        ar=f"أغلقت القضية. بقي السر حيا {span.ar} بعد تسربه.",
    )


def stranger_was_ours(by: str, network: str) -> Text:
    return Text(
        en=f"{by} confirmed that {network} is one of ours.",
        ar=f"أكد {by} أن {ltr(network)} من عندنا.",
    )


def decoy_used(name: str, network: str, agent: str, again: bool) -> Text:
    program = agent.replace(" on a ", " على ").replace(" on ", " على ")
    program = program.replace("an unknown program", "برنامج غير معروف")
    return Text(
        en=f"Somebody used the decoy “{name}”{' again' if again else ''} from {network} with {agent}.",
        ar=f"استخدم شخص الطعم “{name}”{' مرة أخرى' if again else ''} من {ltr(network)} بواسطة {program}.",
    )


DECOY_HARMLESS = Text(
    en="The decoy opens nothing, so nothing was lost. Nobody has a good reason to try it.",
    ar="الطعم لا يفتح شيئا، لذلك لم يضع شيء. ولا يملك أحد سببا وجيها لتجربته.",
)


def decoy_place(place: str) -> Text:
    return Text(
        en=f"It was left here: {place}. Whoever used it has read that place, so look at the other "
        "secrets there.",
        ar=f"كان موضوعا هنا: {ltr(place)}. من استخدمه قرأ ذلك المكان، لذلك افحصوا الأسرار الأخرى هناك.",
    )


def title(kind: str, name: Text, place: str, known: bool) -> Text:
    """`known`: the vault knows the key, so it has a name of its own."""
    if kind == "stranger":
        return Text(en=f"A stranger uses “{name.en}”", ar=f"غريب يستخدم “{name.ar}”")
    if kind == "decoy":
        return Text(en=f"Decoy used: “{name.en}”", ar=f"استخدم الطعم: “{name.ar}”")
    if known:
        return Text(en=f"“{name.en}” leaked in {place}", ar=f"تسرب “{name.ar}” في {ltr(place)}")
    return Text(en=f"{name.en} in {place}", ar=f"{name.ar} في {ltr(place)}")

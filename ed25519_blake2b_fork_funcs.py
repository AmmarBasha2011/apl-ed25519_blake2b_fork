"""مولّد تلقائياً — مكتبة ed25519_blake2b_fork لـ APL.

مكتبة ed25519_blake2b للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية ed25519_blake2b، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

ED25519_BLAKE2B_FORK_FUNCS = {
    "يد_25519_بلاك_2_ب_باد_سيجناتور_خطأ": "ed25519_blake2b.BadSignatureError",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك": "ed25519_blake2b.test_ed25519.Basic",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_OOP": "ed25519_blake2b.test_ed25519.Basic.test_OOP",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_اسي": "ed25519_blake2b.test_ed25519.Basic.test_ascii",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_بريفيكس": "ed25519_blake2b.test_ed25519.Basic.test_prefix",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_بوبليكي": "ed25519_blake2b.test_ed25519.Basic.test_publickey",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_راو": "ed25519_blake2b.test_ed25519.Basic.test_raw",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_فيرسيون": "ed25519_blake2b.test_ed25519.Basic.test_version",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_كونستانتس": "ed25519_blake2b.test_ed25519.Basic.test_constants",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_كيبير": "ed25519_blake2b.test_ed25519.Basic.test_keypair",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_وبجيكت_يدينتيتي": "ed25519_blake2b.test_ed25519.Basic.test_object_identity",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_تيست_ينكودينج": "ed25519_blake2b.test_ed25519.Basic.test_encoding",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_باسيك_سجل": "ed25519_blake2b.test_ed25519.Basic.log",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_صحيح_2_بيت": "ed25519_blake2b.test_ed25519.int2byte",
    "يد_25519_بلاك_2_ب_تيست_يد_25519_فليب_بيت": "ed25519_blake2b.test_ed25519.flip_bit",
    "يد_25519_بلاك_2_ب_مفاتيح_إلى_اسي": "ed25519_blake2b.keys.to_ascii",
    "يد_25519_بلاك_2_ب_مفاتيح_إنشاء_كيبير": "ed25519_blake2b.keys.create_keypair",
    "يد_25519_بلاك_2_ب_مفاتيح_احذف_بريفيكس": "ed25519_blake2b.keys.remove_prefix",
    "يد_25519_بلاك_2_ب_مفاتيح_باد_بريفيكس_خطأ": "ed25519_blake2b.keys.BadPrefixError",
    "يد_25519_بلاك_2_ب_مفاتيح_سيجنينج_مفتاح": "ed25519_blake2b.keys.SigningKey",
    "يد_25519_بلاك_2_ب_مفاتيح_سيجنينج_مفتاح_إلى_اسي": "ed25519_blake2b.keys.SigningKey.to_ascii",
    "يد_25519_بلاك_2_ب_مفاتيح_سيجنينج_مفتاح_إلى_بايتات": "ed25519_blake2b.keys.SigningKey.to_bytes",
    "يد_25519_بلاك_2_ب_مفاتيح_سيجنينج_مفتاح_إلى_سيد": "ed25519_blake2b.keys.SigningKey.to_seed",
    "يد_25519_بلاك_2_ب_مفاتيح_سيجنينج_مفتاح_جلب_فيريفينج_مفتاح": "ed25519_blake2b.keys.SigningKey.get_verifying_key",
    "يد_25519_بلاك_2_ب_مفاتيح_سيجنينج_مفتاح_سيجن": "ed25519_blake2b.keys.SigningKey.sign",
    "يد_25519_بلاك_2_ب_مفاتيح_سيلفتيست": "ed25519_blake2b.keys.selftest",
    "يد_25519_بلاك_2_ب_مفاتيح_فروم_اسي": "ed25519_blake2b.keys.from_ascii",
    "يد_25519_بلاك_2_ب_مفاتيح_فيريفينج_مفتاح": "ed25519_blake2b.keys.VerifyingKey",
    "يد_25519_بلاك_2_ب_مفاتيح_فيريفينج_مفتاح_إلى_اسي": "ed25519_blake2b.keys.VerifyingKey.to_ascii",
    "يد_25519_بلاك_2_ب_مفاتيح_فيريفينج_مفتاح_إلى_بايتات": "ed25519_blake2b.keys.VerifyingKey.to_bytes",
    "يد_25519_بلاك_2_ب_مفاتيح_فيريفينج_مفتاح_فيريفي": "ed25519_blake2b.keys.VerifyingKey.verify",
}

ED25519_BLAKE2B_FORK_CONSTS = {
}

IMPORT_MODULES = ['ed25519_blake2b', 'ed25519_blake2b.keys', 'ed25519_blake2b.test_ed25519']
IMPORT_CHECK = r"(?<![\w.])(?:ed25519_blake2b)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

ED25519_BLAKE2B_FORK_HELP = [
    "# ed25519_blake2b_fork - مكتبة ed25519_blake2b للغة APL",
]

_ED25519_BLAKE2B_FORK_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _ed25519_blake2b_fork_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in ED25519_BLAKE2B_FORK_CONSTS:
        return ED25519_BLAKE2B_FORK_CONSTS[word]
    if word in ED25519_BLAKE2B_FORK_FUNCS:
        return ED25519_BLAKE2B_FORK_FUNCS[word] + (open_paren or "")
    return match.group(0)


def ED25519_BLAKE2B_FORK_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _ED25519_BLAKE2B_FORK_TOKEN.sub(_ed25519_blake2b_fork_replace, text)

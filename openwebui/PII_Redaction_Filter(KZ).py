"""
title: PII Redaction Filter (KZ)
author: 0x00315732
version: 0.4
description: Redacts IIN, BIN, names, contacts, bank data, documents, order numbers and secrets from uploaded files, messages and (optionally) model output. Robust to obfuscation: homoglyphs, fullwidth chars, separators, JSON/XML/Markdown wrappers.
"""

import re
import unicodedata
from datetime import date
from typing import Optional

from pydantic import BaseModel, Field

# ==========================================================================
# Normalisation: every rule runs on a length-preserving "skeleton" of the text
#   * NFKC per character (fullwidth -> ASCII, NBSP -> space ...)
#   * Cyrillic/Latin look-alikes folded to Latin (А->A, о->o, І->I, ѕ->s ...)
# Because the skeleton has the same length as the text, match spans are applied
# to the original text, so untouched text keeps its original characters.
# ==========================================================================
_ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u00ad\ufeff]")

_LOOK = dict(
    zip(
        "АВЕКМНОРСТУХІЅЈПавекмнорстухіѕјп" + "ҚқҢңҮүҰұҺһӨөӘә",
        "ABEKMHOPCTYXISJP" + "abekmhopctyxisjp" + "KkHhYyYyHhOoAa",
    )
)


class _Fold(dict):
    def __missing__(self, k: int) -> int:
        c = chr(k)
        n = unicodedata.normalize("NFKC", c)
        if len(n) != 1:
            n = c
        v = ord(_LOOK.get(n, n))
        self[k] = v
        return v


_TABLE = _Fold()


def fold(s: str) -> str:
    return s.translate(_TABLE)


def _alt(*words: str) -> str:
    """Alternation of label words, folded into the skeleton alphabet."""
    return "|".join(fold(w) for w in words)


# ==========================================================================
# IIN / BIN validation
# ==========================================================================
W1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
W2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2]
CENTURY = {"1": 1800, "2": 1800, "3": 1900, "4": 1900, "5": 2000, "6": 2000}


def _checksum_ok(num: str) -> bool:
    d = [int(c) for c in num]
    s = sum(a * b for a, b in zip(d[:11], W1)) % 11
    if s == 10:
        s = sum(a * b for a, b in zip(d[:11], W2)) % 11
        if s == 10:
            return False
    return s == d[11]


def is_valid_iin(n: str) -> bool:
    if len(n) != 12 or not n.isdigit() or n[6] not in CENTURY:
        return False
    try:
        date(CENTURY[n[6]] + int(n[0:2]), int(n[2:4]), int(n[4:6]))
    except ValueError:
        return False
    return _checksum_ok(n)


def is_valid_bin(n: str) -> bool:
    # YYMM + type(4 legal entity, 5 non-resident, 6 sole proprietor) + subtype(0-3) + serial + check
    if len(n) != 12 or not n.isdigit():
        return False
    if not 1 <= int(n[2:4]) <= 12 or n[4] not in "456" or n[5] not in "0123":
        return False
    return _checksum_ok(n)


def _luhn(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ==========================================================================
# Building blocks
# ==========================================================================
UP = "А-ЯЁӘҒҚҢӨҰҮҺІA-Z"
LO = "а-яёәғқңөұүһіa-z"

# label boundary: not preceded by a letter/digit (underscore is fine: user_iin)
_B = r"(?<![^\W_])"
# separator between a label and its value: ':', '=', '№', quotes, backticks, '**',
# '>' and whole tags (<iin>...), e.g.  ИИН: `0000`,  "iin": "0000",  <iin>0000
_SEP = r"(?:[ \t]*(?:<[^<>\n]{1,40}>|[:=№#`'\"*>|;,\-–—]))*[ \t]*"
_SEP1 = r"(?:[ \t]*(?:<[^<>\n]{1,40}>|[:=№#`'\"*>|;,\-–—]))+[ \t]*"
_PUNCT = r"\-./\\*|_,\[\]{}()"

# 12 digits, possibly split by up to two separator chars (spaces, dashes, brackets...)
DIG12 = r"\d(?:[ \t" + _PUNCT + r"]{0,2}\d){11}" r"(?![" + _PUNCT + r"]?\d)"
# card: 13-19 digits with optional separators
DIGCARD = r"\d(?:[ \t\-.]?\d){12,18}(?![\-.]?\d)"

# ---- names -------------------------------------------------------------
WORD = rf"[{UP}][{LO}]+(?:-[{UP}][{LO}]+)?"
WORD_OR_CAPS = rf"(?:{WORD}|[{UP}]{{2,}}(?:-[{UP}]{{2,}})?)"
_PATR_SUFFIX = fold(
    "(?:ович|евич|ьич)(?:а|у|ем|е)?|(?:овн|евн|ичн)(?:а|ы|е|у|ой|ою)"
    "|ovich|evich|ovna|evna|ұлы|қызы|улы|кызы|оглы|uly|kyzy|ulu"
)
PATR = rf"[{UP}][{LO}]*(?i:{_PATR_SUFFIX})"

# Surname-looking endings for the optional aggressive mode
_SURN = fold(
    "(?:ов|ова|ев|ева|ёв|ёва|ин|ина|ын|ына|ский|ская|цкий|цкая|енко|ко|ук|юк|ян|дзе"
    "|ov|ova|ev|eva|in|ina|sky|skaya|enko)"
)
SURNAME = rf"[{UP}][{LO}]+(?i:{_SURN})"
GIVEN = rf"[{UP}][{LO}]{{2,}}"

NAME_LABELS = _alt(
    r"Ф\.?[ \t]?И\.?[ \t]?О\.?",
    "Фамилия",
    "Имя",
    "Отчество",
    "Клиент",
    "Заемщик",
    "Заёмщик",
    "Получатель",
    "Плательщик",
    "Владелец",
    "Сотрудник",
    "Руководитель",
    "Директор",
    "Менеджер",
    "Заказчик",
    "Исполнитель",
    "Представитель",
    "Контактное лицо",
    "Пациент",
    "Аты-жөні",
    "Тегі",
    "Аты",
    r"Full[ _]?name",
    "Surname",
    r"Last[ _]?name",
    r"First[ _]?name",
    r"Middle[ _]?name",
    "Name",
    "Customer",
    "Client",
    "Employee",
    "Borrower",
    "Beneficiary",
    "Contact",
    "Manager",
    "Director",
)

# ---- identifiers -------------------------------------------------------
# skeleton alphabet: И/I stay different letters, Н->H but Latin N stays N
_IIN_LBL = r"(?:[ИI][ \t]?[ИI][ \t]?[NH]|Ж[ \t]?C[ \t]?H)"
_BIN_LBL = r"(?:[БB][ \t]?[ИI][ \t]?[NH]|Б[ \t]?C[ \t]?H)"

CARD_LABELS = _alt(
    "карта",
    "карты",
    "карт",
    "номер карты",
    "card",
    r"card[ _]?(?:number|no|num)",
    "pan",
)
PHONE_LABELS = _alt(
    r"телефон\w*",
    r"тел\.?",
    "phone",
    "tel",
    "mobile",
    r"моб\.?",
    "whatsapp",
    "ватсап",
    "телеграм",
)
DOC_LABELS = _alt(
    "паспорт",
    r"удостоверени\w*(?: личности)?",
    r"удост\.?",
    "passport",
    r"id[ _\-]?card",
    "номер документа",
)
DOB_LABELS = _alt(
    "дата рождения",
    r"д\.?[ \t]?р\.?",
    "dob",
    r"date of birth",
    "туған күні",
    "birth ?date",
)
ORDER_LABELS = _alt(
    r"(?:номер[ \t]+)?(?:заказ[a-zа-я]*|заявк[a-zа-я]*|договор[a-zа-я]*|контракт[a-zа-я]*|счет-фактур[a-zа-я]*|счёт-фактур[a-zа-я]*)",
    r"(?:order|invoice|contract)(?:[ _\-]?(?:id|no|number|num|#))?",
)
SECRET_LABELS = _alt(
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "pa[sc]{1,3}word",
    "secret",
    "token",
    r"api[_\- ]?key",
    "apikey",
    r"access[_\- ]?key",
    r"private[_\- ]?key",
    "cvv",
    "cvc",
    "пароль",
    "пароля",
    "парол",
    "токен",
    "ключ",
    "секрет",
    r"пин[\- ]?код",
    "pin",
)

# ---- compiled rules ----------------------------------------------------
RE_SECRET = re.compile(
    _B
    + r"(?:[A-Za-z0-9]+_)*(?i:"
    + SECRET_LABELS
    + r")(?:_[A-Za-z0-9]+)*"
    + r"[ \t]*[`'\"*]*[ \t]*[:=][ \t]*[`'\"*]*[ \t]*"
    + r"(?P<val>[^\s\"'`,;<>]+?)(?=[.)\]]*(?:[\s\"'`,;<>]|$))"
)
RE_BEARER = re.compile(r"(?i:\bbearer)[ \t]+(?P<val>[A-Za-z0-9._~+/=\-]{16,})")
RE_KEYSHAPE = re.compile(
    r"\b(?:eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"
    r"|sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9\-]{10,})"
)

RE_IBAN = re.compile(
    r"(?<![A-Za-z0-9])(?i:KZ)[ \t]?\d{2}(?:[ \t\-.]?[A-Za-z0-9]){16}(?![A-Za-z0-9])"
)
RE_CARD_LBL = re.compile(
    _B + r"(?i:" + CARD_LABELS + r")" + _SEP + r"(?P<val>" + DIGCARD + r")"
)
RE_CARD = re.compile(r"(?<![\d\-.])(?:\d[ \-]?){13,19}(?<![ \-])(?!\d)")

RE_IIN_LBL = re.compile(
    _B
    + r"(?i:"
    + _IIN_LBL
    + r"(?:[ \t]*/[ \t]*"
    + _BIN_LBL
    + r")?)"
    + _SEP
    + r"(?P<val>"
    + DIG12
    + r")"
)
RE_BIN_LBL = re.compile(
    _B
    + r"(?i:"
    + _BIN_LBL
    + r"(?:[ \t]*/[ \t]*"
    + _IIN_LBL
    + r")?)"
    + _SEP
    + r"(?P<val>"
    + DIG12
    + r")"
)
RE_12 = re.compile(r"(?<!\d)\d{12}(?!\d)")
RE_12_G4 = re.compile(r"(?<!\d)\d{4}([ \-./])\d{4}\1\d{4}(?!\d)")
RE_12_G3 = re.compile(r"(?<!\d)\d{3}([ \-./])\d{3}\1\d{3}\1\d{3}(?!\d)")
RE_12_G6 = re.compile(r"(?<!\d)\d{6}[ \-./]\d{6}(?!\d)")

RE_PHONE_LBL = re.compile(
    _B
    + r"(?i:"
    + PHONE_LABELS
    + r")"
    + _SEP
    + r"(?P<val>[(\[]?[ \t]*\+?\d(?:[ \t\-.()\[\]]{0,3}\d){9,11}(?!\d))"
)
RE_PHONE = re.compile(
    r"(?<!\d)(?:\+?[ \t]*7|8)[ \t\-.()\[\]]*\d{3}[ \t\-.()\[\]]*\d{3}[ \t\-.]*\d{2}[ \t\-.]*\d{2}(?!\d)"
)

RE_EMAIL = re.compile(r"[\w.+\-]+[ \t]?@[ \t]?[\w\-]+(?:\.[\w\-]+)+")
_AT = r"(?i:at|" + fold("собака") + r"|@)"
_DOT = r"(?i:dot|" + fold("точка") + r")"
RE_EMAIL_OBF = re.compile(
    r"[\w.+\-]+[ \t]*[\[({<][ \t]*" + _AT + r"[ \t]*[\])}>][ \t]*[\w\-]+"
    r"(?:[ \t]*(?:[\[({<][ \t]*" + _DOT + r"[ \t]*[\])}>]|\.)[ \t]*[\w\-]+)+"
)

RE_DOC = re.compile(
    _B
    + r"(?i:"
    + DOC_LABELS
    + r")"
    + _SEP
    + r"(?P<val>[A-Za-z]{0,2}[ \t]?\d{6,10}(?!\d))"
)
RE_DOB = re.compile(
    _B
    + r"(?i:"
    + DOB_LABELS
    + r")"
    + _SEP
    + r"(?P<val>\d{1,2}[./\-]\d{1,2}[./\-]\d{2,4}|\d{4}-\d{2}-\d{2})"
)
RE_PLATE = re.compile(r"(?<![A-Za-z0-9])\d{3}[A-Za-z]{2,3}\d{2}(?![A-Za-z0-9])")

RE_ORDER = re.compile(
    _B
    + r"(?P<lbl>(?i:"
    + ORDER_LABELS
    + r"))(?P<sep>"
    + _SEP
    + r"(?:[ \t]*(?i:N|No\.?))?[ \t]*)"
    + r"(?P<val>(?=[A-Za-z0-9А-Яа-я\-/_]*\d)[A-Za-z0-9А-Яа-я][A-Za-z0-9А-Яа-я\-/_]{3,})"
)

# names
RE_NAME_PATR = re.compile(rf"(?<![{UP}{LO}])(?:{WORD}[ \t_]+){{1,2}}{PATR}(?![{LO}])")
RE_NAME_INIT_A = re.compile(rf"(?<![{UP}{LO}]){WORD}[ \t]+[{UP}]\.[ \t]?[{UP}]\.")
RE_NAME_INIT_B = re.compile(rf"(?<![{UP}{LO}])[{UP}]\.[ \t]?[{UP}]\.[ \t]?{WORD}")
RE_NAME_LABEL = re.compile(
    _B
    + r"(?i:"
    + NAME_LABELS
    + r")"
    + _SEP1
    + rf"(?P<val>{WORD_OR_CAPS}(?:[ \t_]+{WORD_OR_CAPS}){{0,3}})"
)
RE_NAME_AGGR_A = re.compile(rf"(?<![{UP}{LO}]){SURNAME}[ \t]+{GIVEN}(?![{LO}])")
RE_NAME_AGGR_B = re.compile(rf"(?<![{UP}{LO}]){GIVEN}[ \t]+{SURNAME}(?![{LO}])")


class Redactor:
    def __init__(self, v):
        self.v = v
        terms = [t.strip() for t in (v.custom_terms or "").split(",") if t.strip()]
        self.re_custom = None
        if terms:
            parts = []
            for t in terms:
                p = re.escape(fold(t))
                if v.custom_terms_stem and len(t) >= 4:
                    p += r"\w*"
                parts.append(p)
            self.re_custom = re.compile("|".join(parts), re.IGNORECASE)
        self.re_extra = []
        for line in (v.custom_regex or "").splitlines():
            if line.strip():
                try:
                    self.re_extra.append(re.compile(line.strip()))
                except re.error:
                    pass
        self.rules = self._build_rules()

    # ---- handlers --------------------------------------------------------
    def _twelve(self, m: re.Match):
        n = re.sub(r"\D", "", m.group())
        if len(n) != 12:
            return None
        if not self.v.validate_checksum:
            return "[IIN/BIN]"
        if is_valid_iin(n):
            return "[IIN]"
        if is_valid_bin(n):
            return "[BIN]"
        return None

    @staticmethod
    def _luhn_token(m: re.Match):
        return "[CARD]" if _luhn(m.group()) else None

    @staticmethod
    def _order(m: re.Match):
        sep, lbl, val = m.group("sep"), m.group("lbl"), m.group("val")
        marked = bool(re.search(r"[№#:=]", sep)) or bool(
            re.search(r"(?i)(?:id|no|number|num)$|^" + fold("номер"), lbl.strip())
        )
        if not marked and len(val) < 6:
            return None
        return "[ORDER]"

    def _build_rules(self):
        """(enabled, regex, group, token|callable, on_original_text)"""
        v = self.v
        return [
            (v.redact_secrets, RE_SECRET, "val", "[SECRET]", False),
            (v.redact_secrets, RE_BEARER, "val", "[SECRET]", False),
            (v.redact_secrets, RE_KEYSHAPE, 0, "[SECRET]", False),
            (v.redact_financial, RE_IBAN, 0, "[IBAN]", False),
            (v.redact_financial, RE_CARD_LBL, "val", "[CARD]", False),
            (v.redact_financial, RE_CARD, 0, self._luhn_token, False),
            (v.redact_ids and v.redact_labeled_ids, RE_IIN_LBL, "val", "[IIN]", False),
            (v.redact_ids and v.redact_labeled_ids, RE_BIN_LBL, "val", "[BIN]", False),
            (v.redact_ids, RE_12, 0, self._twelve, False),
            (v.redact_ids, RE_12_G4, 0, self._twelve, False),
            (v.redact_ids, RE_12_G3, 0, self._twelve, False),
            (v.redact_ids, RE_12_G6, 0, self._twelve, False),
            (v.redact_contacts, RE_PHONE_LBL, "val", "[PHONE]", False),
            (v.redact_contacts, RE_PHONE, 0, "[PHONE]", False),
            (v.redact_contacts, RE_EMAIL, 0, "[EMAIL]", False),
            (v.redact_contacts, RE_EMAIL_OBF, 0, "[EMAIL]", False),
            (v.redact_misc, RE_DOC, "val", "[DOC]", False),
            (v.redact_misc, RE_DOB, "val", "[DOB]", False),
            (v.redact_misc, RE_PLATE, 0, "[PLATE]", False),
            (v.redact_orders, RE_ORDER, "val", self._order, False),
            (self.re_custom is not None, self.re_custom, 0, "[CONFIDENTIAL]", False),
            (v.redact_names, RE_NAME_PATR, 0, "[NAME]", False),
            (v.redact_names, RE_NAME_INIT_A, 0, "[NAME]", False),
            (v.redact_names, RE_NAME_INIT_B, 0, "[NAME]", False),
            (v.redact_names, RE_NAME_LABEL, "val", "[NAME]", False),
            (
                v.redact_names and v.redact_names_aggressive,
                RE_NAME_AGGR_A,
                0,
                "[NAME]",
                False,
            ),
            (
                v.redact_names and v.redact_names_aggressive,
                RE_NAME_AGGR_B,
                0,
                "[NAME]",
                False,
            ),
        ] + [(True, rx, 0, "[CONFIDENTIAL]", True) for rx in self.re_extra]

    # ---- main ------------------------------------------------------------
    def __call__(self, text: str) -> str:
        if not text:
            return text
        text = _ZERO_WIDTH.sub("", text)
        view = text.translate(_TABLE)
        mask = bytearray(len(text))
        spans = []
        for enabled, rx, grp, tok, on_text in self.rules:
            if not enabled:
                continue
            src = text if on_text else view
            for m in rx.finditer(src):
                s, e = m.span(grp)
                if s < 0 or e <= s or any(mask[s:e]):
                    continue
                t = tok(m) if callable(tok) else tok
                if t is None:
                    continue
                mask[s:e] = b"\x01" * (e - s)
                spans.append((s, e, t))
        if not spans:
            return text
        spans.sort()
        out, pos = [], 0
        for s, e, t in spans:
            out.append(text[pos:s])
            out.append(t)
            pos = e
        out.append(text[pos:])
        return "".join(out)


class Filter:
    class Valves(BaseModel):
        priority: int = Field(default=0, description="Filter priority.")
        redact_ids: bool = Field(default=True, description="Redact IIN and BIN.")
        validate_checksum: bool = Field(
            default=True,
            description="Unlabeled 12-digit numbers: redact only valid IIN/BIN (date + checksum).",
        )
        redact_labeled_ids: bool = Field(
            default=True,
            description="Always redact 12 digits after IIN/BIN labels (even with separators, quotes, tags), regardless of checksum.",
        )
        redact_names: bool = Field(
            default=True, description="Redact names/surnames/patronymics (heuristic)."
        )
        redact_names_aggressive: bool = Field(
            default=False,
            description="Also redact 'Surname Given' / 'Given Surname' pairs without labels (more false positives).",
        )
        redact_contacts: bool = Field(
            default=True, description="Redact emails (also [at]/[dot]) and phones."
        )
        redact_financial: bool = Field(
            default=True, description="Redact KZ IBANs and card numbers."
        )
        redact_secrets: bool = Field(
            default=True,
            description="Redact values after password/token/api key labels, JWT/API-key shapes.",
        )
        redact_orders: bool = Field(
            default=True,
            description="Redact order/contract/invoice numbers after labels.",
        )
        redact_misc: bool = Field(
            default=True,
            description="Redact passport/ID document numbers, dates of birth after labels, KZ license plates.",
        )
        custom_terms: str = Field(
            default="",
            description="Comma-separated confidential words/phrases (project names, clients...).",
        )
        custom_terms_stem: bool = Field(
            default=True,
            description="Custom terms also match word endings (Аллюр -> Аллюра, Аллюрский).",
        )
        custom_regex: str = Field(
            default="",
            description="Extra regex patterns, one per line (matches become [CONFIDENTIAL]).",
        )
        redact_files: bool = Field(
            default=True, description="Redact uploaded file text."
        )
        redact_messages: bool = Field(default=True, description="Redact chat messages.")
        redact_output: bool = Field(
            default=False, description="Also redact model replies."
        )

    def __init__(self):
        self.valves = self.Valves()
        self._red = None
        self._key = None

    def _redactor(self) -> Redactor:
        try:
            key = self.valves.model_dump_json()
        except AttributeError:  # pydantic v1
            key = self.valves.json()
        if self._red is None or key != self._key:
            self._red, self._key = Redactor(self.valves), key
        return self._red

    def inlet(self, body: dict, __user__: Optional[dict] = None) -> dict:
        red = self._redactor()

        if self.valves.redact_files:
            for f in body.get("files") or []:
                data = (f.get("file") or {}).get("data")
                if isinstance(data, dict) and isinstance(data.get("content"), str):
                    data["content"] = red(data["content"])

        if self.valves.redact_messages:
            for msg in body.get("messages", []):
                msg["content"] = _redact_content(msg.get("content"), red)

        return body

    def outlet(self, body: dict, __user__: Optional[dict] = None) -> dict:
        if self.valves.redact_output:
            red = self._redactor()
            for msg in body.get("messages", []):
                if msg.get("role") == "assistant":
                    msg["content"] = _redact_content(msg.get("content"), red)
        return body


def _redact_content(content, red: Redactor):
    """Message content can be a string or a list of {type, text} parts."""
    if isinstance(content, str):
        return red(content)
    if isinstance(content, list):
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                part["text"] = red(part["text"])
    return content


def redact_text(text: str, **overrides) -> str:
    """Standalone helper: redact_text("...") with default settings."""
    v = Filter.Valves(**overrides)
    return Redactor(v)(text)


if __name__ == "__main__":
    sample = """ФИО: Серіков Азамат
Клиент Иванов Иван Иванович, ИИН 900101300007, тел. +7 701 123 45 67
БИН 100140000011 (ТОО Ромашка), email a.serikov@mail.kz
Руководитель: Петров П.П. Счёт KZ86125KZT5004100100
Карта 4111 1111 1111 1111, пароль: Qwerty123
Номер заказа 123456789012. Проект Orion."""
    print(redact_text(sample, custom_terms="Orion"))

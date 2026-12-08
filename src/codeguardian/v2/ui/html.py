"""HTML for the console, built so that text from the environment cannot become markup.

Every page is a tree of el() calls. A plain str given to el() is text: it is cleaned, cut and
escaped. Only a Safe value is written as it is, and only el(), text() and join() make one. So
a name, a note or a label that holds a tag, a quote or a control character comes out as the
characters it holds, in a text node or inside a quoted attribute value.

No attribute is built from data but href, title and value, each through el(), which escapes
quotes. A link goes only to a path of this server: url() builds it and percent-encodes each
value.
"""

import html
import re
import unicodedata
from urllib.parse import urlencode

VOID = {"br", "hr", "img", "input", "link", "meta", "wbr"}
TEXT_LIMIT = 4000


class Safe(str):
    """Markup this module wrote. Never make one from data."""


def clean(value, limit=TEXT_LIMIT):
    """Text from anywhere as one printable line: no control, format (bidi overrides, zero
    width) or private-use character, every run of whitespace one space, cut to the limit. A space at either end stays, so el("p", "a", " ", "b")
    keeps its gap."""
    out = []
    for c in str(value):
        if c.isspace():
            out.append(" ")
        elif unicodedata.category(c)[0] != "C":
            out.append(c)
    s = re.sub(" {2,}", " ", "".join(out))
    return s if len(s) <= limit else s[: limit - 1] + "…"


def text(value, limit=TEXT_LIMIT):
    return Safe(html.escape(clean(value, limit), quote=True))


def pre(value, limit=20000):
    """Text that keeps its line breaks (a command, a manifest, JSON this code wrote)."""
    lines = []
    for line in str(value)[:limit].split("\n"):
        body = line.lstrip(" ")
        lines.append(" " * min(len(line) - len(body), 40) + clean(body, 2000))
    return Safe(html.escape("\n".join(lines), quote=True))


def join(parts, sep=""):
    return Safe(text(sep).join(_kid(p) for p in parts if p is not None and p is not False))


def _kid(k):
    if isinstance(k, Safe):
        return k
    if isinstance(k, (list, tuple)):
        return join(k)
    return text(k)


def el(tag, *kids, **attrs):
    """One element. cls is the class attribute; an attribute that is None or False is left
    out, and one that is True is written bare."""
    out = ["<", tag]
    for name, value in attrs.items():
        if value is None or value is False:
            continue
        name = {"cls": "class", "for_": "for"}.get(name, name).replace("_", "-")
        out.append(f" {name}" if value is True else f' {name}="{text(value)}"')
    out.append(">")
    if tag not in VOID:
        out += [_kid(k) for k in kids if k is not None and k is not False]
        out.append(f"</{tag}>")
    return Safe("".join(out))


def url(path, **query):
    """A path of this server with its query, each value percent-encoded."""
    query = {k: v for k, v in query.items() if v not in (None, "")}
    return path + ("?" + urlencode(query) if query else "")

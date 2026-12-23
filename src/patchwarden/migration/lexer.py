"""A small PHP lexer: masks comments, string contents and inline HTML so rules only see code.

The masked text has the same length and the same line breaks as the source,
so a match offset maps straight back to a file line and column. String
contents become spaces (the quotes stay). That keeps literals, such as a
database password in a define(), out of every report snippet.

Every step jumps to the next place that matters, so the time stays in step
with the size of the file. Like PHP, it takes LF, CRLF and a lone CR (old Mac
files) as the end of a line.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

# "<?" is PHP too (short_open_tag is on by default in PHP), but "<?xml" never is.
_OPEN_TAG = re.compile(r"<\?(?:php\b|=|(?!xml))", re.IGNORECASE)
_HEREDOC = re.compile(r"<<<[ \t]*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1(?:\r\n|\r|\n)")
_NEXT = re.compile(r"""\?>|//|\#(?!\[)|/\*|['"`]|<<<|__halt_compiler\b""", re.IGNORECASE)
_COMMENT_END = re.compile(r"[\r\n]|\?>")
_SINGLE_QUOTED = re.compile(r"(?:[^'\\]|\\.?)*+'?", re.DOTALL)
# Up to the end of a "..." or `...` string, or to a "{$" or "${" in it, where code starts
_STRING_PART = {q: re.compile(rf"(?:[^{q}\\{{$]|\\.?|\{{(?!\$)|\$(?!\{{))*+({q}|\{{(?=\$)|\$\{{)?", re.DOTALL) for q in '"`'}
_IN_BRACES = re.compile(r"""['"`{}]""")
_NEW_LINE = re.compile(r"\r\n|\r|\n")
_BLANKED = re.compile(r"[^\r\n]+")
_MEMBER = re.compile(r"(?:(?:->|::)\s*|[$\w\\])\Z")


@dataclass
class Source:
    path: str
    text: str
    masked: str
    # (start, end) of the contents of double-quoted strings and heredocs, where "${var}" lives
    interpolated: list[tuple[int, int]] = field(default_factory=list)
    _lines: list[int] = field(default_factory=list, repr=False)
    _snippets: dict[int, str] = field(default_factory=dict, repr=False)

    def _line_starts(self) -> list[int]:
        if not self._lines:
            self._lines = [0] + [m.end() for m in _NEW_LINE.finditer(self.text)]
        return self._lines

    def position(self, offset: int) -> tuple[int, int]:
        lines = self._line_starts()
        line = bisect.bisect_right(lines, offset)
        return line, offset - lines[line - 1] + 1

    def snippet(self, line: int) -> str:
        """The masked line: code is shown, string contents are blanked out."""
        if line not in self._snippets:  # kept per line: a minified file can have thousands of findings on one
            starts = self._line_starts()
            raw = ""
            if 0 < line <= len(starts):
                raw = self.masked[starts[line - 1]:starts[line] if line < len(starts) else None]
            shown = re.sub(r"(['\"])\s+\1", r"\1…\1", raw.strip())[:200]
            self._snippets[line] = shown or "(inside a multi-line string)"
        return self._snippets[line]


def _blank(text: str) -> str:
    return _BLANKED.sub(lambda m: " " * len(m.group()), text)


def _string_end(text: str, i: int, quote: str) -> int:
    """Where the string whose contents start at `i` has its closing quote, or the end of the text. The code in
    "{$row["name"]}" can have strings of its own."""
    if quote == "'":
        end = _SINGLE_QUOTED.match(text, i).end()
        return end - 1 if end > i and text[end - 1] == "'" else end
    inside = [quote]  # the strings and braces that are open
    while True:
        if inside[-1] != "{":
            m = _STRING_PART[inside[-1]].match(text, i)
            found, i = m.group(1), m.end()
            if found is None:
                return len(text)
            if found == inside[-1]:
                inside.pop()
                if not inside:
                    return i - 1
            else:
                inside.append("{")
        else:
            m = _IN_BRACES.search(text, i)
            if m is None:
                return len(text)
            found, i = m.group(), m.end()
            if found == "}":
                inside.pop()
            elif found == "'":
                i = _SINGLE_QUOTED.match(text, i).end()
            else:
                inside.append(found)


def lex(path: str, text: str) -> Source:
    masked: list[str] = []  # pieces that together are as long as the text
    interpolated: list[tuple[int, int]] = []
    done = 0  # everything before this is in `masked`

    def blank(start: int, end: int) -> None:
        nonlocal done
        masked.append(text[done:start])
        masked.append(_blank(text[start:end]))
        done = end

    n = len(text)
    i = 0
    in_php = False
    while i < n:
        if not in_php:
            m = _OPEN_TAG.search(text, i)
            i = m.end() if m else n
            blank(done, i)  # inline HTML is not PHP; and the <?php tag itself
            in_php = m is not None
            continue

        m = _NEXT.search(text, i)
        if m is None:
            break
        start, i, token = m.start(), m.end(), m.group()
        if token == "?>":
            blank(start, i)
            in_php = False
        elif token in ("//", "#"):
            end = _COMMENT_END.search(text, i)
            i = end.start() if end else n
            blank(start, i)
        elif token == "/*":
            close = text.find("*/", i)
            i = n if close == -1 else close + 2
            blank(start, i)
        elif token in "'\"`":
            end = _string_end(text, i, token)
            if token == '"':
                interpolated.append((i, end))
            blank(i, end)
            i = end + 1
        elif token == "<<<":
            if heredoc := _HEREDOC.match(text, start):
                quote, label = heredoc.group(1), heredoc.group(2)
                i = heredoc.end()
                close = re.compile(r"(?<![^\r\n])[ \t]*" + re.escape(label) + r"\b").search(text, i)
                end = close.start() if close else n
                if quote != "'":
                    interpolated.append((i, end))
                blank(i, end)
                i = close.end() if close else n
            else:
                i = start + 1
        elif not _MEMBER.search(text, max(0, start - 20), start):
            blank(i, n)  # __halt_compiler(): what follows is data
            break
    masked.append(text[done:])
    return Source(path=path, text=text, masked="".join(masked), interpolated=interpolated)

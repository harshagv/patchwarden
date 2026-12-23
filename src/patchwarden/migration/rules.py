"""Breaking changes between PHP versions, as rules the breakage scanner runs over masked code.

`since` is the PHP line where the change lands. A rule applies to a migration
when from_line < since <= to_line. Severity "error" means the code stops working
(a fatal error); "warning" means a deprecation notice or a changed result that needs a look.
Sources: the PHP migration guides for 7.x -> 8.4 (php.net/manual/en/appendices.php).
"""

from __future__ import annotations

import re
from array import array
from bisect import bisect_left
from collections import defaultdict
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cached_property, lru_cache

from .lexer import Source

# (start, end, replacement) on the raw source text
Edit = tuple[int, int, str]


@dataclass(frozen=True)
class Hit:
    start: int
    end: int
    name: str  # the function/construct found, for the message
    edit: Edit | None = None  # a safe mechanical fix, if there is one


@dataclass(frozen=True)
class Rule:
    id: str
    since: tuple[int, int]
    severity: str  # "error" or "warning"
    kind: str  # "removed", "behaviour" or "deprecated"
    title: str
    fix: str
    find: Callable[[Source], list[Hit]]

    @property
    def since_label(self) -> str:
        return f"{self.since[0]}.{self.since[1]}"


# --- reading masked code ----------------------------------------------------------
# Every scan here walks forward once, or jumps over a bracket to its partner, so the time stays in step
# with the size of the file, whatever is in it.

_NAME = r"\w\x80-\U0010ffff"  # the characters of a PHP name, inside a [...] class
_CALL = re.compile(rf"(?<![{_NAME}$])([{_NAME}]++)\s*+\(")
_SPACE = re.compile(r"\s*+")


def _is_name(char: str) -> bool:
    return char == "_" or char.isalnum() or char >= "\x80"


def _previous(text: str, pos: int) -> tuple[str, int]:
    """The token that ends before `pos`, and where it starts: a word, a $variable, "->" (also for ?->), "::", or
    one character. ("", 0) at the start of the file."""
    end = pos
    while end and text[end - 1].isspace():
        end -= 1
    if not end:
        return "", 0
    start = end - 1
    if _is_name(text[start]):
        while start and _is_name(text[start - 1]):
            start -= 1
        if start and text[start - 1] == "$":
            start -= 1
        return text[start:end], start
    if text[start] == ">":
        dash = start
        while dash and text[dash - 1] == "-":
            dash -= 1
        if (start - dash) % 2:  # "$i-->x" is "$i--" and ">", not an arrow
            return "->", start - 1
    if text[start] == ":" and start and text[start - 1] == ":":
        return "::", start - 1
    return text[start], start


class _Code:
    """Masked PHP code with its brackets paired."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._at, self._partner, self._parent = array("i"), array("i"), array("i")
        stack: list[int] = []  # indexes of the brackets still open
        for m in re.finditer(r"[()\[\]{}]", text):
            char, i = m.group(), len(self._at)
            self._at.append(m.start())
            self._partner.append(-1)
            if char in ")]}" and stack and text[self._at[stack[-1]]] + char in ("()", "[]", "{}"):
                opener = stack.pop()
                self._partner[opener], self._partner[i] = m.start(), self._at[opener]
            self._parent.append(self._at[stack[-1]] if stack else -1)
            if char in "([{":
                stack.append(i)

    def partner(self, pos: int) -> int:
        """The other half of the bracket at `pos`, or -1."""
        return self._partner[bisect_left(self._at, pos)]

    def enclosing(self, pos: int) -> int:
        """The innermost bracket that is open at `pos`, or -1."""
        i = bisect_left(self._at, pos) - 1
        if i < 0:
            return -1
        return self._at[i] if self.text[self._at[i]] in "([{" else self._parent[i]

    def braces(self) -> Iterator[int]:
        return (pos for pos in self._at if self.text[pos] == "{")

    def skip_space(self, pos: int) -> int:
        m = _SPACE.match(self.text, pos)
        return m.end() if m else pos

    def arguments(self, opener: int) -> list[tuple[int, int]]:
        """(start, end) of each part between the commas of a bracket. Empty when it is never closed."""
        close = self.partner(opener)
        if close == -1:
            return []
        parts, start, pos = [], opener + 1, opener + 1
        while m := _PART.search(self.text, pos, close):
            if m.group() == ",":
                parts.append((start, m.start()))
                start = pos = m.end()
            else:
                pos = max(self.partner(m.start()), m.start()) + 1
        return [*parts, (start, close)]

    def keywords(self, pattern: re.Pattern) -> Iterator[re.Match]:
        """Matches that start with a keyword, not with a member of the same name ($x->function, A::class)."""
        return (m for m in pattern.finditer(self.text) if _previous(self.text, m.start())[0] not in ("->", "::"))

    @cached_property
    def class_bodies(self) -> set[int]:
        """Where the { of each class, interface, trait and enum is."""
        found = set()
        for m in self.keywords(_CLASS):
            i = bisect_left(self._at, m.end())
            if i < len(self._at) and self.text[self._at[i]] == "(" and self._partner[i] != -1:  # new class(...) {
                i = bisect_left(self._at, self._partner[i]) + 1
            if i < len(self._at) and self.text[self._at[i]] == "{":
                found.add(self._at[i])
        return found

    @cached_property
    def _namespaces(self) -> list[int]:
        return [m.start() for m in _NAMESPACE.finditer(self.text)]

    @cached_property
    def _imported(self) -> set[tuple[int, str]]:
        r"""(namespace block, name) of each `use function My\each`, `use function My\{each, x as split}` and so on."""
        found, pos = set(), 0
        while m := _USE.search(self.text, pos):
            pos = m.end()
            if self.text.startswith("(", self.skip_space(pos)):
                continue  # function () use ($x)
            end = self.text.find(";", pos)
            if end == -1:
                break
            block = bisect_left(self._namespaces, m.start())
            group, all_functions = "", False
            for n, item in enumerate(re.split(r"[,{}]", self.text[pos:end])):
                words = item.split()
                is_function = bool(words) and words[0].lower() == "function"
                if is_function:
                    words = words[1:]
                if n == 0:
                    all_functions = is_function
                    if words and words[-1].endswith("\\"):
                        group = words[-1]
                        continue
                if not words or not (is_function or all_functions):
                    continue
                target = (group + words[0]).strip("\\").lower()
                name = words[-1].lower() if len(words) == 3 else target.rsplit("\\", 1)[-1]
                if name != target:  # `use function each;` still means PHP's own each()
                    found.add((block, name))
            pos = end
        return found

    @cached_property
    def _calls(self) -> dict[str, list[int]]:
        found = defaultdict(list)
        for m in _CALL.finditer(self.text):
            found[m.group(1).lower()].append(m.start())
        return found

    def calls(self, names: frozenset[str], prefixes: tuple[str, ...] = ()) -> Iterator[tuple[str, int, int, int]]:
        """Calls of global functions as (name, start with a leading backslash, start of the name, bracket)."""
        wanted = [n for n in self._calls if n in names or (prefixes and n.startswith(prefixes))]
        for name in wanted:
            for at in self._calls[name]:
                start = at - 1 if at and self.text[at - 1] == "\\" else at
                if self._is_global_call(name, start, at):
                    yield name, start, at, self.text.index("(", at)

    def _is_global_call(self, name: str, start: int, at: int) -> bool:
        r"""Not a method, a `new` class, a definition, an attribute, My\each() or a name imported from elsewhere."""
        qualified = start < at
        if qualified and start and (_is_name(self.text[start - 1]) or self.text[start - 1] == "\\"):
            return False
        before, pos = _previous(self.text, start)
        if before == "&":  # function &each(
            before = "function" if _previous(self.text, pos)[0].lower() == "function" else before
        if before.lower() in ("->", "::", "new", "function"):
            return False
        if before in ("[", ","):
            opener = self.enclosing(start)
            if opener > 0 and self.text[opener - 1:opener + 1] == "#[":
                return False
        return qualified or (bisect_left(self._namespaces, at), name) not in self._imported

    @cached_property
    def user_errors(self) -> list[int]:
        return [m.start() for m in re.finditer(r"\bE_USER_ERROR\b", self.text)]


_PART = re.compile(r"[(\[{,]")
_CLASS = re.compile(rf"(?<![{_NAME}$\\])(?:class|interface|trait|enum)(?![{_NAME}])", re.IGNORECASE)
_NAMESPACE = re.compile(rf"(?<![{_NAME}$\\])namespace(?![{_NAME}])(?!\s*+\\)", re.IGNORECASE)
_USE = re.compile(rf"(?<![{_NAME}$\\])use(?![{_NAME}])", re.IGNORECASE)


@lru_cache(maxsize=2)  # the rules run one after another over the same file
def _code(masked: str) -> _Code:
    return _Code(masked)


# --- finders ----------------------------------------------------------------------

def _calls(names: str, *, prefixes: tuple[str, ...] = (), but_not: str = "", no_arguments: bool = False,
           fix: Callable[[int, int], Edit] | None = None):
    """Calls to global functions. `no_arguments`: only f(). `but_not`: a name that another rule has.
    `fix` gets the start and the end of an f() call."""
    known = frozenset(names.split())

    def find(src: Source) -> list[Hit]:
        code, hits = _code(src.masked), []
        for name, start, at, opener in code.calls(known, prefixes):
            close = code.skip_space(opener + 1)
            empty = src.masked.startswith(")", close)
            if (empty or not no_arguments) and name != but_not:
                hits.append(Hit(at, opener + 1, name, fix(start, close + 1) if fix and empty else None))
        return hits

    find.is_call = True  # type: ignore[attr-defined]  # a site-defined polyfill of the same name makes it safe
    return find


def _regex(pattern: str, name: str, *, fix: str | None = None, flags: int = 0):
    """Every match of a pattern in the code; `fix` replaces the whole match."""
    rx = re.compile(pattern, flags)

    def find(src: Source) -> list[Hit]:
        return [Hit(m.start(), m.end(), name, None if fix is None else (m.start(), m.end(), fix))
                for m in rx.finditer(src.masked)]

    return find


def _global_function(name: str, *, or_class: bool = False):
    """A definition of a function (not a method) or a class with this name."""
    function = re.compile(rf"(?<![{_NAME}$\\])function\s*+&?\s*+{name}(?![{_NAME}\\])", re.IGNORECASE)
    class_ = re.compile(rf"(?<![{_NAME}$\\])(?:class|interface|trait|enum)\s++{name}(?![{_NAME}\\])", re.IGNORECASE)

    def find(src: Source) -> list[Hit]:
        code = _code(src.masked)
        found = [m for m in code.keywords(function) if code.enclosing(m.start()) not in code.class_bodies]
        if or_class:
            found += code.keywords(class_)
        return [Hit(m.start(), m.end(), name) for m in found]

    return find


def _case_insensitive_constant(src: Source) -> list[Hit]:
    code, hits = _code(src.masked), []
    for _name, _start, at, opener in code.calls(frozenset(["define"])):
        parts = code.arguments(opener)
        if len(parts) >= 3 and _TRUE.fullmatch(src.masked, *parts[2]):
            hits.append(Hit(at, parts[-1][1] + 1, "define(…, true)"))
    return hits


_TRUE = re.compile(r"\s*+\\?true\s*+", re.IGNORECASE)


def _fatal_trigger_error(src: Source) -> list[Hit]:
    code, hits = _code(src.masked), []
    for _name, _start, at, opener in code.calls(frozenset(["trigger_error"])):
        parts = code.arguments(opener)
        if len(parts) >= 2:
            i = bisect_left(code.user_errors, parts[1][0])
            if i < len(code.user_errors) and code.user_errors[i] < parts[1][1]:
                hits.append(Hit(at, parts[-1][1] + 1, "trigger_error(E_USER_ERROR)"))
    return hits


# --- finders with an auto-fix (only where the rewrite is exact) ---------------------

# The whole operand of a cast when it only reads a variable, a property or an array element.
_UNSET = re.compile(r"\([ \t]*+unset[ \t]*+\)", re.IGNORECASE)
_READ = re.compile(rf"\s*+\$[{_NAME}]++(?:\s*+\??->\s*+[{_NAME}]++|\s*+\[[^\[\]]*+\])*+(?=\s*+[;,)\]])")
_MAY_DO_MORE = re.compile(r"[(={`]|\+\+|--")  # a call, an assignment or a step inside [...]


def _unset_cast(src: Source) -> list[Hit]:
    hits = []
    for m in _UNSET.finditer(src.masked):
        start, end, edit = m.start(), m.end(), None
        # Anything but a plain read (a call, which PHP 7 still ran) or a longer expression is for a developer.
        if (operand := _READ.match(src.masked, end)) and not _MAY_DO_MORE.search(src.text, end, operand.end()):
            glued = start > 0 and _is_name(src.masked[start - 1])  # return(unset)$x
            edit = (start, operand.end(), " null" if glued else "null")
        hits.append(Hit(start, end, "(unset)", edit))
    return hits


# In front of a "(...) {" these start a block; any other name is a call, and its result can have an offset.
_BLOCK_WORDS = frozenset({"if", "elseif", "while", "for", "foreach", "switch", "match", "catch", "declare", "function",
                          "fn", "use", "class", "get", "set"})
_HOOK = re.compile(r"#\[|&|final\b|[gs]et\s*+(?:;|\{|=>|(\())", re.IGNORECASE)
_LONGEST_OFFSET = 200  # nested offsets each carry a copy of their contents; a longer one is for a developer


def _is_property_hook(code: _Code, brace: int) -> bool:
    """PHP 8.4: public string $name { get => ...; set(string $v) { ... } }"""
    m = _HOOK.match(code.text, code.skip_space(brace + 1))
    if m and m.group(1):
        close = code.partner(m.end() - 1)
        return close != -1 and code.text.startswith(("{", "=>"), code.skip_space(close + 1))
    return m is not None


def _offsets(code: _Code, raw: str) -> Iterator[tuple[int, int, int]]:
    """(start, {, } or -1) of each $s{0}, $o->s{0}, $a[0]{1}, $s{0}{1}, f(){0} and 'abc'{0}."""
    values: set[int] = set()  # the } of each offset, ${...} and ->{...}: a value ends there, not a block
    for brace in code.braces():
        close = code.partner(brace)
        before, start = _previous(code.text, brace)
        if before in ("->", "::", "$"):
            values.add(close)
            continue
        if before == "}":
            is_value = start in values
        elif before == ")":
            opener = code.partner(start)
            name, at = _previous(code.text, opener) if opener != -1 else ("", 0)
            owner, owner_at = _previous(code.text, at)
            if owner == "&":
                owner = _previous(code.text, owner_at)[0]
            is_value = name[:1] == "$" and len(name) > 1 or name != "" and _is_name(name[0]) and (
                owner in ("->", "::") or name.lower() not in _BLOCK_WORDS and owner.lower() not in ("function", "new"))
        elif before and _is_name(before[0]):
            is_value = _previous(code.text, start)[0] == "->"
        else:
            is_value = before in ("]", "'", '"') or before[:1] == "$"
        if (not is_value or "?>" in raw[start + len(before):brace]  # ?> ends the statement
                or code.skip_space(brace + 1) == close or _is_property_hook(code, brace)):
            continue
        values.add(close)
        yield start, brace, close


def _curly_offset(src: Source) -> list[Hit]:
    found = {brace: (start, close) for start, brace, close in _offsets(_code(src.masked), src.text)}
    for start, end, _closed, _after_dollar in _interpolations(src):
        if src.text[start] == "{" and src.text.find("{", start + 1, end) != -1:  # "{$s{0}}"
            inner = _QUOTED.sub(lambda m: m.group()[0] + " " * (len(m.group()) - 2) + m.group()[-1]
                                if len(m.group()) > 1 else " ", src.text[start + 1:end])
            for at, brace, close in _offsets(_Code(inner), inner):
                found[start + 1 + brace] = (start + 1 + at, start + 1 + close if close != -1 else -1)
    return [Hit(start, brace + 1, "${…} offset",
                (brace, close + 1, "[" + src.text[brace + 1:close] + "]")
                if close != -1 and close - brace <= _LONGEST_OFFSET else None)
            for brace, (start, close) in found.items()]


_IN_STRING = re.compile(r"\\.|\$\{|\{(?=\$)", re.DOTALL)
_QUOTED = re.compile(r"""'(?:[^'\\]|\\.)*+'?|"(?:[^"\\]|\\.)*+"?""", re.DOTALL)
_QUOTED_OR_BRACE = re.compile(_QUOTED.pattern + "|[{}]", re.DOTALL)
_VARIABLE = re.compile(rf"(?!\d)[{_NAME}]++(?=[\[}}])")


def _interpolations(src: Source) -> Iterator[tuple[int, int, bool, bool]]:
    r"""Each ${...} and {$...} in a string, as PHP reads it: (start, end, is closed, comes after a literal $).
    A backslash takes the next character with it, so "\${name}" is text and "\\${name}" is not."""
    for first, last in src.interpolated:
        pos = first
        while m := _IN_STRING.search(src.text, pos, last):
            if m.group()[0] == "\\":
                pos = m.end()
                continue
            depth, end = 1, m.end()
            while depth and (t := _QUOTED_OR_BRACE.search(src.text, end, last)):
                depth += {"{": 1, "}": -1}.get(t.group(), 0)
                end = t.end()
            end = last if depth else end
            yield m.start(), end, not depth, m.start() > pos and src.text[m.start() - 1] == "$"
            pos = end


def _dollar_brace(src: Source) -> list[Hit]:
    hits = []
    for start, end, closed, after_dollar in _interpolations(src):
        if src.text[start] == "$":
            # "${name}" and "${name[0]}" are {$name} and {$name[0]}; "${expr}" and "$${name}" are for a developer.
            exact = closed and not after_dollar and _VARIABLE.match(src.text, start + 2)
            hits.append(Hit(start, end, "${var}", (start, end, "{$" + src.text[start + 2:end]) if exact else None))
    return hits


_FUNCTION = re.compile(rf"(?<![{_NAME}$\\])(?:function|fn)(?![{_NAME}])\s*+&?\s*+[{_NAME}]*+\s*+\(", re.IGNORECASE)
_MODIFIERS = re.compile(r"(?:(?:public|protected|private)\b(?:\s*+\(\s*+set\s*+\))?\s*+|(?:readonly|final)\b\s*+)*+",
                        re.IGNORECASE)
_TYPE_PART = re.compile(rf"[{_NAME}\\|&?.\s]*+")
_VARIABLE_NAME = re.compile(rf"\$[{_NAME}]++\s*+")
_NULL_DEFAULT = re.compile(r"=\s*+\\?null\s*+", re.IGNORECASE)
_LONGEST_TYPE = 1000


def _implicit_nullable(src: Source) -> list[Hit]:
    """Type $x = null in a parameter list, where the type does not say that null is allowed."""
    code, hits = _code(src.masked), []
    for m in code.keywords(_FUNCTION):
        required_after = False
        for start, end in reversed(code.arguments(m.end() - 1)):
            hit, required = _parameter(code, start, end, required_after)
            required_after = required_after or required
            if hit:
                hits.append(hit)
    return hits


def _parameter(code: _Code, pos: int, end: int, required_after: bool) -> tuple[Hit | None, bool]:
    """(the hit, is this parameter required)"""
    text = code.text
    pos = code.skip_space(pos)
    while text.startswith("#[", pos) and (close := code.partner(pos + 1)) != -1:
        pos = code.skip_space(close + 1)
    modifiers = _MODIFIERS.match(text, pos, end)
    start = modifiers.end() if modifiers else pos
    dollar = start
    while part := _TYPE_PART.match(text, dollar, end):
        dollar = part.end()
        if not text.startswith("(", dollar) or (close := code.partner(dollar)) == -1:  # (A&B)|null
            break
        dollar = close + 1
    name = _VARIABLE_NAME.match(text, dollar, end)
    if not name or dollar - start > _LONGEST_TYPE:
        return None, False
    declared = text[start:dollar].rstrip()
    if declared.endswith("..."):
        return None, False
    if not text.startswith("=", name.end()) or name.end() >= end:
        return None, True
    default = _NULL_DEFAULT.match(text, name.end(), end)
    if not default or (default.end() != end and text[default.end()] != "{"):  # { starts a property hook
        return None, False
    declared = declared.removesuffix("&").rstrip()  # by reference
    words = set(re.split(r"[|&()\s]+", declared.lower()))
    if not declared or declared.startswith("?") or words & {"null", "mixed"}:
        return None, False
    edit: Edit | None = None
    if start > pos or required_after:
        pass  # PHP refuses this on a constructor property, and before a required parameter it has a second notice
    elif "|" in declared:
        edit = (start + len(declared), start + len(declared), "|null")
    elif "&" not in declared:
        edit = (start, start, "?")
    return Hit(start, default.end(), "Type $x = null", edit), False


RULES: list[Rule] = [
    # PHP 7.0
    Rule("mysql_ext", (7, 0), "error", "removed", "The old mysql_* functions were removed",
         "Use mysqli or PDO instead.",
         _calls("""mysql_affected_rows mysql_client_encoding mysql_close mysql_connect mysql_create_db mysql_data_seek
                   mysql_db_name mysql_db_query mysql_drop_db mysql_errno mysql_error mysql_escape_string
                   mysql_fetch_array mysql_fetch_assoc mysql_fetch_field mysql_fetch_lengths mysql_fetch_object
                   mysql_fetch_row mysql_field_flags mysql_field_len mysql_field_name mysql_field_seek
                   mysql_field_table mysql_field_type mysql_free_result mysql_get_client_info mysql_get_host_info
                   mysql_get_proto_info mysql_get_server_info mysql_info mysql_insert_id mysql_list_dbs
                   mysql_list_fields mysql_list_processes mysql_list_tables mysql_num_fields mysql_num_rows
                   mysql_pconnect mysql_ping mysql_query mysql_real_escape_string mysql_result mysql_select_db
                   mysql_set_charset mysql_stat mysql_tablename mysql_thread_id mysql_unbuffered_query
                   mysql mysql_createdb mysql_dbname mysql_dropdb mysql_fieldflags mysql_fieldlen mysql_fieldname
                   mysql_fieldtable mysql_fieldtype mysql_freeresult mysql_listdbs mysql_listfields mysql_listtables
                   mysql_numfields mysql_numrows mysql_selectdb""")),  # the last three lines are aliases
    Rule("mssql_ext", (7, 0), "error", "removed", "The old mssql_* and sybase_* functions were removed",
         "Use PDO or the sqlsrv extension instead.", _calls("", prefixes=("mssql_", "sybase_"))),
    Rule("ereg", (7, 0), "error", "removed", "The ereg* regular expression functions were removed",
         "Use preg_match / preg_replace with a /.../ pattern.",
         _calls("ereg eregi ereg_replace eregi_replace split spliti sql_regcase")),
    Rule("raw_post_data", (7, 0), "error", "removed", "$HTTP_RAW_POST_DATA was removed",
         "Read the request body with file_get_contents('php://input').",
         _regex(r"\$HTTP_RAW_POST_DATA\b", "$HTTP_RAW_POST_DATA")),
    Rule("removed_70_misc", (7, 0), "error", "removed", "A function removed in PHP 7.0",
         "Replace it; see the PHP 7.0 migration guide for the replacement.",
         _calls("""call_user_method call_user_method_array set_magic_quotes_runtime magic_quotes_runtime
                   set_socket_blocking mcrypt_generic_end mcrypt_ecb mcrypt_cbc mcrypt_cfb mcrypt_ofb
                   datefmt_set_timezone_id imagepsbbox imagepsencodefont imagepsextendfont imagepsfreefont
                   imagepsloadfont imagepsslantfont imagepstext""")),
    # PHP 7.2
    Rule("mcrypt_unbundled", (7, 2), "error", "removed", "The mcrypt extension is no longer bundled with PHP",
         "Move to openssl_encrypt() / openssl_decrypt() or sodium, or install mcrypt from PECL on the new server.",
         _calls("""mcrypt_create_iv mcrypt_decrypt mcrypt_enc_get_algorithms_name mcrypt_enc_get_block_size
                   mcrypt_enc_get_iv_size mcrypt_enc_get_key_size mcrypt_enc_get_modes_name
                   mcrypt_enc_get_supported_key_sizes mcrypt_enc_is_block_algorithm
                   mcrypt_enc_is_block_algorithm_mode mcrypt_enc_is_block_mode mcrypt_enc_self_test mcrypt_encrypt
                   mcrypt_generic mcrypt_generic_deinit mcrypt_generic_init mcrypt_get_block_size
                   mcrypt_get_cipher_name mcrypt_get_iv_size mcrypt_get_key_size mcrypt_list_algorithms
                   mcrypt_list_modes mcrypt_module_close mcrypt_module_get_algo_block_size
                   mcrypt_module_get_algo_key_size mcrypt_module_get_supported_key_sizes
                   mcrypt_module_is_block_algorithm mcrypt_module_is_block_algorithm_mode
                   mcrypt_module_is_block_mode mcrypt_module_open mcrypt_module_self_test mdecrypt_generic""")),
    # PHP 8.0: functions deprecated in 7.x and removed
    Rule("create_function", (8, 0), "error", "removed", "create_function() was removed",
         "Rewrite as an anonymous function: function ($a) { ... }.", _calls("create_function")),
    Rule("each", (8, 0), "error", "removed", "each() was removed",
         "Rewrite the loop with foreach ($array as $key => $value).", _calls("each")),
    Rule("magic_quotes", (8, 0), "error", "removed", "get_magic_quotes_gpc() / get_magic_quotes_runtime() were removed",
         "They always returned false since PHP 5.4: replace the call with false.",
         _calls("get_magic_quotes_gpc get_magic_quotes_runtime", fix=lambda start, end: (start, end, "false"))),
    Rule("money_format", (8, 0), "error", "removed", "money_format() was removed",
         "Use NumberFormatter::formatCurrency() from the intl extension.", _calls("money_format")),
    Rule("autoload_fn", (8, 0), "error", "removed", "__autoload() is no longer called",
         "Register the autoloader with spl_autoload_register().",
         _global_function("__autoload")),
    Rule("removed_80_misc", (8, 0), "error", "removed", "A function removed in PHP 8.0",
         "Replace it; see the PHP 8.0 migration guide for the replacement. is_real(): use is_float().",
         _calls("""fgetss gzgetss hebrevc convert_cyr_string ezmlm_hash restore_include_path read_exif_data is_real
                   gmp_random image2wbmp png2wbmp jpeg2wbmp imap_header ldap_sort ldap_control_paged_result
                   ldap_control_paged_result_response oci_internal_debug ociinternaldebug mbregex_encoding mbereg
                   mberegi mbereg_replace mberegi_replace mbsplit mbereg_match mbereg_search mbereg_search_pos
                   mbereg_search_regs mbereg_search_init mbereg_search_getregs mbereg_search_getpos
                   mbereg_search_setpos""")),
    Rule("xmlrpc_unbundled", (8, 0), "error", "removed", "The XML-RPC extension is no longer bundled with PHP",
         "Install the xmlrpc extension from PECL on the new server, or move to an XML-RPC library.",
         _calls("""xmlrpc_decode xmlrpc_decode_request xmlrpc_encode xmlrpc_encode_request xmlrpc_get_type
                   xmlrpc_is_fault xmlrpc_parse_method_descriptions xmlrpc_server_add_introspection_data
                   xmlrpc_server_call_method xmlrpc_server_create xmlrpc_server_destroy
                   xmlrpc_server_register_introspection_callback xmlrpc_server_register_method xmlrpc_set_type""")),
    Rule("curly_offset", (8, 0), "error", "removed", "Curly-brace string/array offsets ($s{0}) were removed",
         "Use square brackets: $s[0].", _curly_offset),
    Rule("real_cast", (8, 0), "error", "removed", "The (real) cast was removed", "Use (float).",
         _regex(r"\([ \t]*+real[ \t]*+\)", "(real)", fix="(float)", flags=re.IGNORECASE)),
    Rule("unset_cast", (8, 0), "error", "removed", "The (unset) cast was removed",
         "Use null. If the value comes from a call, keep the call on its own line.", _unset_cast),
    Rule("php_errormsg", (8, 0), "error", "removed", "$php_errormsg was removed", "Use error_get_last().",
         _regex(r"\$php_errormsg\b", "$php_errormsg")),
    Rule("define_ci", (8, 0), "warning", "removed", "Case-insensitive constants (define(..., true)) are gone",
         "Drop the third argument and use the constant's exact case.",
         _case_insensitive_constant),
    Rule("match_keyword", (8, 0), "error", "removed", "match is now a reserved keyword",
         "Rename the function or class called match.",
         _global_function("match", or_class=True)),
    # PHP 8.1
    Rule("deprecated_81", (8, 1), "warning", "deprecated", "A function deprecated in PHP 8.1",
         "strftime(): use IntlDateFormatter or date(). mhash*(): use hash(). date_sunrise/sunset(): use date_sun_info().",
         _calls("""strftime gmstrftime mhash mhash_count mhash_get_block_size mhash_get_hash_name mhash_keygen_s2k
                   date_sunrise date_sunset""")),
    Rule("filter_sanitize_string", (8, 1), "warning", "deprecated", "FILTER_SANITIZE_STRING is deprecated",
         "Use htmlspecialchars() for output, or FILTER_UNSAFE_RAW with your own checks.",
         _regex(r"\bFILTER_SANITIZE_(?:STRING|STRIPPED)\b", "FILTER_SANITIZE_STRING")),
    # PHP 8.2
    Rule("utf8_encode", (8, 2), "warning", "deprecated", "utf8_encode() / utf8_decode() are deprecated",
         "Use mb_convert_encoding($s, 'UTF-8', 'ISO-8859-1') (or the reverse).",
         _calls("utf8_encode utf8_decode")),
    Rule("dollar_brace_interp", (8, 2), "warning", "deprecated", '"${var}" string interpolation is deprecated',
         'Write "{$var}" instead.', _dollar_brace),
    # PHP 8.3
    Rule("get_class_noargs", (8, 3), "warning", "deprecated", "get_class() / get_parent_class() without arguments are deprecated",
         "Use self::class / static::class, or pass $this.",
         _calls("get_class get_parent_class", no_arguments=True)),
    # PHP 8.4
    Rule("implicit_nullable", (8, 4), "warning", "deprecated", "Implicitly nullable parameter types are deprecated",
         "Write ?Type $x = null instead of Type $x = null, or A|B|null for a union.", _implicit_nullable),
    Rule("imap_unbundled", (8, 4), "error", "removed", "The IMAP extension is no longer bundled with PHP",
         "Install the imap extension from PECL on the new server, or move to a mail library.",
         _calls("", prefixes=("imap_",), but_not="imap_header")),
    Rule("e_strict", (8, 4), "warning", "deprecated", "The E_STRICT constant is deprecated", "Remove it from error_reporting().",
         _regex(r"\bE_STRICT\b", "E_STRICT")),
    Rule("trigger_user_error", (8, 4), "warning", "deprecated", "trigger_error() with E_USER_ERROR is deprecated",
         "Throw an exception or call exit() instead.",
         _fatal_trigger_error),
]

RULES_BY_ID = {r.id: r for r in RULES}

"""Breakage scan, auto-fixes and the migration plan."""

from __future__ import annotations

import bisect
import hashlib
import re
from collections import defaultdict
from collections.abc import Iterable

from ..scanner.versions import parse_version
from .lexer import Source, lex
from .rules import RULES, RULES_BY_ID, Hit, Rule, _code

CODE_EXTENSIONS = (".php", ".inc", ".phtml", ".module")
# Drupal loads these as PHP too, and hosts map .php5 and the like to PHP. A name in front of the dot is needed:
# a file called just ".profile" is a shell start-up file.
_MORE_CODE = re.compile(r"[^/](?:\.php\d|\.install|\.theme|\.profile|\.engine)$", re.IGNORECASE)

# Settings files that belong to one environment, by their place in a known system, also when the site is in a
# subfolder. Never edited by an auto-fix and never copied from staging to production: each environment keeps
# its own database and secrets.
_CONFIG_FILE = re.compile(r"""(?:^|/)(?:
      wp-config\.php                                                     # WordPress
    | \.env(?:\.[\w.-]+)?                                               # Laravel, Symfony (.env.local.php)
    | LocalSettings\.php                                                # MediaWiki
    | app/etc/(?:env\.php|local\.xml)                                   # Magento 2 and 1
    | app/config/parameters\.php                                        # PrestaShop 1.7+, Symfony 2 and 3
    | config/settings\.inc\.php                                         # PrestaShop 1.6
    | application/config/(?:[\w-]+/)?(?:database|config)\.php           # CodeIgniter (config.php has the site's address)
    | typo3conf/(?:LocalConfiguration|AdditionalConfiguration|localconf)\.php | config/system/(?:settings|additional)\.php
    | sites/[^/]+/(?:settings/)?[\w.-]*settings[\w.-]*\.php             # Drupal
    | bootstrap/cache/config\.php                                       # Laravel's cached configuration
    | system/config/localconfig\.php                                    # Contao
    )$""", re.IGNORECASE | re.VERBOSE)
# Joomla's name is an ordinary one, so only at the top of a site. Deeper ones are recognised by their contents.
_JOOMLA_CONFIG = re.compile(r"^(?:(?:[^/]+/)*(?:public_html|httpdocs|htdocs|wwwroot|www|web|html|public)/)?configuration\.php$",
                            re.IGNORECASE)
_ADD_ON = re.compile(r"(?:^|/)(?:wp-content|vendor|node_modules|modules|plugins|components|themes|extensions)/", re.IGNORECASE)


def is_code(path: str) -> bool:
    return path.lower().endswith(CODE_EXTENSIONS) or _MORE_CODE.search(path) is not None


def is_config(path: str) -> bool:
    """A known system's own settings file, by its path."""
    m = _CONFIG_FILE.search(path)
    if m:
        return not _ADD_ON.search(path[:m.start() + 1])  # a plugin's file with such a name is code
    return _JOOMLA_CONFIG.match(path) is not None


# --- files that look as if they hold database settings ------------------------------
# 'db_user' => 'x', $db['password'] = 'x', $CFG->dbpass = 'x', public $user = 'x', define('DB_USER', 'x')
_SETTING = re.compile(r"""(?<!\w)(?:define\s{0,20}\(\s{0,20}['"](?P<constant>\w{1,60})['"]\s{0,20},
                              | (?P<key>[A-Za-z_]\w{0,60}+)(?:['"]\s{0,20}\]?)?\s{0,20}=>?(?!=))
                          \s{0,20}(?P<quote>['"])(?P<value>[^'"\r\n]{0,200})""", re.VERBOSE | re.IGNORECASE)
_USER, _PASS, _HOST, _NAME = "user", "password", "host", "name"
_PLAIN_KEY = {"user": _USER, "username": _USER, "login": _USER, "pass": _PASS, "password": _PASS, "passwd": _PASS,
              "pwd": _PASS, "host": _HOST, "hostname": _HOST, "server": _HOST, "db": _NAME, "dbname": _NAME,
              "database": _NAME}
_DB_KEY = re.compile(r"(?:db|database|sqli?|pgsql|postgres)(?:server)?(user|username|login|pass|password|passwd|pwd|pw|"
                     r"host|hostname|server|name|database)$")
_DB_GROUP = re.compile(r"""(?<!\w)(?:db|database|mysqli?|pgsql|postgres)(?:['"]\s{0,20}\]?)?\s{0,20}
                           (?:=>?\s{0,20})?(?:\[|array\b)""", re.VERBOSE | re.IGNORECASE)
_CONNECT = re.compile(r"""\b(?:mysqli?_p?connect|mysqli_real_connect|mssql_p?connect|oci_connect|new\s{1,20}\\?(?:PDO|mysqli))
                          \s{0,20}\(\s{0,20}(?:\$\w{1,60}\s{0,20},\s{0,20})?
                          (?P<quote>['"])[^'"\r\n]{1,300}['"]\s{0,20},\s{0,20}['"][^'"$\s]
                        | \bpg_p?connect\s{0,20}\(\s{0,20}(?P<pg>['"])[^'"$\r\n]{0,300}?password=[^'"$\s]""",
                      re.VERBOSE | re.IGNORECASE)
_DATABASE_URL = re.compile(r"""(?P<quote>['"])(?:mysqli?|mariadb|pgsql|postgres(?:ql)?)://[^'"\s$:@/]{1,100}:[^'"\s$@]{0,100}@""",
                           re.IGNORECASE)
_MAYBE_SETTINGS = re.compile(r"pass|pwd|db_?(?:user|host|server|name)|connect|\bPDO\b|\bmysqli\b|://", re.IGNORECASE)


def holds_database_settings(text: str) -> bool:
    """Written-out database credentials: the file may belong to one environment, whatever it is called. Values that
    come from variables or getenv() do not count, and neither do comments and texts such as 'Database password'."""
    if not _MAYBE_SETTINGS.search(text):
        return False
    found = [(m, m.start("quote")) for m in (*_SETTING.finditer(text), *_DATABASE_URL.finditer(text))]
    found += [(m, m.start(m.lastgroup)) for m in _CONNECT.finditer(text)]
    if not found:
        return False
    masked = lex("", text).masked
    database: dict[str, bool] = {}  # what is set, and whether to more than ''
    other: dict[str, bool] = {}
    for m, quote in found:
        if masked[quote] != text[quote]:
            continue  # in a comment, in another string or in HTML
        if m.re is not _SETTING:
            return True
        value = m["value"]
        if re.search(r"\s", value) or (m["quote"] == '"' and "$" in value):
            continue
        key = (m["constant"] or m["key"]).replace("_", "").lower()
        if in_database := _DB_KEY.search(key):
            kind = _PLAIN_KEY.get(in_database[1]) or (_PASS if in_database[1] == "pw" else _NAME)
            database[kind] = database.get(kind, False) or value != ""
        elif kind := _PLAIN_KEY.get(key):
            other[kind] = other.get(kind, False) or value != ""
    if database.get(_PASS) or (len(database) >= 2 and any(database.values())):
        return True
    both = {k: database.get(k, False) or other.get(k, False) for k in {*database, *other}}
    return bool(both.get(_USER) and _PASS in both and (both.get(_NAME) or any(
        masked[m.end() - 1] == text[m.end() - 1] for m in _DB_GROUP.finditer(text))))


def is_held_back(path: str, text: str) -> bool:
    """Never auto-fixed and never copied to production. If in doubt, a file is held back, and the owner is told."""
    return is_config(path) or holds_database_settings(text)


def name_some(paths: Iterable[str], count: int | None = None) -> str:
    """File names for a sentence. The reports have the full list."""
    names = sorted(paths)
    more = (len(names) if count is None else count) - min(len(names), 20)
    return ", ".join(names[:20]) + (f" and {more} more" if more > 0 else "")


def split_for_promotion(staging: dict[str, str], production: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """(the code to copy to production, the code files that differ but are held back)."""
    deploy: dict[str, str] = {}
    held: list[str] = []
    for path, text in staging.items():
        current = production.get(path)
        if not is_code(path) or current == text:
            continue
        if is_held_back(path, text) or (current is not None and is_held_back(path, current)):
            held.append(path)
        else:
            deploy[path] = text
    return deploy, sorted(held)


# --- WordPress ------------------------------------------------------------------------

_WP_MARK = re.compile(r"(?:^|(?<=/))(?:wp-includes/|wp-content/|wp-config\.php$)")
_WP_CORE_FOLDER = re.compile(r"(?:^|(?<=/))(?:wp-admin|wp-includes)/")
_WP_CORE_FILE = re.compile(r"(?:wp-[\w-]+|index|xmlrpc)\.php")
_WP_ADD_ON = re.compile(r"(?:^|/)(wp-content|app)/(plugins|themes|mu-plugins)/([^/]+)")
_IN_ADD_ON = re.compile(r"(?:^|/)(?:plugins|themes|mu-plugins)/")
_KIND = {"plugins": "plugin", "themes": "theme", "mu-plugins": "must-use plugin"}


def wordpress_roots(files: Iterable[str]) -> set[str]:
    """The folders that hold a WordPress: "" for the top, "public_html/", or "web/wp/" with Bedrock."""
    roots = {p[:m.start()] for p in files if (m := _WP_MARK.search(p))}
    return {r for r in roots if not _IN_ADD_ON.search(r)}  # a plugin may have its own wp-includes folder


def is_wordpress_core(path: str, roots: set[str]) -> bool:
    if m := _WP_CORE_FOLDER.search(path):
        return path[:m.start()] in roots
    folder, slash, name = path.rpartition("/")
    return folder + slash in roots and _WP_CORE_FILE.fullmatch(name) is not None and not is_config(path)


def component(path: str, wordpress: bool = True) -> str:
    m = _WP_ADD_ON.search(path)
    if m and (m[1] == "wp-content" or wordpress):  # app/ is Bedrock's name for wp-content/
        return f"{_KIND[m[2]]} {m[3]}"
    return "site code"


def line_of(v: str) -> tuple[int, int]:
    p = parse_version(v)
    if p is None:
        raise ValueError(f"not a PHP version: {v}")
    return p.branch


def rules_between(from_version: str, to_version: str) -> list[Rule]:
    lo, hi = line_of(from_version), line_of(to_version)
    return [r for r in RULES if lo < r.since <= hi]


_DEFINED = re.compile(r"\bfunction\b\s*+&?\s*+(\w++)\s*+\(", re.IGNORECASE)
_NAMESPACE = re.compile(r"(?<![\w$\\])namespace\b\s*+((?!\\)[\w\\]*+)\s*+[;{]", re.IGNORECASE)


def _namespaces(src: Source) -> list[tuple[int, str]]:
    return [(m.start(), m[1].lower()) for m in _code(src.masked).keywords(_NAMESPACE)]


def _namespace_at(namespaces: list[tuple[int, str]], pos: int) -> str:
    i = bisect.bisect_right(namespaces, pos, key=lambda n: n[0])
    return namespaces[i - 1][1] if i else ""


def _findings(sources: dict[str, Source], rules: list[Rule]) -> list[tuple[str, Source, Rule, Hit]]:
    """What the rules find, without calls to functions the site defines itself. Both the report and the automatic
    fixes use this, so nothing is changed that was not reported."""
    found = [(path, src, rule, hit) for path, src in sources.items() for rule in rules for hit in rule.find(src)]
    called = {hit.name for _, _, rule, hit in found if getattr(rule.find, "is_call", False)}
    if not called:
        return found
    # (namespace, name). A method is not a function, and My\each() is no polyfill for each() elsewhere.
    own: set[tuple[str, str]] = set()
    for src in sources.values():
        definitions = [m for m in _DEFINED.finditer(src.masked) if m[1].lower() in called]
        if definitions:
            code, namespaces = _code(src.masked), _namespaces(src)
            own |= {(_namespace_at(namespaces, m.start()), m[1].lower()) for m in definitions
                    if code.enclosing(m.start()) not in code.class_bodies}
    if not own:
        return found
    names = {name for _, name in own}
    spaces: dict[str, list[tuple[int, str]]] = {}

    def is_own(path: str, src: Source, hit: Hit) -> bool:
        if hit.name not in names:
            return False
        if ("", hit.name) in own:
            return True
        if src.masked[hit.start - 1:hit.start] == "\\":  # \each() is always the global one
            return False
        if path not in spaces:
            spaces[path] = _namespaces(src)
        return (_namespace_at(spaces[path], hit.start), hit.name) in own

    return [(path, src, rule, hit) for path, src, rule, hit in found
            if not (getattr(rule.find, "is_call", False) and is_own(path, src, hit))]


# require __DIR__ . '/../vendor/autoload.php' and require dirname(__DIR__, 2) . '/app.php': the start of the path, as
# dirname() calls around __DIR__ or __FILE__, and "../" at the start of the text after it. Either may be missing.
_INCLUDES_ABOVE = re.compile(r"""\b(?:require|include)(?:_once)?\b[^;\n'"]{0,200}?
    (?:(?P<calls>(?:\bdirname\s{0,9}\(\s{0,9}){0,9})\b(?P<base>__DIR__|__FILE__)
       (?P<levels>(?:\s{0,9}(?:,\s{0,9}\d{1,2}\s{0,9})?\)){0,9})(?:\s{0,9}\.\s{0,9}['"]/?(?P<then>(?:\.\./|\.\.(?=['"])){1,99}))?
     | ['"]/?(?P<up>(?:\.\./){1,99}))""", re.VERBOSE | re.IGNORECASE)


def _levels_up(m: re.Match) -> int:
    """How many folders above the file's own folder the path starts."""
    if m["base"] is None:
        return m["up"].count("..")
    calls = len(re.findall("dirname", m["calls"], re.IGNORECASE))
    levels = re.findall(r"\d+", ")".join(m["levels"].split(")")[:calls]))  # dirname($path, 2) is two levels
    more = sum(int(n) - 1 for n in levels)
    return calls + more + (m["then"] or "").count("..") - (m["base"].upper() == "__FILE__")


def _reaches_outside(src: Source, path: str) -> bool:
    """Whether the file loads code from above the site's own folder."""
    return any(src.masked[m.start()] == src.text[m.start()]  # not in a comment
               and _levels_up(m) > path.count("/") for m in _INCLUDES_ABOVE.finditer(src.text))


OUTSIDE_NOTE = ("This looks like the web folder of a larger application, whose other code is next to that folder. We "
                "cannot see that code: it is not checked here, and a promotion does not copy it. A developer has to "
                "check it and move it by hand.")


def _sources(files: dict[str, str]) -> tuple[dict[str, Source], set[str]]:
    roots = wordpress_roots(files)
    return {p: lex(p, t) for p, t in sorted(files.items()) if is_code(p) and not is_wordpress_core(p, roots)}, roots


def scan_files(files: dict[str, str], from_version: str, to_version: str) -> dict:
    """Breakage list with file + line references for a move from one PHP version to another."""
    rules = rules_between(from_version, to_version)
    sources, roots = _sources(files)
    hits: list[dict] = []
    held: dict[str, bool] = {}
    for path, src, rule, h in _findings(sources, rules):
        if path not in held:
            held[path] = is_held_back(path, src.text)
        line, col = src.position(h.start)
        hits.append({
            "rule": rule.id, "severity": rule.severity, "kind": rule.kind, "since": rule.since_label,
            "title": rule.title, "fix": rule.fix, "file": path, "line": line, "column": col,
            "component": component(path, bool(roots)), "found": h.name, "code": src.snippet(line),
            "auto_fix": h.edit is not None and not held[path],
        })
    hits.sort(key=lambda h: (h["severity"] != "error", h["file"], h["line"], h["column"]))
    return {
        "from_version": from_version,
        "to_version": to_version,
        "files_scanned": len(sources),
        "skipped_wordpress_core": sum(1 for p in files if is_code(p) and is_wordpress_core(p, roots)),
        "not_checked": list(getattr(files, "left_out", [])),  # see Codebase
        "held_back": sorted(p for p, is_held in held.items() if is_held),  # with findings, never copied to production
        "code_outside": getattr(files, "outside", False) or any(_reaches_outside(s, p) for p, s in sources.items()),
        "rules_checked": [r.id for r in rules],
        "hits": hits,
        "errors": sum(1 for h in hits if h["severity"] == "error"),
        "warnings": sum(1 for h in hits if h["severity"] == "warning"),
    }


class Codebase(dict[str, str]):
    """Files by path, and what could not be read in, so that the report can say so: `left_out` names files and linked
    folders ("lib/"), and `outside` means that the site is part of an application with code elsewhere."""

    def __init__(self, files: dict[str, str], left_out: Iterable[str] = (), outside: bool = False) -> None:
        super().__init__(files)
        self.left_out = sorted(left_out)
        self.outside = outside


def apply_auto_fixes(files: dict[str, str], from_version: str, to_version: str) -> tuple[dict[str, str], list[dict]]:
    """Exact mechanical fixes only. Returns the changed files and what was changed where."""
    by_file: dict[str, list] = defaultdict(list)
    sources, _roots = _sources(files)
    for path, src, rule, h in _findings(sources, rules_between(from_version, to_version)):
        if h.edit is not None:
            by_file[path].append((h.edit, rule, src.position(h.start)[0]))
    changed: dict[str, str] = {}
    applied: list[dict] = []
    for path, edits in by_file.items():
        text = files[path]
        if is_held_back(path, text):
            continue
        parts, last_start = [], len(text)
        for (start, end, repl), rule, line in sorted(edits, key=lambda e: e[0][0], reverse=True):
            if end > last_start:
                continue  # overlapping edits: keep the later one, the next run picks up the rest
            parts += [text[end:last_start], repl]
            last_start = start
            applied.append({"file": path, "line": line, "rule": rule.id, "title": rule.title})
        new = text[:last_start] + "".join(reversed(parts))
        if new != text:
            changed[path] = new
    applied.sort(key=lambda a: (a["file"], a["line"]))
    return changed, applied


def effort(breakage: dict) -> str:
    manual_errors = sum(1 for h in breakage["hits"] if h["severity"] == "error" and not h["auto_fix"])
    manual_warnings = sum(1 for h in breakage["hits"] if h["severity"] == "warning" and not h["auto_fix"])
    files = len({h["file"] for h in breakage["hits"] if not h["auto_fix"]})
    if manual_errors <= 3 and manual_warnings <= 10 and files <= 3:
        return "small"
    if manual_errors <= 15 and files <= 15:
        return "medium"
    return "large"


def build_plan(breakage: dict) -> dict:
    """Ordered fix list: what breaks first, then deprecations; mechanical fixes are marked as automatic."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for h in breakage["hits"]:
        groups[h["rule"]].append(h)
    order = sorted(groups, key=lambda rid: (RULES_BY_ID[rid].severity != "error", RULES_BY_ID[rid].since, rid))
    fixes = []
    for n, rid in enumerate(order, start=1):
        rule, hits = RULES_BY_ID[rid], groups[rid]
        auto = all(h["auto_fix"] for h in hits)
        fixes.append({
            "step": n, "rule": rid, "severity": rule.severity, "since": rule.since_label, "title": rule.title,
            "fix": rule.fix, "automatic": auto, "count": len(hits),
            "where": [f"{h['file']}:{h['line']}" for h in hits],
            "who": "Patchwarden applies this on staging" if auto else "A developer fixes this on staging",
        })
    missing = breakage.get("not_checked")
    held = breakage.get("held_back")
    level = effort(breakage)
    return {
        "target_version": breakage["to_version"],
        "from_version": breakage["from_version"],
        "effort": level,
        "effort_note": {"small": "A few hours of developer time.", "medium": "One to a few days of developer time.",
                        "large": "More than a few days; plan it as a project."}[level],
        "fixes": fixes,
        "steps": [
            "Copy the site to a staging site. Production is not touched.",
            "Apply the automatic fixes on staging; a developer makes the manual fixes on staging.",
            f"Switch staging to PHP {breakage['to_version']} and run the site checks there.",
            "The owner or IT signs off in the dashboard after checking staging.",
            "Promote: back up production, copy the tested code (not the database or config) to production, "
            f"switch production to PHP {breakage['to_version']}, re-check, and roll back automatically if anything fails.",
            *([f"Not copied, because they look like this site's own settings: {name_some(held)}. "
               "Make their fixes on production by hand as well, before promoting."] if held else []),
            *([f"Not checked, because they are larger than 2 MB, links to another place, or not plain text: "
               f"{name_some(missing)}. This plan says nothing about them, so a developer has to look at them."]
              if missing else []),
            *([OUTSIDE_NOTE] if breakage.get("code_outside") else []),
        ],
    }


def live_versions(paths: Iterable[str], production: dict[str, str]) -> dict[str, str | None]:
    """What production has now of the files that a promotion would write: a hash of each, None for a new file."""
    out: dict[str, str | None] = dict.fromkeys(sorted(paths))
    out |= {p: "not read" for p in getattr(production, "left_out", ()) if p in out}
    return out | {p: hashlib.sha256(production[p].encode()).hexdigest() for p in out if p in production}


def code_hash(files: dict[str, str]) -> str:
    """Of the code that a promotion may copy (see split_for_promotion)."""
    h = hashlib.sha256()
    for path in sorted(p for p, text in files.items() if is_code(p) and not is_held_back(p, text)):
        h.update(path.encode() + b"\0" + files[path].encode() + b"\0")
    return h.hexdigest()

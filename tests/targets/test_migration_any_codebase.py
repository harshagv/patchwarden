"""The Migration agent's breakage scan and auto-fixes on any PHP codebase, and the Patch agent's version choice.

Expected results come from the PHP migration guides (php.net/manual/en/migration70 ... migration84) and from the
real PHP on this machine: `php -l` decides whether code is valid, and running the code decides what it prints.
docs/TECHNICAL.md (Phase 4) promises file and line references, that WordPress core and polyfilled functions are
skipped, and that automatic fixes "are limited to exact rewrites".

PHP 7 is not installed here, so code that only PHP 7 can run (such as `$s{0}`) is not run before the fix: its
expected output is written by hand from the PHP manual. Code that PHP 8 still runs is run before and after.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from patchwarden.fakes import FakeHost
from patchwarden.migration.scanner import apply_auto_fixes, scan_files
from patchwarden.scanner import demo_sites

from ..support import php_codebases
from ..support.wp_support import PHP, needs_php

FROM, TO = "5.6.40", "8.4.27"  # the widest window, so every rule is active
G70, G80, G81, G82, G83, G84 = (f"https://www.php.net/manual/en/migration{v}.php" for v in (70, 80, 81, 82, 83, 84))


def hits(code: str, frm: str = FROM, to: str = TO, path: str = "src/page.php") -> list[tuple[int, str, str]]:
    return [(h["line"], h["rule"], h["found"]) for h in scan_files({path: code}, frm, to)["hits"]]


def fix_all(files: dict[str, str], frm: str = FROM, to: str = TO) -> dict[str, str]:
    """Auto-fix the way repeated staging runs do: overlapping edits are left for the next run (scanner.py)."""
    files = dict(files)
    for _ in range(5):
        changed, _applied = apply_auto_fixes(files, frm, to)
        if not changed:
            break
        files.update(changed)
    return files


# --- the real PHP -----------------------------------------------------------------------------------------

_RUNNER = r"""<?php
$out = [];
foreach (json_decode(file_get_contents($argv[1]), true) as $id => $file) {
    $notes = [];
    set_error_handler(function ($no, $msg) use (&$notes) {
        if (!($no & (E_DEPRECATED | E_USER_DEPRECATED))) { $notes[] = $msg; }
        return true;
    });
    ob_start();
    $error = null;
    try { (static function () use ($file) { include $file; })(); }
    catch (Throwable $e) { $error = get_class($e) . ': ' . $e->getMessage(); }
    $out[$id] = ['out' => ob_get_clean(), 'error' => $error, 'notes' => $notes];
    restore_error_handler();
}
echo json_encode($out);
"""


def lint(tmp: Path, files: dict[str, str]) -> dict[str, list[str]]:
    """`php -l` over all files in one process: {id: [error or deprecation, ...]}, empty when the file is clean."""
    paths = {}
    for n, (key, text) in enumerate(files.items()):
        p = tmp / f"lint{n}.php"
        p.write_text(text, encoding="utf-8", newline="")
        paths[str(p)] = key
    r = subprocess.run([PHP, "-n", "-d", "display_errors=1", "-d", "log_errors=0", "-d", "error_reporting=-1", "-l",
                        *paths], capture_output=True, text=True, timeout=60, check=False)
    found: dict[str, list[str]] = {key: [] for key in files}
    message = re.compile(r"^(?:PHP )?(\w+(?: error)?):\s+(.*) in (\S+) on line \d+", re.MULTILINE)
    for kind, msg, path in message.findall(r.stdout):
        found[paths[path]].append(f"{kind}: {msg}")
    clean = set(re.findall(r"^No syntax errors detected in (\S+)", r.stdout, re.MULTILINE))
    for path, key in paths.items():
        assert path in clean or found[key], f"php -l said nothing about {key}: {r.stdout[-500:]} {r.stderr[-500:]}"
    return found


def run_php(tmp: Path, files: dict[str, str]) -> dict[str, dict]:
    """Run every file that compiles, in one PHP process: {id: {out, error, notes}}."""
    linted = lint(tmp, files)
    result = {k: {"out": None, "error": v[0], "notes": []} for k, v in linted.items()
              if any("error" in line for line in v)}
    todo = {}
    for n, (key, text) in enumerate((k, t) for k, t in files.items() if k not in result):
        (tmp / f"run{n}.php").write_text(text, encoding="utf-8", newline="")
        todo[key] = str(tmp / f"run{n}.php")
    (tmp / "runner.php").write_text(_RUNNER)
    (tmp / "todo.json").write_text(json.dumps(todo))
    r = subprocess.run([PHP, "-n", str(tmp / "runner.php"), str(tmp / "todo.json")], capture_output=True, text=True,
                       timeout=60, check=False)
    return result | (json.loads(r.stdout) if todo else {})


# --- whole codebases --------------------------------------------------------------------------------------

@pytest.mark.parametrize("cb", php_codebases.ALL, ids=lambda c: c.name)
def test_every_real_breakage_is_found_at_its_file_and_line(cb):
    found = {(h["file"], h["line"], h["rule"])
             for h in scan_files(cb.files, cb.from_version, php_codebases.TO_VERSION)["hits"]}
    assert cb.expected, "fixture without markers"
    assert sorted(cb.expected - found) == [], "breakages the scan missed or put on the wrong line"


@pytest.mark.parametrize("cb", php_codebases.ALL, ids=lambda c: c.name)
def test_no_false_alarm_in_ordinary_code(cb):
    found = {(h["file"], h["line"], h["rule"])
             for h in scan_files(cb.files, cb.from_version, php_codebases.TO_VERSION)["hits"]}
    assert sorted(found - cb.expected) == [], "lines that work on PHP 8.4 (or are WordPress core) were reported"


@needs_php
def test_auto_fixed_codebases_parse_on_current_php(tmp_path):
    """After the automatic fixes, no file may hold a syntax error: every syntax breakage here is auto-fixable."""
    files = {}
    for cb in php_codebases.ALL:
        fixed = fix_all(cb.files, cb.from_version, php_codebases.TO_VERSION)
        files |= {f"{cb.name}:{p}": t for p, t in fixed.items() if p not in cb.core}
    bad = {k: v for k, v in lint(tmp_path, files).items() if any("error" in line for line in v)}
    assert bad == {}


# --- every rule: found, since the right version --------------------------------------------------------------

# rule id: (since, guide, code that triggers it). `since` is the PHP version whose guide lists the change.
RULE_TABLE: dict[str, tuple[tuple[int, int], str, str]] = {
    "mysql_ext": ((7, 0), G70, "mysql_query($q);"),
    "ereg": ((7, 0), G70, "ereg('^a', $s);"),
    "raw_post_data": ((7, 0), G70, "echo $HTTP_RAW_POST_DATA;"),
    "create_function": ((8, 0), G80, "$f = create_function('$a', 'return $a;');"),
    "each": ((8, 0), G80, "list($k, $v) = each($arr);"),
    "magic_quotes": ((8, 0), G80, "$m = get_magic_quotes_gpc();"),
    "money_format": ((8, 0), G80, "echo money_format('%i', 5);"),
    "autoload_fn": ((8, 0), G80, "function __autoload($class) { require $class . '.php'; }"),
    "removed_80_misc": ((8, 0), G80, "echo convert_cyr_string($s, 'k', 'w');"),
    "curly_offset": ((8, 0), G80, "echo $s{0};"),
    "real_cast": ((8, 0), G80, "$n = (real) $s;"),
    "unset_cast": ((8, 0), G80, "$n = (unset) $s;"),
    "php_errormsg": ((8, 0), G80, "echo $php_errormsg;"),
    "define_ci": ((8, 0), G80, "define('LIMIT', 5, true);"),
    "match_keyword": ((8, 0), G80, "function match($a) { return $a; }"),
    "deprecated_81": ((8, 1), G81, "echo strftime('%Y');"),
    "filter_sanitize_string": ((8, 1), G81, "$s = filter_var($s, FILTER_SANITIZE_STRING);"),
    "utf8_encode": ((8, 2), G82, "echo utf8_encode($s);"),
    "dollar_brace_interp": ((8, 2), G82, 'echo "Hi ${name}";'),
    "get_class_noargs": ((8, 3), G83, "class Shape { function name() { return get_class(); } }"),
    "implicit_nullable": ((8, 4), G84, "function show(DateTime $d = null) {}"),
    "imap_unbundled": ((8, 4), G84, "$box = imap_open($host, $user, $pass);"),
    "e_strict": ((8, 4), G84, "error_reporting(E_ALL & ~E_STRICT);"),
    "trigger_user_error": ((8, 4), G84, "trigger_error('stop', E_USER_ERROR);"),
}
LINES = [(5, 6), (7, 0), (7, 1), (7, 2), (7, 3), (7, 4), (8, 0), (8, 1), (8, 2), (8, 3), (8, 4)]


@pytest.mark.parametrize("rule", RULE_TABLE)
def test_rule_applies_exactly_when_the_move_crosses_its_version(rule):
    since, guide, code = RULE_TABLE[rule]
    text = "<?php\n\n" + code + "\n"
    wrong = []
    for i, lo in enumerate(LINES):
        for hi in LINES[i + 1:]:
            found = [h for h in scan_files({"a.php": text}, f"{lo[0]}.{lo[1]}.9", f"{hi[0]}.{hi[1]}.9")["hits"]
                     if h["rule"] == rule]
            if lo < since <= hi:
                if [(h["line"], h["since"]) for h in found] != [(3, f"{since[0]}.{since[1]}")]:
                    wrong.append((lo, hi, "should be reported once, on line 3"))
            elif found:
                wrong.append((lo, hi, "should not be reported"))
    assert wrong == [], guide


@pytest.mark.parametrize("frm,to", [
    ("5.6.40", "8.4.27"), ("5.6.40-0+deb8u12", "8.3.36"), ("7.0.33", "8.4.27"), ("7.4.33", "8.3.36"),
    ("7.4.3-4ubuntu2.29", "8.4.27"), ("8.0.30", "8.5.12"), ("8.1.31", "8.4.27"), ("8.1.2-1ubuntu2.14", "8.3.36"),
    ("8.2.34", "8.4.27"), ("8.2.34", "8.3.36"),
])
def test_a_version_move_reports_exactly_the_changes_between_the_two_versions(frm, to):
    lo, hi = (tuple(int(x) for x in v.split(".")[:2]) for v in (frm, to))
    text = "<?php\n" + "\n".join(code for _since, _guide, code in RULE_TABLE.values()) + "\n"
    found = {r for _line, r, _name in hits(text, frm, to)}
    assert found & set(RULE_TABLE) == {r for r, (since, _g, _c) in RULE_TABLE.items() if lo < since <= hi}


# --- valid code must not be flagged -------------------------------------------------------------------------

# All of these pass `php -l` without a notice (checked below). A site keeps running code like this after a developer
# has worked on staging, and the staging re-scan uses the original from-version, so every rule is active on it.
VALID = {
    "match_expression": "echo match (true) { $x > 1 => 'a', default => 'b' };",
    "arrow_function": "$f = fn (?int $x = null) => $x ?? 0;",
    "attribute": "#[Attribute(Attribute::TARGET_CLASS)]\nclass T1 {}",
    "attribute_named_like_a_removed_function": "#[Split('each')]\nfunction t2() {}",
    "enum": "enum T3: string { case A = 'a'; public static function each(): array { return self::cases(); } }",
    "readonly": "final class T4 { public function __construct(public readonly ?string $n = null) {} }",
    "nowdoc": "$t = <<<'TXT'\neach($a); ${b} $c{0}\nTXT;",
    "flexible_heredoc": "$t = [<<<TXT\n    each(\\$a); it's \"fine\"\n    TXT, 2];\n$u = \"don't\";",
    "heredoc_label_inside_a_word": "$t = <<<EOT\nEOTX each(\\$a);\nEOT_2 split(\nEOT;",
    "nullsafe": "echo $a?->each()?->split(1);",
    "close_tag_in_string": "$s = '?>'; $t = \"?> each(1)\"; echo $s;",
    "close_tag_ends_comment": "// comment ?> each($a) <?php echo 1; # note ?> split(1) <?php echo 2;",
    "close_tag_in_block_comment": "/* ?> each($a); */ echo 1;",
    "short_echo": "?><p>each(1)</p><?= $a ?><?php echo 1;",
    "namespaced_definition_and_call": "namespace App\\Util { function each(array $a) { return $a; } each([1]); }",
    "qualified_call": "echo My\\Lib\\each($a) . namespace\\split($a);",
    "imported_function": "use function My\\Lib\\each;\neach($a);",
    "methods_named_like_removed_functions":
        "class T5 { function each() {} function split() {} static function ereg() {} }\n"
        "(new T5)->each(); (new T5)\n  ->split(); T5::ereg();",
    "method_call_with_space_after_arrow": "$list-> each($x); T5:: split($x);",
    "class_named_like_a_removed_function": "$e = new Each($a);",
    "method_named_match": "class T6 { public function match($uri) { return $uri; } }",
    "method_named_get_class": "class T7 { public function get_class() { return 'c'; } }",
    "own_function_with_imap_prefix": "function imap_helper_label($s) { return $s; }",
    "define_method_with_three_arguments": "$gate->define('edit', 'Policy', true); Gate::define('a', $b, true);",
    "class_body": "class T8 { public $x; private $y = ['a' => 1]; }",
    "control_structures": "if ($x) { echo 1; } foreach ($a as $b) { echo $b; } while ($x) { break; }\n"
                          "switch ($x) { case $y: { echo 1; } } for ($i = 0; $i < $n; $i++) { echo $i; }",
    "closure_use": "$f = function () use ($a, &$b) { return $a; };",
    "variable_variable": "echo $$name; echo ${'a' . $b}; echo $o->{$name};",
    "complex_interpolation": "echo \"{$a['b']} {$o->p->q} {$a[0][1]} $a[0] $o->p\";",
    "escaped_dollar_brace": "echo \"\\${name}\"; echo \"cost: \\${5}\";",
    "brace_expression_interpolation": "const T9 = 'v'; echo \"{${T9}}\";",
    "dollar_brace_in_single_quotes": "echo '${name}'; // \"${name}\"",
    "explicit_nullable": "function t10(?A $a = null, A|null $b = null, null|A $c = null, mixed $d = null, $e = null) {}",
    "mixed_in_other_case": "function t11(Mixed $a = null) {}",
    "default_not_null": "function t12(int $a = 1, array $b = [], string $c = 'null') {}",
    "property_hooks": "class T13 { public string $name { get => ucfirst($this->name); } }",
    "data_after_halt_compiler": "echo 1; __halt_compiler(); each($a); $s{0}; \"${x}",
    "php_functions_with_similar_names": "echo str_split($s)[0], preg_split('/,/', $s)[0], mb_split(',', $s)[0];",
}


@needs_php
def test_the_valid_snippets_really_are_valid(tmp_path):
    assert {k: v for k, v in lint(tmp_path, {k: "<?php\n" + c for k, c in VALID.items()}).items() if v} == {}


@pytest.mark.parametrize("name", VALID)
def test_valid_code_is_not_flagged(name):
    assert hits("<?php\n" + VALID[name]) == []


# --- breakages in other spellings ---------------------------------------------------------------------------

# name: (code, line that breaks, why). php -l on 8.5 confirms each entry in LINT_CONFIRMS.
BREAKS = {
    "offset_on_property": ("class A1 { public $s = 'abc'; function f() {\nreturn $this->s{0};\n} }", 3, G80),
    "offset_on_array_element": ("\necho $row['name']{0};", 3, G80),
    "offset_after_offset": ("\necho $rows{0}{1};", 3, G80),
    "offset_inside_a_string": ("\necho \"{$s{0}}\";", 3, G80),
    "offset_on_static_property": ("\necho A1::$map{0};", 3, G80),
    "interpolated_array_element": ("\necho \"Hi ${row['name']}\";", 3, G82),
    "interpolated_index": ("\necho \"Hi ${row[0]}\";", 3, G82),
    "interpolation_in_heredoc": ("\n$t = <<<EOT\nHi ${name}\nEOT;", 4, G82),
    "nullable_with_capital_null": ("\nfunction b1(array $o = NULL) {}", 3, G84),
    "nullable_union": ("\nfunction b2(int|string $o = null) {}", 3, G84),
    "nullable_qualified_and_by_reference": ("\nfunction b3(\\DateTime &$o = null) {}", 3, G84),
    "nullable_with_attribute": ("\nfunction b4(#[\\SensitiveParameter] string $o = null) {}", 3, G84),
    "nullable_first_on_its_own_line": ("function b5(\n    DateTime $a = null,\n    $b = 1\n) {}", 3, G84),
    "nullable_second_on_its_own_line": ("function b6(\n    $a,\n    DateTime $b = null\n) {}", 4, G84),
    "nullable_closure_and_arrow": ("\n$f = fn (DateTime $o = null) => $o;", 3, G84),
    "call_right_after_double_arrow": ("\n$d = array('name'=>mysql_real_escape_string($n));", 3, G70),
    "call_right_after_colon": ("\n$d = $n ? 1 :each($n);", 3, G80),
    "call_right_after_greater_than": ("\nif ($n>mysql_num_rows($r)) { echo 1; }", 3, G70),
    "call_with_leading_backslash": ("\n\\each($n);", 3, G80),
    "call_in_other_case_and_spacing": ("\nEACH ($n);", 3, G80),
    "imap_with_leading_backslash": ("namespace App;\n$b = \\imap_open('h', 'u', 'p');", 3, G84),
    "case_insensitive_constant_from_a_call": ("\ndefine('BASE', dirname(__FILE__), true);", 3, G80),
    "unset_cast_on_a_call": ("\n$x = (unset) load();", 3, G80),
    "class_named_match": ("\nclass Match {}", 3, G80),
    "code_after_html": ("echo 1; ?>\n<p>it's</p>\n<?php each($a);", 4, G80),
    "call_with_a_same_named_method_elsewhere":
        ("class B7 { public function each($f) { return $f; } }\nwhile (list($k, $v) = each($rows)) { echo $k; }", 3, G80),
}
LINT_CONFIRMS = {"offset_on_property", "offset_on_array_element", "offset_after_offset", "offset_inside_a_string",
                 "offset_on_static_property", "interpolated_array_element", "interpolated_index",
                 "interpolation_in_heredoc", "nullable_with_capital_null", "nullable_union",
                 "nullable_qualified_and_by_reference", "nullable_with_attribute", "nullable_first_on_its_own_line",
                 "nullable_second_on_its_own_line", "nullable_closure_and_arrow", "unset_cast_on_a_call",
                 "class_named_match"}


@needs_php
def test_php_itself_rejects_or_deprecates_the_breaking_snippets(tmp_path):
    result = lint(tmp_path, {k: "<?php\n" + BREAKS[k][0] for k in LINT_CONFIRMS})
    assert [k for k, v in result.items() if not v] == []


@pytest.mark.parametrize("name", BREAKS)
def test_breakage_is_found_however_it_is_written(name):
    code, line, guide = BREAKS[name]
    found = hits("<?php\n" + code)
    assert line in [h[0] for h in found], f"nothing reported on line {line}: {found} ({guide})"


MYSQL = """
affected_rows client_encoding close connect create_db data_seek db_name db_query drop_db errno error
escape_string fetch_array fetch_assoc fetch_field fetch_lengths fetch_object fetch_row field_flags field_len field_name
field_seek field_table field_type free_result get_client_info get_host_info get_proto_info get_server_info info
insert_id list_dbs list_fields list_processes list_tables num_fields num_rows pconnect ping query real_escape_string
result select_db set_charset stat tablename thread_id unbuffered_query
""".split()  # noqa: SIM905 - 48 names, one short block
FAMILIES = {
    # "All ext/mysql functions were removed", migration70.incompatible.php; TECHNICAL.md: "the mysql_* functions"
    "mysql_7.0": ["mysql_" + n for n in MYSQL],
    "ereg_7.0": ["ereg", "eregi", "ereg_replace", "eregi_replace", "split", "spliti", "sql_regcase"],
    # the other functions migration70.incompatible.php names under "Removed functions"
    "other_7.0": ["call_user_method", "call_user_method_array", "set_magic_quotes_runtime", "magic_quotes_runtime",
                  "set_socket_blocking", "mcrypt_generic_end", "mcrypt_ecb", "mcrypt_cbc", "mcrypt_cfb", "mcrypt_ofb",
                  "datefmt_set_timezone_id", "imagepsbbox", "imagepsencodefont", "imagepsextendfont",
                  "imagepsfreefont", "imagepsloadfont", "imagepsslantfont", "imagepstext"],
    # migration80.incompatible.php
    "removed_8.0": ["create_function", "each", "hebrevc", "convert_cyr_string", "money_format", "ezmlm_hash",
                    "restore_include_path", "get_magic_quotes_gpc", "get_magic_quotes_runtime", "fgetss",
                    "read_exif_data", "image2wbmp", "png2wbmp", "jpeg2wbmp", "gmp_random", "imap_header", "ldap_sort",
                    "ldap_control_paged_result", "ldap_control_paged_result_response", "mbregex_encoding", "mbereg",
                    "mberegi", "mbereg_replace", "mberegi_replace", "mbsplit", "mbereg_match", "mbereg_search",
                    "mbereg_search_pos", "mbereg_search_regs", "mbereg_search_init", "mbereg_search_getregs",
                    "mbereg_search_getpos", "mbereg_search_setpos", "oci_internal_debug", "ociinternaldebug",
                    "gzgetss"],
    # migration81.deprecated.php
    "deprecated_8.1": ["strftime", "gmstrftime", "mhash", "mhash_count", "mhash_get_block_size",
                       "mhash_get_hash_name", "mhash_keygen_s2k", "date_sunrise", "date_sunset"],
}


@pytest.mark.parametrize("family", FAMILIES)
def test_every_function_the_guide_names_is_known(family):
    """TECHNICAL.md: the breakage rules "cover the PHP 7.0 -> 8.4 migration guides"."""
    frm, to = {"7.0": ("5.6.40", "7.4.33"), "8.0": ("7.4.33", "8.0.30"), "8.1": ("8.0.30", "8.1.31")}[family[-3:]]
    names = FAMILIES[family]
    lines = {h[0] for h in hits("<?php\n" + "".join(f"{n}($x);\n" for n in names), frm, to)}
    assert [n for i, n in enumerate(names, start=2) if i not in lines] == []


# --- file shapes ------------------------------------------------------------------------------------------

def test_windows_line_endings_keep_the_line_numbers():
    code = "<?php\r\n// each($a)\r\n$t = <<<EOT\r\neach(1)\r\nEOT;\r\neach($a);\r\n$c = $s{0};\r\n"
    assert hits(code) == [(6, "each", "each"), (7, "curly_offset", "${…} offset")]
    fixed = apply_auto_fixes({"a.php": code}, FROM, TO)[0]["a.php"]
    assert fixed == code.replace("$s{0}", "$s[0]")  # nothing else changes, the CRLFs stay


def test_byte_order_mark_and_text_before_the_open_tag():
    assert hits("\ufeff<?php\neach($a);") == [(2, "each", "each")]
    assert hits("#!/usr/bin/env php\n<?php\neach($a);") == [(3, "each", "each")]


def test_latin1_source_decoded_with_replacement_characters():
    raw = "<?php\n// caf\xe9\n$t = 'caf\xe9'; $caf\xe9 = \"d\xe9j\xe0\";\neach($a);\n".encode("latin-1")
    assert hits(raw.decode("utf-8", errors="replace")) == [(4, "each", "each")]


@pytest.mark.parametrize("code", ["", "\n", "just text", "<?php", "<?php ", "<?=", "<?php ?>", "<?php $a = 'no end",
                                  "<?php \"no end ${", "<?php /* no end", "<?php $t = <<<EOT\nno end", "<?php `",
                                  "<?php $a = '\\", "<?php $s{", "<?php function f(A $b = null", "<?php #", "\x00\x01"])
def test_empty_and_broken_files_never_crash_the_scan(code):
    r = scan_files({"broken.php": code, "ok.php": "<?php\neach($a);"}, FROM, TO)
    assert ("ok.php", 2) in [(h["file"], h["line"]) for h in r["hits"]] and r["files_scanned"] == 2
    apply_auto_fixes({"broken.php": code}, FROM, TO)


def test_short_open_tags_are_php():
    """PHP's built-in default is short_open_tag=1 (php.net/manual/en/ini.core.php), and `<? ... ?>` is common in
    PHP 5 code. An XML declaration is not PHP."""
    assert hits("<p>Hi</p>\n<? each($a); ?>\n") == [(2, "each", "each")]
    assert hits('<?xml version="1.0" encoding="each(1)"?>\n<?php echo 1;') == []


@pytest.mark.parametrize("path", ["INDEX.PHP", "lib/Old.Inc", "view/list.PHTML", "guests.module",
                                  "guests.install", "plain.theme", "minimal.profile", "admin/a.php"])
def test_php_files_are_recognised_by_name(path):
    """.install, .theme and .profile are PHP files in every Drupal site (drupal.org: "Naming your module files")."""
    assert [(h["file"], h["line"]) for h in scan_files({path: "<?php\neach($a);"}, FROM, TO)["hits"]] == [(path, 2)]


def test_nested_vendor_folders_are_reported_with_their_full_path():
    path = "app/vendor/acme/lib/vendor/tiny/src/a.php"
    r = scan_files({path: "<?php\neach($a);", "app/vendor/acme/README.md": "<?php each($a);"}, FROM, TO)
    assert [(h["file"], h["line"]) for h in r["hits"]] == [(path, 2)] and r["files_scanned"] == 1


def test_report_never_shows_string_contents():
    """TECHNICAL.md: string literals are blanked out, so a password never reaches a report."""
    code = "<?php\n$l = mysql_connect('h', 'u', 'hunter2-demo'); $t = \"${x} hunter2-demo\";\n"
    assert "hunter2" not in json.dumps(scan_files({"a.php": code}, FROM, TO))


# --- auto-fixes: exact rewrites only ------------------------------------------------------------------------

# name: (code, what it prints, True when PHP 8.5 still runs the original)
FIXES = {
    "interpolation": ("$v = 'X'; echo \"a ${v} b\";", "a X b", True),
    "interpolation_twice": ("$v = 'X'; $w = 'Y'; echo \"${v}${w}\";", "XY", True),
    "interpolation_in_heredoc": ("$v = 'X'; echo <<<EOT\na ${v}\nEOT;", "a X", True),
    "interpolation_escaped": ("$v = 'X'; echo \"\\${v}\";", "${v}", True),
    "interpolation_after_a_dollar_sign": ("$v = 'X'; $X = 'other'; echo \"$${v}\";", "$X", True),
    "interpolation_of_a_named_constant":
        ("const FIX_NAME = 'v'; $v = 'X'; echo \"{${FIX_NAME}}\";", "X", True),
    "nullable_closure": (("$f = function (DateTime $d = null) { return $d ? 'date' : 'none'; };\n"
                          "echo $f(), $f(null), $f(new DateTime());"), "nonenonedate", True),
    "nullable_several": (("$f = function (array $a = null, \\DateTime $b = null, callable $c = null) {\n"
                          "return count(array_filter([$a, $b, $c])); }; echo $f(), $f([1], null, 'trim');"), "02", True),
    "nullable_by_reference": ("$f = function (array &$a = null) { $a = [1]; }; $f($x); echo count($x);", "1", True),
    "nullable_across_lines": ("$f = function (\n    $a,\n    DateTime $b = null\n) { return $b; }; var_dump($f(1));",
                              "NULL\n", True),
    "mixed_in_other_case": ("$f = function (Mixed $a = null) { return $a; }; var_dump($f());", "NULL\n", True),
    "property_hook": ("$o = new class { public string $n { get => 'hook'; } }; echo $o->n;", "hook", True),
    "offset": ("$s = 'abc'; echo $s{0}, $s{strlen($s) - 1};", "ac", False),
    "offset_with_string_key": ("$a = ['k}' => 'v']; echo $a{'k}'};", "v", False),
    "offset_nested": ("$s = 'abc'; $i = [2]; echo $s{$i{0}};", "c", False),
    "offset_chained": ("$a = [['x', 'y']]; echo $a{0}{1};", "y", False),
    "real_cast": ("var_dump((real) '1.5', ( REAL ) 2);", "float(1.5)\nfloat(2)\n", False),
    "unset_cast": ("$x = 5; var_dump((unset) $x); echo $x;", "NULL\n5", False),
    "unset_cast_on_a_property": ("$o = new stdClass; $o->p = 5; var_dump((unset) $o->p);", "NULL\n", False),
    "unset_cast_on_an_element": ("$a = ['k' => 5]; var_dump((unset) $a['k']);", "NULL\n", False),
    "magic_quotes": ("echo get_magic_quotes_gpc() ? 'on' : 'off', \\get_magic_quotes_runtime( ) ? 'on' : 'off';",
                     "offoff", False),
    "magic_quotes_guarded": (("if (function_exists('get_magic_quotes_gpc') && @get_magic_quotes_gpc()) {\n"
                              "echo 'on'; } echo 'end';"), "end", True),
}


@pytest.fixture(scope="module")
def fix_results(tmp_path_factory):
    if PHP is None:
        pytest.skip("PHP is not installed")
    before = {k: "<?php\n" + code for k, (code, _out, _runs) in FIXES.items()}
    after = {k: fix_all({"a.php": text})["a.php"] for k, text in before.items()}
    return {"before": run_php(tmp_path_factory.mktemp("before"), before), "after_text": after,
            "after": run_php(tmp_path_factory.mktemp("after"), after)}


@pytest.mark.parametrize("name", FIXES)
def test_auto_fixed_code_does_the_same_as_before(name, fix_results):
    """TECHNICAL.md: "Automatic fixes are limited to exact rewrites"."""
    _code, expected, runs_before = FIXES[name]
    before, after = fix_results["before"][name], fix_results["after"][name]
    if runs_before:
        assert (before["out"], before["error"]) == (expected, None), "fixture: the original must print this"
    else:
        assert before["error"], "fixture: this code should not run on PHP 8"
    assert after == {"out": expected, "error": None, "notes": []}, fix_results["after_text"][name]


@pytest.mark.parametrize("operand", ["$o->count()", "$o->db->save()", "$callback()", "$rows[next($ids)]"])
def test_unset_cast_on_a_call_is_reported_and_left_to_a_developer(operand):
    """PHP 7 ran the call and then gave null. `null->count()` is a fatal error, and a plain `null` silently drops the
    call and whatever it did, so neither is an "exact rewrite" (TECHNICAL.md): a developer has to decide."""
    code = f"<?php\n\n$x = (unset) {operand};\n"
    found = [h for h in scan_files({"a.php": code}, FROM, TO)["hits"] if h["line"] == 3]
    assert found, "the cast is a syntax error on PHP 8 and must be reported"
    assert fix_all({"a.php": code})["a.php"] == code
    assert [h["auto_fix"] for h in found] == [False] * len(found), "the plan must not call this automatic"


def test_auto_fixes_only_change_what_the_report_listed():
    """The owner approves the report, so staging must not edit places it left out. TECHNICAL.md: functions the site
    already polyfills are skipped."""
    files = {"polyfill.php": "<?php\nif (!function_exists('get_magic_quotes_gpc')) {\n"
                             "    function get_magic_quotes_gpc() { return false; }\n}\n",
             "use.php": "<?php\nif (get_magic_quotes_gpc()) { echo 1; }\n"}
    listed = {(h["file"], h["line"], h["rule"]) for h in scan_files(files, FROM, TO)["hits"]}
    applied = {(a["file"], a["line"], a["rule"]) for a in apply_auto_fixes(files, FROM, TO)[1]}
    assert applied - listed == set()


# --- the version the agents choose ----------------------------------------------------------------------------

def _host_site(client, auth, world, label: str, current: str, available: list[str], files=None) -> int:
    domain = f"{label}{demo_sites.DEMO_SUFFIX}"
    world.hosts[domain] = FakeHost(domain=domain, php_version=current, available_versions=available,
                                   files=files or {"index.php": "<?php echo 1;"}, pages={"/": 200})
    site_id = client.post("/api/sites", json={"domain": domain}, headers=auth).json()["id"]
    r = client.post(f"/api/sites/{site_id}/credentials", json={"kind": "plesk_token", "value": "demo-token-any-site"},
                    headers=auth)
    assert r.status_code == 201, r.text
    return site_id


PATCH_CHOICES = [
    # the newest release on the same line, compared as numbers and not as text
    ("8.4.9", ["8.4.9", "8.4.27", "8.4.100", "8.5.12"], "8.4.100"),
    ("8.3.6-0ubuntu0.24.04.5", ["8.3.36", "8.4.27"], "8.3.36"),
    ("8.5.0", ["8.5.11", "8.5.12"], "8.5.12"),
    ("8.2.10", ["8.2.34", "8.2.35", "8.3.36"], "8.2.35"),
    ("8.4.13", ["8.4.27RC1", "8.4.28RC1", "8.4.27"], "8.4.27"),  # never a release candidate
    ("8.4.13", ["8.4.26", "8.4.27RC1", "8.5.12"], "no_fixed_version"),
    ("8.4.27", ["8.4.27"], "already_patched"),
    ("8.4.30", ["8.4.27", "8.4.30"], "already_patched"),
    ("8.1.31", ["8.1.31", "8.4.27"], "must_migrate"),
    ("7.4.33", ["7.4.33", "8.4.27"], "must_migrate"),
    ("5.6.40", ["8.4.27"], "must_migrate"),
    ("8.4", ["8.4.27"], "version_unreadable"),  # unknown means unknown
    ("ea-php", ["8.4.27"], "version_unreadable"),
    ("9.0.0", ["9.0.1"], "unsupported_version"),
]
MIGRATION_CHOICES = [
    ("5.6.40", ["5.6.40", "8.3.36", "8.4.27", "8.5.12"], "8.4.27"),  # 8.4 first, then 8.3, then 8.5
    ("7.4.33", ["8.3.36", "8.4.9", "8.5.12"], "8.3.36"),
    ("8.2.35", ["8.2.35", "8.5.12"], "8.5.12"),
    ("8.1.2-1ubuntu2.14", ["8.4.27", "8.4.30", "8.4.31RC1"], "8.4.30"),
    ("8.0.30", ["8.0.30", "8.2.35", "8.4.26"], "no_target"),
    ("8.3.6", ["8.3.36", "8.4.27"], "patch_not_migrate"),
    ("7.4", ["8.4.27"], "version_unreadable"),
]


@pytest.mark.parametrize("endpoint,choices", [("patches", PATCH_CHOICES), ("migrations", MIGRATION_CHOICES)],
                         ids=["patch_newest_fixed_release_of_the_same_line", "migration_supported_fixed_target"])
def test_the_agent_picks_the_right_version(client, auth_headers, world, endpoint, choices):
    """docs/TECHNICAL.md, Phase 2 ("the newest release on the same PHP line that has the fix") and Phase 4."""
    wrong = []
    for n, (current, available, expected) in enumerate(choices):
        site_id = _host_site(client, auth_headers, world, f"host{n}", current, available)
        r = client.post(f"/api/{endpoint}", json={"site_id": site_id}, headers=auth_headers)
        got = r.json().get("to_version", r.json().get("error"))
        if got != expected or r.status_code != (201 if expected[0].isdigit() else 409):
            wrong.append((current, available, expected, r.status_code, got))
    assert wrong == []


def test_code_fixed_on_staging_reaches_production_whatever_the_file_is_called(client, auth_headers, world):
    """TECHNICAL.md: promotion deploys "the tested staging code"; only database and config files stay behind. A
    plugin's includes/settings.php is code (a settings page), so either it is promoted, or staging must say it
    cannot be. It must not pass staging and then leave production broken."""
    broken = "<?php\nclass Shop_Settings_Page {\n  public $cb;\n  function init() { $this->cb = %s; }\n}\n"
    path = "wp-content/plugins/shop/includes/settings.php"
    site_id = _host_site(client, auth_headers, world, "anyshop", "7.4.33", ["7.4.33", "8.4.27"], {
        "index.php": "<?php echo 1;", "wp-config.php": "<?php define('DB_NAME', 'demo');",
        path: broken % "create_function('$a', 'return $a;')"})

    def call(what: str) -> dict:
        r = client.post(f"/api/migrations/{mig}/{what}", headers=auth_headers)
        assert r.status_code < 300, r.text
        return client.get(f"/api/migrations/{mig}", headers=auth_headers).json()

    mig = client.post("/api/migrations", json={"site_id": site_id}, headers=auth_headers).json()["id"]
    assert call("staging")["state"] == "staging_failed"
    world.get("staging.anyshop" + demo_sites.DEMO_SUFFIX).files[path] = broken % "function ($a) { return $a; }"
    staged = call("staging")
    if staged["state"] != "staging_passed":
        assert path in json.dumps(staged["staging_report"]["steps"])
        return
    call("signoff")
    done = call("promote")
    assert done["state"] == "promoted", done["promotion"]
    assert "create_function" not in world.get("anyshop" + demo_sites.DEMO_SUFFIX).files[path]

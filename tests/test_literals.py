"""Env mode writes a lookup only where the language takes an expression, and the
sentinel everywhere else. Every secret is made up while the test runs."""

from __future__ import annotations

import random
import string
import sys
import time
from pathlib import Path

import pytest

from credactor.config import Config
from credactor.literals import expression_spots
from credactor.redactor import batch_replace_in_file
from credactor.scanner import scan_file

MARK = 'REDACTED_BY_CREDACTOR'


def made_up(seed: str, size: int) -> str:
    return ''.join(random.Random(seed).choices(string.ascii_letters + string.digits, k=size))


GITHUB = 'gh' + 'p_' + made_up('g', 36)
GITLAB = 'gl' + 'pat-' + made_up('l', 20)


def fix(tmp_path: Path, name: str, text: str) -> str:
    """*text* after --fix-all --replace-with env, with T for the GitHub token and L
    for the GitLab one. A second run must change nothing."""
    path = tmp_path / name
    text = text.replace('<T>', GITHUB).replace('<L>', GITLAB)
    path.write_bytes(text.encode('utf-8'))
    config = Config(no_backup=True, no_color=True, replace_mode='env')
    found = scan_file(str(path), config=config)
    assert found
    assert batch_replace_in_file(str(path), found, config) == (len(found), 0)
    after = path.read_bytes().decode('utf-8')
    assert GITHUB not in after
    assert GITLAB not in after
    assert not scan_file(str(path), config=config)
    return after


REFERENCE = {
    'py': 'os.environ["{}"]',
    'js': 'process.env["{}"]',
    'jsx': 'process.env["{}"]',
    'ts': 'process.env["{}"]',
    'tsx': 'process.env["{}"]',
    'rb': "ENV['{}']",
    'go': 'os.Getenv("{}")',
    'java': 'System.getenv("{}")',
    'kt': 'System.getenv("{}")',
    'php': "getenv('{}')",
}

# Strings in single quotes do not exist in these.
QUOTES = {'go': '"', 'java': '"', 'kt': '"'}

# Places that take a literal only, or where the quotes are part of a longer string.
LITERAL_ONLY = [
    ('py', 'x = "head" "<T>"\n'),
    ('py', 'x = ("head"\n     "<T>")\n'),
    ('py', 'x = ("<T>"\n     "tail")\n'),
    ('py', 'x = "head" \\\n    "<T>"\n'),
    ('py', 'match x:\n    case "<T>":\n        pass\n'),
    ('py', 'match x:\n    case {"k": ["<T>", *_]}:\n        pass\n'),
    ('py', 'x = """\na = "<T>"\n"""\n'),
    ('py', 'def f(x: Literal["<T>"]) -> "<T>": ...\n'),
    ('py', 'x = typing.Literal["<T>"]\n'),
    ('py', 'x = f"{f(\'<T>\')}"\n'),
    ('py', '"<T>"\nfrom __future__ import annotations\n'),
    ('py', 'def f(): return"<T>"\n'),
    ('py', 'print "not Python 3", "a" "<T>"\n'),
    ('py', 'print "not Python 3"\nx = """\na = "<T>"\n"""\n'),
    ('js', 'x = {"<T>": 1};\n'),
    ('js', 'x = {\n  a,\n  "<T>" // note\n  : 1,\n};\n'),
    ('js', 'x = {"<T>"() {}};\n'),
    ('js', 'class A { "<T>" = 1 }\n'),
    ('js', 'x = a ? {"<T>": 1} : 2;\n'),
    ('js', 'import x from "<T>";\n'),
    ('js', 'import "a"\nimport "<T>"\n'),
    ('js', 'export {\n  a\n} from "<T>";\n'),
    ('js', 'const x = require("<T>");\n'),
    ('js', 'switch (x) { case "<T>": f(); }\n'),
    ('js', 'x = `\na = "<T>"\n`;\n'),
    ('js', 'x = `${f("<T>")}`;\n'),
    ('jsx', 'x = <A token="<T>"/>;\n'),
    ('jsx', 'x = (\n  <p>\n    don\'t <A b={1}\n      token="<T>" />\n  </p>\n);\n'),
    ('jsx', 'x = <p>a "<T>"</p>;\n'),
    ('ts', 'type A = "a" | "<T>";\n'),
    ('ts', 'type A = "<T>";\n'),
    ('ts', 'type A = { k: { b: "<T>" } };\n'),
    ('ts', 'let a: "<T>" = b;\n'),
    ('ts', 'let a: Foo["<T>"];\n'),
    ('ts', 'function f(a: "<T>") {}\n'),
    ('ts', 'interface A { k: "<T>"; }\n'),
    ('ts', 'declare class A {\n  "<T>"?: string;\n}\n'),
    ('ts', 'enum A { K = "<T>" }\n'),
    ('ts', 'const a = "<T>" as const;\n'),
    ('ts', 'import a = require("<T>");\n'),
    ('ts', 'let a: Pick<Foo, "<T>"> = b;\n'),
    ('ts', 'interface A extends Omit<\n  B,\n  "<T>"\n> {}\n'),
    ('ts', 'f<A<B>, { k: C; b: "<T>" }>(1);\n'),
    ('ts', 'const a = <A<B, "<T>">>b;\n'),
    ('ts', 'let f: (a: string) => "<T>";\n'),
    ('ts', 'const a = { f(x): "<T>" { return 1; } };\n'),
    ('ts', 'declare module "a" {\n  const b: "<T>";\n}\n'),
    ('tsx', 'x = <A<B> token="<T>" />;\n'),
    ('js', 'switch (x) {\n  case 1:\n    return\n  case "<T>":\n}\n'),
    ('rb', 'x = "head" "<T>"\n'),
    ('rb', 'x = "head" \\\n  "<T>"\n'),
    ('rb', 'x = {"<T>": 1}\n'),
    ('rb', 'x = :"<T>"\n'),
    ('rb', 'x = <<~EOS\n  a = "<T>"\nEOS\n'),
    ('rb', 'x = "a\nb = \'<T>\'\n"\n'),
    ('rb', 'x = %q(a = "<T>")\n'),
    ('rb', 'x = "#{f("<T>")}"\n'),
    ('rb', 'case x\nin {a: "<T>"} then 1\nend\n'),
    ('rb', 'f if x in ["<T>", *]\n'),
    ('rb', 'x = /\n  a = "<T>"\n/x\n'),
    ('go', 'const T = "<T>"\n'),
    ('go', 'package require\n\nimport (\n\t"<T>"\n)\n'),
    ('go', 'switch x {\ncase 1:\n\treturn\ncase "<T>":\n}\n'),
    ('go', 'var x [len("<T>")]int\n'),
    ('go', 'const (\n\tA = 1\n\tT = "<T>"\n)\n'),
    ('go', 'import (\n\ta "<T>"\n)\n'),
    ('go', 'type A struct {\n\tB string "<T>"\n}\n'),
    ('go', 'var x = `\na = "<T>"\n`\n'),
    ('go', 'switch x {\ncase "a", "<T>":\n}\n'),
    ('java', '@A("<T>") class B {}\n'),
    ('java', '@A(k = {"a", "<T>"}) class B {}\n'),
    ('java', 'class A { static final String T = "<T>"; @B(T) int x; }\n'),
    ('java', 'class A { final String T = "<T>"; final String U = "a" + T; @B(U) int x; }\n'),
    ('java', 'class A { static final String S = "a", T = "<T>"; @B(T) int x; }\n'),
    ('java', 'class A { static final String T = ("<T>"); @B(T) int x; }\n'),
    ('java', '@interface A { String[] k() default {"<T>"}; }\n'),
    ('java', 'class A { void f() { switch (x) { case "<T>": g(); } } }\n'),
    ('java', 'class A { String x = """\n  a = "<T>"\n  """; }\n'),
    ('java', '@interface A { String k() default "<T>"; }\n'),
    ('kt', 'const val T = "<T>"\n'),
    ('kt', '@A("<T>") class B\n'),
    ('kt', '@A<B>("<T>") class C\n'),
    ('kt', 'annotation class A(val t: String = "<T>")\n'),
    ('kt', 'val x = from\nconst val T = "<T>"\n'),
    ('kt', 'val x = """\n  a = "<T>"\n"""\n'),
    ('php', '<?php\nconst T = "<T>";\n'),
    ('php', '<?php\nclass A { private ?string $t = "<T>"; }\n'),
    ('php', '<?php\nclass A { function f() {} public $t = ["a" => "<T>"]; }\n'),
    ('php', '<?php\nfunction f($t = "<T>") {}\n'),
    ('php', '<?php\n$f = function &($t = "<T>") {};\n'),
    ('php', '<?xml version="1.0" token="<T>"?>\n<?php $x = 1;\n'),
    ('php', '<p title="<T>"></p>\n'),
    ('php', '<?php\nenum A: string { case B = "<T>"; }\n'),
    ('php', '<?php\n#[A("<T>")]\nclass B {}\n'),
    ('php', '<?php\n$x = <<<EOT\na = "<T>"\nEOT;\n'),
    ('php', '<p title="<T>">don\'t</p>\n<?php $x = 1; ?>\n'),
]

# Places that take an expression. {} is where the reference is written.
EXPRESSION = [
    ('py', 'é = "ü"; x = {}\n'),
    ('py', 'x = f(a={}, b="c")\n'),
    ('py', 'x = "a" + {}\n'),
    ('py', 'x = (  # note\n    {}\n)\n'),
    ('py', 'class A:\n    """Text."""\n    t: str = {}\n'),
    ('py', 'print "not Python 3"\nx = ["a", {}]\n'),
    ('js', 'x = [{}, "b"];\n'),
    ('js', 'module.exports = {{\n  "token": {},\n  "b": "c"\n}}\n'),
    ('js', 'f("a", {{headers: {{"X-Token": {}}}}})\n'),
    ('js', 'x = a ? {} : "b";\n'),
    ('js', 'x = a ? "b" : {};\n'),
    ('js', 'x = a || {};\n'),
    ('js', 'x = "a"\n  + {}\n'),
    ('js', 'export default {{ token: {} }}\n'),
    ('js', 'switch (x) {{ case 1: y = {}; }}\n'),
    ('js', "// don't `\nx = {} // it's\ny = 1\n"),
    ('js', 'x = /[\'"`]/;\ny = {};\n'),
    ('js', 'x = a++ / 2; y = {}; z = "/"\n'),
    ('js', 'x = `a ${{b ? `c` : "d"}} e`;\ny = {};\n'),
    ('jsx', 'x = <A token={{{}}}/>;\n'),
    ('jsx', "x = <p>it's `</p>;\ny = {};\n"),
    ('jsx', 'x = (\n  <>\n    <A b={{{{ token: {} }}}} />\n  </>\n);\n'),
    ('ts', 'const a: Foo = {{ token: {} }};\n'),
    ('ts', 'class A {{\n  private token: string = {}\n}}\n'),
    ('ts', 'function f(): {{ a: string }} {{\n  return {};\n}}\n'),
    ('ts', 'type A = "a"\nconst b = {}\n'),
    ('ts', 'const f = <U>(x: U) => x;\nconst b = {};\n'),
    ('ts', 'export type A = B<C>\n\nconst b: D = {{\n  token: {},\n}}\n'),
    ('ts', 'const a = {{ f: (x): B => 1, token: {} }};\n'),
    ('ts', 'const f = (a: B<C>): D => {};\n'),
    ('ts', 'if (i < n && f({})) {{}}\n'),
    ('js', 'const a = b.require({});\n'),
    ('tsx', 'const [a, b] = useState<string>({});\n'),
    ('rb', 'x = {{token: {}}}\n'),
    ('rb', 'x = {{token:{}}}\n'),
    ('rb', 'x = {{"a" => {}}}\n'),
    ('rb', 'f {}, 1\n'),
    ('rb', 'x = {{:/ => {}, :+ => 1}}\n'),
    ('rb', 'if x in [1, *] then y = {} end\n'),
    ('rb', 'for a in [{}] do end\n'),
    ('rb', 'def t\n  {}\nend\n'),
    ('rb', "x = %w[don't]\ny = f(<<~A, 1)\n  don't\nA\nz = {}\n"),
    ('rb', 'x = "a#{{h["b"]}}\'"\ny = {}\n'),
    ('go', 'const A = 1\n\nvar t = {}\n'),
    ('go', 'var t = map[string]string{{"token": {}}}\n'),
    ('go', "func f() string {{\n\tr := '\"'\n\t_ = r\n\treturn {}\n}}\n"),
    ('java', 'class A {{ static final String T = {}; }}\n'),
    ('java', 'class A {{ @B("x") String t = "a" + {}; }}\n'),
    ('java', 'class A {{ String[] t = {{{}, "b"}}; }}\n'),
    ('kt', 'val t = x ?: {}\n'),
    ('kt', 'val t = mapOf("token" to {})\n'),
    ('php', '<?php\nclass A {{ public function f() {{ $t = {}; }} }}\n'),
    ('php', '<?php\n$x = ["a" => {}];\n'),
    ('php', '<?php\nstatic::$t = {};\n'),
    ('php', '<p>don\'t</p>\n<?php $x = "a" . {}; ?>\n'),
    ('php', '$x = {};\n'),
]


@pytest.mark.parametrize(('ext', 'text'), LITERAL_ONLY)
def test_only_the_value_changes_where_a_literal_has_to_stay(tmp_path, ext, text):
    after = fix(tmp_path, f'a.{ext}', text)
    assert after == text.replace('<T>', MARK)
    if ext == 'py' and 'not Python 3' not in text:
        compile(after, 'a.py', 'exec', dont_inherit=True)


@pytest.mark.parametrize(
    ('ext', 'text', 'quote'), [(e, t, q) for e, t in EXPRESSION for q in QUOTES.get(e, '"\'')]
)
def test_a_literal_that_is_a_value_becomes_a_reference(tmp_path, ext, text, quote):
    after = fix(tmp_path, f'a.{ext}', text.format(f'{quote}<T>{quote}'))
    before, behind = text.format('<T>').split('<T>')
    assert after.startswith(before)
    assert after.endswith(behind)
    written = after[len(before) : len(after) - len(behind)]
    head, tail = REFERENCE[ext].split('{}')
    assert written.startswith(head)
    assert written.endswith(tail)
    if ext == 'py' and 'not Python 3' not in text:
        compile(after, 'a.py', 'exec', dont_inherit=True)


@pytest.mark.parametrize(
    ('ext', 'quote'), [(e, q) for e in REFERENCE for q in QUOTES.get(e, '"\'')]
)
def test_two_secrets_on_one_line_both_become_references(tmp_path, ext, quote):
    text = f'x = [{quote}<T>{quote}, {quote}<L>{quote}]'
    text = {'php': '<?php $', 'go': 'var '}.get(ext, '') + text + ';\n'
    after = fix(tmp_path, f'a.{ext}', text)
    refs = [REFERENCE[ext].format(name) for name in ('GITHUB_TOKEN', 'GITLAB_TOKEN')]
    assert after == text.replace(f'{quote}<T>{quote}', refs[0]).replace(
        f'{quote}<L>{quote}', refs[1]
    )


def test_a_reference_moves_with_the_text_in_front_of_it(tmp_path):
    after = fix(tmp_path, 'a.js', 'f("a <L> b", "<T>", {"<L>": "<T>"});\n')
    ref = 'process.env["GITHUB_TOKEN"]'
    assert after == f'f("a {MARK} b", {ref}, {{"{MARK}": {ref}}});\n'


@pytest.mark.parametrize(
    'text',
    [
        'import a from "a"\nimport { b } from "./b"\n\n(async () => {\n  const k = {T}\n})()\n',
        'import a from "a"\n[1].map(() => { const k = {T} })\n',
        'function f({ type, k = {T} }) { return k; }\n',
        'if (bad) throw {T};\n',
    ],
)
def test_expression_in_javascript(tmp_path, text):
    after = fix(tmp_path, 'a.js', text.replace('{T}', '"<T>"'))
    assert after == text.replace('{T}', 'process.env["GITHUB_TOKEN"]')


@pytest.mark.parametrize(
    ('start', 'end'),
    [
        ("<<-'END-SQL'", 'END-SQL'),
        ('<<"MY DOC"', 'MY DOC'),
        ('<<sql', 'sql'),
        ('<<EOT1', 'EOT1'),
        ('f(<<eos, 1)', 'eos'),
        ('puts <<Eos', 'Eos'),
    ],
)
def test_ruby_heredoc_with_another_tag(tmp_path, start, end):
    text = f'x = {start}\nk = "<T>"\n{end}\ny = "<L>"\n'
    after = fix(tmp_path, 'a.rb', text)
    assert after == f'x = {start}\nk = "{MARK}"\n{end}\ny = ENV[\'GITLAB_TOKEN\']\n'


@pytest.mark.parametrize('line', ['list <<item', 'list <<"first line"', 'list<<"a"'])
def test_ruby_append_is_no_heredoc(tmp_path, line):
    after = fix(tmp_path, 'a.rb', line + '\nk = "<T>"\n')
    assert after == line + "\nk = ENV['GITHUB_TOKEN']\n"


def test_ruby_heredoc_with_windows_line_ends(tmp_path):
    after = fix(tmp_path, 'a.rb', 'x = <<eos\r\nk = "<T>"\r\neos\r\n')
    assert after == f'x = <<eos\r\nk = "{MARK}"\r\neos\r\n'


@pytest.mark.parametrize('end', ['\r\n', '\r'])
def test_other_line_ends(tmp_path, end):
    text = 'x = """\na = "<T>"\n"""\ny = "<L>"\n'.replace('\n', end)
    after = fix(tmp_path, 'a.py', text)
    assert f'a = "{MARK}"{end}' in after
    assert after.endswith(f'y = os.environ["GITLAB_TOKEN"]{end}')


@pytest.mark.parametrize(
    'text',
    [
        'x = "v"\0',
        'x = "v"\udcff',
        'x = ' + '(' * 100_000,
        'x = ' + '-' * 100_000 + '1',
        'x = ' + '"a" + ' * 100_000 + '"b"',
    ],
)
def test_python_that_the_parser_refuses(text):
    lines = ['y = "v"\n', text]
    assert expression_spots(lines, 'a.py', {'v'})[0] == [(4, 7)]


def test_text_that_is_not_read_to_its_end_names_nothing():
    lines = ['x = "v";\n', 'y = `never closed\n']
    assert expression_spots(lines[:1], 'a.js', {'v'}) == {0: [(4, 7)]}
    assert expression_spots(lines, 'a.js', {'v'}) == {}


def test_a_very_long_file_gets_the_sentinel(tmp_path):
    text = 'x = "v"\n' + '#' * 2_000_000
    assert expression_spots(text.splitlines(True), 'a.py', {'v'}) == {}


@pytest.mark.parametrize('piece', ['{', '=/[ ', '=<a ', '`${', '"#{', '`a` ', 'a ? b : ', '@'])
def test_time_grows_with_the_length_only(piece):
    ext = 'rb' if piece in ('"#{', '@') else 'js'
    start = time.perf_counter()
    expression_spots([piece * (300_000 // len(piece))], f'a.{ext}', {'v'})
    assert time.perf_counter() - start < (30 if sys.platform == 'win32' else 15)

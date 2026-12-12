"""Static policy checks over the sources (nothing here executes plugin code)."""

import ast
import io
import sys
import tokenize
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = next(p.parent for p in ROOT.glob("*/plugin.py"))
SOURCES = sorted(PACKAGE.rglob("*.py"))
CORE = [p for p in SOURCES if "core" in p.relative_to(PACKAGE).parts]
ENTRY = ROOT / "__init__.py"
TOOLS = sorted((ROOT / "tools").glob("*.py"))
TESTS = sorted((ROOT / "tests").rglob("*.py"))
LOCAL_NAMES = {PACKAGE.name} | {p.stem for p in SOURCES} | {"core"}
# No "tempfile": the core does not write files (the plugin's storage module does).  "threading" only for the lock
# of the lazily loaded interface catalog.
CORE_STDLIB = {"__future__", "collections", "contextlib", "dataclasses", "functools", "gzip", "io", "itertools", "json",
               "math", "os", "re", "string", "struct", "threading", "types", "typing", "uuid", "zlib"}
FORBIDDEN_MODULES = {"subprocess", "socket", "urllib", "http", "ftplib", "smtplib", "telnetlib", "ctypes", "pickle",
                     "marshal", "shelve", "requests", "multiprocessing", "webbrowser", "tomllib", "asyncio", "ssl"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
FORBIDDEN_ATTRIBUTE_CALLS = {("os", "system"), ("os", "popen"), ("os", "startfile"), ("os", "remove"), ("os", "unlink"),
                             ("os", "fork"), ("os", "rmdir"), ("os", "removedirs"), ("shutil", "rmtree")}
FORBIDDEN_TYPING = {"Self", "override", "TypeAliasType", "ReadOnly", "TypeIs", "LiteralString", "Never", "Unpack"}
POST_310_NODES = {"TryStar", "TypeAlias", "TypeVar", "ParamSpec", "TypeVarTuple"}


def parse(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))


def imports(tree):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, 0, alias.name
        elif isinstance(node, ast.ImportFrom):
            yield node, node.level, node.module or ""


def _rel(path):
    return str(path.relative_to(ROOT))


@pytest.mark.parametrize("path", SOURCES + [ENTRY] + TOOLS + TESTS, ids=_rel)
def test_sources_parse_with_python_3_10_grammar(path):
    tree = parse(path)
    assert not [type(n).__name__ for n in ast.walk(tree) if type(n).__name__ in POST_310_NODES]


@pytest.mark.parametrize("path", [p for p in SOURCES + TOOLS if p.name != "__init__.py"], ids=_rel)
def test_future_annotations(path):
    tree = parse(path)
    assert any(isinstance(n, ast.ImportFrom) and n.module == "__future__" and
               any(a.name == "annotations" for a in n.names) for n in tree.body)


@pytest.mark.parametrize("path", CORE, ids=_rel)
def test_core_is_binary_ninja_free_and_stdlib_only(path):
    for _node, level, module in imports(parse(path)):
        top = module.split(".")[0]
        assert "binaryninja" not in module, f"{path.name} imports {module}"
        if level == 0:
            assert top in CORE_STDLIB, f"{path.name} imports {module}"
    # binaryninja:// is the URL scheme of report links, not a module.
    text = path.read_text(encoding="utf-8").replace("Binary Ninja", "").replace("binaryninja://", "")
    assert "binaryninja" not in text


@pytest.mark.parametrize("path", SOURCES + [ENTRY], ids=_rel)
def test_package_internal_imports_are_relative(path):
    for _node, level, module in imports(parse(path)):
        if level == 0:
            assert module.split(".")[0] not in LOCAL_NAMES, f"{path.name}: absolute import of {module}"


def test_package_name_is_not_hard_coded():
    for path in SOURCES + [ENTRY] + TOOLS:
        text = path.read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                assert f"{PACKAGE.name}." not in node.value or path in TOOLS, (path, node.value)


def test_only_the_adapter_and_plugin_import_binary_ninja():
    importers = sorted(p.name for p in SOURCES
                       if any(m.split(".")[0] == "binaryninja" for _n, _l, m in imports(parse(p))))
    assert importers == ["bn_adapter.py", "plugin.py"]


def test_entry_point_shape():
    tree = parse(ENTRY)
    [try_node] = tree.body
    assert isinstance(try_node, ast.Try)
    [handler] = try_node.handlers
    assert isinstance(handler.type, ast.Name) and handler.type.id == "ImportError"
    first, second = try_node.body[:2]
    assert isinstance(first, ast.ImportFrom) and first.level == 1 and first.module == f"{PACKAGE.name}.plugin"
    assert [(a.name, a.asname) for a in first.names] == [("register", "_r")]
    assert isinstance(second, ast.Expr) and isinstance(second.value, ast.Call) and second.value.func.id == "_r"


@pytest.mark.parametrize("path", SOURCES + [ENTRY] + TOOLS, ids=_rel)
def test_no_dangerous_code(path):
    tree = parse(path)
    for _node, _level, module in imports(tree):
        assert module.split(".")[0] not in FORBIDDEN_MODULES, f"{path.name} imports {module}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in FORBIDDEN_CALLS, f"{path.name} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                assert (func.value.id, func.attr) not in FORBIDDEN_ATTRIBUTE_CALLS, f"{path.name} calls {func.attr}"
                assert not (func.value.id == "os" and func.attr.startswith(("exec", "spawn")))
                assert not (func.value.id == "pickle")
        if isinstance(node, ast.ImportFrom) and node.module == "typing":
            assert not {a.name for a in node.names} & FORBIDDEN_TYPING
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) != ("datetime", "UTC")
            assert not (node.value.id == "typing" and node.attr in FORBIDDEN_TYPING)
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}


def _quote(token_text):
    return token_text.lstrip("rRbBuUfF")[:1]


@pytest.mark.skipif(not hasattr(tokenize, "FSTRING_START"),
                    reason="Python < 3.12 already refuses to compile PEP 701 f-strings")
@pytest.mark.parametrize("path", SOURCES + TOOLS + TESTS + [ENTRY], ids=_rel)
def test_fstrings_are_python_3_10_compatible(path):
    """No PEP 701 f-strings: no reused quote character or backslash inside a replacement field."""
    problems = []
    quotes = []
    for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
        if token.type == tokenize.FSTRING_START:
            if quotes and _quote(token.string) == quotes[-1]:
                problems.append((token.start, token.string))
            quotes.append(_quote(token.string))
        elif token.type == tokenize.FSTRING_END and quotes:
            quotes.pop()
        elif quotes and token.type == tokenize.STRING:
            if _quote(token.string) == quotes[-1] or "\\" in token.string:
                problems.append((token.start, token.string))
    assert not problems, problems


def test_no_mutable_module_state_in_core():
    """Module-level names in core are constants, functions, classes or read-only mappings."""
    # InterfaceCatalog and ApiCatalog are read-only mappings that load the bundled data on first use.
    allowed_calls = {"frozenset", "MappingProxyType", "re.compile", "struct.Struct", "GUID", "_derive", "range",
                     "bytes.fromhex", "_struct", "FallbackType", "InterfaceCatalog", "ApiCatalog"}
    for path in CORE:
        for node in parse(path).body:
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            value = node.value
            if value is None or isinstance(value, (ast.Constant, ast.Tuple, ast.Name, ast.Attribute, ast.BinOp,
                                                   ast.Subscript)):
                continue
            if isinstance(value, ast.UnaryOp) and isinstance(value.operand, ast.Constant):  # -1
                continue
            if isinstance(value, ast.Call):
                name = ast.unparse(value.func)
                assert name in allowed_calls, f"{path.name}: {ast.unparse(node)[:80]}"
                continue
            if isinstance(value, ast.List):
                targets = [t.id for t in (node.targets if isinstance(node, ast.Assign) else [node.target])]
                assert targets == ["__all__"], f"{path.name}: module-level list {targets}"
                continue
            raise AssertionError(f"{path.name}: unexpected module-level value {ast.unparse(node)[:80]}")


def test_python_version_floor_is_documented():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "testpaths" in pyproject
    assert sys.version_info >= (3, 10)


FILE_WRITING_CALLS = {("os", "replace"), ("os", "rename"), ("os", "fdopen"), ("os", "fsync"), ("os", "makedirs"),
                      ("os", "mkdir")}


FILE_OPENING_ATTRIBUTES = {"open", "read_bytes", "read_text", "write_bytes", "write_text", "listdir", "scandir", "walk",
                           "iterdir", "glob", "rglob"}


def test_core_reads_only_its_bundled_data_files():
    """The core opens exactly one kind of file: ``data/<name>`` of its own package (database.read_bundled_file).

    User database files are read and written by the plugin's storage module, outside the core."""
    opened = []
    for path in CORE:
        tree = parse(path)
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        inside = {id(node): func.name for func in functions for node in ast.walk(func)}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id == "open":
                opened.append((path.name, inside.get(id(node)), ast.unparse(node.args[0]) if node.args else None))
            if isinstance(func, ast.Attribute) and func.attr in FILE_OPENING_ATTRIBUTES:
                opened.append((path.name, inside.get(id(node)), ast.unparse(func)))
    assert opened == [("database.py", "read_bundled_file", "data_path(name)")]


@pytest.mark.parametrize("path", CORE, ids=_rel)
def test_core_writes_no_files(path):
    """The core reads its bundled data but never writes, renames or creates files."""
    for node in ast.walk(parse(path)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            assert (func.value.id, func.attr) not in FILE_WRITING_CALLS, f"{path.name} calls os.{func.attr}"
        if isinstance(func, ast.Name) and func.id == "open":
            mode = node.args[1] if len(node.args) > 1 else next(
                (k.value for k in node.keywords if k.arg == "mode"), None)
            assert isinstance(mode, ast.Constant) and set(str(mode.value)) <= set("rb"), f"{path.name} writes a file"


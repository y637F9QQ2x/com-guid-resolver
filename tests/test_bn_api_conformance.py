"""Keep the fake Binary Ninja API honest: compare it with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The test is skipped when no installation is found;
set ``BN_PYTHON_API`` to the directory that contains ``binaryninja/`` to point
it at a specific installation.
"""

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["get_text_line_input", "get_choice_input", "get_open_filename_input",
                       "get_save_filename_input", "show_message_box", "show_markdown_report",
                       "show_plain_text_report"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address", "register_for_range",
                                     "register_for_function"],
    ("settings.py", "Settings"): ["register_group", "register_setting", "contains", "keys", "get_bool",
                                  "get_double", "get_integer", "get_string", "get_string_list", "set_bool",
                                  "set_double", "set_integer", "set_string", "set_string_list"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "get_comment_at", "set_comment_at", "get_symbol_at",
                                      "get_symbols_by_name", "get_symbols_of_type", "define_user_symbol",
                                      "get_code_refs", "get_data_refs", "get_function_at", "get_functions_containing",
                                      "get_data_var_at", "define_user_data_var", "get_type_by_name",
                                      "import_library_type", "parse_types_from_string", "parse_type_string",
                                      "define_user_type", "store_metadata", "query_metadata", "undoable_transaction",
                                      "begin_undo_actions", "commit_undo_actions", "update_analysis",
                                      "show_markdown_report", "show_plain_text_report", "is_valid_offset",
                                      "get_segment_at", "get_strings", "create_tag_type", "get_tag_type",
                                      "remove_tag_type", "add_tag", "undefine_user_symbol", "undefine_user_data_var",
                                      "remove_metadata", "revert_undo_actions"],
    ("function.py", "Function"): ["get_comment_at", "set_comment_at", "create_user_var", "is_var_user_defined",
                                  "set_user_type", "delete_user_var", "add_tag", "remove_user_address_tags_of_type",
                                  "get_tags_at"],
    ("platform.py", "Platform"): ["get_type_by_name"],
    ("types.py", "Symbol"): ["__init__"],
    ("types.py", "Type"): ["array"],
    ("mediumlevelil.py", "MediumLevelILFunction"): ["get_var_definitions", "__getitem__"],
    ("typelibrary.py", "TypeLibrary"): ["get_named_type"],
}
# Attributes read by the plugin: properties, methods, class attributes or dataclass fields (inherited ones too).
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "length", "arch", "platform", "file", "segments",
                                      "address_comments", "functions", "type_libraries"],
    ("binaryview.py", "StringReference"): ["value", "start", "length", "type"],
    ("filemetadata.py", "FileMetadata"): ["filename", "session_id"],
    ("binaryview.py", "Segment"): ["start", "end", "length", "executable", "readable", "writable"],
    ("binaryview.py", "DataVariable"): ["address", "type", "auto_discovered"],
    ("binaryview.py", "Tag"): ["type", "data"],
    ("binaryview.py", "TagType"): ["name"],
    ("binaryview.py", "ReferenceSource"): ["function", "arch", "address"],
    ("function.py", "Function"): ["start", "name", "arch", "view", "mlil", "vars", "is_thunk", "parameter_vars",
                                  "has_user_type", "comments"],
    ("mediumlevelil.py", "MediumLevelILFunction"): ["instructions", "basic_blocks"],
    ("mediumlevelil.py", "MediumLevelILInstruction"): ["operation", "address", "value", "instr_index",
                                                       "il_basic_block", "size", "expr_type"],
    ("mediumlevelil.py", "MediumLevelILCall"): ["dest", "params", "output"],
    ("mediumlevelil.py", "MediumLevelILSetVar"): ["dest", "src"],
    ("mediumlevelil.py", "MediumLevelILSetVarField"): ["dest", "offset", "src"],
    ("mediumlevelil.py", "MediumLevelILStore"): ["dest", "src"],
    ("mediumlevelil.py", "MediumLevelILIf"): ["condition"],
    ("mediumlevelil.py", "MediumLevelILCmpE"): ["left", "right"],
    ("mediumlevelil.py", "MediumLevelILAdd"): ["left", "right"],
    ("basicblock.py", "BasicBlock"): ["start", "end", "immediate_dominator", "dominators"],
    ("mediumlevelil.py", "MediumLevelILTailcall"): ["dest", "params"],
    ("mediumlevelil.py", "MediumLevelILCallUntyped"): ["dest", "params"],
    ("mediumlevelil.py", "MediumLevelILConstPtr"): ["constant"],
    ("mediumlevelil.py", "MediumLevelILConst"): ["constant"],
    ("mediumlevelil.py", "MediumLevelILImport"): ["constant"],
    ("mediumlevelil.py", "MediumLevelILExternPtr"): ["constant", "offset"],
    ("mediumlevelil.py", "MediumLevelILAddressOf"): ["src"],
    ("mediumlevelil.py", "MediumLevelILAddressOfField"): ["src", "offset"],
    ("mediumlevelil.py", "MediumLevelILLoad"): ["src"],
    ("mediumlevelil.py", "MediumLevelILLoadStruct"): ["src", "offset"],
    ("mediumlevelil.py", "MediumLevelILVar"): ["src"],
    ("variable.py", "Variable"): ["name", "type", "identifier", "storage", "source_type"],
    ("variable.py", "RegisterValue"): ["type", "value"],
    ("types.py", "CoreSymbol"): ["name", "raw_name", "address", "auto", "type"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled", "finished", "can_cancel"],
    ("platform.py", "Platform"): ["types"],
    ("architecture.py", "Architecture"): ["name", "address_size"],
    ("typeparser.py", "BasicTypeParserResult"): ["types"],
}
ENUMS = ["MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "SegmentFlag", "SectionSemantics",
         "SettingsScope", "SymbolType", "MediumLevelILOperation", "RegisterValueType", "HighlightStandardColor",
         "VariableSourceType", "StringType"]
# Names the plugin reads as ``binaryninja.<name>``.
EXPORTED = ["log_debug", "log_info", "log_warn", "log_error", "core_ui_enabled", "get_text_line_input",
            "get_choice_input", "show_message_box", "show_markdown_report", "PluginCommand", "Settings",
            "BackgroundTaskThread", "MessageBoxIcon", "MessageBoxButtonSet", "SymbolType", "Symbol",
            "MediumLevelILOperation", "RegisterValueType", "MessageBoxButtonResult", "VariableSourceType", "Type",
            "SettingsScope", "get_save_filename_input"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


def _defines(tree, cls_name, attribute, depth=0):
    """True if ``cls_name`` (or a base class from the same module) defines ``attribute``."""
    try:
        cls = _class(tree, cls_name)
    except StopIteration:
        return False
    for node in cls.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == attribute:
            return True
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == attribute:
            return True
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == attribute for t in node.targets):
            return True
    if depth > 6:
        return False
    for base in cls.bases:
        name = base.id if isinstance(base, ast.Name) else getattr(base, "attr", None)
        if name and _defines(tree, name, attribute, depth + 1):
            return True
    return False


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    assert params == _real_params(real)


@pytest.mark.parametrize("module, cls, name",
                         [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    assert _defines(_tree(module), cls, name), f"{cls}.{name} is not defined by the real API"


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _star_exports(module):
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


@functools.lru_cache(maxsize=None)
def _exported_names():
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and \
                (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


@pytest.mark.parametrize("name", EXPORTED)
def test_names_are_exported_by_the_package(name):
    assert name in _exported_names(), f"binaryninja.{name} is not exported"
    assert hasattr(fake, name)

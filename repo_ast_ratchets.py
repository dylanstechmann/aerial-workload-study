#!/usr/bin/env python3
"""Pure-stdlib static AST ratchets for Python 3.9 portability and hygiene enforcement.

Pure Python standard library (Python 3.9-3.13 compatible). Provides the shared
scoped CFG visitor base (:class:`ScopedAstVisitorBase`) and all four static
AST auditors consumed by :mod:`repo_integrity_audit`:

- :func:`parse_python39_ast` / :func:`audit_python39_ast_tree` /
  :func:`audit_python39_ast_source`
- :func:`audit_cross_module_private_imports_tree` /
  :func:`audit_cross_module_private_imports_source`
- :func:`audit_no_node_eval_calls_tree` /
  :func:`audit_no_node_eval_calls_source`
- :func:`audit_cli_hygiene_ast_tree` /
  :func:`audit_cli_hygiene_ast_source`

This module has zero dependency on :mod:`repo_integrity_audit` and exports
public symbols for every cross-module reference.

AI-assisted personal hobby and learning prototype (agent-run; owner review
pending). Synthetic offline bookkeeping only — never authorizes flight,
robotics, construction, site use, or closure of any ``BG-001..015`` human gate.
"""

from __future__ import annotations

import ast
import functools
from pathlib import Path
import re
from typing import Any, Final, Sequence

# Python 3.10+ runtime symbols/modules that parse under feature_version=(3, 9)
# but raise ImportError/AttributeError/TypeError on Python 3.9.
PY310_PLUS_MODULES: Final[frozenset[str]] = frozenset({"tomllib", "annotationlib"})
PY310_PLUS_TYPING_NAMES: Final[frozenset[str]] = frozenset(
    {
        "Concatenate",
        "LiteralString",
        "Never",
        "NotRequired",
        "ParamSpec",
        "ReadOnly",
        "Required",
        "Self",
        "TypeAlias",
        "TypeGuard",
        "TypeIs",
        "Unpack",
        "assert_never",
        "dataclass_transform",
        "override",
        "reveal_type",
    }
)
PY310_PLUS_ITERTOOLS_NAMES: Final[frozenset[str]] = frozenset({"pairwise", "batched"})
PY310_PLUS_DATETIME_NAMES: Final[frozenset[str]] = frozenset({"UTC"})
PY310_PLUS_OS_NAMES: Final[frozenset[str]] = frozenset({"process_cpu_count"})
PY310_PLUS_SYS_NAMES: Final[frozenset[str]] = frozenset(
    {"monitoring", "stdlib_module_names", "exception"}
)
PY310_PLUS_CONTEXTLIB_NAMES: Final[frozenset[str]] = frozenset({"aclosing", "chdir"})
PY310_PLUS_INSPECT_NAMES: Final[frozenset[str]] = frozenset({"get_annotations"})
PY310_PLUS_BUILTINS: Final[frozenset[str]] = frozenset(
    {"ExceptionGroup", "BaseExceptionGroup", "aiter", "anext"}
)
PY310_PLUS_METHOD_NAMES: Final[frozenset[str]] = frozenset({"bit_count", "is_junction"})
DATACLASS_310_KWARGS: Final[frozenset[str]] = frozenset({"slots", "kw_only", "match_args"})
PEP604_TYPE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "Any",
        "Callable",
        "Iterable",
        "Iterator",
        "Mapping",
        "Path",
        "Sequence",
        "bool",
        "bytearray",
        "bytes",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "object",
        "set",
        "str",
        "tuple",
        "type",
    }
)
BISECT_FUNCS: Final[frozenset[str]] = frozenset(
    {"bisect", "bisect_left", "bisect_right", "insort", "insort_left", "insort_right"}
)

EMPTY_TAGS: Final[frozenset[str]] = frozenset()

# Typed tag constants for NoNodeEvalVisitor.
TAG_STR_LONG: Final[str] = "str_long"
TAG_STR_EMPTY: Final[str] = "str:"
TAG_STR_EXPR: Final[str] = "str:__EXPR__"
TAG_ALL_DASH_STR: Final[str] = "all_dash_str"
TAG_NODE_EXE: Final[str] = "node_exe"
TAG_ENV_EXE: Final[str] = "env_exe"
TAG_SHELL_NODE_EVAL: Final[str] = "shell_node_eval"
TAG_ENV_ASSIGN: Final[str] = "env_assign"
TAG_DOUBLE_DASH: Final[str] = "double_dash"
TAG_NODE_FLAG: Final[str] = "node_flag"
TAG_ENV_OPT_ARG: Final[str] = "env_opt_arg"
TAG_ENV_OPT: Final[str] = "env_opt"
TAG_CMD_EMPTY: Final[str] = "cmd_empty"
TAG_CMD_SINGLE_ARG: Final[str] = "cmd_single_arg"
TAG_CMD_MULTI_ARG: Final[str] = "cmd_multi_arg"
TAG_CMD_SEQ: Final[str] = "cmd_seq"
TAG_CMD_HAS_DOUBLE_DASH: Final[str] = "cmd_has_double_dash"
TAG_CMD_EVAL_FLAG: Final[str] = "cmd_eval_flag"
TAG_CMD_HAS_ENV_OPT_ARG: Final[str] = "cmd_has_env_opt_arg"
TAG_CMD_NODE: Final[str] = "cmd_node"
TAG_CMD_NODE_EVAL: Final[str] = "cmd_node_eval"
TAG_CMD_SHELL_NODE_EVAL: Final[str] = "cmd_shell_node_eval"
TAG_CMD_HEAD_SHELL_NODE_EVAL: Final[str] = "cmd_head_shell_node_eval"
TAG_CMD_ENV_PREFIX: Final[str] = "cmd_env_prefix"
TAG_CMD_ENV_EXE: Final[str] = "cmd_env_exe"
TAG_CMD_ENV_EXE_ARG: Final[str] = "cmd_env_exe_arg"
TAG_CMD_ENV_EXE_DD: Final[str] = "cmd_env_exe_dd"
TAG_CMD_ENV_OPTS: Final[str] = "cmd_env_opts"
TAG_CMD_ENV_OPTS_ARG: Final[str] = "cmd_env_opts_arg"
TAG_CMD_ENV_DD: Final[str] = "cmd_env_dd"
TAG_CMD_ENV_TAIL_NODE: Final[str] = "cmd_env_tail_node"
TAG_CMD_ENV_TAIL_EVAL: Final[str] = "cmd_env_tail_eval"
TAG_CMD_ENV_ARG_OPTS: Final[str] = "cmd_env_arg_opts"
TAG_CMD_ENV_ARG_OPTS_ARG: Final[str] = "cmd_env_arg_opts_arg"
TAG_CMD_ENV_ARG_DD: Final[str] = "cmd_env_arg_dd"
TAG_CMD_ENV_ARG_TAIL_NODE: Final[str] = "cmd_env_arg_tail_node"
TAG_CMD_ENV_ARG_TAIL_EVAL: Final[str] = "cmd_env_arg_tail_eval"
TAG_UNKNOWN_CONTAINER: Final[str] = "unknown_container"
TAG_UNKNOWN_SEQ: Final[str] = "unknown_seq"
TAG_MAYBE_INT: Final[str] = "maybe_int"
TAG_OS_MOD: Final[str] = "os_mod"
TAG_SHUTIL_MOD: Final[str] = "shutil_mod"
TAG_OS_SHELL_FN: Final[str] = "os_shell_fn"
TAG_WHICH_FN: Final[str] = "which_fn"

FROZEN_STR_LONG: Final[frozenset[str]] = frozenset((TAG_STR_LONG,))

# Typed tag constants for CliHygieneAstVisitor.
TAG_ARGPARSE_MOD: Final[str] = "argparse_mod"
TAG_ARGPARSE_PARSER: Final[str] = "argparse_parser"
TAG_SEQ_ITEM_ARGPARSE_PARSER: Final[str] = "seq_item:argparse_parser"
TAG_CLI_HYGIENE_MOD: Final[str] = "cli_hygiene_mod"
TAG_IMPORTLIB_MOD: Final[str] = "importlib_mod"
TAG_IMPORT_MODULE_FN: Final[str] = "import_module_fn"
TAG_BUILTINS_MOD: Final[str] = "builtins_mod"
TAG_DEDUPE_FN_PREFIX: Final[str] = "dedupe_fn:"
TAG_BUILTIN_PREFIX: Final[str] = "builtin:"

_NODE_EXE_BASENAMES: Final[frozenset[str]] = frozenset({"node", "node.exe"})
_ENV_EXE_BASENAMES: Final[frozenset[str]] = frozenset({"env", "env.exe"})
_ENV_FLAGS_WITH_ARG: Final[frozenset[str]] = frozenset({"-u", "--unset", "-C", "--chdir"})
_ENV_ASSIGN_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_NODE_EVAL_FLAGS: Final[frozenset[str]] = frozenset({"-e", "--eval", "-p", "--print", "-pe", "-ep"})
_NODE_EVAL_FLAG_PREFIXES: Final[tuple[str, ...]] = ("--eval=", "--print=")
_SHELL_SEG_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"[;&|\n]+")
_MAX_TRACKED_STR_LEN: Final[int] = 256
_MAX_TEMPLATE_COMBOS: Final[int] = 8
_MAX_BINOP_FLATTEN: Final[int] = 128
_FORBIDDEN_DEDUPE_NAMES: Final[frozenset[str]] = frozenset(
    {"dedupe_and_bound_errors", "dedupe_and_bound_errors_with_flag"}
)
_DEDUPE_ERROR_EXEMPT_FILES: Final[frozenset[str]] = frozenset(
    {"cli_hygiene.py", "explorer_bundle_oracle.py"}
)
_TRACKED_BUILTINS: Final[frozenset[str]] = frozenset({"getattr", "type", "__import__"})

_MUST_DD_TAGS: Final[frozenset[str]] = frozenset((TAG_DOUBLE_DASH, TAG_CMD_HAS_DOUBLE_DASH))
_UNK_CONTAINER_TAGS: Final[frozenset[str]] = frozenset((TAG_UNKNOWN_CONTAINER,))
_UNK_SEQ_TAGS: Final[frozenset[str]] = frozenset((TAG_UNKNOWN_SEQ,))
_UNK_TAGS: Final[frozenset[str]] = _UNK_CONTAINER_TAGS | _UNK_SEQ_TAGS
_MAYBE_INT_TAGS: Final[frozenset[str]] = frozenset((TAG_MAYBE_INT,))
_META_TAGS: Final[frozenset[str]] = _UNK_TAGS | _MAYBE_INT_TAGS
_MOD_PRESERVED_STR_TAGS: Final[frozenset[str]] = frozenset(
    (
        TAG_SHELL_NODE_EVAL,
        TAG_NODE_EXE,
        TAG_NODE_FLAG,
        TAG_ENV_EXE,
        TAG_ENV_OPT,
        TAG_ENV_OPT_ARG,
        TAG_ENV_ASSIGN,
        "str:--",
    )
)
_SET_OP_TAGS: Final[frozenset[str]] = frozenset(
    (TAG_CMD_EMPTY, TAG_CMD_SINGLE_ARG, TAG_CMD_MULTI_ARG, TAG_CMD_SEQ)
)
_SEQ_RELEVANT_TAGS: Final[frozenset[str]] = frozenset(
    (
        TAG_DOUBLE_DASH,
        TAG_CMD_HAS_DOUBLE_DASH,
        "str:--",
        TAG_NODE_FLAG,
        TAG_CMD_EVAL_FLAG,
        TAG_CMD_NODE_EVAL,
        TAG_ENV_OPT_ARG,
        TAG_CMD_HAS_ENV_OPT_ARG,
        TAG_SHELL_NODE_EVAL,
        TAG_CMD_SHELL_NODE_EVAL,
        TAG_CMD_HEAD_SHELL_NODE_EVAL,
        TAG_NODE_EXE,
        TAG_CMD_NODE,
        TAG_ENV_ASSIGN,
        TAG_ENV_OPT,
        TAG_ENV_EXE,
        TAG_CMD_ENV_PREFIX,
        TAG_CMD_ENV_EXE,
        TAG_CMD_ENV_EXE_ARG,
        TAG_CMD_ENV_EXE_DD,
        TAG_CMD_ENV_OPTS,
        TAG_CMD_ENV_OPTS_ARG,
        TAG_CMD_ENV_DD,
        TAG_CMD_ENV_TAIL_NODE,
        TAG_CMD_ENV_TAIL_EVAL,
        TAG_CMD_ENV_ARG_OPTS,
        TAG_CMD_ENV_ARG_OPTS_ARG,
        TAG_CMD_ENV_ARG_DD,
        TAG_CMD_ENV_ARG_TAIL_NODE,
        TAG_CMD_ENV_ARG_TAIL_EVAL,
        TAG_ALL_DASH_STR,
    )
)


def parse_python39_ast(
    source: str,
    rel_path: str,
) -> tuple[ast.Module | None, dict[str, Any] | None]:
    """Parse ``source`` with Python 3.9 grammar, catching ``SyntaxError`` and NUL-byte ``ValueError``.

    On Python 3.9 and 3.10, ``ast.parse`` raises ``ValueError`` for embedded NUL
    bytes instead of ``SyntaxError``. Both are captured into a structured error dict.
    """
    try:
        tree = ast.parse(source, filename=rel_path, feature_version=(3, 9))
    except (SyntaxError, ValueError) as exc:
        msg = getattr(exc, "msg", None) or str(exc)
        return None, {
            "type": type(exc).__name__,
            "lineno": getattr(exc, "lineno", None),
            "msg": msg,
        }
    return tree, None


def is_test_py(rel_path: str) -> bool:
    """Return True if ``rel_path`` is a test module (under ``tests/`` or ``test_*.py``)."""
    name = rel_path.rsplit("/", 1)[-1]
    return rel_path.startswith("tests/") or name.startswith("test_")


def _node_contains_bitor(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.BinOp) and isinstance(child.op, ast.BitOr):
            return True
    return False


def _has_future_annotations(tree: ast.Module) -> bool:
    seen_docstring = False
    for stmt in tree.body:
        if (
            not seen_docstring
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            seen_docstring = True
            continue
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
            if any(alias.name == "annotations" for alias in stmt.names):
                return True
            continue
        break
    return False


def _is_pep604_type_operand(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and node.value is None:
        return True
    if isinstance(node, ast.Name) and node.id in PEP604_TYPE_NAMES:
        return True
    if isinstance(node, ast.Subscript):
        if isinstance(node.value, ast.Name) and node.value.id in PEP604_TYPE_NAMES:
            return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _is_pep604_type_operand(node.left) or _is_pep604_type_operand(node.right)
    return False


def audit_python39_ast_tree(tree: ast.Module, rel_path: str) -> list[str]:
    """Audit a pre-parsed AST for Python 3.10+ runtime stdlib/typing/syntax hazards."""
    findings: list[str] = []
    future_ann = _has_future_annotations(tree)
    imported_aliases: dict[str, str] = {}
    bisect_imported_names: set[str] = set()
    dataclass_imported_names: set[str] = set()
    all_nodes = list(ast.walk(tree))

    deferred_ann_ids: set[int] = set()
    typecheck_arg_ids: set[int] = set()
    candidate_ann_nodes: list[ast.AST] = []
    candidate_typecheck_args: list[ast.AST] = []
    has_bitor = False

    # Pass 1: collect all imports/aliases, check for BitOr presence, and reject
    # Python 3.10+ stdlib modules/symbols.
    for node in all_nodes:
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            has_bitor = True
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                local = alias.asname or root_mod
                imported_aliases[local] = alias.name if alias.asname else root_mod
                if root_mod in PY310_PLUS_MODULES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ stdlib module import {alias.name!r}"
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".", 1)[0]
            if root_mod in PY310_PLUS_MODULES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ stdlib import from {node.module!r}"
                )
            for alias in node.names:
                sym = alias.name
                local = alias.asname or sym
                if node.module == "typing" and sym in PY310_PLUS_TYPING_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ typing symbol {sym!r}"
                    )
                elif node.module == "itertools" and sym in PY310_PLUS_ITERTOOLS_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ itertools symbol {sym!r}"
                    )
                elif node.module == "datetime" and sym in PY310_PLUS_DATETIME_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.11+ datetime.{sym} import"
                    )
                elif node.module == "os" and sym in PY310_PLUS_OS_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.13+ os.{sym} import"
                    )
                elif node.module == "sys" and sym in PY310_PLUS_SYS_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ sys.{sym} import"
                    )
                elif node.module == "contextlib" and sym in PY310_PLUS_CONTEXTLIB_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ contextlib.{sym} import"
                    )
                elif node.module == "inspect" and sym in PY310_PLUS_INSPECT_NAMES:
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ inspect.{sym} import"
                    )
                elif node.module == "bisect" and sym in BISECT_FUNCS:
                    bisect_imported_names.add(local)
                elif node.module == "dataclasses" and sym == "dataclass":
                    dataclass_imported_names.add(local)

        if future_ann:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg is not None:
                    all_args.append(node.args.vararg)
                if node.args.kwarg is not None:
                    all_args.append(node.args.kwarg)
                for arg in all_args:
                    ann = arg.annotation
                    if ann is not None and not isinstance(ann, (ast.Name, ast.Constant)):
                        candidate_ann_nodes.append(ann)
                ret = node.returns
                if ret is not None and not isinstance(ret, (ast.Name, ast.Constant)):
                    candidate_ann_nodes.append(ret)
            elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
                ann = node.annotation
                if not isinstance(ann, (ast.Name, ast.Constant)):
                    candidate_ann_nodes.append(ann)
        if isinstance(node, ast.Call):
            if (
                isinstance(node.func, ast.Name)
                and node.func.id in ("isinstance", "issubclass")
                and len(node.args) >= 2
                and not isinstance(node.args[1], (ast.Name, ast.Constant))
            ):
                candidate_typecheck_args.append(node.args[1])

    if has_bitor:
        for ann in candidate_ann_nodes:
            deferred_ann_ids.update(id(sub) for sub in ast.walk(ann))
        for tc_arg in candidate_typecheck_args:
            typecheck_arg_ids.update(id(sub) for sub in ast.walk(tc_arg))

    # Pass 2: audit annotations, runtime calls, builtins, and stdlib attribute accesses.
    for node in all_nodes:
        if isinstance(node, ast.BinOp):
            if (
                has_bitor
                and isinstance(node.op, ast.BitOr)
                and id(node) not in deferred_ann_ids
                and id(node) not in typecheck_arg_ids
                and (_is_pep604_type_operand(node.left) or _is_pep604_type_operand(node.right))
            ):
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ runtime PEP 604 '|' type union"
                )
        elif isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load) and node.id in PY310_PLUS_BUILTINS:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ builtin {node.id!r}"
                )
        elif isinstance(node, ast.Call):
            func = node.func
            if has_bitor and isinstance(func, ast.Name) and func.id in ("isinstance", "issubclass"):
                if len(node.args) >= 2 and _node_contains_bitor(node.args[1]):
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ runtime '|' union in {func.id}()"
                    )
            if isinstance(func, ast.Name) and func.id == "zip":
                if any(kw.arg == "strict" for kw in node.keywords):
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ zip(..., strict=...) keyword"
                    )
            if isinstance(func, ast.Name) and func.id in bisect_imported_names:
                if any(kw.arg == "key" for kw in node.keywords):
                    findings.append(
                        f"{rel_path}:{node.lineno}: Python 3.10+ bisect {func.id}(..., key=...) keyword"
                    )
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and imported_aliases.get(func.value.id) == "bisect"
                and func.attr in BISECT_FUNCS
                and any(kw.arg == "key" for kw in node.keywords)
            ):
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ bisect.{func.attr}(..., key=...) keyword"
                )
            is_dataclass_call = (
                isinstance(func, ast.Name) and func.id in dataclass_imported_names
            ) or (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and imported_aliases.get(func.value.id) == "dataclasses"
                and func.attr == "dataclass"
            )
            if is_dataclass_call:
                for kw in node.keywords:
                    if kw.arg in DATACLASS_310_KWARGS:
                        findings.append(
                            f"{rel_path}:{node.lineno}: Python 3.10+ dataclass(..., {kw.arg}=...) keyword"
                        )
            if isinstance(func, ast.Attribute) and func.attr in PY310_PLUS_METHOD_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ method .{func.attr}()"
                )
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            mod = imported_aliases.get(node.value.id)
            if mod == "datetime" and node.attr in PY310_PLUS_DATETIME_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.11+ datetime.{node.attr} attribute"
                )
            elif mod == "itertools" and node.attr in PY310_PLUS_ITERTOOLS_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ itertools.{node.attr} attribute"
                )
            elif mod == "typing" and node.attr in PY310_PLUS_TYPING_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ typing.{node.attr} attribute"
                )
            elif mod == "os" and node.attr in PY310_PLUS_OS_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.13+ os.{node.attr} attribute"
                )
            elif mod == "sys" and node.attr in PY310_PLUS_SYS_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ sys.{node.attr} attribute"
                )
            elif mod == "contextlib" and node.attr in PY310_PLUS_CONTEXTLIB_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ contextlib.{node.attr} attribute"
                )
            elif mod == "inspect" and node.attr in PY310_PLUS_INSPECT_NAMES:
                findings.append(
                    f"{rel_path}:{node.lineno}: Python 3.10+ inspect.{node.attr} attribute"
                )
        elif has_bitor and not future_ann:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg is not None:
                    all_args.append(node.args.vararg)
                if node.args.kwarg is not None:
                    all_args.append(node.args.kwarg)
                for arg in all_args:
                    if _node_contains_bitor(arg.annotation):
                        findings.append(
                            f"{rel_path}:{arg.lineno}: PEP 604 '|' annotation without "
                            f"'from __future__ import annotations'"
                        )
                if _node_contains_bitor(node.returns):
                    findings.append(
                        f"{rel_path}:{node.lineno}: PEP 604 '|' return annotation without "
                        f"'from __future__ import annotations'"
                    )
            elif isinstance(node, ast.AnnAssign):
                if _node_contains_bitor(node.annotation):
                    findings.append(
                        f"{rel_path}:{node.lineno}: PEP 604 '|' variable annotation without "
                        f"'from __future__ import annotations'"
                    )

    return findings


def audit_python39_ast_source(source: str, rel_path: str) -> list[str]:
    """Audit one Python source string for Python 3.9 syntax and runtime stdlib/typing safety."""
    tree, parse_err = parse_python39_ast(source, rel_path)
    if parse_err is not None:
        line_info = f":{parse_err['lineno']}" if parse_err["lineno"] else ""
        return [f"{rel_path}{line_info}: Python 3.9 syntax error: {parse_err['msg']}"]
    assert tree is not None
    return audit_python39_ast_tree(tree, rel_path)


def is_private_symbol(name: Any) -> bool:
    """Return True for leading-underscore names that are not strict ``__dunder__`` identifiers."""
    if not isinstance(name, str) or not name.startswith("_"):
        return False
    is_dunder = (
        len(name) >= 5
        and name.startswith("__")
        and name.endswith("__")
        and not name.startswith("___")
        and not name.endswith("___")
    )
    return not is_dunder


def _first_private_module_segment(mod_name: str) -> tuple[str, str] | None:
    """Return ``(parent_module, private_segment)`` for the first private dotted segment."""
    if not mod_name:
        return None
    segments = mod_name.split(".")
    for idx, seg in enumerate(segments):
        if is_private_symbol(seg):
            parent = ".".join(segments[:idx]) if idx > 0 else ""
            return parent, seg
    return None


def _module_name_for_rel_path(rel_path: str) -> str:
    stripped = rel_path[:-3] if rel_path.lower().endswith(".py") else rel_path
    parts = stripped.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def collect_local_modules(py_files: Sequence[str]) -> frozenset[str]:
    """Collect all non-test dotted module and package names from ``py_files``."""
    mods: set[str] = set()
    for rel in py_files:
        if is_test_py(rel):
            continue
        mod = _module_name_for_rel_path(rel)
        if not mod:
            continue
        mods.add(mod)
        parts = mod.split(".")
        for idx in range(1, len(parts)):
            mods.add(".".join(parts[:idx]))
    return frozenset(mods)


class AstScope:
    """Lexical scope frame tracking possible bound tags/names per identifier."""

    __slots__ = ("bindings", "is_class", "is_comp", "is_deferred", "globals", "nonlocals")

    def __init__(
        self,
        *,
        is_class: bool = False,
        is_comp: bool = False,
        is_deferred: bool = False,
    ) -> None:
        self.bindings: dict[str, frozenset[str]] = {}
        self.is_class = is_class
        self.is_comp = is_comp
        self.is_deferred = is_deferred
        self.globals: set[str] = set()
        self.nonlocals: set[str] = set()


def merge_scope_bindings(
    left: dict[str, frozenset[str]],
    right: dict[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Conservatively union two scope binding maps across control-flow paths.

    An empty ``frozenset()`` shadows an outer binding ONLY when present on both
    paths; any non-empty tag/module set on either path is preserved via union.
    """
    if left == right:
        return dict(left)
    merged: dict[str, frozenset[str]] = {}
    for key, lv in left.items():
        rv = right.get(key)
        if rv is not None:
            merged[key] = lv if lv == rv else (lv | rv)
        elif lv:
            merged[key] = lv
    for key, rv in right.items():
        if key not in left and rv:
            merged[key] = rv
    return merged


def collect_scope_decls(stmts: Sequence[ast.stmt]) -> tuple[set[str], set[str]]:
    """Collect ``global`` and ``nonlocal`` declarations belonging to the current scope only."""
    globals_found: set[str] = set()
    nonlocals_found: set[str] = set()
    stack: list[ast.stmt] = list(stmts)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, ast.Global):
            globals_found.update(stmt.names)
        elif isinstance(stmt, ast.Nonlocal):
            nonlocals_found.update(stmt.names)
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        else:
            for field_name in ("body", "orelse", "finalbody"):
                sub = getattr(stmt, field_name, None)
                if isinstance(sub, list):
                    stack.extend(sub)
            handlers = getattr(stmt, "handlers", None)
            if isinstance(handlers, list):
                for handler in handlers:
                    stack.extend(handler.body)
    return globals_found, nonlocals_found


def merge_import_maps(
    *maps: dict[str, frozenset[str]],
) -> dict[str, frozenset[str]]:
    """Return the key-wise union of one or more deferred top-level import maps."""
    merged: dict[str, frozenset[str]] = {}
    for mapping in maps:
        for name, vals in mapping.items():
            if vals:
                merged[name] = merged.get(name, EMPTY_TAGS) | vals
    return merged


class ScopedAstVisitorBase(ast.NodeVisitor):
    """Shared scope- and CFG-aware AST visitor base for all scoped static ratchets.

    Consolidates lexical scope frames, ``global``/``nonlocal`` handling,
    control-flow joins (``IfExp``, ``BoolOp``, ``If``, ``For``/``AsyncFor``,
    ``While``, ``With``/``AsyncWith``, ``Try``, ``Break``, ``Continue``), and
    nested scope frames (functions, classes, lambdas with loop-stack isolation,
    and comprehensions), while tracking ``_scope_version`` and
    ``_non_top_scope_version`` for safe memoization and Pass-2 loop pruning.
    """

    # When True, module top-level statements compute strict-suffix deferred import maps.
    _USE_STRICT_SUFFIX_DEFERRED: bool = False

    def __init__(self) -> None:
        self._scopes: list[AstScope] = [AstScope()]
        self._deferred_mod_bindings: dict[str, frozenset[str]] = {}
        self._loop_break_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_continue_stack: list[list[dict[str, frozenset[str]]]] = []
        self._loop_pass2_depth: int = 0
        self._try_finally_depth: int = 0
        self._scope_version: int = 0
        self._non_top_scope_version: int = 0

    def _bump_scope_version(self, *, non_top: bool = False) -> None:
        self._scope_version += 1
        if non_top:
            self._non_top_scope_version += 1

    def _set_top_bindings(self, bindings: dict[str, frozenset[str]]) -> None:
        self._scopes[-1].bindings = bindings
        self._scope_version += 1

    def _push_scope(self, scope: AstScope) -> None:
        self._scopes.append(scope)
        self._scope_version += 1

    def _pop_scope(self) -> AstScope:
        popped = self._scopes.pop()
        self._scope_version += 1
        return popped

    def _merge_scope_bindings(
        self,
        left: dict[str, frozenset[str]],
        right: dict[str, frozenset[str]],
    ) -> dict[str, frozenset[str]]:
        return merge_scope_bindings(left, right)

    def _extract_top_level_imports(self, stmt: ast.stmt) -> dict[str, frozenset[str]]:
        """Extract module-level deferred bindings from ``stmt`` without entering defs/classes."""
        return {}

    def _expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        return EMPTY_TAGS

    def _lookup_module_scope(self, name: str) -> frozenset[str]:
        return self._scopes[0].bindings.get(name, EMPTY_TAGS)

    def _lookup(self, name: str) -> frozenset[str]:
        top = self._scopes[-1]
        if name in top.globals:
            return self._lookup_module_scope(name)
        if name in top.nonlocals:
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    return scope.bindings[name]
            return EMPTY_TAGS
        if top is self._scopes[0]:
            return self._lookup_module_scope(name)
        if name in top.bindings:
            return top.bindings[name]
        for scope in reversed(self._scopes[:-1]):
            if scope is self._scopes[0]:
                return self._lookup_module_scope(name)
            if scope.is_class:
                continue
            if name in scope.globals:
                return self._lookup_module_scope(name)
            if name in scope.bindings:
                return scope.bindings[name]
        return EMPTY_TAGS

    def _snapshot_rhs(self, node: ast.AST) -> tuple[frozenset[str], tuple[Any, ...] | None]:
        tags = self._expr_tags(node)
        if isinstance(node, (ast.Tuple, ast.List)) and not any(
            isinstance(elt, ast.Starred) for elt in node.elts
        ):
            return tags, tuple(self._snapshot_rhs(elt) for elt in node.elts)
        return tags, None

    def _apply_rhs_snapshot(
        self,
        target: ast.AST,
        snap: tuple[frozenset[str], tuple[Any, ...] | None],
        *,
        for_walrus: bool = False,
    ) -> None:
        tags, sub = snap
        if isinstance(target, ast.Name):
            self._bind(target.id, tags, for_walrus=for_walrus)
            return
        if isinstance(target, (ast.Tuple, ast.List)) and sub is not None:
            starred_indices = [
                idx for idx, elt in enumerate(target.elts) if isinstance(elt, ast.Starred)
            ]
            if not starred_indices and len(target.elts) == len(sub):
                for tgt_elt, snap_elt in zip(target.elts, sub):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                return
            if len(starred_indices) == 1 and len(sub) >= len(target.elts) - 1:
                s_idx = starred_indices[0]
                for tgt_elt, snap_elt in zip(target.elts[:s_idx], sub[:s_idx]):
                    self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                self._shadow_target(target.elts[s_idx])
                suffix_len = len(target.elts) - 1 - s_idx
                if suffix_len > 0:
                    for tgt_elt, snap_elt in zip(
                        target.elts[s_idx + 1 :], sub[len(sub) - suffix_len :]
                    ):
                        self._apply_rhs_snapshot(tgt_elt, snap_elt, for_walrus=for_walrus)
                return
        self._shadow_target(target)

    def _can_skip_loop_pass2(
        self,
        saved: dict[str, frozenset[str]],
        after_p1: dict[str, frozenset[str]],
        loop_entry2: dict[str, frozenset[str]],
        post_target_bindings: dict[str, frozenset[str]] | None,
        pre_body_non_top_version: int,
    ) -> bool:
        if self._non_top_scope_version != pre_body_non_top_version:
            return False
        if loop_entry2 == saved:
            return True
        if post_target_bindings is not None and after_p1 == post_target_bindings:
            return True
        return False

    def _extract_top_level_imports_seq(
        self, stmts: Sequence[ast.stmt]
    ) -> dict[str, frozenset[str]]:
        return merge_import_maps(*(self._extract_top_level_imports(s) for s in stmts))

    def _visit_module_stmt_seq(
        self,
        stmts: Sequence[ast.stmt],
        tail_deferred: dict[str, frozenset[str]],
        *,
        track_any: dict[str, frozenset[str]] | None = None,
    ) -> dict[str, frozenset[str]] | None:
        top = self._scopes[-1]
        if not self._USE_STRICT_SUFFIX_DEFERRED or len(self._scopes) != 1:
            for stmt in stmts:
                pre_ver = self._scope_version
                self.visit(stmt)
                if track_any is not None and self._scope_version != pre_ver:
                    track_any = self._merge_scope_bindings(track_any, top.bindings)
            return track_any

        count = len(stmts)
        per_stmt = [self._extract_top_level_imports(stmt) for stmt in stmts]
        after: list[dict[str, frozenset[str]]] = [{} for _ in range(count)] + [
            dict(tail_deferred)
        ]
        for idx in range(count - 1, 0, -1):
            after[idx] = merge_import_maps(per_stmt[idx], after[idx + 1])

        prev_deferred = self._deferred_mod_bindings
        try:
            for idx, stmt in enumerate(stmts):
                self._deferred_mod_bindings = after[idx + 1]
                self._scope_version += 1
                pre_ver = self._scope_version
                self.visit(stmt)
                if track_any is not None and self._scope_version != pre_ver:
                    track_any = self._merge_scope_bindings(track_any, top.bindings)
        finally:
            self._deferred_mod_bindings = prev_deferred
            self._scope_version += 1
        return track_any

    def _target_scope_index_for_write(
        self, name: str, *, for_walrus: bool = False
    ) -> int:
        cur_idx = len(self._scopes) - 1
        if for_walrus:
            while cur_idx > 0 and self._scopes[cur_idx].is_comp:
                cur_idx -= 1
        cur = self._scopes[cur_idx]
        if name in cur.globals:
            return 0
        if name in cur.nonlocals:
            for idx in range(cur_idx - 1, 0, -1):
                if self._scopes[idx].is_class:
                    continue
                if name in self._scopes[idx].bindings:
                    return idx
            for idx in range(cur_idx - 1, 0, -1):
                if not self._scopes[idx].is_class:
                    return idx
        return cur_idx

    def _bind(
        self, name: str, tags: frozenset[str], *, for_walrus: bool = False
    ) -> None:
        target_idx = self._target_scope_index_for_write(name, for_walrus=for_walrus)
        target = self._scopes[target_idx]
        is_top = target_idx == len(self._scopes) - 1
        if is_top:
            target.bindings[name] = tags
            self._bump_scope_version(non_top=False)
        elif tags:
            target.bindings[name] = target.bindings.get(name, EMPTY_TAGS) | tags
            self._bump_scope_version(non_top=True)

    def _shadow_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, EMPTY_TAGS)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._shadow_target(elt)
        elif isinstance(target, ast.Starred):
            self._shadow_target(target.value)

    def _bind_args_inner(self, args: ast.arguments) -> None:
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            self._scopes[-1].bindings[arg.arg] = EMPTY_TAGS
        if all_args:
            self._scope_version += 1

    def _visit_args_enclosing(self, args: ast.arguments) -> None:
        for default in args.defaults:
            self.visit(default)
        for kw_default in args.kw_defaults:
            if kw_default is not None:
                self.visit(kw_default)
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        if args.vararg is not None:
            all_args.append(args.vararg)
        if args.kwarg is not None:
            all_args.append(args.kwarg)
        for arg in all_args:
            if arg.annotation is not None:
                self.visit(arg.annotation)

    def visit_Constant(self, node: ast.Constant) -> None:
        return None

    def visit_Name(self, node: ast.Name) -> None:
        return None

    def visit_Pass(self, node: ast.Pass) -> None:
        return None

    def visit_Expr(self, node: ast.Expr) -> None:
        self.visit(node.value)

    def visit_Return(self, node: ast.Return) -> None:
        if node.value is not None:
            self.visit(node.value)

    def visit_keyword(self, node: ast.keyword) -> None:
        self.visit(node.value)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        self.visit(node.value)
        self.visit(node.slice)

    def visit_UnaryOp(self, node: ast.UnaryOp) -> None:
        self.visit(node.operand)

    def visit_Compare(self, node: ast.Compare) -> None:
        self.visit(node.left)
        for comp in node.comparators:
            self.visit(comp)

    def visit_Module(self, node: ast.Module) -> None:
        self._visit_module_stmt_seq(node.body, {})

    def visit_Global(self, node: ast.Global) -> None:
        self._scopes[-1].globals.update(node.names)
        self._scope_version += 1

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self._scopes[-1].nonlocals.update(node.names)
        self._scope_version += 1

    def visit_Break(self, node: ast.Break) -> None:
        if self._loop_break_stack:
            self._loop_break_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_Continue(self, node: ast.Continue) -> None:
        if self._loop_continue_stack:
            self._loop_continue_stack[-1].append(dict(self._scopes[-1].bindings))

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        top = self._scopes[-1]
        saved = dict(top.bindings)
        self.visit(node.body)
        body_scope = dict(top.bindings)
        self._set_top_bindings(dict(saved))
        self.visit(node.orelse)
        else_scope = dict(top.bindings)
        self._set_top_bindings(self._merge_scope_bindings(body_scope, else_scope))

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        if not node.values:
            return
        self.visit(node.values[0])
        top = self._scopes[-1]
        merged = dict(top.bindings)
        for val in node.values[1:]:
            self.visit(val)
            merged = self._merge_scope_bindings(merged, top.bindings)
        self._set_top_bindings(merged)

    def visit_If(self, node: ast.If) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_mod_bindings
        use_suffix = self._USE_STRICT_SUFFIX_DEFERRED and len(self._scopes) == 1
        try:
            if use_suffix:
                self._deferred_mod_bindings = merge_import_maps(
                    outer_deferred,
                    self._extract_top_level_imports_seq(node.body),
                    self._extract_top_level_imports_seq(node.orelse),
                )
                self._scope_version += 1
            self.visit(node.test)
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1
            saved = dict(top.bindings)
            self._visit_module_stmt_seq(node.body, outer_deferred)
            body_scope = dict(top.bindings)
            self._set_top_bindings(dict(saved))
            self._visit_module_stmt_seq(node.orelse, outer_deferred)
            else_scope = dict(top.bindings)
            self._set_top_bindings(self._merge_scope_bindings(body_scope, else_scope))
        finally:
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1

    def visit_For(self, node: ast.For) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_mod_bindings
        use_suffix = self._USE_STRICT_SUFFIX_DEFERRED and len(self._scopes) == 1
        body_deferred = (
            merge_import_maps(
                outer_deferred,
                self._extract_top_level_imports_seq(node.body),
                self._extract_top_level_imports_seq(node.orelse),
            )
            if use_suffix
            else outer_deferred
        )
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        try:
            if use_suffix:
                self._deferred_mod_bindings = body_deferred
                self._scope_version += 1
            self.visit(node.iter)
            saved = dict(top.bindings)
            self._loop_break_stack.append(break_exits)
            self._loop_continue_stack.append(continue_exits)
            try:
                self.visit(node.target)
                self._shadow_target(node.target)
                post_target_bindings = dict(top.bindings)
                pre_body_non_top_version = self._non_top_scope_version
                for stmt in node.body:
                    self.visit(stmt)
                after_p1 = dict(top.bindings)
                for cont in continue_exits:
                    after_p1 = self._merge_scope_bindings(after_p1, cont)
                loop_entry2 = self._merge_scope_bindings(saved, after_p1)
                if (
                    not self._can_skip_loop_pass2(
                        saved,
                        after_p1,
                        loop_entry2,
                        post_target_bindings,
                        pre_body_non_top_version,
                    )
                    and self._loop_pass2_depth < 4
                ):
                    self._loop_pass2_depth += 1
                    try:
                        self._set_top_bindings(dict(loop_entry2))
                        self.visit(node.target)
                        self._shadow_target(node.target)
                        for stmt in node.body:
                            self.visit(stmt)
                        after_p2 = dict(top.bindings)
                        for cont in continue_exits:
                            after_p2 = self._merge_scope_bindings(after_p2, cont)
                        loop_merged = self._merge_scope_bindings(loop_entry2, after_p2)
                    finally:
                        self._loop_pass2_depth -= 1
                else:
                    loop_merged = loop_entry2
            finally:
                self._loop_continue_stack.pop()
                self._loop_break_stack.pop()
        finally:
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1

        self._set_top_bindings(dict(loop_merged))
        self._visit_module_stmt_seq(node.orelse, outer_deferred)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = self._merge_scope_bindings(post_loop, brk)
        self._set_top_bindings(post_loop)

    visit_AsyncFor = visit_For

    def visit_While(self, node: ast.While) -> None:
        top = self._scopes[-1]
        outer_deferred = self._deferred_mod_bindings
        use_suffix = self._USE_STRICT_SUFFIX_DEFERRED and len(self._scopes) == 1
        body_deferred = (
            merge_import_maps(
                outer_deferred,
                self._extract_top_level_imports_seq(node.body),
                self._extract_top_level_imports_seq(node.orelse),
            )
            if use_suffix
            else outer_deferred
        )
        break_exits: list[dict[str, frozenset[str]]] = []
        continue_exits: list[dict[str, frozenset[str]]] = []
        try:
            if use_suffix:
                self._deferred_mod_bindings = body_deferred
                self._scope_version += 1
            self.visit(node.test)
            saved = dict(top.bindings)
            pre_body_non_top_version = self._non_top_scope_version
            self._loop_break_stack.append(break_exits)
            self._loop_continue_stack.append(continue_exits)
            try:
                for stmt in node.body:
                    self.visit(stmt)
                after_p1 = dict(top.bindings)
                for cont in continue_exits:
                    after_p1 = self._merge_scope_bindings(after_p1, cont)
                loop_entry2 = self._merge_scope_bindings(saved, after_p1)
                if (
                    not self._can_skip_loop_pass2(
                        saved,
                        after_p1,
                        loop_entry2,
                        None,
                        pre_body_non_top_version,
                    )
                    and self._loop_pass2_depth < 4
                ):
                    self._loop_pass2_depth += 1
                    try:
                        self._set_top_bindings(dict(loop_entry2))
                        self.visit(node.test)
                        for stmt in node.body:
                            self.visit(stmt)
                        after_p2 = dict(top.bindings)
                        for cont in continue_exits:
                            after_p2 = self._merge_scope_bindings(after_p2, cont)
                        loop_merged = self._merge_scope_bindings(loop_entry2, after_p2)
                    finally:
                        self._loop_pass2_depth -= 1
                else:
                    loop_merged = loop_entry2
            finally:
                self._loop_continue_stack.pop()
                self._loop_break_stack.pop()
        finally:
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1

        self._set_top_bindings(dict(loop_merged))
        self._visit_module_stmt_seq(node.orelse, outer_deferred)
        post_loop = dict(top.bindings)
        for brk in break_exits:
            post_loop = self._merge_scope_bindings(post_loop, brk)
        self._set_top_bindings(post_loop)

    def visit_With(self, node: ast.With) -> None:
        outer_deferred = self._deferred_mod_bindings
        use_suffix = self._USE_STRICT_SUFFIX_DEFERRED and len(self._scopes) == 1
        try:
            if use_suffix:
                self._deferred_mod_bindings = merge_import_maps(
                    outer_deferred,
                    self._extract_top_level_imports_seq(node.body),
                )
                self._scope_version += 1
            for item in node.items:
                self.visit(item.context_expr)
                if item.optional_vars is not None:
                    self.visit(item.optional_vars)
                    self._shadow_target(item.optional_vars)
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1
            self._visit_module_stmt_seq(node.body, outer_deferred)
        finally:
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1

    visit_AsyncWith = visit_With

    def visit_Try(self, node: ast.Try) -> None:
        top = self._scopes[-1]
        saved = dict(top.bindings)
        outer_deferred = self._deferred_mod_bindings
        use_suffix = self._USE_STRICT_SUFFIX_DEFERRED and len(self._scopes) == 1
        handler_type_deferred: list[dict[str, frozenset[str]]] = []
        if use_suffix:
            final_imports = self._extract_top_level_imports_seq(node.finalbody)
            orelse_imports = self._extract_top_level_imports_seq(node.orelse)
            per_handler_imports = [
                self._extract_top_level_imports_seq(h.body) for h in node.handlers
            ]
            handlers_imports = merge_import_maps(*per_handler_imports)
            body_tail = merge_import_maps(
                outer_deferred, handlers_imports, orelse_imports, final_imports
            )
            handler_tail = merge_import_maps(outer_deferred, final_imports)
            orelse_tail = merge_import_maps(outer_deferred, final_imports)
            h_count = len(node.handlers)
            handler_type_deferred = [{} for _ in range(h_count)] + [handler_tail]
            for h_idx in range(h_count - 1, -1, -1):
                handler_type_deferred[h_idx] = merge_import_maps(
                    per_handler_imports[h_idx], handler_type_deferred[h_idx + 1]
                )
        else:
            body_tail = outer_deferred
            handler_tail = outer_deferred
            orelse_tail = outer_deferred

        try:
            body_any_res = self._visit_module_stmt_seq(
                node.body, body_tail, track_any=dict(saved)
            )
            body_any = body_any_res if body_any_res is not None else dict(saved)
            body_scope = dict(top.bindings)

            finally_any = dict(body_any)
            handler_exits: list[dict[str, frozenset[str]]] = []
            for h_idx, handler in enumerate(node.handlers):
                self._set_top_bindings(dict(body_any))
                if handler.type is not None:
                    if use_suffix:
                        self._deferred_mod_bindings = handler_type_deferred[h_idx]
                        self._scope_version += 1
                    self.visit(handler.type)
                    if use_suffix:
                        self._deferred_mod_bindings = outer_deferred
                        self._scope_version += 1
                had_prev = False
                prev_val: frozenset[str] = EMPTY_TAGS
                if handler.name:
                    had_prev = handler.name in top.bindings
                    prev_val = top.bindings.get(handler.name, EMPTY_TAGS)
                    top.bindings[handler.name] = EMPTY_TAGS
                    self._scope_version += 1
                try:
                    updated_any = self._visit_module_stmt_seq(
                        handler.body, handler_tail, track_any=finally_any
                    )
                    if updated_any is not None:
                        finally_any = updated_any
                finally:
                    if handler.name:
                        cur_bindings = self._scopes[-1].bindings
                        if had_prev:
                            cur_bindings[handler.name] = prev_val
                        else:
                            cur_bindings.pop(handler.name, None)
                        self._scope_version += 1
                handler_exits.append(dict(top.bindings))

            self._set_top_bindings(dict(body_scope))
            updated_orelse_any = self._visit_module_stmt_seq(
                node.orelse, orelse_tail, track_any=finally_any
            )
            if updated_orelse_any is not None:
                finally_any = updated_orelse_any
            merged = dict(top.bindings)
            for h_exit in handler_exits:
                merged = self._merge_scope_bindings(merged, h_exit)

            if node.finalbody:
                finally_entry = self._merge_scope_bindings(finally_any, merged)
                if finally_entry != merged and self._try_finally_depth < 4:
                    self._try_finally_depth += 1
                    try:
                        self._set_top_bindings(dict(finally_entry))
                        self._visit_module_stmt_seq(node.finalbody, outer_deferred)
                        self._set_top_bindings(dict(merged))
                        self._visit_module_stmt_seq(node.finalbody, outer_deferred)
                    finally:
                        self._try_finally_depth -= 1
                else:
                    self._set_top_bindings(dict(finally_entry))
                    self._visit_module_stmt_seq(node.finalbody, outer_deferred)
            else:
                self._set_top_bindings(merged)
        finally:
            if use_suffix:
                self._deferred_mod_bindings = outer_deferred
                self._scope_version += 1

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        self._visit_args_enclosing(node.args)
        if node.returns is not None:
            self.visit(node.returns)
        self._bind(node.name, EMPTY_TAGS)
        fn_scope = AstScope(is_deferred=True)
        fn_globals, fn_nonlocals = collect_scope_decls(node.body)
        fn_scope.globals.update(fn_globals)
        fn_scope.nonlocals.update(fn_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._push_scope(fn_scope)
        try:
            self._bind_args_inner(node.args)
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._pop_scope()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _on_class_base(self, base: ast.AST, node: ast.ClassDef) -> None:
        """Hook invoked after visiting each base expression in ``visit_ClassDef``."""

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
            self._on_class_base(base, node)
        for kw in node.keywords:
            self.visit(kw)
        self._bind(node.name, EMPTY_TAGS)
        cls_scope = AstScope(is_class=True)
        cls_globals, cls_nonlocals = collect_scope_decls(node.body)
        cls_scope.globals.update(cls_globals)
        cls_scope.nonlocals.update(cls_nonlocals)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._push_scope(cls_scope)
        try:
            for stmt in node.body:
                self.visit(stmt)
        finally:
            self._pop_scope()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_args_enclosing(node.args)
        prev_breaks = self._loop_break_stack
        prev_continues = self._loop_continue_stack
        self._loop_break_stack = []
        self._loop_continue_stack = []
        self._push_scope(AstScope(is_deferred=True))
        try:
            self._bind_args_inner(node.args)
            self.visit(node.body)
        finally:
            self._pop_scope()
            self._loop_break_stack = prev_breaks
            self._loop_continue_stack = prev_continues

    def _visit_comp(
        self,
        generators: list[ast.comprehension],
        exprs: Sequence[ast.AST],
        *,
        is_deferred: bool = False,
    ) -> None:
        if generators:
            self.visit(generators[0].iter)
        self._push_scope(AstScope(is_comp=True, is_deferred=is_deferred))
        try:
            for idx, gen in enumerate(generators):
                if idx > 0:
                    self.visit(gen.iter)
                self.visit(gen.target)
                self._shadow_target(gen.target)
                for cond in gen.ifs:
                    self.visit(cond)
            for expr in exprs:
                self.visit(expr)
        finally:
            self._pop_scope()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comp(node.generators, (node.elt,))

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comp(node.generators, (node.elt,), is_deferred=True)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comp(node.generators, (node.key, node.value))


class CrossModulePrivateImportVisitor(ScopedAstVisitorBase):
    """Scope-aware AST checker detecting cross-module private ``_`` accesses."""

    _USE_STRICT_SUFFIX_DEFERRED = True

    def __init__(self, rel_path: str, local_modules: frozenset[str]) -> None:
        super().__init__()
        self._rel_path = rel_path
        self._local_modules = local_modules
        self._self_mod = _module_name_for_rel_path(rel_path)
        is_pkg_init = rel_path.endswith("/__init__.py") or rel_path == "__init__.py"
        if is_pkg_init:
            self._pkg_parts: tuple[str, ...] = (
                tuple(self._self_mod.split(".")) if self._self_mod else ()
            )
        elif "." in self._self_mod:
            self._pkg_parts = tuple(self._self_mod.split(".")[:-1])
        else:
            self._pkg_parts = ()
        self._seen_violations: set[tuple[int, str, str, str]] = set()
        self.violations: list[dict[str, Any]] = []

    def _resolve_import_from_module(self, node: ast.ImportFrom) -> str:
        if node.level > 0:
            up = node.level - 1
            if up <= len(self._pkg_parts):
                base_parts = self._pkg_parts[: len(self._pkg_parts) - up]
                base = ".".join(base_parts)
                if base and node.module:
                    return f"{base}.{node.module}"
                return node.module or base
            return ""
        return node.module or ""

    def _extract_top_level_imports(self, stmt: ast.stmt) -> dict[str, frozenset[str]]:
        """Collect module-level local-module import aliases inside ``stmt`` without entering defs/classes."""
        found: dict[str, frozenset[str]] = {}
        stack: list[ast.stmt] = [stmt]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    if alias.asname:
                        if alias.name in self._local_modules:
                            found[alias.asname] = (
                                found.get(alias.asname, EMPTY_TAGS)
                                | frozenset((alias.name,))
                            )
                    else:
                        root = alias.name.split(".", 1)[0]
                        if root in self._local_modules:
                            found[root] = (
                                found.get(root, EMPTY_TAGS) | frozenset((root,))
                            )
            elif isinstance(cur, ast.ImportFrom):
                target_mod = self._resolve_import_from_module(cur)
                for alias in cur.names:
                    if alias.name == "*":
                        continue
                    local_name = alias.asname or alias.name
                    sub_mod = f"{target_mod}.{alias.name}" if target_mod else alias.name
                    if sub_mod in self._local_modules:
                        found[local_name] = (
                            found.get(local_name, EMPTY_TAGS) | frozenset((sub_mod,))
                        )
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(cur, field_name, None)
                    if isinstance(sub, list):
                        stack.extend(sub)
                handlers = getattr(cur, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        stack.extend(handler.body)
        return found

    def _lookup_module_scope(self, name: str) -> frozenset[str]:
        cur = self._scopes[0].bindings.get(name, EMPTY_TAGS)
        if any(scope.is_deferred for scope in self._scopes):
            return cur | self._deferred_mod_bindings.get(name, EMPTY_TAGS)
        return cur

    def _expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        return self._resolve_module_expr(node)

    def _resolve_module_expr(self, node: ast.AST) -> frozenset[str]:
        if isinstance(node, ast.Name):
            return self._lookup(node.id)
        if isinstance(node, ast.NamedExpr):
            return self._resolve_module_expr(node.value)
        if isinstance(node, ast.IfExp):
            return self._resolve_module_expr(node.body) | self._resolve_module_expr(
                node.orelse
            )
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                acc: frozenset[str] = EMPTY_TAGS
                for val in node.values:
                    acc = acc | self._resolve_module_expr(val)
                return acc
            if isinstance(node.op, ast.And) and node.values:
                return self._resolve_module_expr(node.values[-1])
            return EMPTY_TAGS
        if isinstance(node, ast.Attribute):
            base_mods = self._resolve_module_expr(node.value)
            if base_mods:
                subs = {
                    f"{base}.{node.attr}"
                    for base in base_mods
                    if f"{base}.{node.attr}" in self._local_modules
                }
                return frozenset(subs)
        return EMPTY_TAGS

    def _record(self, lineno: int, kind: str, target_mod: str, symbol: str) -> None:
        key = (lineno, kind, target_mod, symbol)
        if key in self._seen_violations:
            return
        self._seen_violations.add(key)
        qualified = symbol if (not target_mod or target_mod == symbol) else f"{target_mod}.{symbol}"
        self.violations.append(
            {
                "file": self._rel_path,
                "kind": kind,
                "line": lineno,
                "message": (
                    f"{self._rel_path}:{lineno}: cross-module private access "
                    f"({kind}) {qualified}"
                ),
                "symbol": symbol,
                "target_module": target_mod,
            }
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name in self._local_modules and alias.name != self._self_mod:
                priv_seg = _first_private_module_segment(alias.name)
                if priv_seg is not None:
                    parent_mod, seg = priv_seg
                    self._record(node.lineno, "import", parent_mod or seg, seg)
            if alias.asname:
                mods = (
                    frozenset((alias.name,))
                    if alias.name in self._local_modules
                    else EMPTY_TAGS
                )
                self._bind(alias.asname, mods)
            else:
                root = alias.name.split(".", 1)[0]
                mods = (
                    frozenset((root,))
                    if root in self._local_modules
                    else EMPTY_TAGS
                )
                self._bind(root, mods)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        target_mod = self._resolve_import_from_module(node)
        if target_mod in self._local_modules and target_mod != self._self_mod:
            priv_seg = _first_private_module_segment(target_mod)
            if priv_seg is not None:
                parent_mod, seg = priv_seg
                self._record(node.lineno, "from_import", parent_mod or seg, seg)

        for alias in node.names:
            if alias.name == "*":
                continue
            local_name = alias.asname or alias.name
            sub_mod = f"{target_mod}.{alias.name}" if target_mod else alias.name
            if sub_mod in self._local_modules:
                self._bind(local_name, frozenset((sub_mod,)))
            else:
                self._bind(local_name, EMPTY_TAGS)
            if is_private_symbol(alias.name) and sub_mod != self._self_mod:
                if sub_mod in self._local_modules or (
                    target_mod in self._local_modules and target_mod != self._self_mod
                ):
                    self._record(
                        node.lineno, "from_import", target_mod or alias.name, alias.name
                    )

    def visit_Attribute(self, node: ast.Attribute) -> None:
        self.visit(node.value)
        if is_private_symbol(node.attr):
            for target_mod in sorted(self._resolve_module_expr(node.value)):
                if target_mod != self._self_mod:
                    self._record(node.lineno, "attribute", target_mod, node.attr)

    def visit_Call(self, node: ast.Call) -> None:
        self.visit(node.func)
        if node.args:
            self.visit(node.args[0])
        if (
            isinstance(node.func, ast.Name)
            and node.func.id in ("getattr", "setattr", "hasattr", "delattr")
            and len(node.args) >= 2
        ):
            attr_node = node.args[1]
            if isinstance(attr_node, ast.Constant) and is_private_symbol(attr_node.value):
                for target_mod in sorted(self._resolve_module_expr(node.args[0])):
                    if target_mod != self._self_mod:
                        self._record(
                            node.lineno, node.func.id, target_mod, str(attr_node.value)
                        )
        for arg in node.args[1:]:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        rhs_snap = self._snapshot_rhs(node.value)
        for target in node.targets:
            self.visit(target)
            self._apply_rhs_snapshot(target, rhs_snap)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is None:
            self.visit(node.target)
            return
        self.visit(node.value)
        rhs_snap = self._snapshot_rhs(node.value)
        self.visit(node.target)
        self._apply_rhs_snapshot(node.target, rhs_snap)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        self.visit(node.target)
        self._shadow_target(node.target)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self.visit(target)
            self._shadow_target(target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        rhs_mods = self._resolve_module_expr(node.value)
        self.visit(node.target)
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, rhs_mods, for_walrus=True)


def audit_cross_module_private_imports_tree(
    tree: ast.Module,
    rel_path: str,
    local_modules: frozenset[str] | set[str],
) -> list[dict[str, Any]]:
    """Audit a pre-parsed AST for cross-module private ``_`` symbol accesses."""
    visitor = CrossModulePrivateImportVisitor(rel_path, frozenset(local_modules))
    visitor.visit(tree)
    visitor.violations.sort(
        key=lambda item: (
            item["file"],
            item["line"],
            item["target_module"],
            item["symbol"],
            item["kind"],
        )
    )
    return visitor.violations


def audit_cross_module_private_imports_source(
    source: str,
    rel_path: str,
    local_modules: frozenset[str] | set[str],
) -> list[dict[str, Any]]:
    """Audit one Python source string for cross-module private ``_`` symbol accesses.

    Parses ``source`` via :func:`parse_python39_ast` (returning ``[]`` on
    ``SyntaxError`` or Python 3.9/3.10 NUL-byte ``ValueError``; ``evaluate()``
    surfaces parse failures via ``python39_ast_portability``). Each returned
    violation dict carries keys ``file``, ``kind``, ``line``, ``message``,
    ``symbol``, and ``target_module``.
    """
    tree, parse_err = parse_python39_ast(source, rel_path)
    if parse_err is not None or tree is None:
        return []
    return audit_cross_module_private_imports_tree(tree, rel_path, local_modules)


def resolve_str_const(node: ast.AST, depth: int = 0) -> str | None:
    """Resolve a compile-time string literal or ``+`` concatenation of string literals."""
    if depth > 16:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = resolve_str_const(node.left, depth + 1)
        right = resolve_str_const(node.right, depth + 1)
        if left is not None and right is not None:
            return left + right
    return None


def _is_node_exe_str(value: str) -> bool:
    base = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in _NODE_EXE_BASENAMES


def _is_env_exe_str(value: str) -> bool:
    base = value.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base in _ENV_EXE_BASENAMES


def _is_node_eval_flag(value: str) -> bool:
    return value in _NODE_EVAL_FLAGS or value.startswith(_NODE_EVAL_FLAG_PREFIXES)


def _strip_env_prefix_tokens(tokens: Sequence[str]) -> list[str]:
    """Skip leading ``KEY=VAL`` assignments and ``env`` / ``/usr/bin/env`` wrappers."""
    i = 0
    n = len(tokens)
    while i < n:
        while i < n and _ENV_ASSIGN_RE.match(tokens[i]):
            i += 1
        if i < n and _is_env_exe_str(tokens[i]):
            i += 1
            while i < n:
                tok = tokens[i]
                if tok == "--":
                    i += 1
                    break
                if tok in _ENV_FLAGS_WITH_ARG:
                    i += 2
                    continue
                if tok.startswith("-") or _ENV_ASSIGN_RE.match(tok):
                    i += 1
                    continue
                break
            continue
        break
    return list(tokens[i:])


@functools.lru_cache(maxsize=4096)
def shell_cmd_has_node_eval(cmd: str) -> bool:
    """Return True if a shell command string invokes ``node`` with an eval/print flag."""
    if "node" not in cmd.lower():
        return False
    for seg in _SHELL_SEG_SPLIT_RE.split(cmd):
        raw_tokens = [tok.strip("'\"") for tok in seg.strip().split() if tok.strip("'\"")]
        tokens = _strip_env_prefix_tokens(raw_tokens)
        if len(tokens) < 2 or not _is_node_exe_str(tokens[0]):
            continue
        for tok in tokens[1:]:
            if tok == "--":
                break
            if _is_node_eval_flag(tok):
                return True
    return False


@functools.lru_cache(maxsize=4096)
def tags_for_str_value(value: str) -> frozenset[str]:
    """Compute abstract ``NoNodeEvalVisitor`` tags for a constant string value."""
    if len(value) > _MAX_TRACKED_STR_LEN and "__EXPR__" not in value:
        low = value.lower()
        if (
            "node" not in low
            and "env" not in low
            and "=" not in value
            and not value.startswith("-")
        ):
            return FROZEN_STR_LONG

    tags: set[str] = set()
    if len(value) <= _MAX_TRACKED_STR_LEN:
        tags.add(f"str:{value}")
    elif "__EXPR__" in value and "__LONG__" not in value:
        rem = value.replace("__EXPR__", "")
        if len(rem) <= 1:
            tags.add(f"str:{rem}__EXPR__")
        else:
            tags.add(TAG_STR_LONG)
    else:
        tags.add(TAG_STR_LONG)
    if value and set(value) == {"-"}:
        tags.add(TAG_ALL_DASH_STR)
    if _is_node_exe_str(value):
        tags.add(TAG_NODE_EXE)
    if _is_env_exe_str(value):
        tags.add(TAG_ENV_EXE)
    is_shell_eval = shell_cmd_has_node_eval(value)
    if is_shell_eval:
        tags.add(TAG_SHELL_NODE_EVAL)
    if _ENV_ASSIGN_RE.match(value):
        tags.add(TAG_ENV_ASSIGN)
    if value == "--":
        tags.add(TAG_DOUBLE_DASH)
    if _is_node_eval_flag(value):
        tags.add(TAG_NODE_FLAG)
    if value in _ENV_FLAGS_WITH_ARG:
        tags.add(TAG_ENV_OPT_ARG)
    elif (
        value.startswith("-")
        and value != "--"
        and not _is_node_eval_flag(value)
        and not is_shell_eval
    ):
        tags.add(TAG_ENV_OPT)
    return frozenset(tags)


def _resolve_int_const(node: ast.AST) -> int | None:
    """Resolve a compile-time integer/bool literal or unary +/- int."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return int(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
    ):
        val = int(node.operand.value)
        return -val if isinstance(node.op, ast.USub) else val
    return None


def _str_values_from_tags(tags: frozenset[str]) -> list[str]:
    return [t[4:] for t in sorted(tags) if t.startswith("str:")]


def _str_tag_len_info(tag: str) -> tuple[int, bool, bool]:
    """Return ``(concrete_len, has_expr, has_long)`` for a ``str:...`` tag."""
    s = tag[4:]
    has_expr = "__EXPR__" in s
    has_long = "__LONG__" in s
    clen = len(s.replace("__EXPR__", "").replace("__LONG__", ""))
    return clen, has_expr, has_long


def _str_tags_len_flags(tags: frozenset[str]) -> tuple[bool, bool, bool]:
    """Return ``(has_str_1, has_str_ge2, has_str_unk)`` for string tags in ``tags``."""
    has_str_1 = False
    has_str_ge2 = False
    has_str_unk = False
    for tag in tags:
        if tag.startswith("str:"):
            clen, has_expr, has_long = _str_tag_len_info(tag)
            if not has_long and clen == 1:
                has_str_1 = True
            if has_long or (not has_expr and clen >= 2) or (has_expr and clen >= 1):
                has_str_ge2 = True
            if has_expr and not has_long and clen == 0:
                has_str_unk = True
        elif tag in (TAG_NODE_EXE, TAG_ENV_EXE, TAG_SHELL_NODE_EVAL, TAG_STR_LONG):
            has_str_ge2 = True
    return has_str_1, has_str_ge2, has_str_unk


def _has_unk_len_str(tags: frozenset[str]) -> bool:
    return _str_tags_len_flags(tags)[2]


def _has_all_dash_str(tags: frozenset[str]) -> bool:
    return (TAG_ALL_DASH_STR in tags) or any(
        tag.startswith("str:") and len(tag) >= 5 and set(tag[4:]) == {"-"} for tag in tags
    )


def _placeholder_for_tags(tags: frozenset[str]) -> str:
    if TAG_STR_LONG in tags and not (
        tags - (frozenset((TAG_STR_LONG, TAG_ALL_DASH_STR)) | _MOD_PRESERVED_STR_TAGS)
    ):
        return "__LONG__"
    return "__EXPR__"


def _placeholders_for_tags(tags: frozenset[str]) -> list[str]:
    ph = _placeholder_for_tags(tags)
    out = [ph]
    if ph != "__LONG__" and TAG_STR_LONG in tags:
        out.append("__LONG__")
    return out


def _join_node_tags(a: frozenset[str], b: frozenset[str]) -> frozenset[str]:
    """Join two ``NoNodeEvalVisitor`` tag sets: union may-tags, intersect must-'--' tags."""
    return ((a | b) - _MUST_DD_TAGS) | (a & b & _MUST_DD_TAGS)


def _prioritize_template_vals(
    vals: Sequence[str],
    tags: frozenset[str] = EMPTY_TAGS,
) -> list[str]:
    """Hoist hazardous shell/node/flag/env strings ahead of benign values before capping."""
    if not tags and len(vals) <= _MAX_TEMPLATE_COMBOS:
        has_special = False
        for v in vals:
            low = v.lower()
            if "__LONG__" in v or v.startswith("-") or "=" in v or "node" in low or "env" in low:
                has_special = True
                break
        if not has_special:
            if len(vals) <= 1 or len(vals) == len(set(vals)):
                return list(vals)
            return list(dict.fromkeys(vals))

    pri_shell = [v for v in vals if shell_cmd_has_node_eval(v)]
    pri_exe = [v for v in vals if _is_node_exe_str(v)]
    pri_flag = [v for v in vals if _is_node_eval_flag(v)]
    pri_env = [v for v in vals if _is_env_exe_str(v)]
    non_long = [v for v in vals if "__LONG__" not in v]
    with_long = [v for v in vals if "__LONG__" in v]
    priority: list[str] = []
    for bucket, tag, fallback in (
        (pri_shell, TAG_SHELL_NODE_EVAL, "node -e 1"),
        (pri_exe, TAG_NODE_EXE, "node"),
        (pri_flag, TAG_NODE_FLAG, "--eval=1"),
        (pri_env, TAG_ENV_EXE, "env"),
    ):
        rep = bucket[0] if bucket else (fallback if tag in tags else None)
        if rep is not None and rep not in priority:
            priority.append(rep)
    for v in pri_shell + pri_exe + pri_flag + pri_env + non_long + with_long:
        if v not in priority:
            priority.append(v)
        if len(priority) >= _MAX_TEMPLATE_COMBOS:
            break
    return priority[:_MAX_TEMPLATE_COMBOS]


def _template_vals_from_tags(tags: frozenset[str]) -> list[str]:
    vals = _prioritize_template_vals(_str_values_from_tags(tags), tags)
    if vals:
        if tags & _UNK_TAGS and "__EXPR__" not in vals:
            vals = [*vals[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
        if (
            TAG_STR_LONG in tags
            and len(vals) < _MAX_TEMPLATE_COMBOS
            and "__LONG__" not in vals
        ):
            vals = [*vals, "__LONG__"]
    return vals


class NoNodeEvalVisitor(ScopedAstVisitorBase):
    """Scope- and branch-aware AST visitor forbidding ``node -e``/``--eval``/``-p``/``--print``."""

    def __init__(self, rel_path: str) -> None:
        super().__init__()
        self._rel_path = rel_path
        self._visited_binops: set[int] = set()
        self._non_seq_binops: set[int] = set()
        self._seen: set[int] = set()
        self._expr_tags_cache_ver: int = -1
        self._expr_tags_cache: dict[Any, frozenset[str]] = {}
        self._template_cache_ver: int = -1
        self._template_cache: dict[Any, tuple[str, ...]] = {}
        self.violations: list[dict[str, Any]] = []

    def _can_skip_loop_pass2(
        self,
        saved: dict[str, frozenset[str]],
        after_p1: dict[str, frozenset[str]],
        loop_entry2: dict[str, frozenset[str]],
        post_target_bindings: dict[str, frozenset[str]] | None,
        pre_body_non_top_version: int,
    ) -> bool:
        if self._non_top_scope_version != pre_body_non_top_version:
            return False
        if loop_entry2 == saved:
            return True
        if post_target_bindings is not None and after_p1 == post_target_bindings:
            return True
        enclosing_idx = len(self._scopes) - 1
        for key, lv in loop_entry2.items():
            sv = saved.get(key)
            if sv != lv:
                if sv is not None:
                    return False
                if lv - _MAYBE_INT_TAGS:
                    return False
                if (
                    enclosing_idx > 0
                    and self._lookup_enclosing_bound(enclosing_idx, key) is not None
                ):
                    return False
        for key, sv in saved.items():
            if key not in loop_entry2 and sv:
                return False
        return True

    def _record(self, lineno: int) -> None:
        if lineno in self._seen:
            return
        self._seen.add(lineno)
        self.violations.append(
            {
                "file": self._rel_path,
                "line": lineno,
                "kind": "node_eval",
                "message": (
                    f"{self._rel_path}:{lineno}: forbidden node -e/--eval/-p/--print invocation; "
                    f"use temp-file runner (tests/_node_harness.py)"
                ),
            }
        )

    def _lookup_module_scope_bound(self, name: str) -> frozenset[str] | None:
        in_mod = name in self._scopes[0].bindings
        cur = self._scopes[0].bindings.get(name, EMPTY_TAGS)
        if any(scope.is_deferred for scope in self._scopes):
            if name in self._deferred_mod_bindings:
                return cur | self._deferred_mod_bindings[name]
        return cur if in_mod else None

    def _lookup_enclosing_bound(
        self, scope_idx: int, name: str
    ) -> frozenset[str] | None:
        """Look up ``name`` in scopes strictly below ``scope_idx`` (``None`` if unbound)."""
        crossed_deferred = self._scopes[scope_idx].is_deferred
        for idx in range(scope_idx - 1, -1, -1):
            scope = self._scopes[idx]
            if idx == 0:
                tags = self._lookup_module_scope_bound(name)
                if tags is None:
                    return None
                return (tags - _MUST_DD_TAGS) if crossed_deferred else tags
            if scope.is_class:
                continue
            if name in scope.globals:
                tags = self._lookup_module_scope_bound(name)
                if tags is None:
                    return None
                return (
                    (tags - _MUST_DD_TAGS)
                    if (crossed_deferred or scope.is_deferred)
                    else tags
                )
            if name in scope.bindings:
                tags = scope.bindings[name]
                return (tags - _MUST_DD_TAGS) if crossed_deferred else tags
            if scope.is_deferred:
                crossed_deferred = True
        return None

    def _lookup_enclosing(self, scope_idx: int, name: str) -> frozenset[str]:
        """Look up ``name`` in scopes strictly below ``scope_idx``."""
        found = self._lookup_enclosing_bound(scope_idx, name)
        return EMPTY_TAGS if found is None else found

    def _merge_scope_bindings(
        self,
        left: dict[str, frozenset[str]],
        right: dict[str, frozenset[str]],
    ) -> dict[str, frozenset[str]]:
        """Join two binding maps for the current scope, masking enclosing must-'--' tags."""
        if left == right:
            return dict(left)
        merged: dict[str, frozenset[str]] = {}
        enclosing_idx = len(self._scopes) - 1
        for key, lv in left.items():
            rv = right.get(key)
            if rv is not None:
                merged[key] = lv if lv == rv else _join_node_tags(lv, rv)
            else:
                outer_val = (
                    self._lookup_enclosing(enclosing_idx, key) if enclosing_idx > 0 else EMPTY_TAGS
                )
                combined = (lv | outer_val) - _MUST_DD_TAGS
                if combined or (outer_val & _MUST_DD_TAGS):
                    merged[key] = combined
        for key, rv in right.items():
            if key not in left:
                outer_val = (
                    self._lookup_enclosing(enclosing_idx, key) if enclosing_idx > 0 else EMPTY_TAGS
                )
                combined = (rv | outer_val) - _MUST_DD_TAGS
                if combined or (outer_val & _MUST_DD_TAGS):
                    merged[key] = combined
        return merged

    def _bind(self, name: str, tags: frozenset[str], *, for_walrus: bool = False) -> None:
        target_idx = self._target_scope_index_for_write(name, for_walrus=for_walrus)
        target = self._scopes[target_idx]
        if target_idx == len(self._scopes) - 1:
            target.bindings[name] = tags
            self._bump_scope_version(non_top=False)
        elif name in target.bindings:
            target.bindings[name] = _join_node_tags(target.bindings[name], tags)
            self._bump_scope_version(non_top=True)
        else:
            outer_val = self._lookup_enclosing(target_idx, name) if target_idx > 0 else EMPTY_TAGS
            combined = (tags | outer_val) - _MUST_DD_TAGS
            if combined or (outer_val & _MUST_DD_TAGS):
                target.bindings[name] = combined
                self._bump_scope_version(non_top=True)

    def _lookup_bound(self, name: str) -> frozenset[str] | None:
        top = self._scopes[-1]
        if name in top.globals:
            tags = self._lookup_module_scope_bound(name)
            if tags is None:
                return None
            if any(scope.is_deferred for scope in self._scopes[1:]):
                return tags - _MUST_DD_TAGS
            return tags
        if name in top.nonlocals:
            crossed_deferred = top.is_deferred
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    tags = scope.bindings[name]
                    return (tags - _MUST_DD_TAGS) if crossed_deferred else tags
                if scope.is_deferred:
                    crossed_deferred = True
            return None
        if top is self._scopes[0]:
            return self._lookup_module_scope_bound(name)
        if name in top.bindings:
            return top.bindings[name]
        return self._lookup_enclosing_bound(len(self._scopes) - 1, name)

    def _lookup(self, name: str) -> frozenset[str]:
        found = self._lookup_bound(name)
        return EMPTY_TAGS if found is None else found

    def _collect_deferred_mod_bindings(
        self, stmts: Sequence[ast.stmt]
    ) -> dict[str, frozenset[str]]:
        found: dict[str, frozenset[str]] = {}
        stack: list[ast.stmt] = list(stmts)
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    if alias.name == "os":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset((TAG_OS_MOD,))
                    elif alias.name == "shutil":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset((TAG_SHUTIL_MOD,))
            elif isinstance(cur, ast.ImportFrom):
                mod = cur.module or ""
                for alias in cur.names:
                    if alias.name == "*":
                        if mod == "os":
                            found["system"] = found.get("system", EMPTY_TAGS) | frozenset(
                                (TAG_OS_SHELL_FN,)
                            )
                            found["popen"] = found.get("popen", EMPTY_TAGS) | frozenset(
                                (TAG_OS_SHELL_FN,)
                            )
                        elif mod == "shutil":
                            found["which"] = found.get("which", EMPTY_TAGS) | frozenset(
                                (TAG_WHICH_FN,)
                            )
                        continue
                    local = alias.asname or alias.name
                    if mod == "os" and alias.name in ("system", "popen"):
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset((TAG_OS_SHELL_FN,))
                    elif mod == "shutil" and alias.name == "which":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset((TAG_WHICH_FN,))
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(cur, field_name, None)
                    if isinstance(sub, list):
                        stack.extend(sub)
                handlers = getattr(cur, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        stack.extend(handler.body)
        return found

    def _resolve_template_strings(self, node: ast.AST, depth: int = 0) -> list[str]:
        if self._template_cache_ver != self._scope_version:
            self._template_cache.clear()
            self._template_cache_ver = self._scope_version
        key: Any = id(node) if depth == 0 else (id(node), depth)
        cached = self._template_cache.get(key)
        if cached is not None:
            return list(cached)
        result = self._compute_template_strings(node, depth)
        self._template_cache[key] = tuple(result)
        return result

    def _compute_template_strings(self, node: ast.AST, depth: int = 0) -> list[str]:
        if depth > 12:
            return []
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.Name):
            return _template_vals_from_tags(self._lookup(node.id))
        if isinstance(node, ast.Call):
            c_tags = self._expr_tags(node, depth + 1)
            out_c: list[str] = []
            if TAG_SHELL_NODE_EVAL in c_tags:
                out_c.append("node -e 1")
            if TAG_NODE_EXE in c_tags:
                out_c.append("node")
            return out_c
        if isinstance(node, ast.NamedExpr):
            return self._resolve_template_strings(node.value, depth + 1)
        if isinstance(node, ast.IfExp):
            return self._resolve_branch_templates((node.body, node.orelse), depth)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                return self._resolve_branch_templates(node.values, depth)
            if isinstance(node.op, ast.And) and node.values:
                vals = self._resolve_template_strings(node.values[-1], depth + 1)
                if len(node.values) > 1 and any(
                    TAG_STR_EMPTY in pt or (pt & _UNK_TAGS) or _has_unk_len_str(pt)
                    for pt in (self._expr_tags(val, depth + 1) for val in node.values[:-1])
                ):
                    if "" not in vals:
                        vals = [*vals[: _MAX_TEMPLATE_COMBOS - 1], ""]
                return vals
            return []
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            lefts = self._resolve_template_strings(node.left, depth + 1)
            rights = self._resolve_template_strings(node.right, depth + 1)
            if not lefts and not rights:
                return []
            if not lefts:
                lefts = _placeholders_for_tags(self._expr_tags(node.left, depth + 1))
            elif not rights:
                rights = _placeholders_for_tags(self._expr_tags(node.right, depth + 1))
            return _prioritize_template_vals(
                [l_val + r_val for l_val in lefts for r_val in rights]
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Mod)):
            return _template_vals_from_tags(self._expr_tags(node, depth + 1))
        if isinstance(node, ast.JoinedStr):
            acc: list[str] = [""]
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    choices = [part.value]
                elif isinstance(part, ast.FormattedValue):
                    resolved = self._resolve_template_strings(part.value, depth + 1)
                    if part.format_spec is not None:
                        choices = list(resolved) if resolved else []
                        if "__EXPR__" not in choices:
                            choices = [*choices[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                        if (
                            len(choices) < _MAX_TEMPLATE_COMBOS
                            and "__LONG__" not in choices
                            and TAG_STR_LONG in self._expr_tags(part.value, depth + 1)
                        ):
                            choices = [*choices, "__LONG__"]
                    elif resolved:
                        choices = list(resolved)
                        if (
                            "__EXPR__" not in choices
                            and (self._expr_tags(part.value, depth + 1) & _MAYBE_INT_TAGS)
                        ):
                            choices = [*choices[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                    else:
                        choices = _placeholders_for_tags(self._expr_tags(part.value, depth + 1))
                else:
                    choices = ["__EXPR__"]
                acc = _prioritize_template_vals(
                    [prefix + ch for prefix in acc for ch in choices]
                )
            return acc
        return []

    def _resolve_branch_templates(
        self, branches: Sequence[ast.AST], depth: int
    ) -> list[str]:
        resolved_per_branch = [
            self._resolve_template_strings(b, depth + 1) for b in branches
        ]
        if not any(resolved_per_branch):
            return []
        candidates: list[str] = []
        placeholders: list[str] = []
        for b, r in zip(branches, resolved_per_branch):
            if r:
                candidates.extend(r)
            else:
                bt = self._expr_tags(b, depth + 1)
                if bt & (_UNK_TAGS | FROZEN_STR_LONG):
                    for ph in _placeholders_for_tags(bt):
                        if ph not in placeholders:
                            placeholders.append(ph)
        result = _prioritize_template_vals(candidates)
        if "__EXPR__" in placeholders:
            if "__EXPR__" not in result:
                result = [*result[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
        if "__LONG__" in placeholders:
            if len(result) < _MAX_TEMPLATE_COMBOS and "__LONG__" not in result:
                result = [*result, "__LONG__"]
        return result

    def _classify_seq_items(self, items: Sequence[tuple[frozenset[str], bool]]) -> frozenset[str]:
        """Classify a sequence of ``(tags, is_starred)`` items into abstract command tags."""
        if not items:
            return frozenset((TAG_CMD_EMPTY,))
        out: set[str] = set()
        n = len(items)

        has_relevant = False
        for t, is_star in items:
            if (t & _SEQ_RELEVANT_TAGS) or (is_star and _has_all_dash_str(t)):
                has_relevant = True
                break
        if not has_relevant:
            can_0 = True
            can_1 = False
            can_ge2 = False
            min_len = 0
            has_unknown_star = False
            arg_s0 = True
            arg_s1 = False
            for t, is_star in items:
                if not is_star:
                    min_len = min(2, min_len + 1)
                    can_ge2 = can_ge2 or can_1 or min_len >= 2
                    can_1 = can_0
                    can_0 = False
                    arg_s1 = arg_s0
                    arg_s0 = False
                else:
                    has_str_1, has_str_ge2, has_str_unk = _str_tags_len_flags(t)
                    e0 = TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t
                    e1 = TAG_CMD_SINGLE_ARG in t or has_str_1
                    e2 = TAG_CMD_MULTI_ARG in t or has_str_ge2
                    e_unk = (
                        TAG_CMD_SEQ in t
                        or TAG_UNKNOWN_CONTAINER in t
                        or TAG_UNKNOWN_SEQ in t
                        or has_str_unk
                        or not (e0 or e1 or e2)
                    )
                    if e_unk:
                        has_unknown_star = True
                    item_min = 0 if (e_unk or e0) else (1 if e1 else 2)
                    min_len = min(2, min_len + item_min)
                    next_0 = can_0 and e0
                    next_1 = (can_0 and e1) or (can_1 and e0)
                    next_2 = (
                        can_ge2
                        or (can_1 and (e1 or e2))
                        or (can_0 and e2)
                        or min_len >= 2
                    )
                    can_0, can_1, can_ge2 = next_0, next_1, next_2
                    e1_arg = e1 or has_str_unk
                    arg_s1 = (arg_s1 and e0) or (arg_s0 and e1_arg)
                    arg_s0 = arg_s0 and e0
            if can_0:
                out.add(TAG_CMD_EMPTY)
            if can_1:
                out.add(TAG_CMD_SINGLE_ARG)
            if can_ge2:
                out.add(TAG_CMD_MULTI_ARG)
            if has_unknown_star and min_len < 2:
                out.add(TAG_CMD_SEQ)
            if arg_s1:
                out.add(TAG_CMD_ENV_ARG_OPTS)
            return frozenset(out)

        # Pass A: Single O(N) reverse pass computing suffix must-'--', eval-flag-before-'--',
        # env-option-with-arg presence, and 0/1/>=2 length reachability in O(N).
        suffix_dd = [False] * (n + 1)
        suffix_eval_before_dd = [False] * (n + 1)
        has_env_opt_arg = False
        for i in range(n - 1, -1, -1):
            t, is_star = items[i]
            item_dd = (TAG_CMD_HAS_DOUBLE_DASH in t) if is_star else (TAG_DOUBLE_DASH in t)
            item_eval = (
                (TAG_CMD_EVAL_FLAG in t or TAG_CMD_NODE_EVAL in t)
                if is_star
                else (TAG_NODE_FLAG in t)
            )
            if (not is_star and TAG_ENV_OPT_ARG in t) or (
                is_star and TAG_CMD_HAS_ENV_OPT_ARG in t
            ):
                has_env_opt_arg = True
            suffix_dd[i] = item_dd or suffix_dd[i + 1]
            suffix_eval_before_dd[i] = item_eval or (
                False if item_dd else suffix_eval_before_dd[i + 1]
            )
        if suffix_dd[0]:
            out.add(TAG_CMD_HAS_DOUBLE_DASH)
        if suffix_eval_before_dd[0]:
            out.add(TAG_CMD_EVAL_FLAG)
        if has_env_opt_arg:
            out.add(TAG_CMD_HAS_ENV_OPT_ARG)

        can_0 = True
        can_1 = False
        can_ge2 = False
        min_len = 0
        has_unknown_star = False
        for t, is_star in items:
            if not is_star:
                min_len = min(2, min_len + 1)
                can_ge2 = can_ge2 or can_1 or min_len >= 2
                can_1 = can_0
                can_0 = False
            else:
                has_str_1, has_str_ge2, has_str_unk = _str_tags_len_flags(t)
                e0 = TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t
                e1 = TAG_CMD_SINGLE_ARG in t or has_str_1
                e2 = TAG_CMD_MULTI_ARG in t or has_str_ge2
                e_unk = (
                    TAG_CMD_SEQ in t
                    or TAG_UNKNOWN_CONTAINER in t
                    or TAG_UNKNOWN_SEQ in t
                    or has_str_unk
                    or not (e0 or e1 or e2)
                )
                if e_unk:
                    has_unknown_star = True
                item_min = 0 if (e_unk or e0) else (1 if e1 else 2)
                min_len = min(2, min_len + item_min)
                next_0 = can_0 and e0
                next_1 = (can_0 and e1) or (can_1 and e0)
                next_2 = (
                    can_ge2
                    or (can_1 and (e1 or e2))
                    or (can_0 and e2)
                    or min_len >= 2
                )
                can_0, can_1, can_ge2 = next_0, next_1, next_2
        if can_0:
            out.add(TAG_CMD_EMPTY)
        if can_1:
            out.add(TAG_CMD_SINGLE_ARG)
        if can_ge2:
            out.add(TAG_CMD_MULTI_ARG)
        if has_unknown_star and min_len < 2:
            out.add(TAG_CMD_SEQ)

        # Pass B: O(N) worklist for split env-option + command tails.
        opt_queue: list[tuple[int, bool, bool, bool, bool]] = [
            (0, False, False, False, False),
            (0, True, False, True, False),
        ]
        opt_seen: set[tuple[int, bool, bool, bool, bool]] = {
            (0, False, False, False, False),
            (0, True, False, True, False),
        }
        opt_head = 0
        while opt_head < len(opt_queue):
            o_idx, o_exp, o_dd, s_exp, non_empty = opt_queue[opt_head]
            opt_head += 1
            if o_idx == n:
                if not non_empty:
                    continue
                if o_dd:
                    out.add(TAG_CMD_ENV_ARG_DD if s_exp else TAG_CMD_ENV_DD)
                elif o_exp:
                    out.add(TAG_CMD_ENV_ARG_OPTS_ARG if s_exp else TAG_CMD_ENV_OPTS_ARG)
                else:
                    out.add(TAG_CMD_ENV_ARG_OPTS if s_exp else TAG_CMD_ENV_OPTS)
                continue
            t, is_star = items[o_idx]
            if o_exp:
                if is_star and (TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t):
                    nxt = (o_idx + 1, True, False, s_exp, non_empty)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                has_str_1, _, has_str_unk = (
                    _str_tags_len_flags(t) if is_star else (False, False, False)
                )
                if (not is_star) or (TAG_CMD_SINGLE_ARG in t) or has_str_1 or has_str_unk:
                    nxt = (o_idx + 1, False, False, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if is_star:
                    if TAG_CMD_ENV_ARG_TAIL_EVAL in t:
                        out.add(TAG_CMD_ENV_ARG_TAIL_EVAL if s_exp else TAG_CMD_ENV_TAIL_EVAL)
                    if TAG_CMD_ENV_ARG_TAIL_NODE in t:
                        if suffix_eval_before_dd[o_idx + 1]:
                            out.add(TAG_CMD_ENV_ARG_TAIL_EVAL if s_exp else TAG_CMD_ENV_TAIL_EVAL)
                        if not suffix_dd[o_idx + 1]:
                            out.add(TAG_CMD_ENV_ARG_TAIL_NODE if s_exp else TAG_CMD_ENV_TAIL_NODE)
                    if TAG_CMD_ENV_ARG_OPTS in t:
                        nxt = (o_idx + 1, False, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if TAG_CMD_ENV_ARG_OPTS_ARG in t:
                        nxt = (o_idx + 1, True, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if TAG_CMD_ENV_ARG_DD in t:
                        nxt = (o_idx + 1, False, True, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                continue

            tail_eval_tag = TAG_CMD_ENV_ARG_TAIL_EVAL if s_exp else TAG_CMD_ENV_TAIL_EVAL
            tail_node_tag = TAG_CMD_ENV_ARG_TAIL_NODE if s_exp else TAG_CMD_ENV_TAIL_NODE
            if is_star and (
                TAG_CMD_NODE_EVAL in t or (not o_dd and TAG_CMD_ENV_TAIL_EVAL in t)
            ):
                out.add(tail_eval_tag)
            if not o_dd and (
                (not is_star and TAG_SHELL_NODE_EVAL in t)
                or (is_star and TAG_CMD_SHELL_NODE_EVAL in t)
            ):
                out.add(tail_eval_tag)
            if (not is_star and TAG_NODE_EXE in t) or (
                is_star
                and (TAG_CMD_NODE in t or (not o_dd and TAG_CMD_ENV_TAIL_NODE in t))
            ):
                if suffix_eval_before_dd[o_idx + 1]:
                    out.add(tail_eval_tag)
                if not suffix_dd[o_idx + 1]:
                    out.add(tail_node_tag)

            if o_dd:
                if is_star:
                    if TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t:
                        nxt = (o_idx + 1, False, True, s_exp, non_empty)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if TAG_CMD_ENV_PREFIX in t or TAG_CMD_ENV_EXE_DD in t:
                        nxt = (o_idx + 1, False, True, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if TAG_CMD_ENV_EXE in t:
                        nxt = (o_idx + 1, False, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if TAG_CMD_ENV_EXE_ARG in t:
                        nxt = (o_idx + 1, True, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                else:
                    if TAG_ENV_ASSIGN in t:
                        nxt = (o_idx + 1, False, True, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                    if TAG_ENV_EXE in t:
                        nxt = (o_idx + 1, False, False, s_exp, True)
                        if nxt not in opt_seen:
                            opt_seen.add(nxt)
                            opt_queue.append(nxt)
                continue

            if is_star:
                if TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t:
                    nxt = (o_idx + 1, False, False, s_exp, non_empty)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if (
                    TAG_CMD_ENV_OPTS in t
                    or TAG_CMD_ENV_PREFIX in t
                    or TAG_CMD_ENV_EXE in t
                    or _has_all_dash_str(t)
                ):
                    nxt = (o_idx + 1, False, False, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if TAG_CMD_ENV_OPTS_ARG in t or TAG_CMD_ENV_EXE_ARG in t:
                    nxt = (o_idx + 1, True, False, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                if TAG_CMD_ENV_DD in t or TAG_CMD_ENV_EXE_DD in t:
                    nxt = (o_idx + 1, False, True, s_exp, True)
                    if nxt not in opt_seen:
                        opt_seen.add(nxt)
                        opt_queue.append(nxt)
                continue
            if TAG_DOUBLE_DASH in t or "str:--" in t:
                nxt = (o_idx + 1, False, True, s_exp, True)
                if nxt not in opt_seen:
                    opt_seen.add(nxt)
                    opt_queue.append(nxt)
            if TAG_ENV_ASSIGN in t or TAG_ENV_OPT in t or TAG_ENV_EXE in t:
                nxt = (o_idx + 1, False, False, s_exp, True)
                if nxt not in opt_seen:
                    opt_seen.add(nxt)
                    opt_queue.append(nxt)
            if TAG_ENV_OPT_ARG in t:
                nxt = (o_idx + 1, True, False, s_exp, True)
                if nxt not in opt_seen:
                    opt_seen.add(nxt)
                    opt_queue.append(nxt)

        # Pass C: O(N) BFS worklist over (idx, saw_env, saw_env_exe, in_env_opts, expect_arg).
        work: list[tuple[int, bool, bool, bool, bool]] = [(0, False, False, False, False)]
        visited: set[tuple[int, bool, bool, bool, bool]] = {(0, False, False, False, False)}
        w_head = 0
        while w_head < len(work):
            idx, saw_env, saw_env_exe, in_env_opts, exp_arg = work[w_head]
            w_head += 1
            if idx == n:
                if saw_env and not saw_env_exe:
                    out.add(TAG_CMD_ENV_PREFIX)
                if saw_env_exe:
                    if exp_arg:
                        out.add(TAG_CMD_ENV_EXE_ARG)
                    elif in_env_opts:
                        out.add(TAG_CMD_ENV_EXE)
                    else:
                        out.add(TAG_CMD_ENV_EXE_DD)
                continue

            t, is_star = items[idx]
            if exp_arg:
                if is_star and (TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t):
                    st = (idx + 1, saw_env, saw_env_exe, in_env_opts, True)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                has_str_1, _, has_str_unk = (
                    _str_tags_len_flags(t) if is_star else (False, False, False)
                )
                if (not is_star) or (TAG_CMD_SINGLE_ARG in t) or has_str_1 or has_str_unk:
                    st = (idx + 1, saw_env, saw_env_exe, in_env_opts, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if is_star and saw_env_exe and in_env_opts:
                    if TAG_CMD_ENV_ARG_TAIL_EVAL in t:
                        out.add(TAG_CMD_NODE_EVAL)
                    if TAG_CMD_ENV_ARG_TAIL_NODE in t:
                        if suffix_eval_before_dd[idx + 1]:
                            out.add(TAG_CMD_NODE_EVAL)
                        if not suffix_dd[idx + 1]:
                            out.add(TAG_CMD_NODE)
                    if TAG_CMD_ENV_ARG_OPTS in t:
                        st = (idx + 1, True, True, True, False)
                        if st not in visited:
                            visited.add(st)
                            work.append(st)
                    if TAG_CMD_ENV_ARG_OPTS_ARG in t:
                        st = (idx + 1, True, True, True, True)
                        if st not in visited:
                            visited.add(st)
                            work.append(st)
                    if TAG_CMD_ENV_ARG_DD in t:
                        st = (idx + 1, True, True, False, False)
                        if st not in visited:
                            visited.add(st)
                            work.append(st)
                continue

            # 1. Stop-here command-head classification at items[idx:] (O(1) via suffix arrays).
            if (not is_star and TAG_SHELL_NODE_EVAL in t) or (
                is_star and TAG_CMD_SHELL_NODE_EVAL in t
            ):
                if saw_env_exe and in_env_opts:
                    out.add(TAG_CMD_NODE_EVAL)
                elif not saw_env_exe:
                    out.add(TAG_CMD_SHELL_NODE_EVAL)
            if not saw_env and not saw_env_exe:
                if (not is_star and TAG_SHELL_NODE_EVAL in t) or (
                    is_star and TAG_CMD_HEAD_SHELL_NODE_EVAL in t
                ):
                    out.add(TAG_CMD_HEAD_SHELL_NODE_EVAL)
            if saw_env_exe and in_env_opts and is_star:
                if TAG_CMD_ENV_TAIL_EVAL in t:
                    out.add(TAG_CMD_NODE_EVAL)
                if TAG_CMD_ENV_TAIL_NODE in t:
                    if suffix_eval_before_dd[idx + 1]:
                        out.add(TAG_CMD_NODE_EVAL)
                    if not suffix_dd[idx + 1]:
                        out.add(TAG_CMD_NODE)
            if is_star and TAG_CMD_NODE_EVAL in t:
                out.add(TAG_CMD_NODE_EVAL)
            if (not is_star and TAG_NODE_EXE in t) or (is_star and TAG_CMD_NODE in t):
                if suffix_eval_before_dd[idx + 1]:
                    out.add(TAG_CMD_NODE_EVAL)
                if not suffix_dd[idx + 1]:
                    out.add(TAG_CMD_NODE)

            # 2. Consume-and-advance env prefix transitions.
            if not in_env_opts:
                if is_star and (TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t):
                    st = (idx + 1, saw_env, saw_env_exe, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and TAG_ENV_ASSIGN in t) or (
                    is_star and TAG_CMD_ENV_PREFIX in t
                ):
                    st = (idx + 1, True, saw_env_exe, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and TAG_ENV_EXE in t) or (is_star and TAG_CMD_ENV_EXE in t):
                    st = (idx + 1, True, True, True, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if is_star and TAG_CMD_ENV_EXE_ARG in t:
                    st = (idx + 1, True, True, True, True)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if is_star and TAG_CMD_ENV_EXE_DD in t:
                    st = (idx + 1, True, True, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
            else:
                if is_star and (TAG_CMD_EMPTY in t or TAG_STR_EMPTY in t):
                    st = (idx + 1, saw_env, saw_env_exe, True, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and (TAG_DOUBLE_DASH in t or "str:--" in t)) or (
                    is_star and (TAG_CMD_ENV_DD in t or TAG_CMD_ENV_EXE_DD in t)
                ):
                    st = (idx + 1, True, True, False, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (
                    not is_star
                    and (TAG_ENV_ASSIGN in t or TAG_ENV_OPT in t or TAG_ENV_EXE in t)
                ) or (
                    is_star
                    and (
                        TAG_CMD_ENV_OPTS in t
                        or TAG_CMD_ENV_PREFIX in t
                        or TAG_CMD_ENV_EXE in t
                        or _has_all_dash_str(t)
                    )
                ):
                    st = (idx + 1, True, True, True, False)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)
                if (not is_star and TAG_ENV_OPT_ARG in t) or (
                    is_star and (TAG_CMD_ENV_OPTS_ARG in t or TAG_CMD_ENV_EXE_ARG in t)
                ):
                    st = (idx + 1, True, True, True, True)
                    if st not in visited:
                        visited.add(st)
                        work.append(st)

        return frozenset(out)

    def _seq_items_from_elts(
        self, elts: Sequence[ast.AST], depth: int = 0
    ) -> list[tuple[frozenset[str], bool]]:
        if depth > 16:
            return []
        items: list[tuple[frozenset[str], bool]] = []
        for elt in elts:
            if isinstance(elt, ast.Starred):
                if isinstance(elt.value, (ast.List, ast.Tuple)):
                    items.extend(self._seq_items_from_elts(elt.value.elts, depth + 1))
                else:
                    items.append((self._expr_tags(elt.value, depth + 1), True))
            else:
                items.append((self._expr_tags(elt, depth + 1), False))
        return items

    def _visit_and_extract_seq_items(
        self, elt: ast.AST, depth: int = 0
    ) -> list[tuple[frozenset[str], bool]]:
        if depth > 16:
            self.visit(elt)
            return []
        if isinstance(elt, ast.Starred):
            if isinstance(elt.value, (ast.List, ast.Tuple)):
                out_items: list[tuple[frozenset[str], bool]] = []
                for sub in elt.value.elts:
                    out_items.extend(self._visit_and_extract_seq_items(sub, depth + 1))
                return out_items
            self.visit(elt.value)
            return [(self._expr_tags(elt.value, depth + 1), True)]
        self.visit(elt)
        return [(self._expr_tags(elt, depth + 1), False)]

    def _expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        if self._expr_tags_cache_ver != self._scope_version:
            self._expr_tags_cache.clear()
            self._expr_tags_cache_ver = self._scope_version
        key: Any = id(node) if depth == 0 else (id(node), depth)
        cached = self._expr_tags_cache.get(key)
        if cached is not None:
            return cached
        result = self._compute_expr_tags(node, depth)
        self._expr_tags_cache[key] = result
        return result

    def _eval_binop_bitor(
        self, left_t: frozenset[str], right_t: frozenset[str]
    ) -> frozenset[str]:
        tags_or: set[str] = set()
        if TAG_UNKNOWN_CONTAINER in left_t or TAG_UNKNOWN_CONTAINER in right_t:
            tags_or.add(TAG_UNKNOWN_CONTAINER)
        if bool(left_t & _SET_OP_TAGS) and bool(right_t & _SET_OP_TAGS):
            if (TAG_CMD_EMPTY in left_t or TAG_CMD_SEQ in left_t) and (
                TAG_CMD_EMPTY in right_t or TAG_CMD_SEQ in right_t
            ):
                tags_or.update((TAG_CMD_EMPTY, TAG_CMD_SINGLE_ARG, TAG_CMD_SEQ))
            else:
                tags_or.update((TAG_CMD_SINGLE_ARG, TAG_CMD_MULTI_ARG))
        if (
            (bool(left_t & _SET_OP_TAGS) and bool(right_t & _UNK_TAGS))
            or (bool(right_t & _SET_OP_TAGS) and bool(left_t & _UNK_TAGS))
            or (bool(left_t & _UNK_SEQ_TAGS) and bool(right_t & _UNK_SEQ_TAGS))
        ):
            tags_or.add(TAG_UNKNOWN_SEQ)
        if bool(left_t & _META_TAGS) and bool(right_t & _META_TAGS):
            tags_or.add(TAG_MAYBE_INT)
        return frozenset(tags_or)

    def _eval_binop_mod(
        self, left_t: frozenset[str], right_t: frozenset[str]
    ) -> frozenset[str]:
        left_can_be_int = bool(left_t & _META_TAGS)
        right_can_be_int = bool(right_t & _META_TAGS)
        is_fmt = bool(left_t & _UNK_TAGS) or bool(left_t - _META_TAGS)
        if left_can_be_int and right_can_be_int:
            res_mod = (_UNK_SEQ_TAGS | _MAYBE_INT_TAGS) if is_fmt else _MAYBE_INT_TAGS
        else:
            res_mod = _UNK_SEQ_TAGS if is_fmt else EMPTY_TAGS
        res_mod = res_mod | (left_t & _MOD_PRESERVED_STR_TAGS)
        if any(tag.startswith("str:") or tag == TAG_STR_LONG for tag in left_t):
            res_mod = res_mod | frozenset((TAG_STR_EXPR,))
        return res_mod

    def _eval_binop_set_or_int(
        self, left_t: frozenset[str], right_t: frozenset[str]
    ) -> frozenset[str]:
        left_can_be_int = bool(left_t & _META_TAGS)
        right_can_be_int = bool(right_t & _META_TAGS)
        both_set_like = bool(left_t & _SET_OP_TAGS) and bool(right_t & _SET_OP_TAGS)
        one_set_one_unk = (
            (bool(left_t & _SET_OP_TAGS) and bool(right_t & _UNK_TAGS))
            or (bool(right_t & _SET_OP_TAGS) and bool(left_t & _UNK_TAGS))
        )
        if both_set_like or one_set_one_unk:
            res_set = frozenset((TAG_CMD_EMPTY, TAG_CMD_SINGLE_ARG, TAG_CMD_SEQ))
            return (
                (res_set | _MAYBE_INT_TAGS)
                if (left_can_be_int and right_can_be_int)
                else res_set
            )
        if left_can_be_int and right_can_be_int:
            if bool(left_t & _UNK_TAGS) and bool(right_t & _UNK_TAGS):
                return _UNK_SEQ_TAGS | _MAYBE_INT_TAGS
            return _MAYBE_INT_TAGS
        if bool(left_t & _UNK_TAGS) and bool(right_t & _UNK_TAGS):
            return _UNK_SEQ_TAGS
        return EMPTY_TAGS

    def _compute_expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        if depth > 16:
            return _UNK_CONTAINER_TAGS
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return tags_for_str_value(node.value)
            if isinstance(node.value, bytes):
                if len(node.value) == 0:
                    return frozenset((TAG_CMD_EMPTY,))
                if len(node.value) == 1:
                    return frozenset((TAG_CMD_SINGLE_ARG,))
                return frozenset((TAG_CMD_MULTI_ARG,))
            if isinstance(node.value, int):
                return _MAYBE_INT_TAGS
            return EMPTY_TAGS
        if isinstance(node, ast.Name):
            found = self._lookup_bound(node.id)
            return _UNK_CONTAINER_TAGS if found is None else found
        if isinstance(node, ast.NamedExpr):
            return self._expr_tags(node.value, depth + 1)
        if isinstance(node, ast.IfExp):
            return _join_node_tags(
                self._expr_tags(node.body, depth + 1),
                self._expr_tags(node.orelse, depth + 1),
            )
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                if not node.values:
                    return EMPTY_TAGS
                acc = self._expr_tags(node.values[0], depth + 1)
                for val in node.values[1:]:
                    acc = _join_node_tags(acc, self._expr_tags(val, depth + 1))
                return acc
            if isinstance(node.op, ast.And) and node.values:
                last_t = self._expr_tags(node.values[-1], depth + 1)
                if len(node.values) > 1:
                    res = last_t - _MUST_DD_TAGS
                    prev_tags = [self._expr_tags(val, depth + 1) for val in node.values[:-1]]
                    if any(pt & _META_TAGS for pt in prev_tags):
                        res = res | _MAYBE_INT_TAGS
                    if any(
                        TAG_CMD_EMPTY in pt
                        or TAG_CMD_SEQ in pt
                        or (pt & _UNK_TAGS)
                        or _has_unk_len_str(pt)
                        for pt in prev_tags
                    ):
                        res = res | frozenset((TAG_CMD_EMPTY,))
                    if any(
                        TAG_STR_EMPTY in pt or (pt & _UNK_TAGS) or _has_unk_len_str(pt)
                        for pt in prev_tags
                    ):
                        res = res | frozenset((TAG_STR_EMPTY,))
                    return res
                return last_t
            return EMPTY_TAGS
        if isinstance(node, ast.JoinedStr):
            tags: set[str] = set()
            for s in self._resolve_template_strings(node, depth + 1):
                tags.update(tags_for_str_value(s) - _MUST_DD_TAGS)
            if (
                len(node.values) == 1
                and isinstance(node.values[0], ast.Constant)
                and node.values[0].value == "--"
            ):
                tags.add(TAG_DOUBLE_DASH)
            return frozenset(tags)
        if isinstance(node, (ast.UnaryOp, ast.Compare)):
            return _MAYBE_INT_TAGS
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            left_can_be_int = bool(left_t & _META_TAGS)
            right_can_be_int = bool(right_t & _META_TAGS)
            if (
                _resolve_int_const(node.left) is not None
                or _resolve_int_const(node.right) is not None
            ):
                return (
                    _MAYBE_INT_TAGS
                    if (left_can_be_int and right_can_be_int)
                    else EMPTY_TAGS
                )
            has_seq_add = any(t.startswith("cmd_") for t in left_t) or any(
                t.startswith("cmd_") for t in right_t
            )
            tags = (
                set(self._classify_seq_items([(left_t, True), (right_t, True)]))
                if has_seq_add
                else set()
            )
            resolved_strs = self._resolve_template_strings(node, depth + 1)
            for s in resolved_strs:
                tags.update(tags_for_str_value(s) - _MUST_DD_TAGS)
            if "--" in resolved_strs and resolve_str_const(node) == "--":
                tags.add(TAG_DOUBLE_DASH)
            if TAG_SHELL_NODE_EVAL in left_t or TAG_SHELL_NODE_EVAL in right_t:
                tags.add(TAG_SHELL_NODE_EVAL)
            if TAG_STR_LONG in left_t or TAG_STR_LONG in right_t:
                tags.add(TAG_STR_LONG)
            if _has_all_dash_str(left_t) and _has_all_dash_str(right_t):
                tags.add(TAG_ALL_DASH_STR)
            if not has_seq_add and (left_t & _UNK_TAGS) and (right_t & _UNK_TAGS):
                tags.add(TAG_UNKNOWN_SEQ)
            if left_can_be_int and right_can_be_int:
                tags.add(TAG_MAYBE_INT)
            tags.discard(TAG_UNKNOWN_CONTAINER)
            return frozenset(tags)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            return self._eval_binop_mult(node.left, left_t, node.right, right_t, depth + 1)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            return self._eval_binop_bitor(left_t, right_t)
        if isinstance(node, ast.BinOp) and isinstance(
            node.op,
            (
                ast.Sub,
                ast.FloorDiv,
                ast.Mod,
                ast.Pow,
                ast.LShift,
                ast.RShift,
                ast.BitXor,
                ast.BitAnd,
            ),
        ):
            left_t = self._expr_tags(node.left, depth + 1)
            right_t = self._expr_tags(node.right, depth + 1)
            if isinstance(node.op, ast.Mod):
                return self._eval_binop_mod(left_t, right_t)
            if isinstance(node.op, (ast.Sub, ast.BitXor, ast.BitAnd)):
                return self._eval_binop_set_or_int(left_t, right_t)
            if not (bool(left_t & _META_TAGS) and bool(right_t & _META_TAGS)):
                return EMPTY_TAGS
            return _MAYBE_INT_TAGS
        if isinstance(node, (ast.List, ast.Tuple)):
            return self._classify_seq_items(self._seq_items_from_elts(node.elts, depth + 1))
        if isinstance(node, ast.Set):
            items = self._seq_items_from_elts(node.elts, depth + 1)
            if not items:
                return frozenset((TAG_CMD_EMPTY,))
            if len(items) == 1 and not items[0][1]:
                return self._classify_seq_items(items)
            no_dd = [(t - _MUST_DD_TAGS, is_star) for t, is_star in items]
            res = set(self._classify_seq_items(no_dd))
            if len(no_dd) >= 2:
                res.update(self._classify_seq_items(no_dd[::-1]))
            if any(
                (TAG_CMD_HAS_DOUBLE_DASH in t) if is_star else (TAG_DOUBLE_DASH in t)
                for t, is_star in items
            ):
                res.add(TAG_CMD_HAS_DOUBLE_DASH)
            if TAG_CMD_MULTI_ARG in res:
                res.add(TAG_CMD_SINGLE_ARG)
            return frozenset(res)
        if isinstance(node, (ast.ListComp, ast.SetComp)):
            return frozenset((TAG_CMD_SEQ,))
        if isinstance(
            node, (ast.Dict, ast.DictComp, ast.Subscript, ast.Await, ast.Yield, ast.YieldFrom)
        ):
            return _UNK_CONTAINER_TAGS
        if isinstance(node, ast.Attribute):
            base_t = self._expr_tags(node.value, depth + 1)
            tags = set()
            if TAG_OS_MOD in base_t and node.attr in ("system", "popen"):
                tags.add(TAG_OS_SHELL_FN)
            if TAG_SHUTIL_MOD in base_t and node.attr == "which":
                tags.add(TAG_WHICH_FN)
            if tags:
                return frozenset(tags)
            return _UNK_CONTAINER_TAGS
        if isinstance(node, ast.Call):
            fn_t = self._expr_tags(node.func, depth + 1)
            is_which = (
                TAG_WHICH_FN in fn_t
                or (isinstance(node.func, ast.Name) and node.func.id == "which")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "which")
            )
            if is_which:
                cmd_arg = node.args[0] if node.args else None
                if cmd_arg is None:
                    for kw in node.keywords:
                        if kw.arg == "cmd":
                            cmd_arg = kw.value
                            break
                if cmd_arg is not None and TAG_NODE_EXE in self._expr_tags(cmd_arg, depth + 1):
                    return frozenset((TAG_NODE_EXE,))
            return _UNK_CONTAINER_TAGS
        return EMPTY_TAGS

    def _shadow_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            self._bind(target.id, _UNK_CONTAINER_TAGS)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._shadow_target(elt)
        elif isinstance(target, ast.Starred):
            if isinstance(target.value, ast.Name):
                self._bind(target.value.id, frozenset((TAG_CMD_SEQ,)))
            else:
                self._shadow_target(target.value)

    def _flatten_seq_concat(
        self, node: ast.AST, seen: set[int], depth: int = 0
    ) -> list[ast.AST] | None:
        if depth > _MAX_BINOP_FLATTEN:
            return None
        if isinstance(node, (ast.List, ast.Tuple)):
            return list(node.elts)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if not isinstance(node.left, (ast.List, ast.Tuple, ast.BinOp)) or not isinstance(
                node.right, (ast.List, ast.Tuple, ast.BinOp)
            ):
                return None
            left = self._flatten_seq_concat(node.left, seen, depth + 1)
            if left is None:
                return None
            right = self._flatten_seq_concat(node.right, seen, depth + 1)
            if right is not None:
                seen.add(id(node))
                return left + right
        return None

    def visit_Module(self, node: ast.Module) -> None:
        self._deferred_mod_bindings = self._collect_deferred_mod_bindings(node.body)
        self._scope_version += 1
        for stmt in node.body:
            self.visit(stmt)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "os":
                self._bind(local, frozenset((TAG_OS_MOD,)))
            elif alias.name == "shutil":
                self._bind(local, frozenset((TAG_SHUTIL_MOD,)))
            else:
                self._bind(local, EMPTY_TAGS)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                if mod == "os":
                    self._bind("system", frozenset((TAG_OS_SHELL_FN,)))
                    self._bind("popen", frozenset((TAG_OS_SHELL_FN,)))
                elif mod == "shutil":
                    self._bind("which", frozenset((TAG_WHICH_FN,)))
                continue
            local = alias.asname or alias.name
            if mod == "os" and alias.name in ("system", "popen"):
                self._bind(local, frozenset((TAG_OS_SHELL_FN,)))
            elif mod == "shutil" and alias.name == "which":
                self._bind(local, frozenset((TAG_WHICH_FN,)))
            else:
                self._bind(local, _UNK_CONTAINER_TAGS)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        snap = self._snapshot_rhs(node.value)
        for target in node.targets:
            self.visit(target)
            self._apply_rhs_snapshot(target, snap)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.annotation is not None:
            self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            snap = self._snapshot_rhs(node.value)
            self.visit(node.target)
            self._apply_rhs_snapshot(node.target, snap)
        else:
            self.visit(node.target)

    def _apply_seq_append(
        self, cur_t: frozenset[str], arg0_t: frozenset[str]
    ) -> tuple[bool, frozenset[str]]:
        seq_t = self._classify_seq_items([(cur_t, True), (arg0_t, False)])
        triggered = TAG_CMD_NODE_EVAL in seq_t and TAG_CMD_NODE_EVAL not in cur_t
        return triggered, seq_t

    def _apply_seq_extend(
        self, cur_t: frozenset[str], rhs_t: frozenset[str]
    ) -> tuple[bool, frozenset[str]]:
        seq_t = self._classify_seq_items([(cur_t, True), (rhs_t, True)])
        triggered = TAG_CMD_NODE_EVAL in seq_t and TAG_CMD_NODE_EVAL not in cur_t
        return triggered, seq_t

    def _apply_seq_mult(self, cur_t: frozenset[str], k: int | None) -> frozenset[str]:
        had_unk = bool(cur_t & _UNK_TAGS)
        clean_t = cur_t - _META_TAGS
        has_non_empty_cmd = any(
            t.startswith("cmd_") and t != TAG_CMD_EMPTY for t in clean_t
        )
        if had_unk and has_non_empty_cmd:
            clean_t = clean_t | frozenset((TAG_CMD_SEQ,))
        has_seq = any(t.startswith("cmd_") for t in clean_t)
        non_seq = {t for t in clean_t if not t.startswith("cmd_")}
        if k is None:
            out_dyn: set[str] = set(clean_t - _MUST_DD_TAGS)
            if has_seq or had_unk or not non_seq:
                out_dyn.add(TAG_CMD_EMPTY)
            if non_seq:
                out_dyn.add(TAG_STR_EMPTY)
            if had_unk and not has_non_empty_cmd:
                out_dyn.add(TAG_UNKNOWN_SEQ)
            if clean_t:
                out_dyn.update(
                    (self._apply_seq_mult(clean_t, 2) | self._apply_seq_mult(clean_t, 3))
                    - _MUST_DD_TAGS
                )
            return frozenset(out_dyn)
        if k <= 0:
            tags_0: set[str] = set()
            if has_seq or had_unk or not non_seq:
                tags_0.add(TAG_CMD_EMPTY)
            if non_seq:
                tags_0.add(TAG_STR_EMPTY)
            return frozenset(tags_0)
        if k == 1:
            if had_unk and not has_non_empty_cmd:
                return clean_t | _UNK_SEQ_TAGS
            return clean_t
        out: set[str] = set()
        if has_seq:
            reps = 2 if (k % 2 == 0) else 3
            out.update(self._classify_seq_items([(clean_t, True)] * reps))
        if non_seq:
            cur_strs = _prioritize_template_vals(_str_values_from_tags(clean_t), clean_t)
            for s in cur_strs:
                if not s:
                    out.update(tags_for_str_value("") - _MUST_DD_TAGS)
                elif len(s) * k <= _MAX_TRACKED_STR_LEN:
                    out.update(tags_for_str_value(s * k) - _MUST_DD_TAGS)
                else:
                    clen, has_expr, has_long = _str_tag_len_info(f"str:{s}")
                    if has_expr and not has_long and clen == 0:
                        out.add(TAG_STR_EXPR)
                    else:
                        out.add(TAG_STR_LONG)
                    if set(s) == {"-"}:
                        out.add(TAG_ALL_DASH_STR)
                    if s.startswith(_NODE_EVAL_FLAG_PREFIXES):
                        out.add(TAG_NODE_FLAG)
                    if _ENV_ASSIGN_RE.match(s):
                        out.add(TAG_ENV_ASSIGN)
            if TAG_STR_LONG in non_seq:
                out.add(TAG_STR_LONG)
                if TAG_NODE_FLAG in non_seq:
                    out.add(TAG_NODE_FLAG)
                if TAG_ENV_ASSIGN in non_seq:
                    out.add(TAG_ENV_ASSIGN)
            if TAG_ALL_DASH_STR in non_seq:
                out.add(TAG_ALL_DASH_STR)
            if TAG_SHELL_NODE_EVAL in non_seq:
                out.add(TAG_SHELL_NODE_EVAL)
        if had_unk and not has_non_empty_cmd:
            out.add(TAG_UNKNOWN_SEQ)
        return frozenset(out)

    def _eval_binop_mult(
        self,
        left_node: ast.AST,
        left_t: frozenset[str],
        right_node: ast.AST,
        right_t: frozenset[str],
        depth: int = 0,
    ) -> frozenset[str]:
        left_k = _resolve_int_const(left_node)
        right_k = _resolve_int_const(right_node)
        left_eff = left_t - _META_TAGS
        right_eff = right_t - _META_TAGS
        left_can_be_int = (left_k is not None) or bool(left_t & _META_TAGS)
        right_can_be_int = (right_k is not None) or bool(right_t & _META_TAGS)
        int_result = _MAYBE_INT_TAGS if (left_can_be_int and right_can_be_int) else EMPTY_TAGS
        if left_k is not None and right_k is not None:
            return int_result
        if right_k is not None:
            if right_k >= 2 and isinstance(left_node, (ast.List, ast.Tuple)):
                reps = 2 if (right_k % 2 == 0) else 3
                return (
                    self._classify_seq_items(
                        self._seq_items_from_elts(left_node.elts, depth + 1) * reps
                    )
                    | int_result
                )
            if (
                left_eff
                or (left_t & _UNK_TAGS)
                or (right_k <= 0 and isinstance(left_node, (ast.List, ast.Tuple)))
            ):
                return self._apply_seq_mult(left_t, right_k) | int_result
            return int_result
        if left_k is not None:
            if left_k >= 2 and isinstance(right_node, (ast.List, ast.Tuple)):
                reps = 2 if (left_k % 2 == 0) else 3
                return (
                    self._classify_seq_items(
                        self._seq_items_from_elts(right_node.elts, depth + 1) * reps
                    )
                    | int_result
                )
            if (
                right_eff
                or (right_t & _UNK_TAGS)
                or (left_k <= 0 and isinstance(right_node, (ast.List, ast.Tuple)))
            ):
                return self._apply_seq_mult(right_t, left_k) | int_result
            return int_result
        out_m: set[str] = set(int_result)
        left_non_empty = any(t != TAG_CMD_EMPTY for t in left_eff) or isinstance(
            left_node, (ast.List, ast.Tuple)
        )
        right_non_empty = any(t != TAG_CMD_EMPTY for t in right_eff) or isinstance(
            right_node, (ast.List, ast.Tuple)
        )
        if right_can_be_int and (
            left_non_empty or (left_t & _UNK_TAGS) or TAG_CMD_EMPTY in left_eff
        ):
            out_m.update(self._apply_seq_mult(left_t, None))
        if left_can_be_int and (
            right_non_empty or (right_t & _UNK_TAGS) or TAG_CMD_EMPTY in right_eff
        ):
            out_m.update(self._apply_seq_mult(right_t, None))
        return frozenset(out_m)

    def _resolve_scope_index_for_read(self, name: str) -> int | None:
        top = self._scopes[-1]
        if name in top.globals:
            return 0
        if name in top.nonlocals:
            for idx in range(len(self._scopes) - 2, 0, -1):
                scope = self._scopes[idx]
                if scope.is_class:
                    continue
                if name in scope.bindings:
                    return idx
            return None
        if name in top.bindings:
            return len(self._scopes) - 1
        for idx in range(len(self._scopes) - 2, -1, -1):
            scope = self._scopes[idx]
            if idx > 0 and scope.is_class:
                continue
            if idx > 0 and name in scope.globals:
                return 0
            if name in scope.bindings:
                return idx
        return None

    def _unbind_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            target_idx = self._target_scope_index_for_write(target.id)
            scope = self._scopes[target_idx]
            is_top = target_idx == len(self._scopes) - 1
            if is_top:
                if scope is self._scopes[0] or scope.is_class:
                    scope.bindings.pop(target.id, None)
                else:
                    scope.bindings[target.id] = EMPTY_TAGS
                self._bump_scope_version(non_top=False)
            elif target.id in scope.bindings:
                scope.bindings[target.id] = (
                    scope.bindings[target.id] - _MUST_DD_TAGS - frozenset(("str:--",))
                )
                self._bump_scope_version(non_top=True)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            name = target.value.id
            target_idx = self._resolve_scope_index_for_read(name)
            if target_idx is None:
                if name in self._scopes[-1].nonlocals:
                    for idx in range(len(self._scopes) - 2, 0, -1):
                        if not self._scopes[idx].is_class:
                            target_idx = idx
                            break
                    if target_idx is None:
                        return
                else:
                    target_idx = 0
            scope = self._scopes[target_idx]
            cur_t = (
                scope.bindings[name]
                if name in scope.bindings
                else _UNK_CONTAINER_TAGS
            )
            is_local = target_idx == len(self._scopes) - 1
            is_unk_container = TAG_UNKNOWN_CONTAINER in cur_t
            is_unk_seq = TAG_UNKNOWN_SEQ in cur_t
            has_seq = (
                any(t.startswith("cmd_") for t in cur_t)
                or is_unk_container
                or is_unk_seq
            )
            is_ast_slice = isinstance(target.slice, ast.Slice)
            idx_k = None if is_ast_slice else _resolve_int_const(target.slice)
            may_be_slice = is_ast_slice or idx_k is None
            is_full_slice = (
                is_ast_slice
                and target.slice.lower is None
                and target.slice.upper is None
                and target.slice.step is None
            )
            if is_full_slice:
                if is_unk_container:
                    empty_t = frozenset(
                        (
                            TAG_CMD_EMPTY,
                            TAG_CMD_SINGLE_ARG,
                            TAG_CMD_SEQ,
                            TAG_UNKNOWN_CONTAINER,
                        )
                    )
                elif has_seq:
                    empty_t = frozenset((TAG_CMD_EMPTY,))
                else:
                    empty_t = EMPTY_TAGS
                scope.bindings[name] = (
                    empty_t if is_local else _join_node_tags(cur_t, empty_t)
                )
                self._bump_scope_version(non_top=not is_local)
            else:
                has_multi_or_unknown = (
                    TAG_CMD_MULTI_ARG in cur_t
                    or TAG_CMD_SEQ in cur_t
                    or is_unk_container
                    or is_unk_seq
                )
                if may_be_slice:
                    mod = set(
                        cur_t
                        - _MUST_DD_TAGS
                        - _UNK_SEQ_TAGS
                        - frozenset((TAG_STR_EMPTY, TAG_STR_LONG, TAG_ALL_DASH_STR))
                    )
                    if is_unk_container:
                        mod.update((TAG_CMD_SEQ, TAG_UNKNOWN_CONTAINER))
                    elif is_unk_seq:
                        mod.add(TAG_CMD_SEQ)
                    if has_seq:
                        mod.add(TAG_CMD_EMPTY)
                    if has_multi_or_unknown:
                        mod.add(TAG_CMD_SINGLE_ARG)
                    if TAG_CMD_ENV_OPTS_ARG in cur_t or TAG_CMD_ENV_DD in cur_t:
                        mod.add(TAG_CMD_ENV_OPTS)
                    if TAG_CMD_ENV_ARG_OPTS_ARG in cur_t or TAG_CMD_ENV_ARG_DD in cur_t:
                        mod.add(TAG_CMD_ENV_ARG_OPTS)
                    if TAG_CMD_ENV_EXE_ARG in cur_t or TAG_CMD_ENV_EXE_DD in cur_t:
                        mod.add(TAG_CMD_ENV_EXE)
                elif not has_multi_or_unknown:
                    mod = {
                        t
                        for t in cur_t
                        if not t.startswith("cmd_")
                        and t not in (TAG_STR_EMPTY, TAG_STR_LONG, TAG_ALL_DASH_STR)
                    }
                    if has_seq and TAG_CMD_SINGLE_ARG in cur_t and idx_k in (0, -1):
                        mod.add(TAG_CMD_EMPTY)
                else:
                    drop_tags = _MUST_DD_TAGS | _UNK_SEQ_TAGS | frozenset(
                        (
                            TAG_STR_EMPTY,
                            TAG_STR_LONG,
                            TAG_ALL_DASH_STR,
                            TAG_CMD_EMPTY,
                            TAG_CMD_SINGLE_ARG,
                            TAG_CMD_HAS_ENV_OPT_ARG,
                            TAG_CMD_ENV_DD,
                            TAG_CMD_ENV_OPTS_ARG,
                            TAG_CMD_ENV_ARG_OPTS,
                            TAG_CMD_ENV_ARG_OPTS_ARG,
                            TAG_CMD_ENV_ARG_DD,
                        )
                    )
                    mod = set(cur_t - drop_tags)
                    if is_unk_container:
                        mod.update((TAG_CMD_SEQ, TAG_UNKNOWN_CONTAINER))
                    elif is_unk_seq:
                        mod.add(TAG_CMD_SEQ)
                    if has_seq and (
                        is_unk_container
                        or (
                            idx_k in (0, -1)
                            and (
                                TAG_CMD_SINGLE_ARG in cur_t
                                or TAG_CMD_SEQ in cur_t
                                or is_unk_seq
                            )
                        )
                    ):
                        mod.add(TAG_CMD_EMPTY)
                    mod.add(TAG_CMD_SINGLE_ARG)
                    if TAG_CMD_ENV_OPTS_ARG in cur_t:
                        mod.update((TAG_CMD_ENV_OPTS, TAG_CMD_ENV_OPTS_ARG))
                    if TAG_CMD_ENV_DD in cur_t:
                        mod.add(TAG_CMD_ENV_OPTS)
                    if TAG_CMD_ENV_ARG_OPTS_ARG in cur_t:
                        mod.update((TAG_CMD_ENV_ARG_OPTS, TAG_CMD_ENV_ARG_OPTS_ARG))
                    if TAG_CMD_ENV_ARG_OPTS in cur_t:
                        mod.add(TAG_CMD_ENV_ARG_OPTS)
                    if TAG_CMD_HAS_ENV_OPT_ARG in cur_t:
                        mod.add(TAG_CMD_HAS_ENV_OPT_ARG)
                    if TAG_CMD_ENV_ARG_DD in cur_t:
                        mod.add(TAG_CMD_ENV_ARG_OPTS)
                    if TAG_CMD_ENV_EXE_ARG in cur_t or TAG_CMD_ENV_EXE_DD in cur_t:
                        mod.add(TAG_CMD_ENV_EXE)

                if (
                    TAG_CMD_HAS_ENV_OPT_ARG in cur_t
                    and has_multi_or_unknown
                    and (may_be_slice or idx_k != 0)
                ):
                    src_t = mod if may_be_slice else cur_t
                    if TAG_CMD_ENV_OPTS in src_t:
                        mod.add(TAG_CMD_ENV_OPTS_ARG)
                    if TAG_CMD_ENV_ARG_OPTS in src_t:
                        mod.add(TAG_CMD_ENV_ARG_OPTS_ARG)
                    if TAG_CMD_ENV_EXE in src_t:
                        mod.add(TAG_CMD_ENV_EXE_ARG)

                if is_ast_slice:
                    assert isinstance(target.slice, ast.Slice)
                    lower_k = (
                        _resolve_int_const(target.slice.lower)
                        if target.slice.lower is not None
                        else None
                    )
                    step_node = target.slice.step
                    step_is_none = step_node is None or (
                        isinstance(step_node, ast.Constant) and step_node.value is None
                    )
                    step_k = None if step_is_none else _resolve_int_const(step_node)
                    step_pos = step_is_none or (step_k is not None and step_k > 0)
                    may_del_idx0 = not (lower_k is not None and lower_k > 0 and step_pos)
                else:
                    may_del_idx0 = not (idx_k is not None and idx_k > 0)

                if may_del_idx0 and has_multi_or_unknown:
                    if TAG_CMD_ENV_ARG_OPTS in cur_t:
                        mod.add(TAG_CMD_ENV_OPTS)
                    if TAG_CMD_ENV_ARG_OPTS_ARG in cur_t or (
                        may_be_slice and TAG_CMD_ENV_ARG_OPTS_ARG in mod
                    ):
                        mod.add(TAG_CMD_ENV_OPTS_ARG)
                    if TAG_CMD_ENV_ARG_DD in cur_t:
                        mod.add(TAG_CMD_ENV_DD)
                        if may_be_slice:
                            mod.add(TAG_CMD_ENV_OPTS)
                    if TAG_CMD_ENV_ARG_TAIL_NODE in cur_t:
                        mod.add(TAG_CMD_ENV_TAIL_NODE)
                    if TAG_CMD_ENV_ARG_TAIL_EVAL in cur_t:
                        mod.add(TAG_CMD_ENV_TAIL_EVAL)
                    if TAG_CMD_HAS_ENV_OPT_ARG in cur_t:
                        if TAG_CMD_ENV_OPTS in cur_t:
                            mod.add(TAG_CMD_ENV_ARG_OPTS)
                        if TAG_CMD_ENV_OPTS_ARG in cur_t or (
                            may_be_slice and TAG_CMD_ENV_OPTS_ARG in mod
                        ):
                            mod.add(TAG_CMD_ENV_ARG_OPTS_ARG)
                        if TAG_CMD_ENV_DD in cur_t:
                            mod.add(TAG_CMD_ENV_ARG_DD)
                            if may_be_slice:
                                mod.add(TAG_CMD_ENV_ARG_OPTS)
                        if TAG_CMD_ENV_TAIL_NODE in cur_t:
                            mod.add(TAG_CMD_ENV_ARG_TAIL_NODE)
                        if TAG_CMD_ENV_TAIL_EVAL in cur_t:
                            mod.add(TAG_CMD_ENV_ARG_TAIL_EVAL)

                mod_f = frozenset(mod)
                scope.bindings[name] = (
                    mod_f if is_local else _join_node_tags(cur_t, mod_f)
                )
                self._bump_scope_version(non_top=not is_local)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._unbind_target(elt)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self.visit(target)
            self._unbind_target(target)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        self.visit(node.target)
        if not isinstance(node.target, ast.Name):
            return
        found = self._lookup_bound(node.target.id)
        cur_t = _UNK_CONTAINER_TAGS if found is None else found
        target_idx = self._target_scope_index_for_write(node.target.id)
        is_cross_scope = target_idx != len(self._scopes) - 1
        if isinstance(node.op, ast.Add):
            rhs_t = self._expr_tags(node.value)
            cur_can_be_int = bool(cur_t & _META_TAGS)
            rhs_can_be_int = bool(rhs_t & _META_TAGS)
            if _resolve_int_const(node.value) is not None:
                next_t_f = _MAYBE_INT_TAGS if cur_can_be_int else EMPTY_TAGS
                if next_t_f != cur_t or is_cross_scope or found is None:
                    self._bind(node.target.id, next_t_f)
                return
            has_seq_tags = any(t.startswith("cmd_") for t in cur_t) or any(
                t.startswith("cmd_") for t in rhs_t
            )
            rhs_const = resolve_str_const(node.value)

            seq_tags: set[str] = set()
            if has_seq_tags:
                triggered, seq_next = self._apply_seq_extend(cur_t, rhs_t)
                if triggered:
                    self._record(getattr(node, "lineno", 1))
                seq_tags = set(seq_next)

            cur_non_seq = {
                t for t in cur_t if not t.startswith("cmd_") and t not in _META_TAGS
            }
            rhs_non_seq = {
                t for t in rhs_t if not t.startswith("cmd_") and t not in _META_TAGS
            }
            if rhs_const == "":
                str_tags = set(cur_non_seq)
            else:
                cur_strs = _prioritize_template_vals(_str_values_from_tags(cur_t), cur_t)
                rhs_strs = self._resolve_template_strings(node.value)
                cur_vals = list(cur_strs)
                if cur_t & _UNK_TAGS:
                    if "__EXPR__" not in cur_vals:
                        cur_vals = [*cur_vals[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                if TAG_STR_LONG in cur_non_seq:
                    if len(cur_vals) < _MAX_TEMPLATE_COMBOS and "__LONG__" not in cur_vals:
                        cur_vals = [*cur_vals, "__LONG__"]
                rhs_vals = list(rhs_strs)
                if rhs_t & _UNK_TAGS:
                    if "__EXPR__" not in rhs_vals:
                        rhs_vals = [*rhs_vals[: _MAX_TEMPLATE_COMBOS - 1], "__EXPR__"]
                if TAG_STR_LONG in rhs_non_seq:
                    if len(rhs_vals) < _MAX_TEMPLATE_COMBOS and "__LONG__" not in rhs_vals:
                        rhs_vals = [*rhs_vals, "__LONG__"]
                if (
                    (
                        cur_strs
                        or rhs_strs
                        or TAG_STR_LONG in cur_non_seq
                        or TAG_STR_LONG in rhs_non_seq
                    )
                    and cur_vals
                    and rhs_vals
                ):
                    str_tags = set()
                    for l_val in cur_vals:
                        for r_val in rhs_vals:
                            str_tags.update(tags_for_str_value(l_val + r_val) - _MUST_DD_TAGS)
                else:
                    str_tags = set()
                if TAG_SHELL_NODE_EVAL in cur_non_seq or TAG_SHELL_NODE_EVAL in rhs_non_seq:
                    str_tags.add(TAG_SHELL_NODE_EVAL)
                if TAG_STR_LONG in cur_non_seq or TAG_STR_LONG in rhs_non_seq:
                    str_tags.add(TAG_STR_LONG)
                if _has_all_dash_str(cur_t) and _has_all_dash_str(rhs_t):
                    str_tags.add(TAG_ALL_DASH_STR)

            next_t = seq_tags | str_tags
            if not has_seq_tags and (cur_t & _UNK_TAGS):
                next_t.add(TAG_UNKNOWN_SEQ)
            if cur_can_be_int and rhs_can_be_int:
                next_t.add(TAG_MAYBE_INT)
            next_t.discard(TAG_UNKNOWN_CONTAINER)
            if (
                next_t != set(cur_t)
                or (rhs_const != "" and is_cross_scope)
                or found is None
            ):
                self._bind(node.target.id, frozenset(next_t))
        elif isinstance(node.op, ast.Mult):
            k = _resolve_int_const(node.value)
            rhs_t = self._expr_tags(node.value)
            next_t_f = self._eval_binop_mult(node.target, cur_t, node.value, rhs_t)
            if (
                TAG_CMD_NODE_EVAL in next_t_f
                and TAG_CMD_NODE_EVAL not in cur_t
                and TAG_CMD_NODE_EVAL not in rhs_t
            ):
                self._record(getattr(node, "lineno", 1))
            if next_t_f != cur_t or (k != 1 and is_cross_scope) or found is None:
                self._bind(node.target.id, next_t_f)
        elif isinstance(node.op, ast.Mod):
            rhs_t = self._expr_tags(node.value)
            next_t_f = self._eval_binop_mod(cur_t, rhs_t)
            if next_t_f != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, next_t_f)
        elif isinstance(node.op, (ast.Sub, ast.BitXor, ast.BitAnd)):
            rhs_t = self._expr_tags(node.value)
            next_t_f = self._eval_binop_set_or_int(cur_t, rhs_t)
            if next_t_f != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, next_t_f)
        elif isinstance(node.op, ast.BitOr):
            rhs_t = self._expr_tags(node.value)
            next_t_f = self._eval_binop_bitor(cur_t, rhs_t)
            if next_t_f != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, next_t_f)
        else:
            stripped = cur_t - _MUST_DD_TAGS - frozenset(
                (
                    "str:--",
                    TAG_CMD_SINGLE_ARG,
                    TAG_CMD_ENV_DD,
                    TAG_CMD_ENV_OPTS_ARG,
                    TAG_CMD_ENV_EXE_ARG,
                )
            )
            if stripped != cur_t or is_cross_scope or found is None:
                self._bind(node.target.id, stripped)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        val_tags = self._expr_tags(node.value)
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, val_tags, for_walrus=True)

    def visit_BinOp(self, node: ast.BinOp) -> None:
        if isinstance(node.op, ast.Add) and id(node) not in self._visited_binops:
            if id(node) not in self._non_seq_binops:
                local_seen: set[int] = set()
                flat = self._flatten_seq_concat(node, local_seen)
                if flat is not None:
                    self._visited_binops.update(local_seen)
                    try:
                        items: list[tuple[frozenset[str], bool]] = []
                        for elt in flat:
                            items.extend(self._visit_and_extract_seq_items(elt))
                        if TAG_CMD_NODE_EVAL in self._classify_seq_items(items):
                            self._record(getattr(node, "lineno", 1))
                    finally:
                        self._visited_binops.difference_update(local_seen)
                    return
                self._non_seq_binops.add(id(node))
            self.visit(node.left)
            left_t = self._expr_tags(node.left)
            self.visit(node.right)
            right_t = self._expr_tags(node.right)
            if TAG_CMD_NODE_EVAL in self._classify_seq_items([(left_t, True), (right_t, True)]):
                self._record(getattr(node, "lineno", 1))
            return
        if isinstance(node.op, ast.Mult):
            self.visit(node.left)
            left_t = self._expr_tags(node.left)
            self.visit(node.right)
            right_t = self._expr_tags(node.right)
            mult_t = self._eval_binop_mult(node.left, left_t, node.right, right_t)
            if (
                TAG_CMD_NODE_EVAL in mult_t
                and TAG_CMD_NODE_EVAL not in left_t
                and TAG_CMD_NODE_EVAL not in right_t
            ):
                self._record(getattr(node, "lineno", 1))
            return
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        if not isinstance(node.ctx, ast.Load):
            self.generic_visit(node)
            return
        items: list[tuple[frozenset[str], bool]] = []
        for elt in node.elts:
            items.extend(self._visit_and_extract_seq_items(elt))
        if items and TAG_CMD_NODE_EVAL in self._classify_seq_items(items):
            self._record(getattr(node, "lineno", 1))

    def visit_Tuple(self, node: ast.Tuple) -> None:
        if not isinstance(node.ctx, ast.Load):
            self.generic_visit(node)
            return
        items: list[tuple[frozenset[str], bool]] = []
        for elt in node.elts:
            items.extend(self._visit_and_extract_seq_items(elt))
        if items and TAG_CMD_NODE_EVAL in self._classify_seq_items(items):
            self._record(getattr(node, "lineno", 1))

    def visit_Call(self, node: ast.Call) -> None:
        lineno = getattr(node, "lineno", 1)
        # Visit in strict Python left-to-right evaluation order: func -> args -> keywords.
        self.visit(node.func)
        fn_t = self._expr_tags(node.func)
        recv_name: str | None = None
        recv_t: frozenset[str] = EMPTY_TAGS
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            recv_name = node.func.value.id
            recv_t = self._lookup(recv_name)

        has_shell_kw = any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and bool(kw.value.value)
            for kw in node.keywords
        )
        is_os_shell = TAG_OS_SHELL_FN in fn_t or (
            isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen")
        )
        need_shell_resolve = has_shell_kw or is_os_shell

        arg_items: list[tuple[frozenset[str], bool]] = []
        arg0_t: frozenset[str] = EMPTY_TAGS
        arg0_strs: list[str] = []
        for idx, arg in enumerate(node.args):
            extracted = self._visit_and_extract_seq_items(arg)
            arg_items.extend(extracted)
            if idx == 0:
                if len(extracted) == 1 and not extracted[0][1] and not isinstance(arg, ast.Starred):
                    arg0_t = extracted[0][0]
                else:
                    arg0_t = self._expr_tags(arg)
                if need_shell_resolve:
                    arg0_strs = self._resolve_template_strings(arg)

        kw_args_t: frozenset[str] = EMPTY_TAGS
        kw_args_strs: list[str] = []
        kw_cmd_t: frozenset[str] = EMPTY_TAGS
        kw_cmd_strs: list[str] = []
        has_kw_args = False
        has_kw_cmd = False
        for kw in node.keywords:
            self.visit(kw)
            if has_shell_kw and kw.arg == "args":
                has_kw_args = True
                kw_args_t = self._expr_tags(kw.value)
                kw_args_strs = self._resolve_template_strings(kw.value)
            elif is_os_shell and kw.arg in ("command", "cmd"):
                has_kw_cmd = True
                kw_cmd_t = self._expr_tags(kw.value)
                kw_cmd_strs = self._resolve_template_strings(kw.value)

        # 1. Positional exec calls like create_subprocess_exec("node", "-e", code).
        if arg_items and TAG_CMD_NODE_EVAL in self._classify_seq_items(arg_items):
            self._record(lineno)

        # 2. Incremental list command builders: cmd.append(...) / cmd.extend(...).
        if recv_name is not None and len(node.args) == 1:
            assert isinstance(node.func, ast.Attribute)
            if node.func.attr in ("append", "extend"):
                if node.func.attr == "append":
                    triggered, next_t = self._apply_seq_append(recv_t, arg0_t)
                else:
                    triggered, next_t = self._apply_seq_extend(recv_t, arg0_t)
                if triggered:
                    self._record(lineno)
                if next_t != recv_t:
                    target_idx = self._resolve_scope_index_for_read(recv_name)
                    if target_idx is None or target_idx == len(self._scopes) - 1:
                        self._bind(recv_name, next_t)
                    else:
                        existing = self._scopes[target_idx].bindings.get(
                            recv_name, EMPTY_TAGS
                        )
                        joined = _join_node_tags(existing, next_t)
                        if joined != existing:
                            self._scopes[target_idx].bindings[recv_name] = joined
                            self._bump_scope_version(non_top=True)

        # 3. shell=True (positional or keyword args=), os.system, os.popen, and direct imports.
        if has_shell_kw or is_os_shell:
            cmd_t: frozenset[str] = EMPTY_TAGS
            cmd_strs: list[str] = []
            if node.args:
                cmd_t = arg0_t
                cmd_strs = arg0_strs
            elif has_shell_kw and has_kw_args:
                cmd_t = kw_args_t
                cmd_strs = kw_args_strs
            elif is_os_shell and has_kw_cmd:
                cmd_t = kw_cmd_t
                cmd_strs = kw_cmd_strs
            if (
                TAG_SHELL_NODE_EVAL in cmd_t
                or TAG_CMD_HEAD_SHELL_NODE_EVAL in cmd_t
                or any(shell_cmd_has_node_eval(s) for s in cmd_strs)
            ):
                self._record(lineno)

    def _bind_args_inner(self, args: ast.arguments) -> None:
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        for arg in all_args:
            self._scopes[-1].bindings[arg.arg] = _UNK_CONTAINER_TAGS
        if args.vararg is not None:
            self._scopes[-1].bindings[args.vararg.arg] = frozenset((TAG_CMD_SEQ,))
        if args.kwarg is not None:
            self._scopes[-1].bindings[args.kwarg.arg] = _UNK_CONTAINER_TAGS
        if all_args or args.vararg is not None or args.kwarg is not None:
            self._scope_version += 1


def audit_no_node_eval_calls_tree(
    tree: ast.Module,
    rel_path: str,
) -> list[dict[str, Any]]:
    """Audit a pre-parsed AST for forbidden ``node -e``/``--eval``/``-p``/``--print``."""
    norm_rel = Path(str(rel_path).replace("\\", "/")).as_posix()
    visitor = NoNodeEvalVisitor(norm_rel)
    visitor.visit(tree)
    visitor.violations.sort(key=lambda item: (item["file"], item["line"], item["kind"]))
    return visitor.violations


def audit_no_node_eval_calls_source(
    source: str,
    rel_path: str,
    *,
    report_syntax_error: bool = False,
) -> list[dict[str, Any]]:
    """Audit one Python source string for forbidden ``node -e``/``--eval``/``-p``/``--print``.

    Parses ``source`` via :func:`parse_python39_ast` (handling ``SyntaxError``
    and Python 3.9/3.10 NUL-byte ``ValueError``). Returns violation dicts with
    keys ``file``, ``line``, ``kind`` (``"node_eval"`` or ``"syntax_error"``),
    and ``message``. When ``report_syntax_error`` is ``False``, parse failures
    return ``[]`` (used when ``evaluate()`` already records parse errors).
    """
    norm_rel = Path(str(rel_path).replace("\\", "/")).as_posix()
    tree, parse_err = parse_python39_ast(source, norm_rel)
    if parse_err is not None or tree is None:
        if not report_syntax_error or parse_err is None:
            return []
        lineno = int(parse_err["lineno"] or 1)
        return [
            {
                "file": norm_rel,
                "line": lineno,
                "kind": "syntax_error",
                "message": f"{norm_rel}:{lineno}: {parse_err['type']}: {parse_err['msg']}",
            }
        ]
    return audit_no_node_eval_calls_tree(tree, norm_rel)


class CliHygieneAstVisitor(ScopedAstVisitorBase):
    """Scope-, branch-, and alias-aware AST checker enforcing CLI hygiene ratchets.

    Flags:
    1. Raw ``argparse.ArgumentParser(...)`` instantiations, dynamic
       ``getattr(argparse, "ArgumentParser")`` lookups,
       ``parser_class=argparse.ArgumentParser`` keyword arguments (including
       ``**{"parser_class": ...}`` and ``**dict(parser_class=...)``), and
       subclassing ``argparse.ArgumentParser`` outside ``cli_hygiene.py``.
    2. Direct ``cli_hygiene.dedupe_and_bound_errors(...)`` or
       ``cli_hygiene.dedupe_and_bound_errors_with_flag(...)`` calls (or dynamic
       ``getattr`` lookups) outside ``cli_hygiene.py`` and untouched
       ``explorer_bundle_oracle.py``.
    """

    _USE_STRICT_SUFFIX_DEFERRED = True

    def __init__(self, rel_path: str) -> None:
        super().__init__()
        self._rel_path = Path(rel_path).as_posix()
        self._seen: set[tuple[int, str, str]] = set()
        self.violations: list[dict[str, Any]] = []

    def _record(self, lineno: int, kind: str, symbol: str, detail: str) -> None:
        key = (lineno, kind, symbol)
        if key in self._seen:
            return
        self._seen.add(key)
        self.violations.append(
            {
                "file": self._rel_path,
                "line": lineno,
                "kind": kind,
                "symbol": symbol,
                "message": f"{self._rel_path}:{lineno}: {detail}",
            }
        )

    def _lookup_module_scope(self, name: str) -> frozenset[str]:
        cur = self._scopes[0].bindings.get(name, EMPTY_TAGS)
        if any(scope.is_deferred for scope in self._scopes):
            cur = cur | self._deferred_mod_bindings.get(name, EMPTY_TAGS)
        if name in _TRACKED_BUILTINS and name not in self._scopes[0].bindings:
            cur = cur | frozenset((f"{TAG_BUILTIN_PREFIX}{name}",))
        return cur

    def _extract_top_level_imports(self, stmt: ast.stmt) -> dict[str, frozenset[str]]:
        found: dict[str, frozenset[str]] = {}
        stack: list[ast.stmt] = [stmt]
        while stack:
            cur = stack.pop()
            if isinstance(cur, ast.Import):
                for alias in cur.names:
                    local = alias.asname or alias.name.split(".", 1)[0]
                    if alias.name == "argparse":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_ARGPARSE_MOD,)
                        )
                    elif alias.name == "cli_hygiene":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_CLI_HYGIENE_MOD,)
                        )
                    elif alias.name == "importlib":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_IMPORTLIB_MOD,)
                        )
                    elif alias.name == "builtins":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_BUILTINS_MOD,)
                        )
            elif isinstance(cur, ast.ImportFrom):
                mod = cur.module or ""
                for alias in cur.names:
                    if alias.name == "*":
                        if mod == "argparse":
                            found["ArgumentParser"] = (
                                found.get("ArgumentParser", EMPTY_TAGS)
                                | frozenset((TAG_ARGPARSE_PARSER,))
                            )
                        elif mod == "cli_hygiene":
                            for sym in _FORBIDDEN_DEDUPE_NAMES:
                                found[sym] = found.get(sym, EMPTY_TAGS) | frozenset(
                                    (f"{TAG_DEDUPE_FN_PREFIX}{sym}",)
                                )
                        elif mod == "builtins":
                            for bsym in _TRACKED_BUILTINS:
                                found[bsym] = found.get(bsym, EMPTY_TAGS) | frozenset(
                                    (f"{TAG_BUILTIN_PREFIX}{bsym}",)
                                )
                        continue
                    local = alias.asname or alias.name
                    if mod == "argparse" and alias.name == "ArgumentParser":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_ARGPARSE_PARSER,)
                        )
                    elif mod == "cli_hygiene" and alias.name in _FORBIDDEN_DEDUPE_NAMES:
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (f"{TAG_DEDUPE_FN_PREFIX}{alias.name}",)
                        )
                    elif mod == "" and cur.level >= 1 and alias.name == "cli_hygiene":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_CLI_HYGIENE_MOD,)
                        )
                    elif mod == "importlib" and alias.name == "import_module":
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (TAG_IMPORT_MODULE_FN,)
                        )
                    elif mod == "builtins" and alias.name in _TRACKED_BUILTINS:
                        found[local] = found.get(local, EMPTY_TAGS) | frozenset(
                            (f"{TAG_BUILTIN_PREFIX}{alias.name}",)
                        )
            elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            else:
                for field_name in ("body", "orelse", "finalbody"):
                    sub = getattr(cur, field_name, None)
                    if isinstance(sub, list):
                        stack.extend(sub)
                handlers = getattr(cur, "handlers", None)
                if isinstance(handlers, list):
                    for handler in handlers:
                        stack.extend(handler.body)
        return found

    def _call_mod_name(self, node: ast.Call) -> str | None:
        if node.args:
            return resolve_str_const(node.args[0])
        for kw in node.keywords:
            if kw.arg == "name":
                return resolve_str_const(kw.value)
        return None

    def _expr_tags(self, node: ast.AST, depth: int = 0) -> frozenset[str]:
        if depth > 16:
            return EMPTY_TAGS
        if isinstance(node, ast.Name):
            return self._lookup(node.id)
        if isinstance(node, ast.NamedExpr):
            return self._expr_tags(node.value, depth + 1)
        if isinstance(node, ast.IfExp):
            return self._expr_tags(node.body, depth + 1) | self._expr_tags(
                node.orelse, depth + 1
            )
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.Or):
                acc: frozenset[str] = EMPTY_TAGS
                for val in node.values:
                    acc = acc | self._expr_tags(val, depth + 1)
                return acc
            if isinstance(node.op, ast.And) and node.values:
                return self._expr_tags(node.values[-1], depth + 1)
            return EMPTY_TAGS
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            seq_out: set[str] = set()
            for elt in node.elts:
                if isinstance(elt, ast.Starred):
                    sub_t = self._expr_tags(elt.value, depth + 1)
                    if TAG_SEQ_ITEM_ARGPARSE_PARSER in sub_t or TAG_ARGPARSE_PARSER in sub_t:
                        seq_out.add(TAG_SEQ_ITEM_ARGPARSE_PARSER)
                else:
                    elt_t = self._expr_tags(elt, depth + 1)
                    if TAG_ARGPARSE_PARSER in elt_t:
                        seq_out.add(TAG_SEQ_ITEM_ARGPARSE_PARSER)
            return frozenset(seq_out)
        if isinstance(node, ast.Attribute):
            base_tags = self._expr_tags(node.value, depth + 1)
            out: set[str] = set()
            if TAG_ARGPARSE_MOD in base_tags and node.attr == "ArgumentParser":
                out.add(TAG_ARGPARSE_PARSER)
            if TAG_CLI_HYGIENE_MOD in base_tags and node.attr in _FORBIDDEN_DEDUPE_NAMES:
                out.add(f"{TAG_DEDUPE_FN_PREFIX}{node.attr}")
            if TAG_IMPORTLIB_MOD in base_tags and node.attr == "import_module":
                out.add(TAG_IMPORT_MODULE_FN)
            if TAG_BUILTINS_MOD in base_tags and node.attr in _TRACKED_BUILTINS:
                out.add(f"{TAG_BUILTIN_PREFIX}{node.attr}")
            return frozenset(out)
        if isinstance(node, ast.Call):
            fn_tags = self._expr_tags(node.func, depth + 1)
            out = set()
            if f"{TAG_BUILTIN_PREFIX}getattr" in fn_tags and 2 <= len(node.args) <= 3:
                obj_tags = self._expr_tags(node.args[0], depth + 1)
                attr_name = resolve_str_const(node.args[1])
                if attr_name is not None:
                    if TAG_ARGPARSE_MOD in obj_tags and attr_name == "ArgumentParser":
                        out.add(TAG_ARGPARSE_PARSER)
                    if TAG_CLI_HYGIENE_MOD in obj_tags and attr_name in _FORBIDDEN_DEDUPE_NAMES:
                        out.add(f"{TAG_DEDUPE_FN_PREFIX}{attr_name}")
                    if TAG_IMPORTLIB_MOD in obj_tags and attr_name == "import_module":
                        out.add(TAG_IMPORT_MODULE_FN)
                    if TAG_BUILTINS_MOD in obj_tags and attr_name in _TRACKED_BUILTINS:
                        out.add(f"{TAG_BUILTIN_PREFIX}{attr_name}")
            if (
                TAG_IMPORT_MODULE_FN in fn_tags
                or f"{TAG_BUILTIN_PREFIX}__import__" in fn_tags
            ):
                mod_name = self._call_mod_name(node)
                if mod_name == "argparse":
                    out.add(TAG_ARGPARSE_MOD)
                elif mod_name == "cli_hygiene":
                    out.add(TAG_CLI_HYGIENE_MOD)
                elif mod_name == "importlib":
                    out.add(TAG_IMPORTLIB_MOD)
                elif mod_name == "builtins":
                    out.add(TAG_BUILTINS_MOD)
            return frozenset(out)
        return EMPTY_TAGS

    def _base_has_argparse_parser(self, base: ast.AST) -> bool:
        if isinstance(base, ast.Starred):
            if isinstance(base.value, (ast.Tuple, ast.List, ast.Set)):
                return any(self._base_has_argparse_parser(e) for e in base.value.elts)
            t = self._expr_tags(base.value)
            return TAG_SEQ_ITEM_ARGPARSE_PARSER in t or TAG_ARGPARSE_PARSER in t
        return TAG_ARGPARSE_PARSER in self._expr_tags(base)

    def _bases_expr_has_argparse_parser(self, bases_expr: ast.AST) -> bool:
        if isinstance(bases_expr, (ast.Tuple, ast.List, ast.Set)):
            return any(self._base_has_argparse_parser(elt) for elt in bases_expr.elts)
        return TAG_SEQ_ITEM_ARGPARSE_PARSER in self._expr_tags(bases_expr)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "argparse":
                self._bind(local, frozenset((TAG_ARGPARSE_MOD,)))
            elif alias.name == "cli_hygiene":
                self._bind(local, frozenset((TAG_CLI_HYGIENE_MOD,)))
            elif alias.name == "importlib":
                self._bind(local, frozenset((TAG_IMPORTLIB_MOD,)))
            elif alias.name == "builtins":
                self._bind(local, frozenset((TAG_BUILTINS_MOD,)))
            else:
                self._bind(local, EMPTY_TAGS)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            if alias.name == "*":
                if mod == "argparse":
                    self._bind("ArgumentParser", frozenset((TAG_ARGPARSE_PARSER,)))
                elif mod == "cli_hygiene":
                    for sym in _FORBIDDEN_DEDUPE_NAMES:
                        self._bind(sym, frozenset((f"{TAG_DEDUPE_FN_PREFIX}{sym}",)))
                elif mod == "builtins":
                    for bsym in _TRACKED_BUILTINS:
                        self._bind(bsym, frozenset((f"{TAG_BUILTIN_PREFIX}{bsym}",)))
                continue
            local = alias.asname or alias.name
            if mod == "argparse" and alias.name == "ArgumentParser":
                self._bind(local, frozenset((TAG_ARGPARSE_PARSER,)))
            elif mod == "cli_hygiene" and alias.name in _FORBIDDEN_DEDUPE_NAMES:
                self._bind(local, frozenset((f"{TAG_DEDUPE_FN_PREFIX}{alias.name}",)))
            elif mod == "" and node.level >= 1 and alias.name == "cli_hygiene":
                self._bind(local, frozenset((TAG_CLI_HYGIENE_MOD,)))
            elif mod == "importlib" and alias.name == "import_module":
                self._bind(local, frozenset((TAG_IMPORT_MODULE_FN,)))
            elif mod == "builtins" and alias.name in _TRACKED_BUILTINS:
                self._bind(local, frozenset((f"{TAG_BUILTIN_PREFIX}{alias.name}",)))
            else:
                self._bind(local, EMPTY_TAGS)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        snap = self._snapshot_rhs(node.value)
        val_tags = snap[0]
        for target in node.targets:
            self.visit(target)
            if isinstance(target, ast.Name):
                self._bind(target.id, val_tags)
            else:
                self._apply_rhs_snapshot(target, snap)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.annotation is not None:
            self.visit(node.annotation)
        if node.value is not None:
            self.visit(node.value)
            snap = self._snapshot_rhs(node.value)
            val_tags = snap[0]
            self.visit(node.target)
            if isinstance(node.target, ast.Name):
                self._bind(node.target.id, val_tags)
            else:
                self._apply_rhs_snapshot(node.target, snap)
        else:
            self.visit(node.target)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        val_tags = self._expr_tags(node.value)
        if isinstance(node.target, ast.Name):
            self._bind(node.target.id, val_tags, for_walrus=True)

    def _on_class_base(self, base: ast.AST, node: ast.ClassDef) -> None:
        if self._rel_path != "cli_hygiene.py" and self._base_has_argparse_parser(base):
            self._record(
                getattr(node, "lineno", 1),
                "raw_argparser",
                "argparse.ArgumentParser",
                (
                    "subclassing argparse.ArgumentParser outside cli_hygiene.py is forbidden; "
                    "use cli_hygiene.RedactingArgumentParser"
                ),
            )

    def _unbind_target(self, target: ast.AST) -> None:
        if isinstance(target, ast.Name):
            target_idx = self._target_scope_index_for_write(target.id)
            scope = self._scopes[target_idx]
            is_top = target_idx == len(self._scopes) - 1
            if scope is self._scopes[0]:
                if is_top or not scope.bindings.get(target.id):
                    scope.bindings.pop(target.id, None)
                    self._bump_scope_version(non_top=not is_top)
            elif is_top:
                if scope.is_class:
                    scope.bindings.pop(target.id, None)
                else:
                    scope.bindings[target.id] = EMPTY_TAGS
                self._bump_scope_version(non_top=False)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._unbind_target(elt)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self.visit(target)
            self._unbind_target(target)

    def _kw_value_has_raw_parser_class(self, kw: ast.keyword) -> bool:
        if kw.arg == "parser_class":
            return TAG_ARGPARSE_PARSER in self._expr_tags(kw.value)
        if kw.arg is None:
            if isinstance(kw.value, ast.Dict):
                for k, v in zip(kw.value.keys, kw.value.values):
                    if (
                        k is not None
                        and resolve_str_const(k) == "parser_class"
                        and TAG_ARGPARSE_PARSER in self._expr_tags(v)
                    ):
                        return True
            elif isinstance(kw.value, ast.Call):
                fn = kw.value.func
                is_dict_call = (
                    isinstance(fn, ast.Name) and fn.id == "dict"
                ) or (
                    isinstance(fn, ast.Attribute)
                    and fn.attr == "dict"
                    and TAG_BUILTINS_MOD in self._expr_tags(fn.value)
                )
                if is_dict_call:
                    for sub_kw in kw.value.keywords:
                        if (
                            sub_kw.arg == "parser_class"
                            and TAG_ARGPARSE_PARSER in self._expr_tags(sub_kw.value)
                        ):
                            return True
        return False

    def visit_Call(self, node: ast.Call) -> None:
        lineno = getattr(node, "lineno", 1)
        # Visit in strict Python left-to-right evaluation order: func -> args -> keywords.
        self.visit(node.func)
        func_tags = self._expr_tags(node.func)
        arg0_tags: frozenset[str] = EMPTY_TAGS
        arg1_str: str | None = None
        bases_has_ap_1 = False
        for idx, arg in enumerate(node.args):
            self.visit(arg)
            if idx == 0:
                arg0_tags = self._expr_tags(arg)
            elif idx == 1:
                arg1_str = resolve_str_const(arg)
                bases_has_ap_1 = self._bases_expr_has_argparse_parser(arg)
        for kw in node.keywords:
            self.visit(kw)

        if TAG_ARGPARSE_PARSER in func_tags:
            self._record(
                lineno,
                "raw_argparser",
                "argparse.ArgumentParser",
                (
                    "raw argparse.ArgumentParser instantiation forbidden; "
                    "use cli_hygiene.RedactingArgumentParser"
                ),
            )
        if any(self._kw_value_has_raw_parser_class(kw) for kw in node.keywords):
            self._record(
                lineno,
                "raw_argparser",
                "argparse.ArgumentParser",
                (
                    "raw parser_class=argparse.ArgumentParser forbidden; "
                    "use cli_hygiene.RedactingArgumentParser"
                ),
            )
        if self._rel_path not in _DEDUPE_ERROR_EXEMPT_FILES:
            for tag in sorted(func_tags):
                if tag.startswith(TAG_DEDUPE_FN_PREFIX):
                    sym = tag.split(":", 1)[1]
                    self._record(
                        lineno,
                        "direct_dedupe_error",
                        sym,
                        (
                            f"direct cli_hygiene.{sym}() call forbidden; "
                            f"use cli_hygiene.finalize_redacted_errors()"
                        ),
                    )

        if f"{TAG_BUILTIN_PREFIX}getattr" in func_tags and 2 <= len(node.args) <= 3:
            if TAG_ARGPARSE_MOD in arg0_tags and arg1_str == "ArgumentParser":
                self._record(
                    lineno,
                    "raw_argparser",
                    "argparse.ArgumentParser",
                    (
                        "dynamic getattr(argparse, 'ArgumentParser') forbidden; "
                        "use cli_hygiene.RedactingArgumentParser"
                    ),
                )
            if (
                TAG_CLI_HYGIENE_MOD in arg0_tags
                and arg1_str in _FORBIDDEN_DEDUPE_NAMES
                and self._rel_path not in _DEDUPE_ERROR_EXEMPT_FILES
            ):
                self._record(
                    lineno,
                    "direct_dedupe_error",
                    arg1_str,
                    (
                        f"dynamic getattr(cli_hygiene, {arg1_str!r}) forbidden; "
                        f"use cli_hygiene.finalize_redacted_errors()"
                    ),
                )

        if (
            self._rel_path != "cli_hygiene.py"
            and f"{TAG_BUILTIN_PREFIX}type" in func_tags
            and len(node.args) == 3
            and bases_has_ap_1
        ):
            self._record(
                lineno,
                "raw_argparser",
                "argparse.ArgumentParser",
                (
                    "dynamic subclassing of argparse.ArgumentParser outside cli_hygiene.py "
                    "is forbidden; use cli_hygiene.RedactingArgumentParser"
                ),
            )


def audit_cli_hygiene_ast_tree(
    tree: ast.Module,
    rel_path: str,
) -> list[dict[str, Any]]:
    """Audit a pre-parsed AST for raw ArgumentParser and direct dedupe error calls."""
    norm_rel = Path(str(rel_path).replace("\\", "/")).as_posix()
    visitor = CliHygieneAstVisitor(norm_rel)
    visitor.visit(tree)
    visitor.violations.sort(
        key=lambda item: (item["file"], item["line"], item["kind"], item["symbol"])
    )
    return visitor.violations


def audit_cli_hygiene_ast_source(
    source: str,
    rel_path: str,
    *,
    report_syntax_error: bool = False,
) -> list[dict[str, Any]]:
    """Audit one Python source string for raw ArgumentParser and direct dedupe error calls.

    Parses ``source`` via :func:`parse_python39_ast` (handling ``SyntaxError``
    and Python 3.9/3.10 NUL-byte ``ValueError``). Returns violation dicts with
    keys ``file``, ``line``, ``kind`` (``"raw_argparser"``,
    ``"direct_dedupe_error"``, or ``"syntax_error"``), ``symbol``, and
    ``message``. When ``report_syntax_error`` is ``False``, parse failures
    return ``[]``.
    """
    norm_rel = Path(str(rel_path).replace("\\", "/")).as_posix()
    tree, parse_err = parse_python39_ast(source, norm_rel)
    if parse_err is not None or tree is None:
        if not report_syntax_error or parse_err is None:
            return []
        lineno = int(parse_err["lineno"] or 1)
        return [
            {
                "file": norm_rel,
                "line": lineno,
                "kind": "syntax_error",
                "symbol": "",
                "message": f"{norm_rel}:{lineno}: {parse_err['type']}: {parse_err['msg']}",
            }
        ]
    return audit_cli_hygiene_ast_tree(tree, norm_rel)

#!/usr/bin/env python3
"""Statically inventory the public API of a Python distribution.

Usage: python3 -I -S inventory.py <request.json> <output.json>

The helper reads a wheel, an sdist, or a directory and parses module sources and stubs
with ``ast``. It never imports or executes code from the distribution, uses only the
standard library, and must keep running on Python 3.9.
"""

import ast
import builtins
import json
import os
import re
import sys
import tarfile
import warnings
import zipfile
from email.parser import HeaderParser

MAX_DEPTH = 20
RESOLVE_DEPTH = 200
ANY = "typing.Any"
SEPARATOR = " | "
FORMATS = ("wheel", "sdist", "directory")
ABSTRACT_EXCLUSION = "Abstract types cannot be constructed directly"
BUILTIN_NAMES = frozenset(dir(builtins))
FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
TRY_NODES = tuple(node for node in (ast.Try, getattr(ast, "TryStar", None)) if node is not None)
TYPE_ALIAS_NODE = getattr(ast, "TypeAlias", None)
TYPE_ALIAS_MARKER = object()
NAME_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+]*-[0-9][A-Za-z0-9._+!-]*$")

ABSTRACT_DECORATORS = frozenset(("abstractmethod", "abstractclassmethod", "abstractstaticmethod", "abstractproperty"))
PROPERTY_DECORATORS = frozenset(("property", "cached_property", "abstractproperty", "setter", "getter", "deleter"))
TYPING_MODULES = ("typing", "typing_extensions")


def _typing(*names):
    return frozenset(module + "." + name for module in TYPING_MODULES for name in names)


UNION_NAMES = _typing("Union")
OPTIONAL_NAMES = _typing("Optional")
LITERAL_NAMES = _typing("Literal")
SELF_NAMES = _typing("Self")
UNWRAP_NAMES = _typing("Annotated", "ClassVar", "Final", "Required", "NotRequired", "ReadOnly") | frozenset(
    ("dataclasses.InitVar",)
)
PROTOCOL_NAMES = _typing("Protocol")
NAMEDTUPLE_NAMES = _typing("NamedTuple")
UNPACK_NAMES = _typing("Unpack")
TYPED_DICT_NAMES = _typing("TypedDict")
GENERIC_NAMES = _typing("Generic")
REQUIRED_NAMES = _typing("Required")
NOT_REQUIRED_NAMES = _typing("NotRequired")
FIELD_WRAPPERS = _typing("Annotated", "ReadOnly")
ENUM_NAMES = frozenset(("enum.Enum", "enum.IntEnum", "enum.Flag", "enum.IntFlag", "enum.StrEnum", "enum.ReprEnum"))
TYPING_BUILTINS = {
    "List": "list",
    "Dict": "dict",
    "Tuple": "tuple",
    "Set": "set",
    "FrozenSet": "frozenset",
    "Type": "type",
    "Text": "str",
}

UNKNOWN = ("unknown",)
CONST = ("const",)
TYPEVAR = ("typevar",)


class InventoryError(Exception):
    pass


def fail(message):
    raise InventoryError(message)


def warn(message):
    sys.stderr.write("inventory: warning: %s\n" % message)


def is_public_module(name):
    return not any(part.startswith("_") for part in name.split("."))


def in_namespace(namespace, module):
    name = namespace["name"]
    return module == name or (namespace["recursive"] and module.startswith(name + "."))


def terminal_name(expr):
    if isinstance(expr, ast.Call):
        expr = expr.func
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def decorator_names(node):
    return [terminal_name(decorator) for decorator in node.decorator_list]


def is_overload(node):
    return "overload" in decorator_names(node)


def block_statements(body):
    """Yields statements of a block, descending into if/try/with blocks."""
    for stmt in body:
        if isinstance(stmt, ast.If):
            yield from block_statements(stmt.body)
            yield from block_statements(stmt.orelse)
        elif isinstance(stmt, TRY_NODES):
            yield from block_statements(stmt.body)
            for handler in stmt.handlers:
                yield from block_statements(handler.body)
            yield from block_statements(stmt.orelse)
            yield from block_statements(stmt.finalbody)
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            yield from block_statements(stmt.body)
        else:
            yield stmt


def target_names(target):
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names = []
        for element in target.elts:
            names.extend(target_names(element))
        return names
    if isinstance(target, ast.Starred):
        return target_names(target.value)
    return []


def literal_strings(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        values = [e.value for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
        return values if len(values) == len(node.elts) else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = literal_strings(node.left), literal_strings(node.right)
        if left is None and right is None:
            return None
        return (left or []) + (right or [])
    return None


def subscript_args(node):
    if isinstance(node, ast.Tuple):
        return list(node.elts)
    return [node]


def normalize_external(name):
    if name.startswith("builtins."):
        return name[len("builtins."):]
    head, _, tail = name.rpartition(".")
    if head in TYPING_MODULES and tail in TYPING_BUILTINS:
        return TYPING_BUILTINS[tail]
    return name


def dedupe(values):
    out = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


def decode_source(data):
    text = data.decode("utf-8", "replace")
    return text[1:] if text.startswith("\ufeff") else text


# ---------------------------------------------------------------------------------------
# Archive access


def safe_name(name):
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        fail("archive member has an absolute path: %r" % name)
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if ".." in parts:
        fail("archive member escapes the archive root: %r" % name)
    return "/".join(parts)


def wanted(path):
    base = path.rsplit("/", 1)[-1]
    return base.endswith((".py", ".pyi")) or base in ("METADATA", "PKG-INFO")


def _constant(data):
    return lambda: data


def read_zip(path):
    files = {}
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                name = safe_name(info.filename)
                if not name or info.is_dir():
                    continue
                files[name] = _constant(archive.read(info)) if wanted(name) else None
    except InventoryError:
        raise
    except Exception as exc:
        fail("cannot read zip archive %s: %s" % (path, exc))
    return files


def read_tar(path):
    files = {}
    try:
        with tarfile.open(path, "r:*") as archive:
            for member in archive:
                name = safe_name(member.name)
                if not name or not member.isfile():
                    continue
                if wanted(name):
                    handle = archive.extractfile(member)
                    files[name] = _constant(handle.read() if handle is not None else b"")
                else:
                    files[name] = None
    except InventoryError:
        raise
    except Exception as exc:
        fail("cannot read tar archive %s: %s" % (path, exc))
    return files


def _file_loader(path):
    def load():
        with open(path, "rb") as handle:
            return handle.read()

    return load


def read_directory(root):
    files = {}
    real_root = os.path.realpath(root)
    for current, directories, names in os.walk(root):
        directories[:] = sorted(d for d in directories if not d.startswith(".") and d != "__pycache__")
        relative = os.path.relpath(current, root)
        prefix = "" if relative == "." else relative.replace(os.sep, "/") + "/"
        for name in sorted(names):
            full = os.path.join(current, name)
            if os.path.islink(full):
                target = os.path.realpath(full)
                if target != real_root and not target.startswith(real_root + os.sep):
                    continue
            if not os.path.isfile(full):
                continue
            path = prefix + name
            files[path] = _file_loader(full) if wanted(path) else None
    return files


def load(files, path):
    loader = files.get(path)
    if loader is None:
        return b""
    try:
        return loader()
    except OSError as exc:
        fail("cannot read %s: %s" % (path, exc))


# ---------------------------------------------------------------------------------------
# Layout: which files are importable modules


class ModuleFile(object):
    def __init__(self, name):
        self.name = name
        self.is_package = False
        self.package_sources = {}
        self.module_sources = {}
        self.compiled = []

    def source(self):
        """Returns the file that describes the module's API, preferring stubs."""
        for path in (
            self.package_sources.get("pyi"),
            self.module_sources.get("pyi"),
            self.package_sources.get("py"),
            self.module_sources.get("py"),
        ):
            if path is not None:
                return path
        return None


def classify_file(relative):
    parts = relative.split("/")
    directories, base = parts[:-1], parts[-1]
    if "__pycache__" in directories or not all(d.isidentifier() for d in directories):
        return None
    if base.endswith(".pyi"):
        stem, kind = base[:-4], "pyi"
    elif base.endswith(".py"):
        stem, kind = base[:-3], "py"
    elif base.endswith((".so", ".pyd")):
        stem, kind = base.split(".", 1)[0], "compiled"
    else:
        return None
    if not stem.isidentifier():
        return None
    if stem == "__init__":
        if not directories:
            return None
        return directories, True, kind
    return directories + [stem], False, kind


def collect_modules(paths, prefixes, include):
    table = {}
    for prefix in prefixes:
        for path in paths:
            if not path.startswith(prefix):
                continue
            info = classify_file(path[len(prefix):])
            if info is None:
                continue
            parts, is_init, kind = info
            if not include(parts, is_init):
                continue
            name = ".".join(parts)
            entry = table.get(name)
            if entry is None:
                entry = table[name] = ModuleFile(name)
            if is_init:
                entry.is_package = True
            if kind == "compiled":
                entry.compiled.append(path)
            elif is_init:
                entry.package_sources.setdefault(kind, path)
            else:
                entry.module_sources.setdefault(kind, path)
    return table


def wheel_layout(paths):
    prefixes = [""]
    for path in paths:
        parts = path.split("/")
        if len(parts) > 2 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib"):
            prefix = parts[0] + "/" + parts[1] + "/"
            if prefix not in prefixes:
                prefixes.append(prefix)
    return collect_modules(paths, prefixes, lambda parts, is_init: True)


def single_root(paths):
    tops = set(path.split("/", 1)[0] for path in paths)
    if len(tops) == 1:
        top = tops.pop()
        if any(path.startswith(top + "/") for path in paths):
            return top + "/"
    return ""


def sdist_layout(paths, root, namespace_tops):
    def survey(prefix):
        packages, directories, singles = set(), set(), set()
        for path in paths:
            if not path.startswith(prefix):
                continue
            rest = path[len(prefix):].split("/")
            if len(rest) >= 2:
                directories.add(rest[0])
                if len(rest) == 2 and rest[1] in ("__init__.py", "__init__.pyi") and rest[0].isidentifier():
                    packages.add(rest[0])
            else:
                info = classify_file(rest[0])
                if info is not None:
                    singles.add(info[0][0])
        return packages, directories, singles

    surveys = [(prefix, survey(prefix)) for prefix in (root + "src/", root, root + "lib/")]
    chosen = None
    for prefix, (packages, directories, singles) in surveys:
        if namespace_tops & (directories | singles):
            chosen = prefix, packages
            break
    if chosen is None:
        for prefix, (packages, _, _) in surveys:
            if packages:
                chosen = prefix, packages
                break
    if chosen is None:
        chosen = root, set()
    prefix, packages = chosen

    def include(parts, is_init):
        top = parts[0]
        if len(parts) == 1 and not is_init:
            return prefix != root or top in namespace_tops
        return top in packages or top in namespace_tops

    return collect_modules(paths, [prefix], include)


def parse_metadata(data):
    message = HeaderParser().parsestr(decode_source(data))
    name, version = message.get("Name"), message.get("Version")
    return (name.strip() if name else None), (version.strip() if version else None)


def normalize_dist(name):
    return re.sub(r"[-_.]+", "_", name).lower()


def wheel_metadata(files, namespace_tops):
    candidates = sorted(p for p in files if re.match(r"^[^/]+\.dist-info/METADATA$", p))
    if not candidates:
        return None
    tops = set(normalize_dist(top) for top in namespace_tops)
    for candidate in candidates:
        if normalize_dist(candidate.split("/", 1)[0].split("-", 1)[0]) in tops:
            return candidate
    return candidates[0]


def sdist_metadata(files, root):
    if root + "PKG-INFO" in files:
        return root + "PKG-INFO"
    for prefix in (root, root + "src/", root + "lib/"):
        candidates = sorted(
            p for p in files if p.startswith(prefix) and re.match(r"^[^/]+\.egg-info/PKG-INFO$", p[len(prefix):])
        )
        if candidates:
            return candidates[0]
    return None


def plan(files, fmt, namespace_tops):
    """Returns the module table and the metadata path for an archive's files."""
    paths = sorted(files)
    if fmt == "wheel":
        return wheel_layout(paths), wheel_metadata(files, namespace_tops)
    if fmt == "sdist":
        root = single_root(paths)
        return sdist_layout(paths, root, namespace_tops), sdist_metadata(files, root)
    markers = ("PKG-INFO", "pyproject.toml", "setup.py", "setup.cfg")
    if any(marker in files for marker in markers):
        return sdist_layout(paths, "", namespace_tops), sdist_metadata(files, "")
    root = single_root(paths)
    if root and NAME_VERSION.match(root[:-1]) and not root[:-1].endswith((".dist-info", ".data")):
        return sdist_layout(paths, root, namespace_tops), sdist_metadata(files, root)
    metadata = wheel_metadata(files, namespace_tops)
    if metadata is None and any(
        p.startswith(("src/", "lib/")) and p.endswith(("/__init__.py", "/__init__.pyi")) for p in paths
    ):
        return sdist_layout(paths, "", namespace_tops), sdist_metadata(files, "")
    return wheel_layout(paths), metadata or sdist_metadata(files, "")


# ---------------------------------------------------------------------------------------
# Module analysis


class FuncGroup(object):
    __slots__ = ("defs", "overloaded")

    def __init__(self, node):
        self.defs = [node]
        self.overloaded = is_overload(node)


class Module(object):
    def __init__(self, name, is_package):
        self.name = name
        self.is_package = is_package
        self.bindings = {}
        self.alternates = {}
        self.order = []
        self.reexports = set()
        self.all_names = None
        self.stars = []
        self.registrations = []

    def bind(self, name, value, weak=False):
        current = self.bindings.get(name)
        if current is None:
            self.bindings[name] = value
            self.order.append(name)
        elif current[0] == "var" and not weak:
            self.bindings[name] = value
        elif not weak:
            # Later bindings (e.g. an `except ImportError:` fallback) are only consulted when the
            # first one cannot be resolved.
            self.alternates.setdefault(name, []).append(value)

    def extend_all(self, names):
        if names is None:
            return
        if self.all_names is None:
            self.all_names = []
        for name in names:
            if name not in self.all_names:
                self.all_names.append(name)

    def import_base(self, level, module):
        if level == 0:
            return module
        parts = self.name.split(".")
        if not self.is_package:
            parts = parts[:-1]
        if level - 1 >= len(parts):
            return None
        parts = parts[: len(parts) - (level - 1)]
        base = ".".join(parts)
        return base + "." + module if module else base


def collect_module(mod, tree):
    for stmt in block_statements(tree.body):
        if isinstance(stmt, ast.ClassDef):
            mod.bind(stmt.name, ("class", stmt))
            for decorator in stmt.decorator_list:
                if isinstance(decorator, ast.Attribute) and decorator.attr == "register":
                    mod.registrations.append((decorator.value, ast.Name(id=stmt.name, ctx=ast.Load())))
        elif isinstance(stmt, FUNCTION_NODES):
            current = mod.bindings.get(stmt.name)
            if current is not None and current[0] == "func":
                if current[1].overloaded and is_overload(stmt):
                    current[1].defs.append(stmt)
                continue
            mod.bind(stmt.name, ("func", FuncGroup(stmt)))
        elif isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.asname:
                    mod.bind(alias.asname, ("import", alias.name))
                    if alias.asname == alias.name:
                        mod.reexports.add(alias.asname)
                else:
                    top = alias.name.split(".", 1)[0]
                    mod.bind(top, ("import", top))
        elif isinstance(stmt, ast.ImportFrom):
            source = mod.import_base(stmt.level or 0, stmt.module)
            for alias in stmt.names:
                if alias.name == "*":
                    if source is not None and source not in mod.stars:
                        mod.stars.append(source)
                    continue
                local = alias.asname or alias.name
                mod.bind(local, ("from", source, alias.name))
                if alias.asname and alias.asname == alias.name:
                    mod.reexports.add(local)
        elif isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    if target.id == "__all__":
                        mod.extend_all(literal_strings(stmt.value))
                    else:
                        mod.bind(target.id, ("assign", stmt.value, None))
                elif isinstance(target, (ast.Tuple, ast.List)):
                    values = None
                    if isinstance(stmt.value, (ast.Tuple, ast.List)) and len(stmt.value.elts) == len(target.elts):
                        values = stmt.value.elts
                    for index, element in enumerate(target.elts):
                        if isinstance(element, ast.Name):
                            if values is not None:
                                mod.bind(element.id, ("assign", values[index], None))
                            else:
                                mod.bind(element.id, CONST)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            name = stmt.target.id
            if name == "__all__":
                if stmt.value is not None:
                    mod.extend_all(literal_strings(stmt.value))
            elif stmt.value is None:
                mod.bind(name, ("var", stmt.annotation), weak=True)
            else:
                mod.bind(name, ("assign", stmt.value, stmt.annotation))
        elif isinstance(stmt, ast.AugAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__" and isinstance(stmt.op, ast.Add):
                mod.extend_all(literal_strings(stmt.value))
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            func = call.func
            if not isinstance(func, ast.Attribute):
                continue
            if isinstance(func.value, ast.Name) and func.value.id == "__all__" and len(call.args) == 1:
                if func.attr == "extend":
                    mod.extend_all(literal_strings(call.args[0]))
                elif func.attr == "append":
                    arg = call.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        mod.extend_all([arg.value])
            elif func.attr == "register" and len(call.args) == 1 and not call.keywords:
                mod.registrations.append((func.value, call.args[0]))
        elif TYPE_ALIAS_NODE is not None and isinstance(stmt, TYPE_ALIAS_NODE):
            if isinstance(stmt.name, ast.Name):
                mod.bind(stmt.name.id, ("assign", stmt.value, TYPE_ALIAS_MARKER))


def is_type_alias_annotation(annotation):
    if annotation is TYPE_ALIAS_MARKER:
        return True
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        return annotation.value.strip().split(".")[-1] == "TypeAlias"
    return terminal_name(annotation) == "TypeAlias" and not isinstance(annotation, ast.Call)


def annotation_head(annotation):
    if isinstance(annotation, ast.Subscript):
        annotation = annotation.value
    if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
        head = annotation.value.strip().split("[", 1)[0]
        return head.split(".")[-1].strip()
    if isinstance(annotation, (ast.Name, ast.Attribute)):
        return terminal_name(annotation)
    return None


def bool_constant(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


ATTRIBUTE_ENTRY = {"kind": "attr", "abstract": False}


def add_function_entry(entries, node):
    decorators = decorator_names(node)
    abstract = any(d in ABSTRACT_DECORATORS for d in decorators)
    existing = entries.get(node.name)
    if existing is not None:
        if existing["kind"] == "method" and existing["overloaded"]:
            if "overload" in decorators:
                existing["defs"].append(node)
            if abstract:
                existing["abstract"] = True
        return
    if any(d in PROPERTY_DECORATORS for d in decorators):
        entries[node.name] = {"kind": "property", "abstract": abstract}
        return
    entries[node.name] = {
        "kind": "method",
        "defs": [node],
        "overloaded": "overload" in decorators,
        "abstract": abstract,
        "static": "staticmethod" in decorators or "abstractstaticmethod" in decorators,
        "classmethod": "classmethod" in decorators or "abstractclassmethod" in decorators,
    }


# ---------------------------------------------------------------------------------------
# Resolution, rendering and inventory assembly


class Analyzer(object):
    def __init__(self, files, table, namespaces):
        self.files = files
        self.table = table
        self.namespaces = namespaces
        self.file_modules = set(table)
        self.top_levels = set(name.split(".", 1)[0] for name in table)
        self.module_names = set(table)
        for name in table:
            parts = name.split(".")
            for index in range(1, len(parts)):
                self.module_names.add(".".join(parts[:index]))
        self.modules = {}
        self.class_nodes = {}
        self.cache = {}
        self.active = set()
        self.entries_cache = {}
        self.bases_cache = {}
        self.typed_dict_cache = {}
        self.mro_cache = {}
        self.mro_active = set()
        self.render_cache = {}
        self.alias_active = set()
        self.annotation_cache = {}
        self.canonical = {}
        self.canonical_module = {}
        self.class_aliases = {}
        self.registered = {}
        self.public_targets = {}

    def in_namespaces(self, module):
        return any(in_namespace(namespace, module) for namespace in self.namespaces)

    # -- parsing ---------------------------------------------------------------------

    def parse_module(self, name, path, required):
        text = decode_source(load(self.files, path))
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(text, filename=path)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            detail = exc.msg if isinstance(exc, SyntaxError) else (str(exc) or type(exc).__name__)
            line = getattr(exc, "lineno", None)
            where = "%s line %s" % (path, line) if line else path
            if required:
                version = "%d.%d.%d" % sys.version_info[:3]
                fail(
                    "cannot parse %s (module %s) with Python %s: %s; the source may use Python 2 syntax "
                    "or require a newer Python 3 interpreter" % (where, name, version, detail)
                )
            warn("skipping unparsable module %s (%s): %s" % (name, where, detail))
            return None
        mod = Module(name, self.table[name].is_package)
        collect_module(mod, tree)
        return mod

    def parse_all(self):
        for name in sorted(self.table):
            path = self.table[name].source()
            if path is None:
                continue
            mod = self.parse_module(name, path, self.in_namespaces(name))
            if mod is not None:
                self.modules[name] = mod
        self.index_bindings()

    def index_bindings(self):
        for modname in sorted(self.modules):
            mod = self.modules[modname]
            for name in mod.order:
                binding = mod.bindings[name]
                if binding[0] == "class":
                    self.add_class((modname, name), binding[1])
        for modname in sorted(self.modules):
            for name in self.modules[modname].order:
                if name in self.modules[modname].alternates:
                    self.resolve_name(modname, name)

    def add_class(self, key, node):
        self.class_nodes[key] = node
        for name, entry in self.class_entries(key).items():
            if entry["kind"] == "class":
                self.add_class((key[0], key[1] + "." + name), entry["node"])

    def class_entries(self, key):
        entries = self.entries_cache.get(key)
        if entries is not None:
            return entries
        entries = {}
        self.entries_cache[key] = entries
        for stmt in block_statements(self.class_nodes[key].body):
            if isinstance(stmt, FUNCTION_NODES):
                add_function_entry(entries, stmt)
            elif isinstance(stmt, ast.ClassDef):
                entries.setdefault(stmt.name, {"kind": "class", "abstract": False, "node": stmt})
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    for name in target_names(target):
                        entries.setdefault(name, ATTRIBUTE_ENTRY)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                entries.setdefault(stmt.target.id, ATTRIBUTE_ENTRY)
        return entries

    # -- name resolution ---------------------------------------------------------------

    def owns(self, dotted):
        return dotted.split(".", 1)[0] in self.top_levels

    def resolve_module(self, dotted):
        if dotted is None:
            return UNKNOWN
        if dotted in self.module_names:
            return ("module", dotted)
        return ("unresolved", dotted) if self.owns(dotted) else ("external", dotted)

    def resolve_name(self, modname, name, depth=0):
        key = (modname, name)
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        dotted = modname + "." + name
        if key in self.active or depth > RESOLVE_DEPTH:
            return ("module", dotted) if dotted in self.module_names else ("unresolved", dotted)
        self.active.add(key)
        try:
            result = self._resolve_name(modname, name, dotted, depth)
        finally:
            self.active.discard(key)
        self.cache[key] = result
        return result

    def _resolve_name(self, modname, name, dotted, depth):
        mod = self.modules.get(modname)
        if mod is None:
            if dotted in self.module_names:
                return ("module", dotted)
            if modname in self.file_modules:
                return ("unresolved", dotted)
            return ("external", dotted)
        binding = mod.bindings.get(name)
        if binding is not None:
            result = self.resolve_local(mod, name, binding, dotted, depth)
            for alternate in mod.alternates.get(name, ()):
                if result[0] not in ("unresolved", "unknown"):
                    break
                fallback = self.resolve_local(mod, name, alternate, dotted, depth)
                if fallback[0] in ("class", "func", "bound", "alias", "module"):
                    result = fallback
            return result
        if dotted in self.module_names:
            return ("module", dotted)
        for source in mod.stars:
            if self.star_provides(source, name, depth + 1):
                return self.resolve_attr(self.resolve_module(source), name, depth + 1)
        if any(not self.owns(source) for source in mod.stars):
            return UNKNOWN
        return ("unresolved", dotted)

    def resolve_local(self, mod, name, binding, dotted, depth):
        if binding[0] == "from" and binding[1] == mod.name and binding[2] == name:
            # `from . import sub` inside a package's own __init__ binds the submodule.
            return ("module", dotted) if dotted in self.module_names else ("unresolved", dotted)
        return self.resolve_binding(mod, binding, depth + 1)

    def star_provides(self, source, name, depth):
        mod = self.modules.get(source)
        if mod is None or depth > RESOLVE_DEPTH:
            return False
        if mod.all_names is not None:
            return name in mod.all_names
        if name.startswith("_"):
            return False
        if name in mod.bindings:
            return True
        return any(self.star_provides(s, name, depth + 1) for s in mod.stars if s != source)

    def star_names(self, source, depth=0):
        mod = self.modules.get(source)
        if mod is None or depth > RESOLVE_DEPTH:
            return []
        if mod.all_names is not None:
            return list(mod.all_names)
        names = [n for n in mod.order if not n.startswith("_")]
        for nested in mod.stars:
            if nested != source:
                names.extend(self.star_names(nested, depth + 1))
        return names

    def resolve_binding(self, mod, binding, depth):
        kind = binding[0]
        if kind == "class":
            key = (mod.name, binding[1].name)
            if key not in self.class_nodes:
                # A class from a fallback branch, chosen because the first binding was unresolvable.
                self.add_class(key, binding[1])
            return ("class", key)
        if kind == "func":
            return ("func", mod.name, binding[1])
        if kind == "import":
            return self.resolve_module(binding[1])
        if kind == "from":
            if binding[1] is None:
                return UNKNOWN
            return self.resolve_attr(self.resolve_module(binding[1]), binding[2], depth)
        if kind == "assign":
            return self.classify_value(mod.name, binding[1], binding[2], depth)
        return CONST

    def resolve_attr(self, target, attr, depth):
        kind = target[0]
        if kind == "module":
            return self.resolve_name(target[1], attr, depth + 1)
        if kind in ("external", "unresolved"):
            return (kind, target[1] + "." + attr)
        if kind == "class":
            nested = (target[1][0], target[1][1] + "." + attr)
            if nested in self.class_nodes:
                return ("class", nested)
            return ("bound", target[1], attr, False) if self.find_method(target[1], attr) is not None else CONST
        if kind == "instance":
            return ("bound", target[1], attr, True) if self.find_method(target[1], attr) is not None else CONST
        if kind == "unknown":
            return UNKNOWN
        return CONST

    def resolve_expr(self, modname, expr, depth=0):
        if depth > RESOLVE_DEPTH:
            return UNKNOWN
        if isinstance(expr, ast.Name):
            mod = self.modules.get(modname)
            name = expr.id
            if mod is not None and (
                name in mod.bindings or any(self.star_provides(s, name, depth + 1) for s in mod.stars)
            ):
                return self.resolve_name(modname, name, depth + 1)
            if name in BUILTIN_NAMES:
                return ("external", name)
            return UNKNOWN
        if isinstance(expr, ast.Attribute):
            return self.resolve_attr(self.resolve_expr(modname, expr.value, depth + 1), expr.attr, depth + 1)
        return UNKNOWN

    def classify_value(self, modname, value, annotation, depth):
        if annotation is not None and is_type_alias_annotation(annotation):
            return ("alias", modname, value)
        if isinstance(value, (ast.Name, ast.Attribute)):
            return self.resolve_expr(modname, value, depth + 1)
        if isinstance(value, ast.Subscript):
            if isinstance(value.value, (ast.Name, ast.Attribute)):
                origin = self.resolve_expr(modname, value.value, depth + 1)
                if origin[0] in ("external", "class", "alias", "unresolved"):
                    return ("alias", modname, value)
            return CONST
        if isinstance(value, ast.BinOp) and isinstance(value.op, ast.BitOr):
            return ("alias", modname, value) if self.type_like(modname, value, depth + 1) else CONST
        if isinstance(value, ast.Call):
            name = terminal_name(value.func)
            if name in ("TypeVar", "ParamSpec", "TypeVarTuple"):
                return TYPEVAR
            if name == "NewType" and len(value.args) >= 2:
                return ("alias", modname, value.args[1])
            if isinstance(value.func, (ast.Name, ast.Attribute)):
                func = self.resolve_expr(modname, value.func, depth + 1)
                if func[0] == "external" and func[1] in TYPED_DICT_NAMES:
                    return ("typed_dict", modname, value)
                if func[0] == "class":
                    return ("instance", func[1])
        return CONST

    def type_like(self, modname, expr, depth):
        if depth > RESOLVE_DEPTH:
            return False
        if isinstance(expr, ast.Constant):
            return expr.value is None
        if isinstance(expr, (ast.Name, ast.Attribute)):
            kind = self.resolve_expr(modname, expr, depth + 1)[0]
            return kind in ("class", "external", "alias", "unresolved", "typevar")
        if isinstance(expr, ast.Subscript):
            return self.type_like(modname, expr.value, depth + 1)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return self.type_like(modname, expr.left, depth + 1) and self.type_like(modname, expr.right, depth + 1)
        return False

    # -- classes -------------------------------------------------------------------------

    def base_target(self, modname, expr, depth=0):
        if depth > MAX_DEPTH:
            return None
        if isinstance(expr, ast.Subscript):
            return self.base_target(modname, expr.value, depth + 1)
        if isinstance(expr, (ast.Name, ast.Attribute)):
            target = self.resolve_expr(modname, expr)
            if target[0] == "alias":
                return self.base_target(target[1], target[2], depth + 1)
            return target
        return None

    def base_targets(self, key):
        cached = self.bases_cache.get(key)
        if cached is None:
            node = self.class_nodes[key]
            cached = [self.base_target(key[0], base) for base in node.bases]
            self.bases_cache[key] = cached
        return cached

    def class_bases(self, key):
        return dedupe(t[1] for t in self.base_targets(key) if t is not None and t[0] == "class" and t[1] != key)

    def mro(self, key):
        cached = self.mro_cache.get(key)
        if cached is not None:
            return cached
        if key in self.mro_active:
            return [key]
        self.mro_active.add(key)
        try:
            bases = self.class_bases(key)
            sequences = [list(self.mro(base)) for base in bases] + [list(bases)]
            merged = c3_merge(sequences)
            if merged is None or key in merged:
                merged = []
                for base in bases:
                    for item in self.mro(base):
                        if item not in merged and item != key:
                            merged.append(item)
            result = [key] + merged
        finally:
            self.mro_active.discard(key)
        self.mro_cache[key] = result
        return result

    def external_ancestors(self, key):
        found, seen, stack = set(), set(), [key]
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            for target in self.base_targets(current):
                if target is None:
                    continue
                if target[0] == "class":
                    stack.append(target[1])
                elif target[0] == "external":
                    found.add(normalize_external(target[1]))
        return found

    def is_abstract(self, key):
        seen = set()
        for current in self.mro(key):
            for name, entry in self.class_entries(current).items():
                if name in seen:
                    continue
                seen.add(name)
                if entry["abstract"]:
                    return True
        return False

    def find_method(self, key, name):
        for current in self.mro(key):
            entry = self.class_entries(current).get(name)
            if entry is not None:
                return (current, entry) if entry["kind"] == "method" else None
        return None

    def display(self, key):
        return self.canonical.get(key) or key[0] + "." + key[1]

    def class_parents(self, key):
        node = self.class_nodes[key]
        parents = [] if node.bases else ["object"]
        for target in self.base_targets(key):
            if target is None:
                continue
            if target[0] == "class":
                if target[1] != key:
                    parents.append(self.display(target[1]))
            elif target[0] == "external":
                parents.append(normalize_external(target[1]))
            elif target[0] == "unresolved":
                parents.append(target[1])
        for base in self.registered.get(key, []):
            parents.append(self.display(base))
        own = self.display(key)
        parents = [parent for parent in dedupe(parents) if parent != own]
        return parents if parents or not node.bases else ["object"]

    # -- publicity and canonical names ----------------------------------------------------

    def public_names(self, mod):
        if mod.all_names is not None:
            return list(mod.all_names)
        names = []
        for name in mod.order:
            if name.startswith("_"):
                continue
            kind = mod.bindings[name][0]
            if kind in ("class", "func", "assign") or (kind in ("import", "from") and name in mod.reexports):
                names.append(name)
        for source in mod.stars:
            names.extend(self.star_names(source))
        return dedupe(names)

    def compute_public(self):
        candidates = {}
        for modname in sorted(self.modules):
            if not is_public_module(modname):
                continue
            targets = []
            for name in self.public_names(self.modules[modname]):
                target = self.resolve_name(modname, name)
                targets.append((name, target))
                if target[0] == "class":
                    candidates.setdefault(target[1], set()).add(modname + "." + name)
            self.public_targets[modname] = targets
        for key in sorted(self.class_nodes, key=lambda k: (k[1].count("."), k)):
            modname, qualname = key
            # A class name that is also a module path would duplicate the module's type entry.
            options = [(fqn, fqn.rsplit(".", 1)[0]) for fqn in candidates.get(key, ()) if fqn not in self.file_modules]
            chosen = None
            if "." in qualname:
                outer_name, leaf = qualname.rsplit(".", 1)
                outer = (modname, outer_name)
                if outer in self.canonical and not leaf.startswith("_"):
                    chosen = (self.canonical[outer] + "." + leaf, self.canonical_module[outer])
                    options.extend((alias + "." + leaf, module) for alias, module in self.class_aliases.get(outer, []))
            elif is_public_module(modname) and not qualname.startswith("_"):
                chosen = (modname + "." + qualname, modname)
            if chosen is not None and chosen[0] in self.file_modules:
                chosen = None
            if chosen is None and options:
                chosen = min(options, key=lambda option: (option[0].count("."), option[0]))
            if chosen is None:
                continue
            self.canonical[key], self.canonical_module[key] = chosen
            self.class_aliases[key] = sorted(set(option for option in options if option[0] != chosen[0]))

    def compute_registrations(self):
        for modname in sorted(self.modules):
            for base_expr, sub_expr in self.modules[modname].registrations:
                base = self.resolve_expr(modname, base_expr)
                sub = self.resolve_expr(modname, sub_expr)
                if base[0] == "class" and sub[0] == "class" and base[1] != sub[1]:
                    parents = self.registered.setdefault(sub[1], [])
                    if base[1] not in parents:
                        parents.append(base[1])

    # -- rendering -----------------------------------------------------------------------

    def parse_annotation(self, text):
        if text in self.annotation_cache:
            return self.annotation_cache[text]
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                node = ast.parse(text.strip(), mode="eval").body
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            node = None
        self.annotation_cache[text] = node
        return node

    def render(self, modname, expr, self_type, scope=None):
        if expr is None:
            return ANY
        key = (modname, expr, self_type, scope)
        cached = self.render_cache.get(key)
        if cached is None:
            try:
                parts = dedupe(self._render(modname, expr, self_type, scope, 0))
            except RecursionError:
                parts = [ANY]
            cached = SEPARATOR.join(parts) if parts else ANY
            self.render_cache[key] = cached
        return cached

    def resolve_scoped(self, modname, expr, scope):
        """Resolves a name as seen from a class body: nested classes shadow module names."""
        if scope is None:
            return self.resolve_expr(modname, expr)
        if isinstance(expr, ast.Name):
            nested = (scope[0], scope[1] + "." + expr.id)
            if nested in self.class_nodes:
                return ("class", nested)
            return self.resolve_expr(modname, expr)
        if isinstance(expr, ast.Attribute):
            return self.resolve_attr(self.resolve_scoped(modname, expr.value, scope), expr.attr, 0)
        return UNKNOWN

    def _render(self, modname, expr, self_type, scope, depth):
        if expr is None or depth > MAX_DEPTH:
            return [ANY]
        if isinstance(expr, ast.Constant):
            if expr.value is None:
                return ["None"]
            if isinstance(expr.value, str):
                node = self.parse_annotation(expr.value)
                return [ANY] if node is None else self._render(modname, node, self_type, scope, depth + 1)
            return [ANY]
        if isinstance(expr, (ast.Name, ast.Attribute)):
            return self.render_target(self.resolve_scoped(modname, expr, scope), self_type, depth)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
            return self._render(modname, expr.left, self_type, scope, depth + 1) + self._render(
                modname, expr.right, self_type, scope, depth + 1
            )
        if isinstance(expr, ast.Subscript):
            if not isinstance(expr.value, (ast.Name, ast.Attribute)):
                return [ANY]
            origin = self.resolve_scoped(modname, expr.value, scope)
            args = subscript_args(expr.slice)
            if origin[0] == "external" and args:
                name = normalize_external(origin[1])
                if name in UNION_NAMES:
                    parts = []
                    for arg in args:
                        parts.extend(self._render(modname, arg, self_type, scope, depth + 1))
                    return parts or [ANY]
                if name in OPTIONAL_NAMES:
                    return self._render(modname, args[0], self_type, scope, depth + 1) + ["None"]
                if name in LITERAL_NAMES:
                    parts = []
                    for arg in args:
                        parts.extend(self.literal_types(modname, arg, scope, depth + 1))
                    return parts
                if name in UNWRAP_NAMES:
                    return self._render(modname, args[0], self_type, scope, depth + 1)
            return self.render_target(origin, self_type, depth)
        return [ANY]

    def literal_types(self, modname, expr, scope, depth):
        """Literal arguments are values: a string here is never a forward reference."""
        if isinstance(expr, ast.Constant):
            if expr.value is None:
                return ["None"]
            if type(expr.value) in (str, bytes, int, bool):
                return [type(expr.value).__name__]
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.UAdd, ast.USub)):
            if isinstance(expr.operand, ast.Constant) and type(expr.operand.value) is int:
                return ["int"]
        if isinstance(expr, ast.Attribute):
            owner = self.resolve_scoped(modname, expr.value, scope)
            if owner[0] == "class" and self.external_ancestors(owner[1]) & ENUM_NAMES:
                return [self.display(owner[1])]

        # Literal can contain other Literal types, including through type aliases.
        if isinstance(expr, (ast.Name, ast.Attribute)):
            target = self.resolve_scoped(modname, expr, scope)
            if target[0] == "alias" and isinstance(target[2], ast.Subscript):
                origin = self.resolve_expr(target[1], target[2].value)
                if origin[0] == "external" and origin[1] in LITERAL_NAMES:
                    return [t if t != ANY else "typing.Literal" for t in self.render_target(target, None, depth)]
        if isinstance(expr, ast.Subscript) and depth < MAX_DEPTH:
            origin = self.resolve_scoped(modname, expr.value, scope)
            if origin[0] == "external" and origin[1] in LITERAL_NAMES:
                return self._render(modname, expr, None, scope, depth)
        # An unknown value must not become Any, which would match every rule.
        return ["typing.Literal"]

    def render_target(self, target, self_type, depth):
        kind = target[0]
        if kind == "class":
            return [self.display(target[1])]
        if kind == "external":
            name = normalize_external(target[1])
            if name in SELF_NAMES:
                return [self_type] if self_type else [ANY]
            if name in UNION_NAMES or name in OPTIONAL_NAMES:
                return [ANY]
            return [name]
        if kind == "unresolved":
            return [target[1]]
        if kind == "alias":
            key = (target[1], target[2])
            if key in self.alias_active:
                return [ANY]
            self.alias_active.add(key)
            try:
                return self._render(target[1], target[2], self_type, None, depth + 1)
            finally:
                self.alias_active.discard(key)
        return [ANY]

    # -- members -------------------------------------------------------------------------

    def unquote(self, annotation):
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            return self.parse_annotation(annotation.value)
        return annotation

    def field_required(self, modname, annotation, scope, total):
        """Required/NotRequired override the declaring TypedDict's total, unlike Optional."""
        annotation = self.unquote(annotation)
        while isinstance(annotation, ast.Subscript):
            origin = self.resolve_scoped(modname, annotation.value, scope)
            if origin[0] != "external":
                break
            if origin[1] in REQUIRED_NAMES:
                return True
            if origin[1] in NOT_REQUIRED_NAMES:
                return False
            args = subscript_args(annotation.slice)
            if origin[1] not in FIELD_WRAPPERS or not args:
                break
            annotation = self.unquote(args[0])
        return total

    def typed_dict_fields(self, target):
        """Return ordered keyword fields, or None if the schema is not statically known."""
        if target in self.typed_dict_cache:
            return self.typed_dict_cache[target]
        self.typed_dict_cache[target] = None  # Break inheritance cycles.
        fields = {}
        if target[0] == "typed_dict":
            # Functional form: TypedDict("Options", {"key": Type}, total=False).
            modname, node, scope = target[1], target[2], None
            if len(node.args) != 2 or not isinstance(node.args[1], ast.Dict):
                return None
            keys = node.args[1].keys
            if not all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in keys):
                return None
            annotations = [(k.value, v) for k, v in zip(keys, node.args[1].values)]
        elif target[0] == "class":
            scope = target[1]
            modname, node = scope[0], self.class_nodes[scope]
            typed = False
            for base in self.base_targets(scope):
                if base is None:
                    return None
                if base[0] == "external" and base[1] in GENERIC_NAMES:
                    continue
                if base[0] != "external" or base[1] not in TYPED_DICT_NAMES:
                    inherited = self.typed_dict_fields(base)
                    if inherited is None:
                        return None
                    fields.update(inherited)
                typed = True
            if not typed:
                return None
            annotations = [
                (stmt.target.id, stmt.annotation)
                for stmt in block_statements(node.body)
                if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
            ]
        else:
            return None
        total = True
        for keyword in node.keywords:
            if keyword.arg is None:
                return None
            if keyword.arg == "total":
                total = bool_constant(keyword.value)
                if total is None:
                    return None
        for name, annotation in annotations:
            required = self.field_required(modname, annotation, scope, total)
            fields[name] = (self.render(modname, annotation, None, scope), not required)
        self.typed_dict_cache[target] = fields
        return fields

    def unpacked_keywords(self, modname, annotation, scope):
        annotation = self.unquote(annotation)
        if not isinstance(annotation, ast.Subscript):
            return None
        origin = self.resolve_scoped(modname, annotation.value, scope)
        if origin[0] != "external" or origin[1] not in UNPACK_NAMES:
            return None
        # A generic specialization such as RequestParams[T] has the same keys.
        expr = self.unquote(annotation.slice)
        if isinstance(expr, ast.Subscript):
            expr = expr.value
        target = self.resolve_scoped(modname, expr, scope)
        if target[0] == "alias":
            target = self.base_target(target[1], target[2])
        return self.typed_dict_fields(target) if target else None

    def signature(self, node, drop_first, modname, self_type, scope):
        args = node.args
        positional = list(getattr(args, "posonlyargs", [])) + list(args.args)
        first_default = len(positional) - len(args.defaults)
        entries = [(arg, index >= first_default, False) for index, arg in enumerate(positional)]
        if drop_first and entries:
            entries = entries[1:]
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            entries.append((arg, default is not None, True))
        parameters = [self.render(modname, arg.annotation, self_type, scope) for arg, _, _ in entries]
        details = [{"name": arg.arg, "optional": optional, "keywordOnly": keyword} for arg, optional, keyword in entries]
        open_keywords = False
        if args.kwarg is not None:
            fields = self.unpacked_keywords(modname, args.kwarg.annotation, scope)
            if fields is None:
                open_keywords = True
            else:
                for name, (declared, optional) in fields.items():
                    parameters.append(declared)
                    details.append({"name": name, "optional": optional, "keywordOnly": True})
        return parameters, details, args.vararg is not None, open_keywords

    def member(self, owner, declared_by, name, kind, static, node, drop_first, scope, self_type, returns=None):
        """Builds a member; scope is the declaring class key, or the declaring module name for functions."""
        if isinstance(scope, tuple):
            modname, class_scope = scope[0], scope
        else:
            modname, class_scope = scope, None
        parameters, details, variadic, open_keywords = self.signature(node, drop_first, modname, self_type, class_scope)
        if returns is None:
            returns = self.render(modname, node.returns, self_type, class_scope)
        return {
            "owner": owner,
            "declaredBy": declared_by,
            "name": name,
            "kind": kind,
            "static": static,
            "returnType": returns,
            "parameters": parameters,
            "parameterDetails": details,
            "variadic": variadic,
            "variadicKeywords": open_keywords,
        }

    def dataclass_options(self, key):
        for decorator in self.class_nodes[key].decorator_list:
            if terminal_name(decorator) == "dataclass":
                options = {"init": True, "kw_only": False}
                if isinstance(decorator, ast.Call):
                    for keyword in decorator.keywords:
                        value = bool_constant(keyword.value)
                        if keyword.arg in options and value is not None:
                            options[keyword.arg] = value
                return options
        return None

    def is_namedtuple(self, key):
        return any(
            t is not None and t[0] == "external" and normalize_external(t[1]) in NAMEDTUPLE_NAMES
            for t in self.base_targets(key)
        )

    def generated_fields(self, key):
        """Fields of a dataclass or NamedTuple __init__, as (class key, name, annotation, optional, keyword-only)."""
        sources = [key] if self.is_namedtuple(key) else [k for k in reversed(self.mro(key)) if self.dataclass_options(k)]
        fields = {}
        for source in sources:
            options = self.dataclass_options(source) or {"kw_only": False}
            keyword_mode = options["kw_only"]
            for stmt in block_statements(self.class_nodes[source].body):
                if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)):
                    continue
                head = annotation_head(stmt.annotation)
                if head == "ClassVar":
                    continue
                if head == "KW_ONLY":
                    keyword_mode = True
                    continue
                optional, keyword, init = stmt.value is not None, keyword_mode, True
                value = stmt.value
                if isinstance(value, ast.Call) and terminal_name(value.func) == "field":
                    optional = False
                    for item in value.keywords:
                        if item.arg in ("default", "default_factory"):
                            optional = True
                        elif item.arg == "init" and bool_constant(item.value) is False:
                            init = False
                        elif item.arg == "kw_only" and bool_constant(item.value) is not None:
                            keyword = bool_constant(item.value)
                fields[stmt.target.id] = (source, stmt.target.id, stmt.annotation, optional, keyword, init)
        ordered = [f for f in fields.values() if f[5] and not f[4]] + [f for f in fields.values() if f[5] and f[4]]
        return [f[:5] for f in ordered]

    def generated_constructor(self, owner, declared_by, fields):
        return {
            "owner": owner,
            "declaredBy": declared_by,
            "name": "<init>",
            "kind": "constructor",
            "static": False,
            "returnType": owner,
            "parameters": [self.render(scope[0], annotation, owner, scope) for scope, _, annotation, _, _ in fields],
            "parameterDetails": [
                {"name": name, "optional": optional, "keywordOnly": keyword} for _, name, _, optional, keyword in fields
            ],
            "variadic": False,
        }

    def constructors(self, key, owner):
        order = self.mro(key)
        for current in order:
            entry = self.class_entries(current).get("__init__")
            if entry is not None and entry["kind"] == "method":
                declared = self.display(current)
                return [
                    self.member(owner, declared, "<init>", "constructor", False, node, True, current, owner, owner)
                    for node in entry["defs"]
                ]
            options = self.dataclass_options(current)
            if (options is not None and options["init"]) or self.is_namedtuple(current):
                return [self.generated_constructor(owner, self.display(current), self.generated_fields(current))]
        for current in order:
            entry = self.class_entries(current).get("__new__")
            if entry is not None and entry["kind"] == "method":
                declared = self.display(current)
                return [
                    self.member(owner, declared, "<init>", "constructor", False, node, True, current, owner, owner)
                    for node in entry["defs"]
                ]
        return [self.generated_constructor(owner, owner, [])]

    def class_members(self, key, abstract):
        owner = self.display(key)
        winners = {}
        for current in self.mro(key):
            for name, entry in self.class_entries(current).items():
                winners.setdefault(name, (current, entry))
        members = []
        for name in sorted(winners):
            current, entry = winners[name]
            if name.startswith("_") or entry["kind"] != "method":
                continue
            static = entry["static"] or entry["classmethod"]
            declared = self.display(current)
            for node in entry["defs"]:
                members.append(
                    self.member(owner, declared, name, "method", static, node, not entry["static"], current, owner)
                )
        constructors = self.constructors(key, owner)
        if abstract:
            for constructor in constructors:
                constructor["exclusion"] = ABSTRACT_EXCLUSION
        return members + constructors

    def module_members(self, modname, name, target):
        if target[0] == "func":
            return [
                self.member(modname, target[1], name, "function", True, node, False, target[1], None)
                for node in target[2].defs
            ]
        if target[0] == "bound":
            found = self.find_method(target[1], target[2])
            if found is None:
                return []
            current, entry = found
            # Instance methods fetched from the class itself keep their explicit self parameter.
            drop_first = entry["classmethod"] or (not entry["static"] and target[3])
            self_type = self.display(target[1])
            return [
                self.member(modname, self.display(current), name, "function", True, node, drop_first, current, self_type)
                for node in entry["defs"]
            ]
        return []

    def direct_members(self, module_types, unresolved_aliases):
        """Qualified calls can reach definitions omitted by __all__ or a stub.

        Keep this evidence separate from the export table used for star imports.
        A stub's function signatures always win, including its overloads.
        """
        members, siblings = [], {}
        for modname in module_types:
            mod = self.modules.get(modname)
            if mod is None:
                continue
            if mod.all_names is not None:
                for name, binding in mod.bindings.items():
                    if binding[0] == "func" and not name.startswith("_") and name not in mod.all_names:
                        members.extend(self.module_members(modname, name, self.resolve_name(modname, name)))

            path = self.table[modname].source()
            if path.endswith(".pyi") and path[:-1] in self.files:
                source = self.parse_module(modname, path[:-1], required=False)
                if source is not None:
                    siblings[modname] = source

        if siblings:
            # Resolve annotations against the implementation's own imports, without
            # changing how the primary analyzer resolves stub types or re-exports.
            implementation = Analyzer(self.files, self.table, self.namespaces)
            implementation.modules = {**self.modules, **siblings}
            implementation.index_bindings()
            for modname, mod in siblings.items():
                stub = self.modules[modname]
                exports = set(implementation.public_names(mod))
                for name, binding in mod.bindings.items():
                    if name.startswith("_"):
                        continue
                    # A variable annotation (e.g. MGF1: MaskFunction) is not a signature.
                    if name in stub.bindings and stub.bindings[name][0] != "var":
                        continue
                    if self.resolve_name(modname, name)[0] in ("func", "bound", "class"):
                        continue
                    target = implementation.resolve_name(modname, name)
                    if binding[0] == "func":
                        members.extend(implementation.module_members(modname, name, target))
                    elif name in exports and target[0] == "external":
                        unresolved_aliases[modname + "." + name] = target[1]
        return members

    # -- assembly ------------------------------------------------------------------------

    def build(self):
        self.parse_all()
        self.compute_registrations()
        self.compute_public()

        types, members, unresolved = [], [], set()
        for key in sorted(self.class_nodes):
            canonical = self.canonical.get(key)
            if canonical is None or not self.in_namespaces(self.canonical_module[key]):
                continue
            abstract = self.is_abstract(key)
            ancestors = self.external_ancestors(key)
            types.append(
                {
                    "name": canonical,
                    "namespace": self.canonical_module[key],
                    "abstract": abstract,
                    "interface": bool(ancestors & PROTOCOL_NAMES),
                    "enum": bool(ancestors & ENUM_NAMES),
                    "module": False,
                }
            )
            members.extend(self.class_members(key, abstract))

        module_types, unresolved_aliases = [], {}
        for modname in sorted(self.file_modules):
            if not is_public_module(modname) or not self.in_namespaces(modname):
                continue
            module_types.append(modname)
            types.append(
                {"name": modname, "namespace": modname, "abstract": False, "interface": False, "enum": False, "module": True}
            )
            for name, target in self.public_targets.get(modname, []):
                if target[0] == "unresolved":
                    unresolved.add(modname + "." + name)
                elif target[0] == "external":
                    unresolved_aliases[modname + "." + name] = target[1]
                else:
                    members.extend(self.module_members(modname, name, target))

        members = unique_members(members)
        direct = unique_members(self.direct_members(module_types, unresolved_aliases))
        types.sort(key=lambda t: (t["name"], t["module"]))

        display_index = {}
        for key in self.class_nodes:
            display_index.setdefault(self.display(key), key)
        aliases = {}
        for key, entries in self.class_aliases.items():
            canonical = self.canonical[key]
            for alias, alias_module in entries:
                if is_public_module(alias_module) and (
                    self.in_namespaces(alias_module) or self.in_namespaces(self.canonical_module[key])
                ):
                    aliases[alias] = canonical

        hierarchy = {}
        for modname in module_types:
            hierarchy[modname] = []
        for item in types:
            self.add_hierarchy(hierarchy, item["name"], display_index)
        for item in members + direct:
            for value in [item["owner"], item["declaredBy"], item["returnType"]] + item["parameters"]:
                for part in value.split(SEPARATOR):
                    self.add_hierarchy(hierarchy, part, display_index)
        for target in aliases.values():
            self.add_hierarchy(hierarchy, target, display_index)
        break_cycles(hierarchy)

        symbols = set(self.display(key) for key in self.class_nodes)
        symbols.update(name for name in self.file_modules if is_public_module(name))

        opaque = sorted(
            name
            for name, entry in self.table.items()
            if entry.compiled and entry.source() is None and self.in_namespaces(name)
        )
        return {
            "modules": sorted(self.file_modules),
            "opaqueModules": opaque,
            "unresolved": sorted(unresolved),
            "unresolvedAliases": dict(sorted(unresolved_aliases.items())),
            "types": types,
            "members": members,
            "directMembers": direct,
            "hierarchy": dict((key, hierarchy[key]) for key in sorted(hierarchy)),
            "aliases": dict((key, aliases[key]) for key in sorted(aliases)),
            "symbols": sorted(symbols),
        }

    def add_hierarchy(self, hierarchy, name, display_index):
        pending = [name]
        while pending:
            current = pending.pop()
            if current in hierarchy:
                continue
            key = display_index.get(current)
            parents = self.class_parents(key) if key is not None else []
            hierarchy[current] = parents
            pending.extend(reversed(parents))


def c3_merge(sequences):
    sequences = [list(s) for s in sequences if s]
    result = []
    while sequences:
        for sequence in sequences:
            head = sequence[0]
            if not any(head in other[1:] for other in sequences):
                break
        else:
            return None
        result.append(head)
        sequences = [s[1:] if s[0] == head else s for s in sequences]
        sequences = [s for s in sequences if s]
    return result


def break_cycles(hierarchy):
    state = {}
    for start in sorted(hierarchy):
        if state.get(start):
            continue
        state[start] = 1
        stack = [(start, iter(list(hierarchy[start])))]
        while stack:
            node, parents = stack[-1]
            descended = False
            for parent in parents:
                status = state.get(parent, 0)
                if status == 1:
                    hierarchy[node].remove(parent)
                elif status == 0 and parent in hierarchy:
                    state[parent] = 1
                    stack.append((parent, iter(list(hierarchy[parent]))))
                    descended = True
                    break
            if not descended:
                state[node] = 2
                stack.pop()


def unique_members(members):
    unique = {json.dumps(item, sort_keys=True): item for item in members}
    return sorted(unique.values(), key=member_sort_key)


def member_sort_key(item):
    return (
        item["owner"],
        item["name"],
        ",".join(item["parameters"]),
        item["kind"],
        item["returnType"],
        item["declaredBy"],
        json.dumps(item["parameterDetails"], sort_keys=True),
        item["variadic"],
        item.get("variadicKeywords", False),
        item.get("exclusion", ""),
    )


# ---------------------------------------------------------------------------------------
# Entry point


def load_request(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            request = json.load(handle)
    except (OSError, ValueError) as exc:
        fail("cannot read request %s: %s" % (path, exc))
    if not isinstance(request, dict):
        fail("request must be a JSON object")
    archive, fmt, namespaces = request.get("archive"), request.get("format"), request.get("namespaces")
    if not isinstance(archive, str) or not archive:
        fail("request.archive must be a non-empty string")
    if fmt not in FORMATS:
        fail("request.format must be one of %s" % ", ".join(FORMATS))
    if not isinstance(namespaces, list) or not namespaces:
        fail("request.namespaces must be a non-empty list")
    checked = []
    for item in namespaces:
        if not isinstance(item, dict):
            fail("each namespace must be an object")
        name, recursive = item.get("name"), item.get("recursive", False)
        if not isinstance(name, str) or not name or not all(p.isidentifier() for p in name.split(".")):
            fail("invalid namespace name %r" % (name,))
        if not isinstance(recursive, bool):
            fail("namespace %s: recursive must be a boolean" % name)
        checked.append({"name": name, "recursive": recursive})
    return archive, fmt, checked


def read_archive(archive, fmt):
    if fmt == "directory":
        if not os.path.isdir(archive):
            fail("%s is not a directory" % archive)
        return read_directory(archive)
    if not os.path.isfile(archive):
        fail("%s is not a file" % archive)
    if zipfile.is_zipfile(archive):
        return read_zip(archive)
    if fmt == "sdist":
        return read_tar(archive)
    fail("%s is not a wheel (zip) archive" % archive)


def inventory(request_path):
    archive, fmt, namespaces = load_request(request_path)
    files = read_archive(archive, fmt)
    namespace_tops = set(n["name"].split(".", 1)[0] for n in namespaces)
    table, metadata_path = plan(files, fmt, namespace_tops)

    name = version = None
    if metadata_path is not None:
        name, version = parse_metadata(load(files, metadata_path))
    if fmt != "directory" and (not name or not version):
        what = "*.dist-info/METADATA" if fmt == "wheel" else "PKG-INFO"
        fail("%s lacks distribution metadata (%s with Name and Version)" % (archive, what))

    analyzer = Analyzer(files, table, namespaces)
    missing = [n["name"] for n in namespaces if not any(in_namespace(n, m) for m in table)]
    if len(missing) == len(namespaces):
        fail("no modules of the requested namespaces (%s) were found in %s" % (", ".join(missing), archive))
    for namespace in missing:
        warn("namespace %s was not found in %s" % (namespace, archive))

    result = {
        "distribution": {"name": name, "version": version},
        "pythonVersion": "%d.%d.%d" % sys.version_info[:3],
        "namespaces": namespaces,
    }
    result.update(analyzer.build())
    return result


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: inventory.py <request.json> <output.json>\n")
        return 2
    sys.setrecursionlimit(max(sys.getrecursionlimit(), 5000))
    try:
        result = inventory(argv[1])
        text = json.dumps(result, indent=2, ensure_ascii=True) + "\n"
        temporary = "%s.tmp-%d" % (argv[2], os.getpid())
        try:
            with open(temporary, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(temporary, argv[2])
        except OSError as exc:
            if os.path.exists(temporary):
                os.remove(temporary)
            fail("cannot write %s: %s" % (argv[2], exc))
    except InventoryError as exc:
        sys.stderr.write("inventory: error: %s\n" % exc)
        return 1
    except Exception as exc:  # pragma: no cover - defensive: report instead of a partial result
        import traceback

        traceback.print_exc(file=sys.stderr)
        sys.stderr.write("inventory: error: internal failure: %s\n" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

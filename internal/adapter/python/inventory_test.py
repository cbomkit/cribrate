"""End-to-end tests for inventory.py.

Run from the repository root:
    python3 -m unittest discover -s internal/adapter/python -p 'inventory_test.py' -v
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "inventory.py")

METADATA = "Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\n\n"

PKG = {
    "pkg/__init__.py": """
        from pkg.shapes import Circle, Shape
        from pkg._impl import Engine
        from pkg import _native as native
        from pkg import _other

        __all__ = ["Circle", "Shape", "Engine", "make", "Thing", "VERSION", "helper"]

        make = native.make
        Thing = _other.Thing
        VERSION = "1.0"

        def helper(x: int, *args, flag: bool = False, **kwargs) -> "Circle":
            pass
    """,
    "pkg/shapes.py": """
        import abc
        import typing
        from typing import overload, Optional
        from pkg.base import Base
        from pkg import utils

        class Shape(Base):
            def __init__(self, name: str, scale: float = 1.0, *, color: Optional[str] = None) -> None:
                pass

            def area(self) -> float:
                pass

            @classmethod
            def unit(cls, size: int) -> "Shape":
                pass

            @staticmethod
            def parse(text: str, strict: bool = True) -> "typing.Optional[Shape]":
                pass

            @property
            def label(self) -> str:
                pass

            @label.setter
            def label(self, value: str) -> None:
                pass

            @overload
            def scale(self, factor: int) -> "Shape": ...
            @overload
            def scale(self, factor: float, around: utils.Buffer) -> "Shape": ...
            def scale(self, factor, around=None):
                pass

            def _private(self) -> None:
                pass

            def __repr__(self) -> str:
                pass

            def clone(self) -> typing.Self:
                pass

        class Circle(Shape):
            def area(self) -> float:
                pass

            def write(self, data: utils.Buffer, sizes: typing.List[int], meta: "dict[str, int]") -> None:
                pass
    """,
    "pkg/base.py": """
        class Base:
            def describe(self, verbose: bool = False) -> str:
                pass

            def _hidden(self) -> None:
                pass
    """,
    "pkg/utils.py": """
        import sys
        import typing

        if sys.version_info >= (3, 9):
            Buffer = typing.Union[bytes, bytearray, memoryview]
        else:
            Buffer = bytes

        T = typing.TypeVar("T")

        def identity(value: T) -> T:
            pass
    """,
    "pkg/hashes.py": """
        import abc
        from pkg import _native

        __all__ = ["HashAlgorithm", "SHA256", "Partial", "HashContext", "Hash", "Context"]

        class HashAlgorithm(metaclass=abc.ABCMeta):
            @property
            @abc.abstractmethod
            def name(self) -> str:
                pass

            @property
            @abc.abstractmethod
            def digest_size(self) -> int:
                pass

            @abc.abstractmethod
            def reset(self) -> None:
                pass

        class SHA256(HashAlgorithm):
            name = "sha256"
            digest_size: int = 32

            def reset(self) -> None:
                pass

        class Partial(HashAlgorithm):
            name: str

            def reset(self) -> None:
                pass

        class HashContext(abc.ABC):
            @abc.abstractmethod
            def update(self, data: bytes) -> None:
                pass

        Hash = _native.Hash
        HashContext.register(Hash)

        @HashContext.register
        class Context:
            def update(self, data: bytes) -> None:
                pass
    """,
    "pkg/kinds.py": """
        import enum
        import typing
        from typing import Protocol

        class Color(enum.Enum):
            RED = 1

        class Level(enum.IntEnum):
            LOW = 1

        class SubColor(Color):
            pass

        class Readable(Protocol):
            def read(self, size: int = -1) -> bytes:
                ...

        class Box(typing.Generic[typing.TypeVar("T")]):
            pass
    """,
    "pkg/_impl.py": """
        class Engine:
            def __new__(cls, power: int):
                pass

            def start(self) -> "Engine":
                pass

        class Hidden:
            pass
    """,
    "pkg/public.py": """
        from pkg._impl import Engine as Engine
        from pkg.shapes import Circle
    """,
    "pkg/again.py": """
        from pkg._impl import Engine

        __all__ = ["Engine", "make"]

        from pkg._native import make
    """,
    "pkg/_native.pyi": """
        from pkg import hashes
        from pkg.utils import Buffer

        class Hash(hashes.HashContext):
            def __init__(self, algorithm: hashes.HashAlgorithm) -> None: ...
            def update(self, data: Buffer) -> None: ...

        def make(size: int, label: str | None = None) -> Hash: ...
    """,
    "pkg/_native.abi3.so": b"\x7fELF fake",
    "pkg/_other.abi3.so": b"\x7fELF fake",
    "pkg/sub/__init__.py": """
        class Hidden:
            def method(self) -> None:
                pass

        def function() -> None:
            pass
    """,
    "pkg/bad_outside_branches.py": """
        try:
            from pkg._other import Missing
        except ImportError:
            from pkg.base import Base as Missing

        if True:
            from pkg.base import Base as First
        else:
            from pkg.kinds import Color as First

        __all__ = ["Missing", "First"]
    """,
    "pkg-1.0.dist-info/METADATA": METADATA,
    "pkg-1.0.dist-info/RECORD": "",
}


def source(content):
    if isinstance(content, bytes):
        return content
    return textwrap.dedent(content).lstrip("\n").encode("utf-8")


def build_wheel(path, files):
    with zipfile.ZipFile(path, "w") as archive:
        for name in sorted(files):
            archive.writestr(name, source(files[name]))
    return path


def build_sdist(path, files):
    with tarfile.open(path, "w:gz") as archive:
        for name in sorted(files):
            data = source(files[name])
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            archive.addfile(info, io.BytesIO(data))
    return path


def run_script(archive, fmt, namespaces, directory, name):
    request = os.path.join(directory, name + ".request.json")
    output = os.path.join(directory, name)
    with open(request, "w") as handle:
        json.dump({"archive": archive, "format": fmt, "namespaces": namespaces}, handle)
    process = subprocess.run([sys.executable, "-I", "-S", SCRIPT, request, output], capture_output=True, text=True)
    return process, output


class InventoryTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="inventory-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_inventory(self, archive, fmt="wheel", namespaces=None, name="out.json"):
        if namespaces is None:
            namespaces = [{"name": "pkg", "recursive": True}]
        return run_script(archive, fmt, namespaces, self.tmp, name)

    def inventory(self, archive, fmt="wheel", namespaces=None):
        process, output = self.run_inventory(archive, fmt, namespaces)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stdout, "")
        with open(output) as handle:
            return json.load(handle)

    def fail_inventory(self, archive, fmt="wheel", namespaces=None):
        process, output = self.run_inventory(archive, fmt, namespaces)
        self.assertNotEqual(process.returncode, 0)
        self.assertFalse(os.path.exists(output))
        return process.stderr

    def wheel(self, files=None, name="pkg-1.0-py3-none-any.whl"):
        return build_wheel(os.path.join(self.tmp, name), PKG if files is None else files)


class Index(object):
    def __init__(self, data):
        self.data = data
        self.types = dict((t["name"], t) for t in data["types"])

    def members(self, owner, name=None):
        return [m for m in self.data["members"] if m["owner"] == owner and (name is None or m["name"] == name)]

    def member(self, owner, name):
        found = self.members(owner, name)
        if len(found) != 1:
            raise AssertionError("expected one %s.%s, found %d" % (owner, name, len(found)))
        return found[0]


class WheelInventoryTest(InventoryTestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = tempfile.mkdtemp(prefix="inventory-shared-")
        archive = build_wheel(os.path.join(cls.shared, "pkg-1.0-py3-none-any.whl"), PKG)
        process, output = run_script(archive, "wheel", [{"name": "pkg", "recursive": True}], cls.shared, "out.json")
        if process.returncode != 0:
            raise AssertionError(process.stderr)
        with open(output) as handle:
            cls.index = Index(json.load(handle))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.shared, ignore_errors=True)

    def test_header(self):
        data = self.index.data
        self.assertEqual(data["distribution"], {"name": "pkg", "version": "1.0"})
        self.assertEqual(data["pythonVersion"], "%d.%d.%d" % sys.version_info[:3])
        self.assertEqual(data["namespaces"], [{"name": "pkg", "recursive": True}])

    def test_modules_opaque_and_unresolved(self):
        data = self.index.data
        self.assertIn("pkg", data["modules"])
        self.assertIn("pkg._native", data["modules"])
        self.assertIn("pkg._other", data["modules"])
        self.assertIn("pkg.sub", data["modules"])
        self.assertEqual(data["modules"], sorted(data["modules"]))
        self.assertEqual(data["opaqueModules"], ["pkg._other"])
        self.assertIn("pkg.Thing", data["unresolved"])
        self.assertNotIn("pkg.VERSION", data["unresolved"])
        self.assertNotIn("pkg.make", data["unresolved"])

    def test_constructor_and_inherited_method(self):
        index = self.index
        init = index.member("pkg.shapes.Circle", "<init>")
        self.assertEqual(init["declaredBy"], "pkg.shapes.Shape")
        self.assertEqual(init["kind"], "constructor")
        self.assertFalse(init["static"])
        self.assertEqual(init["returnType"], "pkg.shapes.Circle")
        self.assertEqual(init["parameters"], ["str", "float", "str | None"])
        self.assertEqual(
            init["parameterDetails"],
            [
                {"name": "name", "optional": False, "keywordOnly": False},
                {"name": "scale", "optional": True, "keywordOnly": False},
                {"name": "color", "optional": True, "keywordOnly": True},
            ],
        )
        self.assertNotIn("exclusion", init)
        describe = index.member("pkg.shapes.Circle", "describe")
        self.assertEqual(describe["declaredBy"], "pkg.base.Base")
        self.assertEqual(describe["parameters"], ["bool"])
        self.assertEqual(index.member("pkg.shapes.Circle", "area")["declaredBy"], "pkg.shapes.Circle")
        self.assertEqual(index.data["hierarchy"]["pkg.shapes.Circle"], ["pkg.shapes.Shape"])
        self.assertEqual(index.data["hierarchy"]["pkg.shapes.Shape"], ["pkg.base.Base"])
        self.assertEqual(index.data["hierarchy"]["pkg.base.Base"], ["object"])
        self.assertEqual(index.data["hierarchy"]["object"], [])

    def test_method_kinds(self):
        index = self.index
        unit = index.member("pkg.shapes.Shape", "unit")
        self.assertTrue(unit["static"])
        self.assertEqual(unit["parameters"], ["int"])
        self.assertEqual(unit["returnType"], "pkg.shapes.Shape")
        parse = index.member("pkg.shapes.Shape", "parse")
        self.assertTrue(parse["static"])
        self.assertEqual([d["name"] for d in parse["parameterDetails"]], ["text", "strict"])
        self.assertEqual(parse["returnType"], "pkg.shapes.Shape | None")
        area = index.member("pkg.shapes.Shape", "area")
        self.assertFalse(area["static"])
        self.assertEqual(area["parameters"], [])
        self.assertEqual(index.member("pkg.shapes.Circle", "clone")["returnType"], "pkg.shapes.Circle")
        names = set(m["name"] for m in index.members("pkg.shapes.Shape"))
        self.assertNotIn("label", names)
        self.assertNotIn("_private", names)
        self.assertNotIn("__repr__", names)
        self.assertNotIn("_hidden", names)

    def test_overloads(self):
        overloads = self.index.members("pkg.shapes.Shape", "scale")
        self.assertEqual(
            sorted(m["parameters"] for m in overloads),
            [["float", "bytes | bytearray | memoryview"], ["int"]],
        )
        self.assertTrue(all(m["returnType"] == "pkg.shapes.Shape" for m in overloads))

    def test_type_rendering(self):
        write = self.index.member("pkg.shapes.Circle", "write")
        self.assertEqual(write["parameters"], ["bytes | bytearray | memoryview", "list", "dict"])
        self.assertEqual(write["returnType"], "None")
        identity = self.index.member("pkg.utils", "identity")
        self.assertEqual(identity["parameters"], ["typing.Any"])
        self.assertEqual(identity["returnType"], "typing.Any")

    def test_abstract_and_overrides(self):
        index = self.index
        self.assertTrue(index.types["pkg.hashes.HashAlgorithm"]["abstract"])
        self.assertFalse(index.types["pkg.hashes.SHA256"]["abstract"])
        self.assertTrue(index.types["pkg.hashes.Partial"]["abstract"])
        sha = index.member("pkg.hashes.SHA256", "<init>")
        self.assertEqual(sha["parameters"], [])
        self.assertEqual(sha["declaredBy"], "pkg.hashes.SHA256")
        self.assertNotIn("exclusion", sha)
        abstract_init = index.member("pkg.hashes.HashAlgorithm", "<init>")
        self.assertEqual(abstract_init["exclusion"], "Abstract types cannot be constructed directly")
        self.assertEqual(index.data["hierarchy"]["pkg.hashes.SHA256"], ["pkg.hashes.HashAlgorithm"])
        self.assertEqual(index.data["hierarchy"]["pkg.hashes.HashAlgorithm"], ["object"])
        self.assertEqual(index.data["hierarchy"]["pkg.hashes.HashContext"], ["abc.ABC"])
        self.assertEqual(index.data["hierarchy"]["abc.ABC"], [])

    def test_enum_and_protocol(self):
        types = self.index.types
        self.assertTrue(types["pkg.kinds.Color"]["enum"])
        self.assertTrue(types["pkg.kinds.Level"]["enum"])
        self.assertTrue(types["pkg.kinds.SubColor"]["enum"])
        self.assertFalse(types["pkg.kinds.Color"]["interface"])
        self.assertTrue(types["pkg.kinds.Readable"]["interface"])
        self.assertFalse(types["pkg.kinds.Readable"]["enum"])
        self.assertEqual(self.index.data["hierarchy"]["pkg.kinds.Color"], ["enum.Enum"])
        self.assertEqual(self.index.data["hierarchy"]["pkg.kinds.Readable"], ["typing.Protocol"])
        self.assertEqual(self.index.data["hierarchy"]["pkg.kinds.Box"], ["typing.Generic"])
        self.assertEqual(self.index.member("pkg.kinds.Readable", "read")["parameterDetails"][0]["optional"], True)

    def test_reexports_and_aliases(self):
        data = self.index.data
        self.assertEqual(data["aliases"]["pkg.Circle"], "pkg.shapes.Circle")
        self.assertEqual(data["aliases"]["pkg.Shape"], "pkg.shapes.Shape")
        # `from X import Y` without __all__ or `as Y` is not a re-export.
        self.assertNotIn("pkg.public.Circle", data["aliases"])
        self.assertNotIn("pkg.shapes.Base", data["aliases"])
        for alias in data["aliases"]:
            self.assertNotIn(alias, self.index.types)

    def test_private_class_gets_public_canonical_name(self):
        index = self.index
        self.assertIn("pkg.Engine", index.types)
        self.assertEqual(index.types["pkg.Engine"]["namespace"], "pkg")
        self.assertNotIn("pkg._impl.Engine", index.types)
        self.assertEqual(index.data["aliases"]["pkg.again.Engine"], "pkg.Engine")
        self.assertEqual(index.data["aliases"]["pkg.public.Engine"], "pkg.Engine")
        init = index.member("pkg.Engine", "<init>")
        self.assertEqual(init["parameters"], ["int"])
        self.assertEqual(init["declaredBy"], "pkg.Engine")
        self.assertEqual(index.member("pkg.Engine", "start")["returnType"], "pkg.Engine")
        self.assertNotIn("pkg._impl.Hidden", index.types)
        self.assertIn("pkg._impl.Hidden", index.data["symbols"])
        self.assertIn("pkg.Engine", index.data["symbols"])

    def test_stub_backed_reexports(self):
        index = self.index
        self.assertIn("pkg.hashes.Hash", index.types)
        self.assertEqual(index.data["hierarchy"]["pkg.hashes.Hash"], ["pkg.hashes.HashContext"])
        hash_init = index.member("pkg.hashes.Hash", "<init>")
        self.assertEqual(hash_init["parameters"], ["pkg.hashes.HashAlgorithm"])
        make = index.member("pkg", "make")
        self.assertEqual(make["kind"], "function")
        self.assertTrue(make["static"])
        self.assertEqual(make["declaredBy"], "pkg._native")
        self.assertEqual(make["parameters"], ["int", "str | None"])
        self.assertEqual(make["returnType"], "pkg.hashes.Hash")
        self.assertEqual(index.data["hierarchy"]["pkg._native"], [])
        self.assertEqual(index.member("pkg.again", "make")["declaredBy"], "pkg._native")
        self.assertNotIn("pkg.make", index.data["aliases"])

    def test_register(self):
        hierarchy = self.index.data["hierarchy"]
        self.assertEqual(hierarchy["pkg.hashes.Context"], ["object", "pkg.hashes.HashContext"])
        self.assertFalse(self.index.types["pkg.hashes.Context"]["abstract"])
        self.assertEqual([m["name"] for m in self.index.members("pkg.hashes.Context")], ["<init>", "update"])

    def test_module_functions(self):
        index = self.index
        self.assertTrue(index.types["pkg"]["module"])
        self.assertEqual(index.types["pkg"]["namespace"], "pkg")
        self.assertEqual(index.data["hierarchy"]["pkg"], [])
        helper = index.member("pkg", "helper")
        self.assertTrue(helper["variadic"])
        self.assertEqual(helper["parameters"], ["int", "bool"])
        self.assertEqual(helper["returnType"], "pkg.shapes.Circle")
        self.assertEqual(
            helper["parameterDetails"],
            [
                {"name": "x", "optional": False, "keywordOnly": False},
                {"name": "flag", "optional": True, "keywordOnly": True},
            ],
        )
        self.assertFalse(index.member("pkg.shapes.Shape", "area")["variadic"])
        self.assertNotIn("pkg._native", index.types)
        self.assertIn("pkg.sub", index.types)
        self.assertEqual(index.member("pkg.sub", "function")["declaredBy"], "pkg.sub")

    def test_conditional_bindings(self):
        data = self.index.data
        self.assertEqual(data["aliases"]["pkg.bad_outside_branches.Missing"], "pkg.base.Base")
        self.assertEqual(data["aliases"]["pkg.bad_outside_branches.First"], "pkg.base.Base")
        self.assertNotIn("pkg.bad_outside_branches.Missing", data["unresolved"])

    def test_hierarchy_invariants(self):
        data = self.index.data
        hierarchy = data["hierarchy"]
        for key, parents in hierarchy.items():
            self.assertNotIn(" | ", key)
            self.assertEqual(len(parents), len(set(parents)))
            for parent in parents:
                self.assertIn(parent, hierarchy)
        for item in data["types"]:
            self.assertIn(item["name"], hierarchy)
        for member in data["members"]:
            self.assertEqual(len(member["parameters"]), len(member["parameterDetails"]))
            for value in [member["owner"], member["declaredBy"], member["returnType"]] + member["parameters"]:
                for part in value.split(" | "):
                    self.assertIn(part, hierarchy, value)
        self.assertNotIn("str | None", hierarchy)
        for union_member in ("str", "None", "bytes", "bytearray", "memoryview"):
            self.assertEqual(hierarchy[union_member], [])

    def test_sorted_output(self):
        data = self.index.data
        names = [t["name"] for t in data["types"]]
        self.assertEqual(names, sorted(names))
        keys = [(m["owner"], m["name"], ",".join(m["parameters"])) for m in data["members"]]
        self.assertEqual(keys, sorted(keys))
        for key in ("modules", "opaqueModules", "unresolved", "symbols"):
            self.assertEqual(data[key], sorted(set(data[key])))
        self.assertEqual(list(data["hierarchy"]), sorted(data["hierarchy"]))


class BehaviourTest(InventoryTestCase):
    def test_literal_values_preserve_their_types(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": """
                from typing import Literal, Optional
                from typing_extensions import Literal as Lit
                from enum import Enum

                class Mode(Enum):
                    FAST = "fast"

                Encoding = Lit["binary", "der"]
                def new(mode: Literal["fips-186-3", "sec1", "Mode"], encoding: Encoding) -> Lit[True, False]: ...
                def choose(value: Literal[-1, 0, +1, False, b"x", None, Mode.FAST]) -> Optional[Encoding]: ...
                def nested(value: Literal[Encoding, Literal[2, 3], "raw"]): ...
                def unknown(value: Lit[not_resolved]): ...
            """,
        }
        data = self.inventory(self.wheel(files))
        index = Index(data)
        new = index.member("pkg", "new")
        self.assertEqual(new["parameters"], ["str", "str"])
        self.assertEqual(new["returnType"], "bool")
        choose = index.member("pkg", "choose")
        self.assertEqual(choose["parameters"], ["int | bool | bytes | None | pkg.Mode"])
        self.assertEqual(choose["returnType"], "str | None")
        self.assertEqual(index.member("pkg", "nested")["parameters"], ["str | int"])
        self.assertEqual(index.member("pkg", "unknown")["parameters"], ["typing.Literal"])
        for name in ("str", "int", "bool", "bytes", "None", "pkg.Mode"):
            self.assertIn(name, data["hierarchy"])

    def test_generic_unpack_supplies_keyword_only_parameters(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/dh.pyi": """
                from typing import Callable, Generic, TypedDict, TypeVar
                from typing_extensions import NotRequired, Unpack
                T = TypeVar("T")
                class Key: ...
                class Request(TypedDict, Generic[T]):
                    kdf: Callable[[bytes], T]
                    static_priv: NotRequired[Key]
                    static_pub: NotRequired[Key]
                def key_agreement(**kwargs: Unpack[Request[T]]) -> T: ...
            """,
        }
        data = self.inventory(self.wheel(files))
        member = Index(data).member("pkg.dh", "key_agreement")
        self.assertEqual(member["parameters"], ["typing.Callable", "pkg.dh.Key", "pkg.dh.Key"])
        self.assertEqual(
            member["parameterDetails"],
            [
                {"name": "kdf", "keywordOnly": True, "optional": False},
                {"name": "static_priv", "keywordOnly": True, "optional": True},
                {"name": "static_pub", "keywordOnly": True, "optional": True},
            ],
        )
        self.assertIn("typing.Callable", data["hierarchy"])
        self.assertFalse(member["variadicKeywords"])

    def test_unpack_inherits_requiredness_and_declaring_scope(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/options.py": """
                import typing_extensions as te
                from typing import Optional
                class Curve: ...
                class Base(te.TypedDict):
                    curve: Optional[Curve]
                    key: te.NotRequired[bytes]
                class Options(Base, total=False):
                    seed: bytes
                    d: te.Annotated[te.Required[int], "required"]
            """,
            "pkg/api.py": """
                from typing import Unpack as Kw
                from .options import Options
                class Factory:
                    def construct(self, size: int, *, flag: bool = True, **kw: "Kw[Options]"): ...
            """,
        }
        member = Index(self.inventory(self.wheel(files))).member("pkg.api.Factory", "construct")
        self.assertEqual(member["parameters"], ["int", "bool", "pkg.options.Curve | None", "bytes", "bytes", "int"])
        self.assertEqual(
            [(p["name"], p["optional"], p["keywordOnly"]) for p in member["parameterDetails"]],
            [
                ("size", False, False), ("flag", True, True), ("curve", False, True),
                ("key", True, True), ("seed", True, True), ("d", False, True),
            ],
        )
        self.assertFalse(member["variadicKeywords"])

    def test_open_keywords_and_functional_typed_dicts(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": """
                import typing as t
                Options = t.TypedDict("Options", {"size": t.Required[int], "flag": bool}, total=False)
                class Partial(t.TypedDict, UnknownBase):
                    name: str
                def known(**kw: t.Unpack["Options"]): ...
                def unknown(**kw: t.Unpack[Partial]): ...
                def generate(**kw: t.Union[str, int]): ...
                def plain(**kw): ...
                def none(): ...
                def mixed(value: int, *args, **kw): ...
            """,
        }
        index = Index(self.inventory(self.wheel(files)))
        known = index.member("pkg", "known")
        self.assertEqual(known["parameters"], ["int", "bool"])
        self.assertEqual([p["optional"] for p in known["parameterDetails"]], [False, True])
        self.assertFalse(known["variadicKeywords"])
        for name in ("unknown", "generate", "plain"):
            member = index.member("pkg", name)
            self.assertTrue(member["variadicKeywords"])
            self.assertFalse(member["variadic"])
            self.assertEqual(member["parameters"], [])
        self.assertFalse(index.member("pkg", "none")["variadicKeywords"])
        mixed = index.member("pkg", "mixed")
        self.assertEqual(mixed["parameters"], ["int"])
        self.assertTrue(mixed["variadic"] and mixed["variadicKeywords"])

    def test_sibling_functions_supplement_but_do_not_override_stubs(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/pss.pyi": """
                from typing import Callable
                Mask = Callable[[bytes, int], bytes]
                MGF1: Mask
                def new(seed: bytes) -> bytes: ...
            """,
            "pkg/pss.py": """
                raise RuntimeError("must not execute")
                from typing import Optional as Maybe
                def MGF1(seed, length: int, hash_gen=None): ...
                def extra(value: Maybe[bytes], *, flag=False) -> str: ...
                def new(seed, ignored=None): ...
                def _private(): ...
                class ImplementationDetail: ...
            """,
            "pkg/other.pyi": "def usable() -> int: ...",
            "pkg/other.py": "def broken(:",
        }
        data = self.inventory(self.wheel(files))
        index = Index(data)
        self.assertEqual(index.member("pkg.pss", "new")["parameters"], ["bytes"])
        self.assertEqual(index.member("pkg.other", "usable")["returnType"], "int")
        self.assertNotIn("pkg.pss.ImplementationDetail", index.types)
        self.assertFalse(index.members("pkg.pss", "MGF1"))
        mgf, extra = data["directMembers"]
        self.assertEqual(mgf["name"], "MGF1")
        self.assertEqual(mgf["parameters"], ["typing.Any", "int", "typing.Any"])
        self.assertEqual([p["name"] for p in mgf["parameterDetails"]], ["seed", "length", "hash_gen"])
        self.assertTrue(mgf["parameterDetails"][2]["optional"])
        self.assertEqual(extra["name"], "extra")
        self.assertEqual(extra["parameters"], ["bytes | None", "typing.Any"])
        self.assertTrue(extra["parameterDetails"][1]["keywordOnly"])
        self.assertIn("str", data["hierarchy"])

    def test_qualified_functions_are_not_star_exports(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": "from .hashes import *",
            "pkg/hashes/__init__.py": """
                from typing import overload
                __all__ = ["digest"]
                def digest(): ...
                @overload
                def new(name: str) -> bytes: ...
                @overload
                def new(name: bytes) -> bytes: ...
                def new(name): ...
            """,
        }
        data = self.inventory(self.wheel(files))
        index = Index(data)
        self.assertEqual(index.member("pkg", "digest")["declaredBy"], "pkg.hashes")
        self.assertFalse(index.members("pkg", "new"))
        self.assertFalse(index.members("pkg.hashes", "new"))
        self.assertEqual(
            [(m["owner"], m["name"], m["parameters"]) for m in data["directMembers"]],
            [("pkg.hashes", "new", ["bytes"]), ("pkg.hashes", "new", ["str"])],
        )

    def test_external_aliases_do_not_create_signatures(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": """
                from os import urandom
                __all__ = ["get_random_bytes"]
                get_random_bytes = urandom
            """,
            "pkg/other.pyi": "read: object",
            "pkg/other.py": "import os as system\nread = system.read",
        }
        data = self.inventory(self.wheel(files))
        self.assertEqual(data["unresolvedAliases"], {"pkg.get_random_bytes": "os.urandom", "pkg.other.read": "os.read"})
        self.assertEqual(data["members"], [])
        self.assertEqual(data["directMembers"], [])
        self.assertEqual(data["aliases"], {})

    def test_namespace_filtering(self):
        data = self.inventory(self.wheel(), namespaces=[{"name": "pkg", "recursive": False}])
        index = Index(data)
        self.assertIn("pkg", index.types)
        self.assertIn("pkg.Engine", index.types)
        self.assertFalse(any(t["namespace"].startswith("pkg.") for t in data["types"]))
        self.assertFalse(any(m["owner"].startswith("pkg.sub") for m in data["members"]))
        self.assertIn("pkg.sub", data["modules"])
        self.assertEqual(data["opaqueModules"], [])

        data = self.inventory(self.wheel(), namespaces=[{"name": "pkg.shapes", "recursive": True}])
        self.assertEqual(sorted(set(t["namespace"] for t in data["types"])), ["pkg.shapes"])
        self.assertIn("pkg.base.Base", data["hierarchy"])
        self.assertIn("pkg.sub", data["modules"])

    def test_sdist_src_layout(self):
        files = {"pkg-1.0/PKG-INFO": METADATA, "pkg-1.0/setup.py": "", "pkg-1.0/tests/__init__.py": ""}
        for name, content in PKG.items():
            if name.startswith("pkg/") and not name.endswith(".so"):
                files["pkg-1.0/src/" + name] = content
        archive = build_sdist(os.path.join(self.tmp, "pkg-1.0.tar.gz"), files)
        data = self.inventory(archive, fmt="sdist")
        self.assertEqual(data["distribution"], {"name": "pkg", "version": "1.0"})
        self.assertIn("pkg.shapes", data["modules"])
        self.assertNotIn("tests", data["modules"])
        self.assertNotIn("setup", data["modules"])
        index = Index(data)
        self.assertEqual(index.member("pkg", "make")["parameters"], ["int", "str | None"])
        self.assertIn("pkg.hashes.Hash", index.types)

    def test_sdist_flat_layout(self):
        files = {"pkg-1.0/PKG-INFO": METADATA, "pkg-1.0/pkg/__init__.py": "def run(a: int) -> None:\n    pass\n"}
        archive = build_sdist(os.path.join(self.tmp, "pkg-1.0.tar.gz"), files)
        data = self.inventory(archive, fmt="sdist")
        self.assertEqual(data["modules"], ["pkg"])
        self.assertEqual(Index(data).member("pkg", "run")["parameters"], ["int"])

    def test_sdist_lib_layout(self):
        files = {
            "pkg-1.0/lib/pkg.egg-info/PKG-INFO": METADATA,
            "pkg-1.0/lib/Crypto/__init__.py": "",
            "pkg-1.0/lib/Crypto/Hash/SHA256.py": "def new(data=None): pass",
            "pkg-1.0/tests/__init__.py": "",
        }
        archive = build_sdist(os.path.join(self.tmp, "pkg-1.0.tar.gz"), files)
        data = self.inventory(archive, fmt="sdist", namespaces=[{"name": "Crypto.Hash", "recursive": True}])
        self.assertEqual(data["distribution"], {"name": "pkg", "version": "1.0"})
        self.assertEqual(data["modules"], ["Crypto", "Crypto.Hash.SHA256"])
        self.assertEqual(Index(data).member("Crypto.Hash.SHA256", "new")["kind"], "function")

    def test_sdist_python2_syntax_in_scope(self):
        files = {"pkg-1.0/PKG-INFO": METADATA, "pkg-1.0/lib/pkg/old.py": "print 'Python 2'"}
        archive = build_sdist(os.path.join(self.tmp, "pkg-1.0.tar.gz"), files)
        stderr = self.fail_inventory(archive, fmt="sdist")
        self.assertIn("cannot parse pkg-1.0/lib/pkg/old.py", stderr)
        self.assertIn("Python 2", stderr)

    def test_directory(self):
        root = os.path.join(self.tmp, "site")
        # An installed package named lib is not a source root.
        for name, content in {**PKG, "lib/__init__.py": ""}.items():
            path = os.path.join(root, *name.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as handle:
                handle.write(source(content))
        data = self.inventory(root, fmt="directory")
        self.assertEqual(data["distribution"], {"name": "pkg", "version": "1.0"})
        self.assertIn("pkg.shapes.Circle", Index(data).types)

        bare = os.path.join(self.tmp, "bare")
        os.makedirs(os.path.join(bare, "pkg"))
        with open(os.path.join(bare, "pkg", "__init__.py"), "w") as handle:
            handle.write("class A:\n    pass\n")
        data = self.inventory(bare, fmt="directory")
        self.assertEqual(data["distribution"], {"name": None, "version": None})
        self.assertIn("pkg.A", Index(data).types)

    def test_syntax_error_inside_namespace(self):
        files = dict(PKG)
        files["pkg/broken.py"] = "def broken(:\n"
        stderr = self.fail_inventory(self.wheel(files))
        self.assertIn("pkg/broken.py", stderr)
        self.assertIn("%d.%d" % sys.version_info[:2], stderr)

    def test_syntax_error_outside_namespace(self):
        files = dict(PKG)
        files["other/__init__.py"] = "def broken(:\n"
        data = self.inventory(self.wheel(files))
        self.assertIn("other", data["modules"])

    def test_missing_metadata(self):
        files = dict((k, v) for k, v in PKG.items() if "dist-info" not in k)
        self.assertIn("METADATA", self.fail_inventory(self.wheel(files)))

    def test_rejects_path_traversal(self):
        for bad in ("../evil.py", "/abs/evil.py", "pkg/../../evil.py"):
            path = os.path.join(self.tmp, "bad.whl")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("pkg-1.0.dist-info/METADATA", METADATA)
                archive.writestr("pkg/__init__.py", "")
                archive.writestr(zipfile.ZipInfo(bad), "x = 1\n")
            self.assertIn("archive", self.fail_inventory(path))

    def test_missing_namespace(self):
        self.fail_inventory(self.wheel(), namespaces=[{"name": "nothere", "recursive": True}])

    def test_determinism(self):
        archive = self.wheel()
        first, out1 = self.run_inventory(archive, name="one.json")
        second, out2 = self.run_inventory(archive, name="two.json")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        with open(out1, "rb") as one, open(out2, "rb") as two:
            self.assertEqual(one.read(), two.read())

    def test_cycles_and_exotic_annotations(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": """
                import typing
                from pkg import loop

                A = typing.Union["B", int]
                B = typing.Union["A", str]

                class X(loop.Y):
                    def odd(self, a: "not valid ][", b: 1 + 2, c: typing.Literal["x"], d: typing.Callable[[int], str]) -> A:
                        pass
            """,
            "pkg/loop.py": """
                from pkg import X as Y
            """,
        }
        data = self.inventory(self.wheel(files))
        odd = Index(data).member("pkg.X", "odd")
        self.assertEqual(odd["parameters"], ["typing.Any", "typing.Any", "str", "typing.Callable"])
        self.assertIn("int", odd["returnType"].split(" | "))
        hierarchy = data["hierarchy"]
        seen = set()

        def walk(node, path):
            self.assertNotIn(node, path)
            if node in seen:
                return
            seen.add(node)
            for parent in hierarchy[node]:
                walk(parent, path | {node})

        for key in hierarchy:
            walk(key, frozenset())

    def test_dataclass_constructor(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": """
                import dataclasses
                import typing

                @dataclasses.dataclass(frozen=True)
                class Point:
                    LIMIT: typing.ClassVar[int] = 3
                    x: int
                    y: int = 0
                    tags: list = dataclasses.field(default_factory=list)
            """,
        }
        init = Index(self.inventory(self.wheel(files))).member("pkg.Point", "<init>")
        self.assertEqual(init["parameters"], ["int", "int", "list"])
        self.assertEqual([d["optional"] for d in init["parameterDetails"]], [False, True, True])

    def test_star_imports_nested_classes_and_bound_methods(self):
        files = {
            "pkg-1.0.dist-info/METADATA": METADATA,
            "pkg/__init__.py": """
                from ._core import *
                from .leaf import Leaf as Leaf
                try:
                    from ._fast import Fast
                except ImportError:
                    class Fast:
                        def go(self, n: int) -> None: ...
                create = Outer.build
                _engine = Outer()
                use = _engine.use
            """,
            "pkg/_core.py": """
                __all__ = ["Outer", "util"]

                class Outer:
                    class Inner:
                        def ping(self) -> "Outer.Inner": ...
                    class _Secret:
                        pass
                    @classmethod
                    def build(cls, size: int) -> "Outer": ...
                    def use(self, inner: Inner) -> None: ...

                def util(a, b=1, /, c=2, *, d, e=3): ...
            """,
            "pkg/leaf.py": """
                from . import _core

                class Leaf(_core.Outer):
                    pass
            """,
        }
        data = self.inventory(self.wheel(files))
        index = Index(data)
        self.assertIn("pkg.Outer", index.types)
        self.assertIn("pkg.Outer.Inner", index.types)
        self.assertNotIn("pkg.Outer._Secret", index.types)
        self.assertIn("pkg.Fast", index.types)
        self.assertEqual(index.member("pkg.Outer", "use")["parameters"], ["pkg.Outer.Inner"])
        self.assertEqual(index.member("pkg.Outer.Inner", "ping")["returnType"], "pkg.Outer.Inner")
        self.assertEqual(data["hierarchy"]["pkg.leaf.Leaf"], ["pkg.Outer"])
        self.assertEqual(data["aliases"]["pkg.Leaf"], "pkg.leaf.Leaf")
        self.assertEqual(index.member("pkg.leaf.Leaf", "build")["declaredBy"], "pkg.Outer")
        create = index.member("pkg", "create")
        self.assertEqual((create["kind"], create["declaredBy"], create["parameters"]), ("function", "pkg.Outer", ["int"]))
        self.assertEqual(index.member("pkg", "use")["parameters"], ["pkg.Outer.Inner"])
        util = index.member("pkg", "util")
        self.assertEqual([d["name"] for d in util["parameterDetails"]], ["a", "b", "c", "d", "e"])
        self.assertEqual([d["optional"] for d in util["parameterDetails"]], [False, True, True, False, True])
        self.assertEqual([d["keywordOnly"] for d in util["parameterDetails"]], [False, False, False, True, True])
        self.assertEqual(data["unresolved"], [])


if __name__ == "__main__":
    unittest.main()

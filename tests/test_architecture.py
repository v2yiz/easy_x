"""Architecture gates: layering DAG, Python 3.10 compatibility, topology contracts, SSOT."""

import ast
import ipaddress
import sys
from collections import Counter
from dataclasses import fields
from pathlib import Path

from easy_x.domain.constants import PRIVATE_IPV4_CIDRS
from easy_x.domain.models import State
from easy_x.domain.topology import (
    TOPOLOGIES,
    ProtocolId,
    required_listen_ports,
    required_state_fields,
)

_SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
_PACKAGE_ROOT = _SRC_ROOT / "easy_x"

_LAYER_ALLOWED_PACKAGES: dict[str, frozenset[str]] = {
    "": frozenset(),
    "paths": frozenset({"paths"}),
    "domain": frozenset({"domain"}),
    "renderers": frozenset({"domain", "renderers"}),
    "ports": frozenset({"domain", "ports"}),
    "__main__": frozenset({"cli", "__main__"}),
}

_LAYER_FORBIDDEN_PACKAGES: dict[str, frozenset[str]] = {
    "adapters": frozenset({"workflows", "cli"}),
}

_LAYER_FORBIDDEN_STDLIB: dict[str, frozenset[str]] = {
    "renderers": frozenset({"subprocess", "urllib", "socket"}),
    "workflows": frozenset({"subprocess", "urllib"}),
}

_FORBIDDEN_310_IMPORTS = frozenset({"tomllib"})
_FORBIDDEN_310_NAMES = frozenset({"StrEnum", "Self", "ExceptionGroup", "BaseExceptionGroup"})
_FORBIDDEN_310_ATTRIBUTES = frozenset(
    {("datetime", "UTC"), ("typing", "Self"), ("enum", "StrEnum")}
)

_SSOT_LITERALS = (
    "169.254.0.0/16",
    r"^[A-Za-z0-9._-]{1,64}\Z",
    r"^[A-Za-z0-9._-][A-Za-z0-9._~-]{7,127}\Z",
)


def _python_files() -> list[Path]:
    return sorted(_PACKAGE_ROOT.rglob("*.py"))


def _module_parts(path: Path) -> list[str]:
    return list(path.relative_to(_SRC_ROOT).with_suffix("").parts)


def _own_layer(path: Path) -> str | None:
    parts = _module_parts(path)
    if len(parts) < 2:
        return None
    if path.name == "__init__.py":
        return parts[1] if len(parts) > 2 else None
    return parts[1]


def _collect_imports(path: Path, tree: ast.AST) -> tuple[set[str], set[str], set[str]]:
    """Return the package layers, stdlib roots and foreign modules a file imports."""
    module_parts = _module_parts(path)
    layers: set[str] = set()
    stdlib_roots: set[str] = set()
    foreign: set[str] = set()

    def classify(absolute: str) -> None:
        root = absolute.split(".")[0]
        if absolute == "easy_x" or absolute.startswith("easy_x."):
            parts = absolute.split(".")
            if len(parts) > 1:
                layers.add(parts[1])
        elif root in sys.stdlib_module_names:
            stdlib_roots.add(root)
        else:
            foreign.add(absolute)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                classify(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = module_parts[: len(module_parts) - node.level]
                if node.module:
                    classify(".".join([*base, node.module]))
                elif len(base) > 1:
                    layers.add(base[1])
            elif node.module:
                classify(node.module)
    return layers, stdlib_roots, foreign


def test_layering_import_dag() -> None:
    violations: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        layers, stdlib_roots, foreign = _collect_imports(path, tree)
        source = path.relative_to(_SRC_ROOT)
        layer = _own_layer(path)
        for module in sorted(foreign):
            violations.append(f"{source}: third-party import {module}")
        for imported_layer in sorted(layers):
            allowed = _LAYER_ALLOWED_PACKAGES.get(layer or "")
            if allowed is not None and imported_layer not in allowed:
                violations.append(f"{source}: {layer} must not import {imported_layer}")
            forbidden = _LAYER_FORBIDDEN_PACKAGES.get(layer or "", frozenset())
            if imported_layer in forbidden:
                violations.append(f"{source}: {layer} must not import {imported_layer}")
        for stdlib_root in sorted(stdlib_roots):
            forbidden_stdlib = _LAYER_FORBIDDEN_STDLIB.get(layer or "", frozenset())
            if stdlib_root in forbidden_stdlib:
                violations.append(f"{source}: {layer} must not import stdlib {stdlib_root}")
    assert violations == []


def test_python_310_compatibility() -> None:
    violations: list[str] = []
    for path in _python_files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        source = path.relative_to(_SRC_ROOT)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in _FORBIDDEN_310_IMPORTS:
                        violations.append(f"{source}: imports {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[0] in _FORBIDDEN_310_IMPORTS:
                    violations.append(f"{source}: imports from {node.module}")
                for alias in node.names:
                    if alias.name in _FORBIDDEN_310_NAMES:
                        violations.append(f"{source}: imports {alias.name}")
            elif isinstance(node, ast.Attribute):
                owner = node.value
                forbidden_attribute = isinstance(owner, ast.Name) and (
                    owner.id,
                    node.attr,
                ) in _FORBIDDEN_310_ATTRIBUTES
                if forbidden_attribute:
                    violations.append(f"{source}: uses {node.attr} attribute")
            elif isinstance(node, ast.Name) and node.id in _FORBIDDEN_310_NAMES:
                violations.append(f"{source}: references {node.id}")
    assert violations == []


def test_topologies_cover_all_protocols() -> None:
    assert set(TOPOLOGIES) == set(ProtocolId)
    assert len(TOPOLOGIES) == 4
    assert sorted(spec.mode_number for spec in TOPOLOGIES.values()) == [1, 2, 3, 4]
    for protocol, spec in TOPOLOGIES.items():
        assert spec.protocol is protocol


def test_required_listen_ports_per_topology() -> None:
    expected = {
        ProtocolId.REALITY: (443, 9443),
        ProtocolId.REALITY_CLOUDFRONT: (443, 9443, 10086),
        ProtocolId.REALITY_CLOUDFLARE: (443, 9443, 10086),
        ProtocolId.REALITY_GCORE: (443, 9443, 10086),
    }
    assert {protocol: required_listen_ports(protocol) for protocol in ProtocolId} == expected


def test_required_state_fields_match_state_model() -> None:
    state_fields = {field.name for field in fields(State)}
    conditional_fields = {field.name for field in fields(State) if field.default is None}
    required_by_protocol = {
        protocol: required_state_fields(protocol) for protocol in ProtocolId
    }
    covered: set[str] = set()
    for required in required_by_protocol.values():
        assert required <= state_fields
        assert "scheduled_reboot_hour" not in required
        covered |= required
    assert conditional_fields - {"scheduled_reboot_hour"} <= covered


def test_required_state_fields_follow_topology_capabilities() -> None:
    reality = required_state_fields(ProtocolId.REALITY)
    assert {"direct_domain", "direct_node_name", "subscription_domain"} <= reality
    assert {
        "cf_node_domain",
        "cf_node_prefix",
        "origin_header_secret",
        "cf_origin_domain",
        "aws_acm_certificate_arn",
        "aws_cloudfront_distribution_id",
        "aws_cloudfront_domain",
        "cdn_traffic_protection_gb",
        "cloudflare_transform_ruleset_id",
        "cloudflare_transform_rule_id",
    }.isdisjoint(reality)

    reality_cloudfront = required_state_fields(ProtocolId.REALITY_CLOUDFRONT)
    assert {"direct_domain", "direct_node_name", "reality_private_key"} <= reality_cloudfront
    assert {"reality_public_key", "reality_short_id"} <= reality_cloudfront
    assert {
        "subscription_domain",
        "cf_origin_domain",
        "aws_cloudfront_distribution_id",
        "aws_cloudfront_domain",
        "aws_acm_certificate_arn",
        "cdn_traffic_protection_gb",
        "origin_header_secret",
    } <= reality_cloudfront

    reality_cloudflare = required_state_fields(ProtocolId.REALITY_CLOUDFLARE)
    assert {
        "cloudflare_transform_ruleset_id",
        "cloudflare_transform_rule_id",
    } <= reality_cloudflare
    assert "origin_header_secret" in reality_cloudflare
    assert "aws_acm_certificate_arn" not in reality_cloudflare

    reality_gcore = required_state_fields(ProtocolId.REALITY_GCORE)
    assert {
        "subscription_domain",
        "cf_origin_domain",
        "cf_node_domain",
        "cf_node_prefix",
        "origin_header_secret",
        "gcore_origin_group_id",
        "gcore_cdn_resource_id",
        "gcore_cdn_cname",
        "gcore_edge_cert_id",
    } <= reality_gcore
    assert {
        "aws_cloudfront_distribution_id",
        "aws_cloudfront_domain",
        "aws_acm_certificate_arn",
        "cdn_traffic_protection_gb",
        "cloudflare_transform_ruleset_id",
        "cloudflare_transform_rule_id",
    }.isdisjoint(reality_gcore)


def test_sso_literals_only_in_constants() -> None:
    constants_path = _PACKAGE_ROOT / "domain" / "constants.py"
    offenders = [
        f"{path.relative_to(_SRC_ROOT)}: {literal}"
        for path in _python_files()
        if path != constants_path
        for literal in _SSOT_LITERALS
        if literal in path.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_private_ipv4_cidrs_are_canonical_and_complete() -> None:
    assert len(PRIVATE_IPV4_CIDRS) == 12
    assert len(set(PRIVATE_IPV4_CIDRS)) == 12
    for cidr in PRIVATE_IPV4_CIDRS:
        assert str(ipaddress.IPv4Network(cidr)) == cidr


_MAX_NESTING_DEPTH = 4
_WHITELIST_SYMBOLS = frozenset(
    {
        # The single CLI entry point, its argument registry and the polymorphic
        # overrides of the stdlib HTTP machinery in adapters/http.py.
        ("easy_x/cli/app.py", "main"),
        ("easy_x/cli/app.py", "_build_parser"),
        ("easy_x/adapters/http.py", "redirect_request"),
        ("easy_x/adapters/http.py", "connect"),
        ("easy_x/adapters/http.py", "https_open"),
    }
)
_DISPATCH_TABLES = frozenset({"_HANDLERS", "_STEP_HANDLERS"})
_COMPOUND = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.Match,
)


def _dispatch_targets(tree: ast.AST) -> set[str]:
    """Function names reachable from the two sanctioned dispatch tables."""
    targets: set[str] = set()
    for node in ast.walk(tree):
        value: ast.expr | None
        if isinstance(node, ast.Assign):
            names = [target.id for target in node.targets if isinstance(target, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names = [node.target.id]
            value = node.value
        else:
            continue
        if not set(names) & _DISPATCH_TABLES or not isinstance(value, ast.Dict):
            continue
        for entry in value.values:
            if isinstance(entry, ast.Name):
                targets.add(entry.id)
            elif isinstance(entry, ast.Attribute):
                targets.add(entry.attr)
    return targets


def _loads(tree: ast.AST) -> tuple[Counter[str], Counter[str]]:
    """How often each Name and Attribute is loaded in one module."""
    name_counts: Counter[str] = Counter()
    attr_counts: Counter[str] = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name_counts[node.id] += 1
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
            attr_counts[node.attr] += 1
    return name_counts, attr_counts


def _imported_easy_x_targets(path: Path, tree: ast.AST) -> set[str]:
    """Dotted easy_x module/package names imported by ``path``."""
    module_parts = _module_parts(path)
    targets: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "easy_x" or alias.name.startswith("easy_x."):
                    targets.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base = ""
            if node.level:
                prefix = module_parts[: len(module_parts) - node.level]
                base = ".".join([*prefix, node.module] if node.module else prefix)
            elif node.module:
                base = node.module
            if base == "easy_x" or base.startswith("easy_x."):
                targets.add(base)
                for alias in node.names:
                    targets.add(f"{base}.{alias.name}")
    return targets


def _protocol_method_names(trees: dict[Path, ast.Module]) -> set[str]:
    """Method names declared on typing.Protocol interfaces across the package."""
    names: set[str] = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if not isinstance(node, ast.ClassDef):
                continue
            is_protocol = any(
                (isinstance(base, ast.Name) and base.id == "Protocol")
                or (
                    isinstance(base, ast.Attribute)
                    and isinstance(base.value, ast.Name)
                    and base.value.id == "typing"
                    and base.attr == "Protocol"
                )
                for base in node.bases
            )
            if not is_protocol:
                continue
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names.add(child.name)
    return names


def _class_method_ids(tree: ast.AST) -> set[int]:
    """AST node IDs of functions defined directly inside a class body."""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    ids.add(id(child))
    return ids


def _nesting_depth(node: ast.AST) -> int:
    """Deepest compound statement nesting of one function body."""
    deepest = 0

    def walk(current: ast.AST, level: int) -> None:
        nonlocal deepest
        for child in ast.iter_child_nodes(current):
            if isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)
            ):
                continue
            if isinstance(child, _COMPOUND):
                deepest = max(deepest, level + 1)
                walk(child, level + 1)
            else:
                walk(child, level)

    walk(node, 0)
    return deepest


def test_function_discipline_is_enforced_across_the_package() -> None:
    """No single-use helper (public or private) and no nesting deeper than the cap.

    A function is only a real abstraction when something calls it twice: once is a
    rename, and a name that exists for one call site is a net cost to every reader.
    Helpers therefore either get reused inside their module or are inlined; the few
    sanctioned one-call entry points (CLI dispatch, journal compensation, Protocol and
    stdlib overrides) are whitelisted below.
    """
    trees = {path: ast.parse(path.read_text(encoding="utf-8")) for path in _python_files()}
    module_loads = {path: _loads(tree) for path, tree in trees.items()}
    imported_targets = {path: _imported_easy_x_targets(path, tree) for path, tree in trees.items()}
    protocol_names = _protocol_method_names(trees)
    test_names: set[str] = set()
    for path in sorted(Path(__file__).resolve().parent.rglob("*.py")):
        names, attrs = _loads(ast.parse(path.read_text(encoding="utf-8")))
        test_names.update(names)
        test_names.update(attrs)
    single_use: list[str] = []
    too_deep: list[str] = []
    for path, tree in trees.items():
        source = path.relative_to(_SRC_ROOT)
        source_posix = source.as_posix()
        parts = _module_parts(path)
        module_name = ".".join(parts[:-1] if path.name == "__init__.py" else parts)
        allowed = _dispatch_targets(tree)
        method_ids = _class_method_ids(tree)
        own_names, own_attrs = module_loads[path]
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            name = node.name
            depth = _nesting_depth(node)
            if depth > _MAX_NESTING_DEPTH:
                too_deep.append(f"{source}:{node.lineno} {name} (depth {depth})")
            if name.startswith("__") and name.endswith("__"):
                continue
            is_method = id(node) in method_ids
            if (
                (source_posix, name) in _WHITELIST_SYMBOLS
                or name in allowed
                or (is_method and name in protocol_names)
            ):
                continue
            inside = own_names[name] + (own_attrs[name] if is_method else 0)
            outside = 0
            for other_path, (other_names, other_attrs) in module_loads.items():
                if other_path == path:
                    continue
                if is_method or module_name in imported_targets[other_path]:
                    outside += other_names[name] + other_attrs[name]
            if not name.startswith("_") and name in test_names:
                outside += 1
            if inside >= 2 or outside >= 1:
                continue
            single_use.append(f"{source}:{node.lineno} {name} (in={inside}, out={outside})")
    assert single_use == [], f"helpers referenced by a single call site: {single_use}"
    assert too_deep == [], f"functions nested deeper than {_MAX_NESTING_DEPTH}: {too_deep}"

"""
Determines whether an installed component version falls inside a CVE's
vulnerable version range. This is the gate that decides whether a CVE
actually gets surfaced - if it doesn't match, nothing is emitted.

Supported range syntax (comma = AND, '||' = OR):
    ">=9.1,<9.1.5"
    "<9.2.1"
    "9.1.0"                          (exact match)
    ">=8.0,<8.2 || >=9.0,<9.0.3"      (multiple disjoint ranges)

Returns:
    True   - confirmed affected, installed version is in range
    False  - confirmed NOT affected
    None   - could not parse the range; needs manual review, do not alert
"""

from packaging.version import Version, InvalidVersion

OPS = {
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    "==": lambda a, b: a == b,
}


def _parse_constraint(token):
    token = token.strip()
    for op in (">=", "<=", "==", ">", "<"):
        if token.startswith(op):
            return op, token[len(op):].strip()
    return "==", token  # bare version string = exact match


def _satisfies_clause(installed, clause):
    for token in clause.split(","):
        if not token.strip():
            continue
        op, ver_str = _parse_constraint(token)
        try:
            target = Version(ver_str)
        except InvalidVersion:
            return None
        if not OPS[op](installed, target):
            return False
    return True


def is_version_affected(installed_version, version_range):
    if not installed_version or not version_range:
        return None
    try:
        installed = Version(str(installed_version))
    except InvalidVersion:
        return None

    for clause in str(version_range).split("||"):
        result = _satisfies_clause(installed, clause)
        if result is None:
            return None
        if result:
            return True
    return False

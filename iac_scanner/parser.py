"""
A minimal, dependency-free parser for the subset of HCL (HashiCorp
Configuration Language) needed to extract Terraform `resource` blocks for
security scanning.

HONEST LIMITATION UP FRONT: this is NOT a full HCL grammar implementation.
Real tools (tfsec, Checkov, terraform itself) use a complete HCL parser
that handles the full expression language — variable interpolation,
functions, for-expressions, conditionals, etc. This parser handles the
common, literal-value case that covers the large majority of real-world
security-relevant attributes (ACLs, CIDR blocks, boolean flags, encryption
settings) but will not correctly evaluate a value like
`acl = var.environment == "prod" ? "private" : "public-read"`. Where this
matters, it's called out in README.md and DESIGN.md rather than glossed
over. Building against `python-hcl2` (a real HCL parser) would remove
this limitation — noted as the natural next step if you extend this
project, and worth mentioning as a known simplification in an interview
rather than something to be caught out on.

Approach: find `resource "TYPE" "NAME" { ... }` blocks using brace-depth
tracking (not a single regex — nested blocks like `ingress { ... }` inside
a security group mean naive regex would either under- or over-match), then
recursively parse each block's body into a plain Python dict.
"""
import re
from dataclasses import dataclass, field


@dataclass
class ResourceBlock:
    resource_type: str
    resource_name: str
    attributes: dict = field(default_factory=dict)


def _find_matching_brace(text: str, open_index: int) -> int:
    """Given the index of an opening '{', returns the index of its matching '}'."""
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("Unmatched brace in HCL source")


def _strip_comments(text: str) -> str:
    # Remove // and # line comments. Does not handle /* */ block comments
    # or comment markers inside string literals — a known simplification.
    lines = []
    for line in text.split("\n"):
        line = re.sub(r"(?<!:)//.*$", "", line)
        line = re.sub(r"(?<!\S)#.*$", "", line)
        lines.append(line)
    return "\n".join(lines)


_ATTR_PATTERN = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*(.+?)\s*$')
_BLOCK_START_PATTERN = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\{\s*$')
_BLOCK_START_WITH_LABEL_PATTERN = re.compile(r'^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s+"([^"]*)"\s*\{\s*$')


def _parse_value(raw: str):
    raw = raw.strip()
    if raw in ("true", "false"):
        return raw == "true"
    if raw.startswith('"') and raw.endswith('"'):
        return raw[1:-1]
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        items = [item.strip() for item in inner.split(",")]
        return [_parse_value(item) for item in items]
    try:
        if "." in raw:
            return float(raw)
        return int(raw)
    except ValueError:
        return raw  # unquoted identifier/expression (e.g. a variable reference) — returned as-is


def _parse_body(body: str) -> dict:
    """
    Parses the contents of a { ... } block into a dict. Nested blocks
    (identified by a bare `name {` or `name "label" {` line) are parsed
    recursively. If a block name appears more than once (e.g. multiple
    `ingress { ... }` blocks in a security group), values are collected
    into a list under that key — this matches how Terraform itself treats
    repeated nested blocks.
    """
    result = {}
    lines = body.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        block_match = _BLOCK_START_PATTERN.match(line) or _BLOCK_START_WITH_LABEL_PATTERN.match(line)
        if block_match:
            block_name = block_match.group(1)
            # Find the matching closing brace across the ORIGINAL body text,
            # not just this line, since the block spans multiple lines.
            start_offset = sum(len(l) + 1 for l in lines[:i]) + line.index("{")
            close_offset = _find_matching_brace(body, start_offset)
            inner_text = body[start_offset + 1:close_offset]
            parsed_inner = _parse_body(inner_text)

            if block_name in result:
                if not isinstance(result[block_name], list):
                    result[block_name] = [result[block_name]]
                result[block_name].append(parsed_inner)
            else:
                result[block_name] = parsed_inner

            # Advance i past the lines we just consumed.
            consumed_text = body[start_offset:close_offset + 1]
            i += consumed_text.count("\n") + 1
            continue

        attr_match = _ATTR_PATTERN.match(line)
        if attr_match:
            key, raw_value = attr_match.groups()

            opens = raw_value.count("(") + raw_value.count("{") + raw_value.count("[")
            closes = raw_value.count(")") + raw_value.count("}") + raw_value.count("]")

            if opens > closes:
                collected = [raw_value]
                depth = opens - closes
                i += 1
                while i < len(lines) and depth > 0:
                    collected.append(lines[i])
                    depth += lines[i].count("(") + lines[i].count("{") + lines[i].count("[")
                    depth -= lines[i].count(")") + lines[i].count("}") + lines[i].count("]")
                    i += 1
                joined = " ".join(c.strip() for c in collected)

                if raw_value.strip().startswith("["):
                    # A genuine multi-line LIST (e.g. cidr_blocks spanning
                    # several lines) — parse it as a real list so rules can
                    # still inspect its contents.
                    result[key] = _parse_value(joined)
                else:
                    # A function-call expression (jsonencode(...), a
                    # heredoc, etc.) — see the module-level docstring and
                    # comment above: captured as opaque text rather than
                    # risking corrupting the parent block with spurious keys.
                    result[key] = joined
                continue

            result[key] = _parse_value(raw_value)
        i += 1
    return result


def parse_resources(hcl_text: str) -> list:
    """Returns a list of ResourceBlock objects found in the given HCL text."""
    text = _strip_comments(hcl_text)
    resources = []
    pattern = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    for match in pattern.finditer(text):
        resource_type, resource_name = match.groups()
        open_brace_index = match.end() - 1
        close_brace_index = _find_matching_brace(text, open_brace_index)
        body = text[open_brace_index + 1:close_brace_index]
        attributes = _parse_body(body)
        resources.append(ResourceBlock(resource_type, resource_name, attributes))
    return resources

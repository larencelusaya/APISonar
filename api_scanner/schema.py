"""
Schema blueprint extraction and type inference engine.

Analyzes the surrounding code context of POST/PUT/PATCH endpoints
to reconstruct expected JSON body structures and parameter models.
"""

import re
import json
from typing import Optional


# ---------------------------------------------------------------------------
# Type Inference Mapping
# ---------------------------------------------------------------------------
TYPE_MAP = {
    # Zod validators
    "z.string": "String",
    "z.number": "Int",
    "z.boolean": "Boolean",
    "z.array": "Array",
    "z.object": "Object",
    "z.date": "DateTime",
    "z.enum": "Enum",
    "z.optional": "Optional",
    "z.nullable": "Nullable",
    "z.literal": "Literal",
    "z.union": "Union",
    "z.bigint": "BigInt",
    # Yup validators
    "yup.string": "String",
    "yup.number": "Int",
    "yup.boolean": "Boolean",
    "yup.array": "Array",
    "yup.object": "Object",
    "yup.date": "DateTime",
    "yup.mixed": "Any",
    # io-ts / TypeScript types
    "t.string": "String",
    "t.number": "Int",
    "t.boolean": "Boolean",
    "t.array": "Array",
    "t.type": "Object",
    # Joi validators
    "joi.string": "String",
    "joi.number": "Int",
    "joi.boolean": "Boolean",
    "joi.array": "Array",
    "joi.object": "Object",
    "joi.date": "DateTime",
}

# ---------------------------------------------------------------------------
# Regex Patterns for Schema Extraction
# ---------------------------------------------------------------------------

# JSON.stringify({ key: value, ... })
RE_JSON_STRINGIFY = re.compile(
    r'JSON\.stringify\s*\(\s*(\{[^}]+\})',
    re.DOTALL,
)

# body: { key: value, ... } or data: { key: value, ... }
RE_BODY_OBJECT = re.compile(
    r'(?:body|data|payload|params|json)\s*[:=]\s*(\{[^}]+\})',
    re.DOTALL | re.IGNORECASE,
)

# FormData.append("key", value)
RE_FORMDATA_APPEND = re.compile(
    r'\.append\s*\(\s*["\'](\w+)["\']',
)

# Zod schema: z.object({ key: z.string(), ... })
RE_ZOD_OBJECT = re.compile(
    r'z\.object\s*\(\s*\{([^}]+)\}\s*\)',
    re.DOTALL,
)

# Zod field: key: z.string() or key: z.number().optional()
RE_ZOD_FIELD = re.compile(
    r'(\w+)\s*:\s*z\.(\w+)\s*\(',
)

# Yup schema: yup.object({ key: yup.string(), ... })
RE_YUP_OBJECT = re.compile(
    r'(?:yup|Yup)\.object\s*\(\s*\{([^}]+)\}\s*\)',
    re.DOTALL,
)

# Yup field: key: yup.string()
RE_YUP_FIELD = re.compile(
    r'(\w+)\s*:\s*(?:yup|Yup)\.(\w+)\s*\(',
)

# TypeScript interface-like: { key: string; key2: number; }
RE_TS_INTERFACE = re.compile(
    r'(\w+)\s*:\s*(string|number|boolean|any|object|Date|string\[\]|number\[\])',
    re.IGNORECASE,
)

# Object literal key-value pairs: { key: "value" } or { key: 123 }
RE_OBJECT_KV = re.compile(
    r'''(\w+)\s*:\s*(?:["']([^"']*?)["']|(\d+(?:\.\d+)?)|(\btrue\b|\bfalse\b)|\[\s*\]|\{\s*\}|(\w+))''',
)

# URL query parameters: ?key=value&key2=value2
RE_QUERY_PARAMS = re.compile(
    r'[?&](\w+)=',
)


# ---------------------------------------------------------------------------
# Type Inference from Values
# ---------------------------------------------------------------------------
TS_TYPE_MAP = {
    "string": "String",
    "number": "Int",
    "boolean": "Boolean",
    "any": "Any",
    "object": "Object",
    "date": "DateTime",
    "string[]": "Array<String>",
    "number[]": "Array<Int>",
}


def _infer_type_from_value(value_str: str) -> str:
    """Infer the data type from a JavaScript value string."""
    if value_str is None:
        return "Any"

    value_str = value_str.strip()

    # Quoted string
    if value_str.startswith(("'", '"', "`")):
        inner = value_str.strip("'\"`")
        # Check for specific string patterns
        if re.match(r"^\d{4}-\d{2}-\d{2}", inner):
            return "DateTime"
        if "@" in inner and "." in inner:
            return "Email"
        if re.match(r"^https?://", inner):
            return "URL"
        return "String"

    # Boolean
    if value_str in ("true", "false"):
        return "Boolean"

    # Null/undefined
    if value_str in ("null", "undefined"):
        return "Nullable"

    # Number
    if re.match(r"^\d+$", value_str):
        return "Int"
    if re.match(r"^\d+\.\d+$", value_str):
        return "Float"

    # Array
    if value_str.startswith("["):
        return "Array"

    # Object
    if value_str.startswith("{"):
        return "Object"

    # Variable reference — can't determine
    return "Any"


# ---------------------------------------------------------------------------
# Schema Extractor
# ---------------------------------------------------------------------------
class SchemaExtractor:
    """
    Extracts and infers request body schemas from code context
    surrounding API endpoint references.
    """

    def extract_schema(self, context: str) -> Optional[dict]:
        """
        Attempt to extract a JSON body schema from code context.

        Returns a dict mapping field names to inferred types,
        or None if no schema can be extracted.
        """
        schema = None

        # Try extraction methods in order of specificity
        schema = schema or self._extract_zod_schema(context)
        schema = schema or self._extract_yup_schema(context)
        schema = schema or self._extract_json_stringify(context)
        schema = schema or self._extract_body_object(context)
        schema = schema or self._extract_ts_interface(context)
        schema = schema or self._extract_formdata(context)
        schema = schema or self._extract_query_params(context)

        # Filter out obviously wrong fields
        if schema:
            schema = self._clean_schema(schema)

        return schema if schema else None

    # ------------------------------------------------------------------
    # Zod Schema Extraction
    # ------------------------------------------------------------------
    def _extract_zod_schema(self, context: str) -> Optional[dict]:
        """Extract schema from Zod validation definitions."""
        match = RE_ZOD_OBJECT.search(context)
        if not match:
            return None

        fields_str = match.group(1)
        schema = {}
        for field_match in RE_ZOD_FIELD.finditer(fields_str):
            field_name = field_match.group(1)
            zod_type = field_match.group(2)
            type_key = f"z.{zod_type}"
            schema[field_name] = TYPE_MAP.get(type_key, "Any")

        return schema if schema else None

    # ------------------------------------------------------------------
    # Yup Schema Extraction
    # ------------------------------------------------------------------
    def _extract_yup_schema(self, context: str) -> Optional[dict]:
        """Extract schema from Yup validation definitions."""
        match = RE_YUP_OBJECT.search(context)
        if not match:
            return None

        fields_str = match.group(1)
        schema = {}
        for field_match in RE_YUP_FIELD.finditer(fields_str):
            field_name = field_match.group(1)
            yup_type = field_match.group(2)
            type_key = f"yup.{yup_type}"
            schema[field_name] = TYPE_MAP.get(type_key, "Any")

        return schema if schema else None

    # ------------------------------------------------------------------
    # JSON.stringify() Extraction
    # ------------------------------------------------------------------
    def _extract_json_stringify(self, context: str) -> Optional[dict]:
        """Extract schema from JSON.stringify() calls."""
        match = RE_JSON_STRINGIFY.search(context)
        if not match:
            return None

        obj_str = match.group(1)
        return self._parse_object_literal(obj_str)

    # ------------------------------------------------------------------
    # Body/Data Object Extraction
    # ------------------------------------------------------------------
    def _extract_body_object(self, context: str) -> Optional[dict]:
        """Extract schema from body/data object assignments."""
        match = RE_BODY_OBJECT.search(context)
        if not match:
            return None

        obj_str = match.group(1)
        return self._parse_object_literal(obj_str)

    # ------------------------------------------------------------------
    # TypeScript Interface Extraction
    # ------------------------------------------------------------------
    def _extract_ts_interface(self, context: str) -> Optional[dict]:
        """Extract schema from TypeScript-like type annotations."""
        matches = RE_TS_INTERFACE.findall(context)
        if not matches:
            return None

        schema = {}
        for field_name, ts_type in matches:
            schema[field_name] = TS_TYPE_MAP.get(ts_type.lower(), "Any")

        return schema if schema else None

    # ------------------------------------------------------------------
    # FormData Extraction
    # ------------------------------------------------------------------
    def _extract_formdata(self, context: str) -> Optional[dict]:
        """Extract field names from FormData.append() calls."""
        matches = RE_FORMDATA_APPEND.findall(context)
        if not matches:
            return None

        schema = {}
        for field_name in matches:
            schema[field_name] = "Any"

        return schema if schema else None

    # ------------------------------------------------------------------
    # Query Parameter Extraction
    # ------------------------------------------------------------------
    def _extract_query_params(self, context: str) -> Optional[dict]:
        """Extract parameter names from URL query strings."""
        matches = RE_QUERY_PARAMS.findall(context)
        if not matches:
            return None

        # Only return if we have unique field names
        unique_params = list(dict.fromkeys(matches))
        if len(unique_params) < 1:
            return None

        schema = {}
        for param in unique_params:
            schema[param] = "String"

        return schema if schema else None

    # ------------------------------------------------------------------
    # Object Literal Parser
    # ------------------------------------------------------------------
    def _parse_object_literal(self, obj_str: str) -> Optional[dict]:
        """
        Parse a JavaScript object literal string and infer types
        from the values.
        """
        schema = {}
        for match in RE_OBJECT_KV.finditer(obj_str):
            field_name = match.group(1)
            # Skip JS keywords that look like keys
            if field_name in (
                "method", "headers", "body", "mode", "cache",
                "credentials", "redirect", "referrer", "signal",
                "Content", "Accept", "Authorization", "type",
            ):
                continue

            if match.group(2) is not None:
                schema[field_name] = "String"
            elif match.group(3) is not None:
                val = match.group(3)
                schema[field_name] = "Float" if "." in val else "Int"
            elif match.group(4) is not None:
                schema[field_name] = "Boolean"
            else:
                schema[field_name] = "Any"

        return schema if schema else None

    # ------------------------------------------------------------------
    # Schema Cleanup
    # ------------------------------------------------------------------
    @staticmethod
    def _clean_schema(schema: dict) -> dict:
        """Remove obviously wrong or noise entries from schema."""
        # Fields to exclude (common JS config keys, not data fields)
        noise_keys = {
            "method", "headers", "body", "mode", "cache",
            "credentials", "redirect", "referrer", "signal",
            "prototype", "constructor", "toString", "valueOf",
            "length", "name", "__proto__", "undefined",
        }
        return {
            k: v
            for k, v in schema.items()
            if k not in noise_keys and len(k) > 1 and k.isidentifier()
        }

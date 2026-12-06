# Copyright 2026 harrylabsj
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Transport and JSON payload resource limits."""

from __future__ import annotations

import json
import os
from enum import StrEnum
from typing import Any

from kiwi_catalog.api.transport import INQUIRY_TRANSPORT_KEYS as INQUIRY_TRANSPORT_KEYS
from kiwi_catalog.core.errors import PayloadTooLargeError, ValidationError

DEFAULT_MAX_REQUEST_BODY_BYTES = 1024 * 1024
MAX_JSON_DEPTH = 16
MAX_JSON_ITEMS = 1000
MAX_JSON_STRING_CHARS = 65536
MAX_JSON_NODES = 10000


class RequestBodyError(StrEnum):
    """Fixed client-facing errors for body parsing and resource limits."""

    TOO_LARGE = "request body is too large"
    INVALID_JSON = "invalid JSON request body"
    NOT_OBJECT = "JSON request body must be an object"
    UNSUPPORTED_VALUES = "JSON request body contains unsupported values"
    TOO_DEEP = f"JSON request body nesting must be <= {MAX_JSON_DEPTH}"
    TOO_MANY_VALUES = f"JSON request body must contain at most {MAX_JSON_NODES} values"
    STRING_TOO_LONG = f"JSON strings must be <= {MAX_JSON_STRING_CHARS} characters"
    TOO_MANY_FIELDS = f"JSON objects must contain at most {MAX_JSON_ITEMS} fields"
    INVALID_KEYS = "JSON object keys must be strings"
    TOO_MANY_ITEMS = f"JSON arrays must contain at most {MAX_JSON_ITEMS} items"

    @property
    def status(self) -> int:
        return 413 if self is RequestBodyError.TOO_LARGE else 400


def max_request_body_bytes() -> int:
    # 本库 env 名优先，提取遗留的 SHOPPING_ 名兼容回退。
    raw = (
        os.environ.get("KIWI_CATALOG_MAX_REQUEST_BODY_BYTES")
        or os.environ.get("SHOPPING_MAX_REQUEST_BODY_BYTES")
        or DEFAULT_MAX_REQUEST_BODY_BYTES
    )
    try:
        value = int(str(raw))
    except ValueError:
        return DEFAULT_MAX_REQUEST_BODY_BYTES
    return min(max(value, 1024), 16 * 1024 * 1024)


def decode_request_body(raw: bytes) -> dict[str, Any] | RequestBodyError:
    try:
        payload = json.loads(raw.decode("utf-8") or "{}")
    except RecursionError:
        return RequestBodyError.TOO_DEEP
    except (UnicodeDecodeError, json.JSONDecodeError):
        return RequestBodyError.INVALID_JSON
    if not isinstance(payload, dict):
        return RequestBodyError.NOT_OBJECT
    error = _payload_error(payload)
    return payload if error is None else error


def validate_payload(payload: Any, *, skip_keys: frozenset[str] = frozenset()) -> None:
    error = _payload_error(payload, skip_keys=skip_keys)
    if error is RequestBodyError.TOO_LARGE:
        raise PayloadTooLargeError(error.value)
    if error is not None:
        raise ValidationError(error.value)


def _payload_error(
    payload: Any, *, skip_keys: frozenset[str] = frozenset()
) -> RequestBodyError | None:
    """Validate client JSON limits.

    ``skip_keys`` names top-level transport-injected fields that are not part of
    the client JSON and are bounded by their own handler.  The open-inquiry
    relay injects the original request bytes as one base64 string
    (``_raw_inquiry_body_b64``, up to 87384 chars for a 64 KiB body) plus
    header-derived metadata.  Counting them here would reject every raw body
    above 49152 bytes on the fallback stack only, while the FastAPI stack
    validates the original body before injecting anything.  The relay handler
    separately enforces the raw byte limit, so skipping these fields keeps both
    stacks at the documented 64 KiB.

    ``skip_keys`` must only be supplied by the transport after it has already
    validated the unmodified client body (see ``INQUIRY_TRANSPORT_KEYS``).  It
    must never be derived from the payload itself: a client can send the same
    key names in its JSON.
    """
    visible_payload = payload
    if skip_keys and isinstance(payload, dict):
        visible_payload = {k: v for k, v in payload.items() if k not in skip_keys}
    try:
        encoded_size = len(json.dumps(visible_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    except RecursionError:
        return RequestBodyError.TOO_DEEP
    except (TypeError, ValueError):
        return RequestBodyError.UNSUPPORTED_VALUES
    if encoded_size > max_request_body_bytes():
        return RequestBodyError.TOO_LARGE

    nodes = 0

    def walk(value: Any, depth: int) -> RequestBodyError | None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES:
            return RequestBodyError.TOO_MANY_VALUES
        if depth > MAX_JSON_DEPTH:
            return RequestBodyError.TOO_DEEP
        if isinstance(value, str):
            if len(value) > MAX_JSON_STRING_CHARS:
                return RequestBodyError.STRING_TOO_LONG
        elif isinstance(value, dict):
            if len(value) > MAX_JSON_ITEMS:
                return RequestBodyError.TOO_MANY_FIELDS
            for key, child in value.items():
                if not isinstance(key, str):
                    return RequestBodyError.INVALID_KEYS
                if depth == 0 and key in skip_keys:
                    continue
                error = walk(child, depth + 1)
                if error is not None:
                    return error
        elif isinstance(value, list):
            if len(value) > MAX_JSON_ITEMS:
                return RequestBodyError.TOO_MANY_ITEMS
            for child in value:
                error = walk(child, depth + 1)
                if error is not None:
                    return error
        return None

    return walk(payload, 0)

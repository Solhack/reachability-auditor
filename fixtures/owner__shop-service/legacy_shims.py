"""Unused helpers — none of this is imported by the running service."""

from httpx_util import encode_query_component


def _legacy_header_shim(value: str) -> str:
    # only referenced by tests, never by the app
    return encode_query_component(value)

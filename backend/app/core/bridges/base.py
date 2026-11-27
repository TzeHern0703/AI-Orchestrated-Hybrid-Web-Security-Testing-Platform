"""Pluggable source-file -> endpoint bridge.

The correlation engine needs to know which runtime endpoint(s) a source file serves
so it can match a white-box finding to a black-box one. That mapping is framework- and
strategy-specific, so it lives behind this interface:

- Bridge A (this phase): StaticRouteBridge, parses Express route registration (static).
- Bridge C (a later phase): dynamic coverage — a DIFFERENT implementation of the SAME
  interface, so the engine never changes.

Endpoints MUST be produced with `normalize_endpoint()` so they compare equal to the
black-box findings' `endpoint` strings.
"""

from abc import ABC, abstractmethod
from typing import ClassVar


class Bridge(ABC):
    name: ClassVar[str]

    @abstractmethod
    def endpoints_for(self, file_path: str) -> list[str]:
        """Normalised "METHOD /path" endpoints the given repo-relative file serves."""

    def templatize_endpoint(self, endpoint: str) -> str:
        """Rewrite a concrete black-box endpoint to this bridge's templated form.

        Default: identity (the endpoint already matches what the bridge emits, e.g. the
        Express bridge). Bridges whose endpoints carry path params (e.g. the Flask/OpenAPI
        bridge, `/users/v1/{username}`) override this so a runtime finding at
        `GET /users/v1/name1` matches the templated endpoint. Applied in the correlation
        stage (tasks), NOT in the engine, so correlate() is unchanged.
        """
        return endpoint

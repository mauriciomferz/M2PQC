from __future__ import annotations

from typing import Any


class ServiceError(Exception):
    """Safe, machine-readable service failure."""

    def __init__(
        self,
        status: int,
        code: str,
        detail: str,
        *,
        retryable: bool = False,
        current_state: str | None = None,
        current_version: int | None = None,
        expected_request_hash: str | None = None,
        invalid_params: list[dict[str, str]] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.retryable = retryable
        self.current_state = current_state
        self.current_version = current_version
        self.expected_request_hash = expected_request_hash
        self.invalid_params = invalid_params or []

    def problem(self, request_id: str, instance: str | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "type": f"https://errors.m2pqc.invalid/{self.code.lower().replace('_', '-')}",
            "title": self.code.replace("_", " ").title(),
            "status": self.status,
            "detail": self.detail,
            "code": self.code,
            "requestId": request_id,
            "retryable": self.retryable,
        }
        optional = {
            "instance": instance,
            "currentState": self.current_state,
            "currentVersion": self.current_version,
            "expectedRequestHash": self.expected_request_hash,
        }
        result.update({key: value for key, value in optional.items() if value is not None})
        if self.invalid_params:
            result["invalidParams"] = self.invalid_params
        return result


def require(condition: bool, status: int, code: str, detail: str) -> None:
    if not condition:
        raise ServiceError(status, code, detail)

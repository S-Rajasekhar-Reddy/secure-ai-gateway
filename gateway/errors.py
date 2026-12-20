"""Errors returned to clients, in the OpenAI error shape so existing SDKs surface them cleanly."""
from __future__ import annotations

from starlette.responses import JSONResponse

_TYPE_BY_STATUS = {
    400: "invalid_request_error",
    401: "authentication_error",
    403: "permission_error",
    404: "not_found_error",
    405: "invalid_request_error",
    413: "invalid_request_error",
    415: "invalid_request_error",
    429: "rate_limit_error",
    502: "upstream_error",
    503: "service_unavailable",
    504: "upstream_timeout",
}


class GatewayError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict[str, str] | None = None,
                 log_fields: dict | None = None) -> None:
        super().__init__(message)
        self.log_fields = log_fields or {}  # extra access-log fields (never request content)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}

    def response(self, request_id: str) -> JSONResponse:
        body = {"error": {"message": self.message, "type": _TYPE_BY_STATUS.get(self.status, "api_error"),
                          "code": self.code, "request_id": request_id}}
        return JSONResponse(body, status_code=self.status, headers={**self.headers, "x-request-id": request_id})

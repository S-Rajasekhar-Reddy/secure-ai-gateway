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
                 log_fields: dict | None = None, denial: str | None = None) -> None:
        super().__init__(message)
        # MCP refusals: the reason code for the audit log's mcp.denied event.
        self.denial = denial
        self.log_fields = log_fields or {}  # extra access-log fields (never request content)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}

    def response(self, request_id: str) -> JSONResponse:
        body = {"error": {"message": self.message, "type": _TYPE_BY_STATUS.get(self.status, "api_error"),
                          "code": self.code, "request_id": request_id}}
        return JSONResponse(body, status_code=self.status, headers={**self.headers, "x-request-id": request_id})


class RpcError(GatewayError):
    """A refusal by the MCP proxy in the JSON-RPC error shape MCP clients expect. `request_id` in response()
    goes into a header only; the body carries the caller's JSON-RPC id, if a valid one could be read."""

    def __init__(self, status: int, code: str, rpc_code: int, message: str, *, denial: str,
                 rpc_id: str | int | None = None, data: dict | None = None) -> None:
        super().__init__(status, code, message, denial=denial)
        self.rpc_code = rpc_code
        self.rpc_id = rpc_id
        self.data = data

    def response(self, request_id: str) -> JSONResponse:
        error: dict = {"code": self.rpc_code, "message": self.message}
        if self.data is not None:
            error["data"] = self.data
        body = {"jsonrpc": "2.0", **({} if self.rpc_id is None else {"id": self.rpc_id}), "error": error}
        return JSONResponse(body, status_code=self.status, headers={**self.headers, "x-request-id": request_id})

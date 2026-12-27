"""
GrayStrike Safe Defensive MCP API (/api/v1/mcp)
Allows Claude Desktop, Cursor, Copilot, and MCP clients to list & execute
Progent-governed defensive security tools over JSON-RPC 2.0.
"""

from typing import Any, Dict, Optional
from fastapi import APIRouter, Request, Response

from backend.app.services.graystrike_mcp_server import graystrike_mcp_server

router = APIRouter()


@router.post("")
async def mcp_jsonrpc_endpoint(request: Request) -> Response:
    """Handles MCP JSON-RPC 2.0 calls (initialize, tools/list, tools/call)."""
    payload: Dict[str, Any] = await request.json()
    rpc_resp: Optional[Dict[str, Any]] = graystrike_mcp_server.handle_jsonrpc(payload)
    if rpc_resp is None:
        return Response(status_code=204)
    return Response(content=__import__("json").dumps(rpc_resp), media_type="application/json")


@router.get("/config")
async def get_mcp_ide_config(request: Request) -> Dict[str, Any]:
    """Returns ready-to-paste Cursor / Claude Desktop `.mcp.json` config and tool catalog."""
    base = str(request.base_url).rstrip("/")
    return graystrike_mcp_server.generate_ide_mcp_config(api_base_url=base)

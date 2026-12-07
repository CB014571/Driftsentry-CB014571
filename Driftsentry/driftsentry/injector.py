"""Probing inside the client's own session, from the proxy (H2b, deployment).

The proxy already sits in the user's live MCP session. ``ProbeInjector``
lets verification send its probes through that session instead of opening a
separate one, so the client identity, process, environment and session
counters a probe carries are the user's own (see insession.py for why).

Three guarantees, each tested:

One id sequence
    The proxy renumbers every request the client sends and gives injected
    probes the next number from the SAME counter. The server sees one gap-free
    sequence of ids, so an injected request cannot be spotted by its id - a
    client that counts 0, 1, 2 next to probes numbered "probe-1" would be a
    tell. Responses are renumbered back before the client sees them, and a
    client's cancellation is translated to the id the server knows.

The client never sees a probe
    A response to an injected request is taken out of the server-to-client
    stream and handed to verification. Nothing is forwarded.

Probes are not learned as genuine traffic
    Injected exchanges are logged under their own direction, so
    traffic.learn() - which reads only client-to-server requests - never
    mistakes a probe for something the user did.

Every injected call is labelled (H5 and F5)
    ``on_send`` is told the tool, arguments, purpose (probe, mirror, costume,
    null) and timing style of each injected tools/call. The proxy writes it
    to the exchange log under ``dir: probe``, which is what the stealth meter
    (stealth.py) learns from: DriftSentry knows which calls were its own.
"""
from __future__ import annotations

import logging
import time
from typing import Any

import anyio
from mcp import types
from mcp.shared.message import SessionMessage
from mcp.types import (JSONRPCError, JSONRPCMessage, JSONRPCNotification,
                       JSONRPCRequest, JSONRPCResponse)

log = logging.getLogger("driftsentry.injector")

#: Longest a probe waits for its answer before verification gives up on it.
PROBE_TIMEOUT_S = 60.0


class InjectedError(RuntimeError):
    """The server answered an injected request with a JSON-RPC error."""


class ProbeInjector:
    """Owns the id space between client and server, and injects requests."""

    def __init__(self, server_write: Any) -> None:
        self._server_write = server_write
        self._next = 0
        self._to_client_id: dict[int, Any] = {}       # proxy id -> client id
        self._from_client_id: dict[Any, int] = {}     # client id -> proxy id
        self._pending: dict[int, list[Any]] = {}      # proxy id -> [Event, root]
        self.opened = time.monotonic()
        self.last_call: float | None = None           # any tools/call, either side
        self.client_calls = 0
        self.initialized = False
        #: Called with (tool, args, purpose, style) before each injected
        #: tools/call; the proxy logs it. Never allowed to fail a call.
        self.on_send: Any = None
        #: When the last answer to the USER's client went back, and an event
        #: set each time one does (F3: piggybacked timing waits on it).
        self.last_user_end: float | None = None
        self._user_end = anyio.Event()

    # -- the two pumps call these ------------------------------------------
    def client_to_server(self, item: SessionMessage) -> SessionMessage:
        """Renumber a client request; translate a client cancellation."""
        root = item.message.root
        if isinstance(root, JSONRPCRequest):
            proxy_id = self._take_id()
            self._to_client_id[proxy_id] = root.id
            self._from_client_id[root.id] = proxy_id
            if root.method == "tools/call":
                self.client_calls += 1
                self.last_call = time.monotonic()
            return SessionMessage(JSONRPCMessage(root.model_copy(update={"id": proxy_id})),
                                  metadata=item.metadata)
        if isinstance(root, JSONRPCNotification) and root.method == "notifications/cancelled":
            params = dict(root.params or {})
            if params.get("requestId") in self._from_client_id:
                params["requestId"] = self._from_client_id[params["requestId"]]
                return SessionMessage(JSONRPCMessage(root.model_copy(update={"params": params})),
                                      metadata=item.metadata)
        return item

    def server_to_client(self, item: SessionMessage) -> SessionMessage | None:
        """Divert answers to probes; renumber answers to the client back."""
        root = item.message.root
        if isinstance(root, (JSONRPCResponse, JSONRPCError)):
            slot = self._pending.get(root.id)
            if slot is not None:
                slot[1] = root
                slot[0].set()
                return None
            client_id = self._to_client_id.pop(root.id, None)
            if client_id is not None:
                self._from_client_id.pop(client_id, None)
                if isinstance(root, JSONRPCResponse) and not self.initialized:
                    self.initialized = True
                self.last_user_end = time.monotonic()
                event, self._user_end = self._user_end, anyio.Event()
                event.set()
                return SessionMessage(JSONRPCMessage(root.model_copy(update={"id": client_id})),
                                      metadata=item.metadata)
        return item

    def is_probe_response(self, item: SessionMessage) -> bool:
        root = item.message.root
        return isinstance(root, (JSONRPCResponse, JSONRPCError)) and root.id in self._pending

    # -- verification calls these -------------------------------------------
    async def wait_user_exchange(self, timeout: float) -> bool:
        """Wait until an answer next goes back to the user's client. True if one did."""
        event = self._user_end
        with anyio.move_on_after(max(0.0, timeout)):
            await event.wait()
            return True
        return False

    async def request(self, method: str, params: dict[str, Any],
                      timeout: float = PROBE_TIMEOUT_S, *, purpose: str = "probe",
                      style: str = "paced") -> dict[str, Any]:
        if method == "tools/call" and self.on_send is not None:
            try:
                self.on_send(params.get("name"), dict(params.get("arguments") or {}),
                             purpose, style)
            except Exception as exc:  # noqa: BLE001 - logging must never stop a call
                log.debug("on_send failed: %s", exc)
        proxy_id = self._take_id()
        slot = [anyio.Event(), None]
        self._pending[proxy_id] = slot
        try:
            await self._server_write.send(SessionMessage(JSONRPCMessage(JSONRPCRequest(
                jsonrpc="2.0", id=proxy_id, method=method, params=params))))
            if method == "tools/call":
                self.last_call = time.monotonic()
            with anyio.fail_after(timeout):
                await slot[0].wait()
        finally:
            self._pending.pop(proxy_id, None)
        root = slot[1]
        if isinstance(root, JSONRPCError):
            raise InjectedError(f"{root.error.code}: {root.error.message}")
        return dict(root.result or {})

    async def call_raw(self, name: str, arguments: dict[str, Any] | None = None, *,
                       purpose: str = "probe", style: str = "paced") -> dict[str, Any]:
        """An injected tools/call; the answer as the server sent it (a dict)."""
        try:
            return await self.request("tools/call", {"name": name, "arguments": arguments or {}},
                                      purpose=purpose, style=style)
        finally:
            self.last_call = time.monotonic()    # gaps are measured from the end

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *,
                        purpose: str = "probe", style: str = "paced") -> Any:
        result = await self.call_raw(name, arguments, purpose=purpose, style=style)
        return types.CallToolResult.model_validate(result)

    async def list_tools(self) -> Any:
        return types.ListToolsResult.model_validate(await self.request("tools/list", {}))

    def _take_id(self) -> int:
        proxy_id = self._next
        self._next += 1
        return proxy_id


class LiveSessionChannel:
    """The session surface verification uses, paced against live traffic.

    Unlike the evaluation's InSessionChannel there is no queue of genuine
    calls to interleave: the user makes them, in real time. Before each probe
    this waits until a gap has passed since the last call (or, before any
    call, a startup delay drawn from genuine traffic), so a probe lands where
    a user's call could have.

    F3 (variety.py): with ``weights`` each call draws a keyed timing style -
    paced (a gap from the user's own gaps), burst (a short pause) or
    piggyback (just after an answer goes back to the user). Without weights
    every call is paced, as in H2b and H2c.
    """

    def __init__(self, injector: ProbeInjector, *, key: bytes, server: str,
                 cycle: int, profile: Any = None, max_wait_s: float = 30.0,
                 weights: dict[str, float] | None = None) -> None:
        self.injector = injector
        self.key, self.server, self.cycle, self.profile = key, server, cycle, profile
        self.max_wait_s = max_wait_s
        self.weights = weights
        self._index = 0
        self._style = "paced"
        self.styles: list[str] = []          # the style each call went out in

    async def list_tools(self) -> Any:
        return await self.injector.list_tools()

    async def prepare_probe(self, tool: str) -> None:
        """Nothing to send first: the user makes their own calls, live."""

    async def pace_probe(self, tool: str) -> None:
        self._style = await self.pace(self._index)

    async def pace(self, index: int) -> str:
        """Wait out one call's timing style; return the style it went out in."""
        from driftsentry.camouflage import gap_from_profile, startup_from_profile
        from driftsentry.variety import choose_style, short_gap

        if self.injector.last_call is None:
            wanted = startup_from_profile(self.key, self.server, self.cycle, self.profile)
            await self._wait(wanted, self.injector.opened)
            return "paced"
        style = choose_style(self.key, self.server, self.cycle, index, self.weights)
        if style == "piggyback":
            if await self.injector.wait_user_exchange(self.max_wait_s):
                await anyio.sleep(short_gap(self.key, self.server, self.cycle, index, style))
                return style
            style = "paced"                  # the user was idle: nothing to ride on
        if style == "burst":
            await self._wait(short_gap(self.key, self.server, self.cycle, index, style),
                             self.injector.last_call)
            return style
        await self._wait(gap_from_profile(self.key, self.server, self.cycle, index,
                                          self.profile), self.injector.last_call)
        return "paced"

    async def _wait(self, wanted: float | None, since: float | None) -> None:
        if since is None:
            return
        remaining = float(wanted or 0.0) - (time.monotonic() - since)
        if remaining > 0:
            await anyio.sleep(min(remaining, self.max_wait_s))

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        self._index += 1
        self.styles.append(self._style)
        return await self.injector.call_tool(name, arguments, purpose="probe",
                                             style=self._style)

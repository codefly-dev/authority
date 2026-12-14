"""Method-bound, single-use hop admission for Python services.

The hop alone holds a signing seed. The authority publishes its public half in
Keys (admission_keys), which verifiers already read: they check each admission
by a published key, trusting every one while a key rotates, authenticate the
Work Context and consume each signed nonce in a durable store shared by all
replicas. See libraries/hop/README.md for the wire contract.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from concurrent import futures
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .admitted import (
    ADMITTED_KEY, ANY_ACTION, Admission, Grant, Held, Method, Named, Permission, Selection,
    admission_of, admitted, check_declarations, check_route, check_template, declaration, encode_grants, grants_held, grants_of,
)
from .call import SKEW, Expired, Replayed, ReplayStore, ReservationStore, _proof, admission_keys, check, signed_by
from authority_client._gen.host.authority.v1.authority_pb2 import KeysRequest
from authority_client._gen.host.authority.v1.work_context_pb2 import WorkContextV1
from authority_client.work_context import Claims, Trust, Unauthenticated, Reason, authenticate_token, bound_token, collect

__all__ = ["Identity", "Verifier", "Unauthenticated", "Reason", "identity_of", "ReplayStore", "ReservationStore", "Replayed", "Expired", "NoAdmissionKeys",
           "ADMISSION_MAX_AGE", "ADMISSION_STALE",
           "ADMITTED_KEY", "ANY_ACTION", "Admission", "Grant", "Held", "Method", "Named", "Permission", "Selection",
           "admission_of", "admitted", "encode_grants", "grants_of", "check_route", "check_template"]

WORK_CONTEXT_KEY = "x-codefly-work-context"
STAMP_PREFIX = "x-codefly-hop-"
PROOF_KEY = STAMP_PREFIX + "proof"
OWNER_KEY = STAMP_PREFIX + "owner"
OWNER_KIND_KEY = STAMP_PREFIX + "owner-kind"
TENANT_KEY = STAMP_PREFIX + "tenant"
ACTORS_KEY = STAMP_PREFIX + "actors"
SCOPES_KEY = STAMP_PREFIX + "scopes"
BINDING_KEY = STAMP_PREFIX + "binding"
TASK_KEY = STAMP_PREFIX + "task"
EXPIRES_KEY = STAMP_PREFIX + "expires"

# What the verifier says about its key reads, for the module's own logs: never a
# header, a key or a token.
_log = logging.getLogger(__name__)
CONTEXT_KEY = STAMP_PREFIX + "context"
ADVISORY_KEY = STAMP_PREFIX + "advisory"

# The Go verifier's key policy: re-read on an unknown key at most every 10 s,
# and when older than 5 min, on a read of its own bounded by 5 s; unreadable
# keys are trusted no longer than 15 min. A stamp signed by no admission key
# held waits for the read running, or starts one, at most once per SIGNER_RETRY
# for every such stamp together (a stamp names no key id): a restarted hop signs
# with its fresh key at once, and is admitted after one read instead of after
# KEY_MAX_AGE.
KEY_RETRY, KEY_MAX_AGE, KEY_STALE, KEY_TIMEOUT = 10.0, 300.0, 900.0, 5.0
SIGNER_RETRY = 10.0
# The hop's admission keys are held to shorter bounds than the Work Context
# keys, as in Go, because a withdrawn one must stop admitting promptly: a stamp
# or a readiness poll arriving when they were read more than ADMISSION_MAX_AGE
# ago starts a re-read (at most every KEY_RETRY) and uses them while it runs,
# so a key the authority withdrew stops admitting when that read lands; keys
# the authority has not confirmed for ADMISSION_STALE admit nothing, the call
# waiting for a read first.
ADMISSION_MAX_AGE, ADMISSION_STALE = 10.0, 120.0


@dataclass(frozen=True)
class Identity:
    """Who a call is for, read from the authenticated Work Context."""

    owner: str
    owner_kind: str
    tenant: str
    actors: tuple[str, ...] = ()
    # Kind-wide effective scopes, each "<resource kind>:<action>"; claims.allows
    # answers resource-exact questions.
    scopes: tuple[str, ...] = ()
    binding: str = ""
    task: str = ""
    expires: int = 0
    # The authenticated Work Context, as forwarded.
    context: str = field(default="", repr=False)
    # The refusal the hop allowed in warning mode; diagnostic, grants nothing.
    advisory: str = ""
    claims: Claims | None = field(default=None, compare=False, repr=False)
    # What the call holds once every actor narrowed it, each grant with its
    # selection: what the hop stamps as ADMITTED_KEY.
    grants: tuple[Grant, ...] = ()
    # What admitted this call on its method, set by the Verifier for a call the
    # hop stamped an admission on; None when it stamped none. A handler reads
    # ``admitted(identity)`` instead of naming a permission.
    admitted: Admission | None = field(default=None, compare=False, repr=False)

    def has(self, kind: str, action: str) -> bool:
        """Whether the call may do action on the whole of kind."""
        return f"{kind}:{action}" in self.scopes


def identity_of(context) -> Identity:
    """The Go library's IdentityOf: owner authority narrowed by every actor's
    grant; resource-limited scopes are left out rather than widened."""
    scopes = _flatten(context.authority_scopes)
    actors = []
    for actor in context.actor_chain:
        actors.append(actor.principal_id)
        held = _flatten(actor.granted_scopes)  # an actor granted nothing narrows to nothing
        scopes = [s for s in scopes if s in held]
    return Identity(
        owner=context.owner_principal_id,
        owner_kind=context.owner_principal_kind,
        tenant=context.tenant_id,
        actors=tuple(actors),
        scopes=tuple(scopes),
        binding=context.operation_binding.binding_id,
        task=context.task_id,
        expires=int(context.expires_at_unix),
        grants=grants_held(context),
    )


def _store_refusal(error: Exception) -> Unauthenticated:
    """The refusal a failed reservation answers: never the backend's error."""
    if isinstance(error, Unauthenticated):
        return error
    if isinstance(error, Replayed):
        return Unauthenticated(Reason.STAMPREPLAYED)
    if isinstance(error, Expired):
        return Unauthenticated(Reason.STAMPWINDOW)
    return Unauthenticated(Reason.STAMPSTORE)


def _within(until: int, arrival: float, mark: float) -> None:
    """A store without ``reserve`` keeps a nonce to its retention and may then
    evict it. A consumption that only succeeded because that retention had
    passed found an evicted nonce, not a new one: it is refused on the window,
    so a second delivery never runs."""
    if arrival + (time.monotonic() - mark) >= until:
        raise Unauthenticated(Reason.STAMPWINDOW)


class Verifier:
    """The one module-side entry point: authenticates every call the hop forwards.

    ``keys`` is the authority interface's generated ``AuthorityServiceStub`` (or
    anything with its ``Keys``): the published keys, the Work Context's and the
    hop's admission keys, are read through it, never typed in. Build it once at
    startup; it never fails on an authority that is not serving yet, and refuses
    calls, with the reason, until the keys are read. Without ``replay`` it
    authenticates bare tokens only and admits no call.

    ``declarations`` is what each method the module serves declares, keyed
    "/package.Service/Method" or, for an HTTP route, "<VERB> <template>": the
    table ``identity.admitted`` is read over. Without it every method reads as
    undeclared and selects nothing.
    """

    def __init__(self, keys, *, audience: str, replay: ReplayStore | None = None,
                 now: Callable[[], float] | None = None, timeout: float = KEY_TIMEOUT,
                 declarations: Mapping[str, Method] | None = None) -> None:
        admitting = replay is not None
        if keys is None or not audience:
            raise Unauthenticated(Reason.CONFIGURATION)
        if admitting and os.environ.get("CODEFLY__ENVIRONMENT") != "local" and getattr(replay, "shared", False) is not True:
            # A process-local store answers only for its own process: a captured
            # admission would replay once per replica, and a restart would
            # forget every reservation. Only the run named exactly "local" may.
            raise Unauthenticated(Reason.STORENOTSHARED)
        self._source, self._audience, self._timeout = keys, audience, timeout
        self._replay = replay
        # Held to the route grammar as it is loaded (check_declarations).
        check_declarations(declarations)
        self._declared = dict(declarations or {})
        self._now = now or time.time
        self._lock = threading.Lock()
        self._trust: Trust | None = None
        self._admission: tuple[str, ...] = ()  # the published hop admission keys, hex
        self._fetched = 0.0
        self._tried = float("-inf")
        self._signer = float("-inf")  # when a stamp under an unheld admission key last started a read
        self._inflight: futures.Future[None] | None = None  # done when the running read ends
        self.keys_error: Exception | None = None  # the last read's failure, for logs; never sent to a caller
        with self._lock:
            started = self._refresh()
        futures.wait((started,), timeout)

    def ready(self) -> bool:
        """Whether the keys this verifier needs are held, as Go's ``Ready`` reports
        it: true from the first successful read and through failed re-reads inside
        the 15-minute window; false before any read succeeded or once the keys are
        stale. A verifier that admits calls (built with ``replay``) also needs a
        published hop admission key: keys that read but publish none, or a read
        that sees the last one withdrawn, leave it unready, because every call
        would be refused. A token-only verifier needs none. Readiness uses this,
        never ``keys_error``: a brief authority outage must not take a replica out
        of rotation while its keys are still trusted. It also starts the read a call
        would (keys missing or older than 5 min, or no admission key published, at
        most every 10 s, never waiting), so an unready replica, which gets no calls, recovers, and an idle one never
        goes stale."""
        with self._lock:
            now = self._now()
            unadmitting = self._replay is not None and not self._admission
            # An admitting verifier keeps its admission keys no older than
            # ADMISSION_MAX_AGE, so a withdrawn one is dropped without traffic.
            aged = self._replay is not None and now - self._fetched > ADMISSION_MAX_AGE
            if (self._trust is None or now - self._fetched > KEY_MAX_AGE or unadmitting or aged) and self._inflight is None and now - self._tried >= KEY_RETRY:
                self._refresh()
            return self._trust is not None and now - self._fetched <= KEY_STALE and not unadmitting

    def verify(self, headers: Mapping[str, str] | Iterable[tuple[str, str]], method: str) -> Identity:
        """Who the call is for, or ``Unauthenticated`` naming why it is refused.
        The admission is checked first, by the published hop admission keys
        held: nothing that is not signed for this exact method and audience
        reaches the Work Context's key read or starts one, and its single-use
        nonce is reserved before that read. It may wait up to the read's timeout
        for a key it does not hold yet, or for keys past the stale window; an
        asyncio handler uses ``verify_async``.

        The reservation's in-flight hold ends when ``verify`` returns, so it
        lasts to the admission's expiry plus the clock allowance. A handler
        whose work follows uses ``admit``, which holds it until that work ends."""
        identity, finish = self._admit(headers, method)
        finish()
        return identity

    @contextmanager
    def admit(self, headers: Mapping[str, str] | Iterable[tuple[str, str]], method: str):
        """``verify`` that holds the single-use reservation until the block
        exits, however it exits. Enter it as soon as the call's headers have
        arrived, before its body is read::

            with verifier.admit(metadata, method) as identity:
                ...  # the handler
        """
        identity, finish = self._admit(headers, method)
        try:
            yield identity
        finally:
            finish()

    async def verify_async(self, headers: Mapping[str, str] | Iterable[tuple[str, str]], method: str) -> Identity:
        """``verify`` for an asyncio handler: a wait for the keys is awaited on the
        event loop and holds no thread, so any number of waiting calls leave the
        loop's executor free; a call whose key is held never waits."""
        identity, finish = await self._admit_async(headers, method)
        await finish()
        return identity

    @asynccontextmanager
    async def admit_async(self, headers: Mapping[str, str] | Iterable[tuple[str, str]], method: str):
        """``admit`` for an asyncio handler."""
        identity, finish = await self._admit_async(headers, method)
        try:
            yield identity
        finally:
            await finish()

    def _admit(self, headers, method):
        arrival, mark = self._now(), time.monotonic()
        pairs = self._pairs(headers)
        wait = self._admission_read(pairs)
        if wait is not None:
            futures.wait((wait,), self._timeout)
        key, wait, started = self._signer_key(pairs, reread=True)
        if wait is not None:
            futures.wait((wait,), self._timeout)
            key, _, _ = self._signer_key(pairs, reread=False, started=started)
        pairs, token, call = self._bound(pairs, key, method, arrival)
        managed = _managed(self._replay, "reserve", "finish")
        until = call.expires + SKEW
        try:
            if managed:
                self._replay.reserve(call.nonce, until)
            else:
                self._replay.consume(call.nonce, until)
        except Exception as error:
            raise _store_refusal(error) from error
        if not managed:
            _within(until, arrival, mark)

        def finish():
            if managed:
                try:
                    self._replay.finish(call.nonce)
                except Exception:
                    pass  # a failed release keeps the reservation held: never reopen
        try:
            wait = self._start(_key_id(token))
            if wait is not None:
                futures.wait((wait,), self._timeout)
            return self._finish(pairs, token, method), finish
        except BaseException:
            finish()
            raise

    async def _admit_async(self, headers, method):
        arrival, mark = self._now(), time.monotonic()
        pairs = self._pairs(headers)
        wait = self._admission_read(pairs)
        if wait is not None:
            try:
                await asyncio.wait_for(asyncio.wrap_future(wait), self._timeout)
            except asyncio.TimeoutError:
                pass  # judged below on the keys held: missing or stale ones are refused with the reason
        key, wait, started = self._signer_key(pairs, reread=True)
        if wait is not None:
            try:
                await asyncio.wait_for(asyncio.wrap_future(wait), self._timeout)
            except asyncio.TimeoutError:
                pass  # judged below on the keys held: a key still unheld is refused as stamp_proof
            key, _, _ = self._signer_key(pairs, reread=False, started=started)
        pairs, token, call = self._bound(pairs, key, method, arrival)
        managed = _managed(self._replay, "reserve_async", "finish_async")
        until = call.expires + SKEW
        try:
            if managed:
                await self._replay.reserve_async(call.nonce, until)
            else:
                await self._replay.consume_async(call.nonce, until)
        except Exception as error:
            raise _store_refusal(error) from error
        if not managed:
            _within(until, arrival, mark)

        async def finish():
            if managed:
                try:
                    await self._replay.finish_async(call.nonce)
                except Exception:
                    pass  # a failed release keeps the reservation held: never reopen
        try:
            wait = self._start(_key_id(token))
            if wait is not None:
                try:
                    await asyncio.wait_for(asyncio.wrap_future(wait), self._timeout)
                except asyncio.TimeoutError:
                    pass  # judged below on the keys held: stale ones are refused with the reason
            return self._finish(pairs, token, method), finish
        except BaseException:
            await finish()
            raise

    def verify_token(self, token: str) -> Identity:
        """Authenticate a bare token with the same fail-closed key cache. It
        establishes no admission: no method binding is checked and no nonce is
        consumed, so a service admitting hop calls uses ``verify``."""
        wait = self._start(_key_id(token))
        if wait is not None:
            futures.wait((wait,), self._timeout)
        return self._token_identity(token)

    async def verify_token_async(self, token: str) -> Identity:
        """Async bare-token verification; never blocks the event loop."""
        wait = self._start(_key_id(token))
        if wait is not None:
            try:
                await asyncio.wait_for(asyncio.wrap_future(wait), self._timeout)
            except asyncio.TimeoutError:
                pass
        return self._token_identity(token)

    def _pairs(self, headers) -> list[tuple[str, str]]:
        if self._replay is None:
            # A token-only verifier holds no replay store, so it can establish
            # no admission.
            raise Unauthenticated(Reason.CONFIGURATION)
        return list(headers.items() if isinstance(headers, Mapping) else headers)

    def _admission_read(self, pairs) -> futures.Future[None] | None:
        """The read an admission must wait for, if any. An admission is judged on
        the keys held, and a stamp signed by no key held starts at most one read
        per ``SIGNER_RETRY`` (``_signer_key``), so a caller without an admission
        can neither drive the authority's keys nor delay a genuine call's read.
        When no trusted keys are held at all (never read, or past ``KEY_STALE``),
        or the last read published no admission key (the hop had not registered
        yet), it starts a read, at most every ``KEY_RETRY`` as readiness does,
        and the call waits for it. Admission keys read more than
        ``ADMISSION_MAX_AGE`` ago start one too, for a well-formed admission
        only, and are used while it runs: a key the authority withdrew stops
        admitting when that read lands. Past ``ADMISSION_STALE`` they are not
        used: a well-formed admission waits for the read."""
        with self._lock:
            now = self._now()
            age = now - self._fetched
            trusted = self._trust is not None and age <= KEY_STALE and bool(self._admission)
            # Only a well-formed admission starts or waits for a read of keys
            # that are held: nothing else reaches the key read.
            aged = trusted and age > ADMISSION_MAX_AGE and _proof(collect(pairs)) is not None
            if (not trusted or aged) and self._inflight is None and now - self._tried >= KEY_RETRY:
                self._refresh()
            return self._inflight if not trusted or (aged and age > ADMISSION_STALE) else None

    def _signer_key(self, pairs, *, reread: bool, started: bool = False) -> tuple[str, futures.Future[None] | None, bool]:
        """The published hop admission key the admission is signed by, judged on
        the keys held. A well-formed stamp signed by none of them may be a hop's
        that registered since the last read (a restarted gateway signs with its
        fresh key at once, and ``KEY_MAX_AGE`` is five minutes away): with
        ``reread``, it returns a read for the caller to wait for and judge the
        stamp again. A read already running (readiness, keys past
        ``KEY_MAX_AGE``, another stamp's) is that read, and waiting for it starts
        none; otherwise it starts one, at most once per ``SIGNER_RETRY`` for every
        such stamp together. Inside that window with no read running, or judged
        again after the read, it is refused as stamp_proof, so a flood of stamps
        under unknown keys costs the authority one read per ``SIGNER_RETRY``, as
        Go's does. It also returns whether this stamp started the read: only that
        caller logs the second verdict, so a flood adds no log lines."""
        with self._lock:
            if self._trust is None or self._now() - self._fetched > KEY_STALE:
                if isinstance(self.keys_error, Unauthenticated) and self.keys_error.reason == Reason.INVALIDKEY:
                    raise Unauthenticated(Reason.INVALIDKEY)
                raise Unauthenticated(Reason.KEYSUNAVAILABLE)
            published = self._admission
            # Keys the authority could not confirm for ADMISSION_STALE admit
            # nothing: one of them may have been withdrawn since.
            if not published:
                raise Unauthenticated(Reason.KEYSUNAVAILABLE)
            if self._now() - self._fetched > ADMISSION_STALE:
                raise Unauthenticated(Reason.KEYSUNAVAILABLE if _proof(collect(pairs)) is not None else Reason.STAMPPROOF)
            key = signed_by(pairs, published)
            if key:
                return key, None, False
            if not reread:
                if started:
                    _log.info("hop: after re-reading the published keys the stamp is still signed by no admission key; "
                              "refused as stamp_proof (audience=%s held_admission_keys=%d)", self._audience, len(published))
                raise Unauthenticated(Reason.STAMPPROOF)
            # Only a well-formed proof waits for or starts a read: nothing
            # without the proof reaches the key read.
            if _proof(collect(pairs)) is None:
                raise Unauthenticated(Reason.STAMPPROOF)
            if self._inflight is not None:
                return "", self._inflight, False
            now = self._now()
            if now - self._signer < SIGNER_RETRY:
                raise Unauthenticated(Reason.STAMPPROOF)
            self._signer = now
            _log.info("hop: a stamp is signed by no admission key held; re-reading the authority's published keys once "
                      "(audience=%s held_admission_keys=%d next_reread_after=%ss)", self._audience, len(published), SIGNER_RETRY)
            return "", self._refresh(), True

    def _bound(self, pairs, key, method, arrival):
        """The admission judged at the instant the call arrived, by the published
        hop admission key it is signed by."""
        call = check(pairs, key, method, self._audience, arrival)
        return pairs, bound_token(pairs), call

    def _start(self, key_id: str) -> futures.Future[None] | None:
        """Start a read when one is due; return it when this call must wait for it:
        its key is not held, or the held keys are past ``KEY_STALE`` (an idle
        replica's first call is judged on fresh keys, not refused while they
        arrive). Keys older than ``KEY_MAX_AGE`` but inside ``KEY_STALE`` are used
        while the read runs."""
        with self._lock:
            now = self._now()
            held = self._trust is not None and key_id in self._trust.keys
            if (not held or now - self._fetched > KEY_MAX_AGE) and self._inflight is None and now - self._tried >= KEY_RETRY:
                self._refresh()
            judgeable = held and now - self._fetched <= KEY_STALE
            return None if judgeable else self._inflight

    def _token_identity(self, token: str) -> Identity:
        with self._lock:
            if self._trust is None or self._now() - self._fetched > KEY_STALE:
                if isinstance(self.keys_error, Unauthenticated) and self.keys_error.reason == Reason.INVALIDKEY:
                    raise Unauthenticated(Reason.INVALIDKEY)
                raise Unauthenticated(Reason.KEYSUNAVAILABLE)
            trust = self._trust
        claims = authenticate_token(token, self._audience, trust)
        identity = identity_of(claims.context)
        return Identity(**{**identity.__dict__, "context": token, "claims": claims})

    def _finish(self, pairs: list[tuple[str, str]], token: str, method: str) -> Identity:
        identity = self._token_identity(token)
        values = collect(pairs)
        stamped = {
            OWNER_KEY: identity.owner, OWNER_KIND_KEY: identity.owner_kind, TENANT_KEY: identity.tenant,
            ACTORS_KEY: ",".join(identity.actors), SCOPES_KEY: ",".join(identity.scopes),
            BINDING_KEY: identity.binding, TASK_KEY: identity.task,
            EXPIRES_KEY: str(identity.expires) if identity.expires > 0 else "",
        }
        for key, want in stamped.items():
            got = values.get(key, [])
            if len(got) > 1 or (got[0] if got else "") != want:
                raise Unauthenticated(Reason.STAMPIDENTITY)
        # What the call holds is the token's too. A hop older than this key
        # stamps none, and the module is then handed no admission; one that is
        # stamped must be exactly what the authenticated claims hold.
        admission = None
        stamped = values.get(ADMITTED_KEY, [])
        if stamped:
            if len(stamped) != 1 or stamped[0] != encode_grants(identity.grants):
                raise Unauthenticated(Reason.STAMPIDENTITY)
            admission = admission_of(declaration(self._declared, method), method, identity.grants)
        # An admission carrying an advisory refusal is refused by ``check``, so
        # an admitted call never has one: diagnostic identity is never authority.
        return Identity(**{**identity.__dict__, "context": token, "advisory": "", "claims": identity.claims, "admitted": admission})

    def _refresh(self) -> futures.Future[None]:
        """Start the one read, on its own thread and timeout; the lock is held. The
        returned future is done when the read ends; it is running from the start,
        so a waiter that gives up (``wait_for`` cancelling its wrapper) cannot
        cancel it for the others."""
        if self._inflight is not None:
            return self._inflight
        done: futures.Future[None] = futures.Future()
        done.set_running_or_notify_cancel()
        self._inflight, self._tried = done, self._now()

        def read() -> None:
            trust, admission, error = None, (), None
            try:
                response = self._source.Keys(KeysRequest(), timeout=self._timeout)
                trust = Trust.from_keys(response, now=lambda: datetime.fromtimestamp(self._now(), timezone.utc))
                admission = admission_keys(response)
                if self._replay is not None and not admission:
                    error = NoAdmissionKeys()
            except Exception as failure:  # a gRPC error, a timeout, or keys that are unusable
                error = failure
            with self._lock:
                if trust is not None:
                    self._trust, self._admission, self._fetched = trust, admission, self._now()
                self.keys_error, self._inflight = error, None
            done.set_result(None)

        threading.Thread(target=read, name="codefly-hop-keys", daemon=True).start()
        return done


class NoAdmissionKeys(Exception):
    """What ``keys_error`` reports, for the module's logs, while the authority's
    keys read but publish no hop admission key: every call is refused as
    keys_unavailable until the authority publishes its hop's key."""

    def __init__(self) -> None:
        super().__init__("the authority's Keys publish no hop admission key (admission_keys), so no call can be admitted")


def _managed(store, reserve: str, finish: str) -> bool:
    """Whether a store holds reservations: it has both operations, as
    TypeScript requires. A store with only one is treated as a plain consumer,
    never left holding a reservation nothing finishes."""
    return callable(getattr(store, reserve, None)) and callable(getattr(store, finish, None))


def _key_id(token: str) -> str:
    """The key a token names, read only to choose the keys it is judged by."""
    if len(token) > 32 * 1024:
        return ""
    try:
        context = WorkContextV1()
        context.ParseFromString(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
        return context.key_id
    except Exception:
        return ""


def _flatten(scopes) -> list[str]:
    out: list[str] = []
    for scope in scopes:
        # A resource-limited or owner-selected scope is never a kind-wide one.
        if scope.resource_ids or scope.resource_owner_id:
            continue
        for action in scope.actions:
            if f"{scope.resource_kind}:{action}" not in out:
                out.append(f"{scope.resource_kind}:{action}")
    return out

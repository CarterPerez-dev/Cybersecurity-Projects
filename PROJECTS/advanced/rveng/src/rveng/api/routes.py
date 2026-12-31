"""
©AngelaMos | 2026
routes.py

Every route of the API

They all work on the challenges that were loaded at startup, and none of them
takes a binary. /submit returns the source only for a right answer, and /disasm
marks the gate only once the session has given one. There is no login, so a
session is whatever name the client sends. An app that includes this router has
to put both stores on app.state, as create_app() does.

Key exports:
  router - all routes under /api, with the limit on the request body
  require(), elf_of(), instructions_for() - steps that several routes share

Connects to:
  app.py - includes the router
  store.py, schemas.py, limits.py - the two stores, the models, and the limits
  engine/ - one module for each view, and grade() in challenge.py
  client.ts - calls every route from the frontend
"""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from rveng.api import schemas
from rveng.api.limits import (
    DEFAULT_SESSION,
    MAX_BODY_BYTES,
    MAX_DISASM_BYTES,
    MAX_HEX_BYTES,
    MAX_SESSION_LEN,
)
from rveng.api.store import ChallengeStore, ProgressStore
from rveng.engine import cfg as cfgmod
from rveng.engine import disasm, strings, xref
from rveng.engine import hex as hexmod
from rveng.engine.challenge import Challenge, grade
from rveng.engine.disasm import CALL
from rveng.engine.discover import discover_functions
from rveng.engine.elf import ElfImage, NotAnElfError
from rveng.engine.plt import plt_map


router = APIRouter(prefix = "/api", max_body_size = MAX_BODY_BYTES)


async def current_store(request: Request) -> ChallengeStore:
    """
    The challenges this app was built over
    """
    store: ChallengeStore = request.app.state.store
    return store


async def current_progress(request: Request) -> ProgressStore:
    """
    The place this app records solved challenges in
    """
    progress: ProgressStore = request.app.state.progress
    return progress


Store = Annotated[ChallengeStore, Depends(current_store)]
Progress = Annotated[ProgressStore, Depends(current_progress)]


def require(store: ChallengeStore, cid: str) -> Challenge:
    """
    Return the challenge with this id or answer 404
    """
    challenge = store.get(cid)
    if challenge is None:
        raise HTTPException(404, "challenge not found")
    return challenge


def elf_of(challenge: Challenge) -> ElfImage:
    """
    Parse a challenge's binary or answer 422
    """
    try:
        return ElfImage(challenge.binary)
    except NotAnElfError as exc:
        raise HTTPException(422, f"not an ELF: {exc}") from exc


def instructions_for(image: ElfImage,
                     symbol: str | None,
                     address: int | None) -> tuple[list[disasm.Instruction],
                                                   str]:
    """
    Disassemble the requested function and return it with its label
    """
    if symbol:
        sym = image.symbol(symbol)
        if sym is None:
            raise HTTPException(404, "symbol not found")
        if sym.size > MAX_DISASM_BYTES:
            raise HTTPException(413, "symbol too large to disassemble")
        try:
            return disasm.disassemble_symbol(image, sym), symbol
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    if address is not None:
        try:
            return disasm.disassemble_at(image, address), f"sub_{address:x}"
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
    raise HTTPException(422, "provide a symbol or an address")


@router.get("/challenges")
def list_challenges(store: Store) -> list[schemas.ChallengeSummary]:
    """
    List every challenge in lesson order
    """
    return [
        schemas.ChallengeSummary(id = c.id,
                                 module = c.module,
                                 title = c.title) for c in store.list()
    ]


@router.get("/challenges/{cid}")
def get_challenge(cid: str, store: Store) -> schemas.ChallengeDetail:
    """
    Describe one challenge without giving its answer away
    """
    c = require(store, cid)
    return schemas.ChallengeDetail(
        id = c.id,
        module = c.module,
        title = c.title,
        mission = c.mission,
        category = c.category,
        size = len(c.binary)
    )


@router.get("/challenges/{cid}/hex")
def hex_view(
    cid: str,
    store: Store,
    offset: int = Query(0,
                        ge = 0),
    length: int = Query(256,
                        ge = 1)
) -> schemas.HexView:
    """
    Dump a range of the binary as hex lines
    """
    c = require(store, cid)
    start = min(offset, len(c.binary))
    take = min(length, MAX_HEX_BYTES)
    chunk = c.binary[start : start + take]
    return schemas.HexView(
        base = start,
        length = len(chunk),
        lines = hexmod.hexdump(chunk,
                               base = start).splitlines()
    )


@router.get("/challenges/{cid}/elf")
def elf_view(cid: str, store: Store) -> schemas.ElfView:
    """
    Show the header, sections and functions of the binary
    """
    image = elf_of(require(store, cid))
    return schemas.ElfView(
        type = image.header.e_type,
        machine = image.header.e_machine,
        entry = image.header.e_entry,
        sections = [
            schemas.SectionView(
                index = s.index,
                name = s.name,
                type = s.type_name,
                addr = s.addr,
                offset = s.offset,
                size = s.size,
                flags = s.flag_str
            ) for s in image.sections
        ],
        functions = [
            schemas.FunctionView(name = f.name,
                                 value = f.value,
                                 size = f.size) for f in image.functions() if f.name
        ],
        discovered = [
            schemas.DiscoveredFunctionView(address = d.address,
                                           label = d.label)
            for d in discover_functions(image)
        ]
    )


@router.get("/challenges/{cid}/disasm")
def disasm_view(
    cid: str,
    store: Store,
    progress: Progress,
    symbol: str | None = Query(None),
    address: int | None = Query(None,
                                ge = 0),
    session: str = Query(DEFAULT_SESSION,
                         max_length = MAX_SESSION_LEN)
) -> schemas.DisasmView:
    """
    Disassemble a function and mark its gate once the session solved it
    """
    c = require(store, cid)
    image = elf_of(c)
    instructions, label = instructions_for(image, symbol, address)
    imports = plt_map(image)
    solved = c.id in progress.solved(session)
    listed = any(i.address == c.gate for i in instructions)
    gate = c.gate if solved and listed else None
    return schemas.DisasmView(
        symbol = label,
        gate_address = gate,
        instructions = [
            schemas.InstructionView(
                address = i.address,
                mnemonic = i.mnemonic,
                op_str = i.op_str,
                bytes = i.raw.hex(),
                immediate = i.immediate,
                branch_target = i.branch_target,
                rip_target = i.rip_target,
                call_name = (
                    imports.get(i.branch_target)
                    if i.operation == CALL and i.branch_target is not None else None
                ),
                is_gate = (i.address == gate)
            ) for i in instructions
        ]
    )


@router.get("/challenges/{cid}/cfg")
def cfg_view(
    cid: str,
    store: Store,
    symbol: str | None = Query(None),
    address: int | None = Query(None,
                                ge = 0)
) -> schemas.CfgView:
    """
    Split a function into basic blocks and the edges between them
    """
    image = elf_of(require(store, cid))
    instructions, label = instructions_for(image, symbol, address)
    graph = cfgmod.build_cfg(instructions)
    return schemas.CfgView(
        symbol = label,
        blocks = [
            schemas.CfgBlockView(
                start = b.start,
                end = b.end,
                instructions = list(b.instructions)
            ) for b in graph.blocks
        ],
        edges = [
            schemas.CfgEdgeView(src = e.src,
                                dst = e.dst,
                                kind = e.kind) for e in graph.edges
        ]
    )


@router.get("/challenges/{cid}/xrefs")
def xrefs_view(
    cid: str,
    store: Store,
    target: int = Query(...,
                        ge = 0)
) -> schemas.XrefsView:
    """
    Find every instruction that refers to an address
    """
    image = elf_of(require(store, cid))
    refs = xref.xrefs_to(disasm.disassemble_text(image), target)
    return schemas.XrefsView(
        target = target,
        references = [
            schemas.XrefView(
                from_addr = r.from_addr,
                to_addr = r.to_addr,
                kind = r.kind
            ) for r in refs
        ]
    )


@router.get("/challenges/{cid}/strings")
def strings_view(
    cid: str,
    store: Store,
    min_length: int = Query(4,
                            ge = 1,
                            le = 64)
) -> schemas.StringsView:
    """
    List the printable strings in the binary
    """
    found = strings.extract(require(store, cid).binary, min_length = min_length)
    return schemas.StringsView(
        strings = [schemas.StringView(offset = s.offset,
                                      text = s.text) for s in found]
    )


@router.post("/challenges/{cid}/submit")
def submit(
    cid: str,
    body: schemas.SubmitRequest,
    store: Store,
    progress: Progress
) -> schemas.SubmitResult:
    """
    Grade an answer and reveal the source when it is right
    """
    c = require(store, cid)
    if not body.within_limits():
        raise HTTPException(413, "answer too long")
    result = grade(c, body.answer)
    if result.correct:
        progress.mark_solved(body.session, c.id)
    return schemas.SubmitResult(
        correct = result.correct,
        message = result.message,
        revealed_source = result.revealed_source
    )


@router.get("/progress")
def get_progress(
    store: Store,
    progress: Progress,
    session: str = Query(DEFAULT_SESSION,
                         max_length = MAX_SESSION_LEN)
) -> schemas.ProgressView:
    """
    Show which of the loaded challenges a session has solved
    """
    loaded = {c.id for c in store.list()}
    return schemas.ProgressView(
        session = session,
        solved = sorted(loaded & progress.solved(session)),
        total = len(loaded)
    )

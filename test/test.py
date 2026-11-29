# SPDX-License-Identifier: Apache-2.0
# Cocotb test for the SEA cipher, SEA_{48,8} (set B = 4 for SEA_{24,4}).
# Expected values come from sea_ref.py, a literal model of the CARDIS 2006 spec.
#
# Timing note: inputs are driven, and outputs sampled, 1 us AFTER each rising
# clock edge (clock period = 10 us).  Sampling exactly at the edge works in
# zero-delay RTL simulation but races in the gate-level simulation, where cell
# outputs change a little after the edge.

import random

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, RisingEdge, Timer

from sea_ref import join_words, sea

B = 8
N = 6 * B          # block / key size in bits
H = N // 2

SIN, SHIFT, START, DEC = 0x01, 0x02, 0x04, 0x08   # ui_in bits


async def tick(dut):
    """Advance to just after the next rising clock edge."""
    await RisingEdge(dut.clk)
    await Timer(1, unit="us")


async def shift_in(dut, value):
    """Shift an N-bit value into the chain, MSB first."""
    for j in range(N - 1, -1, -1):
        dut.ui_in.value = SHIFT | ((value >> j) & 1)
        await tick(dut)
    dut.ui_in.value = 0


async def shift_out(dut):
    """Shift N bits out of the chain, MSB first (sout = uo_out[0])."""
    value = 0
    for _ in range(N):
        value = (value << 1) | (int(dut.uo_out.value) & 1)
        dut.ui_in.value = SHIFT
        await tick(dut)
    dut.ui_in.value = 0
    return value


async def reset(dut):
    cocotb.start_soon(Clock(dut.clk, 10, unit="us").start())
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 10)
    dut.rst_n.value = 1
    await tick(dut)
    await tick(dut)


async def wait_done(dut, limit=200):
    for _ in range(limit):
        await tick(dut)
        if int(dut.uo_out.value) & 0x04:      # DONE
            return
    assert False, "done never asserted"


async def run_op(dut, key, block, dec=False):
    """Run one encryption (or decryption); return (key_regs_stream, state_stream)."""
    await shift_in(dut, key)
    await shift_in(dut, block)
    dut.ui_in.value = START | (DEC if dec else 0)
    await tick(dut)
    dut.ui_in.value = 0
    await wait_done(dut)
    keyregs = await shift_out(dut)
    state = await shift_out(dut)
    return keyregs, state


def swap_halves(x):
    return ((x & (2**H - 1)) << H) | (x >> H)


def expected(key, pt, decrypt=False):
    c, (l, r), (kl, kr) = sea(pt, key, B, decrypt=decrypt)
    # stream order out of the chain is L_nr & R_nr; ciphertext C = R_nr & L_nr
    return c, (l << H) | r, (join_words(kl, B) << H) | join_words(kr, B)


@cocotb.test()
async def test_known_and_random(dut):
    await reset(dut)
    rnd = random.Random(7)
    vecs = [(0, 0), (2**N - 1, 2**N - 1), (0x123456789ABC, 0xABCDEF012345)]
    vecs += [(rnd.getrandbits(N), rnd.getrandbits(N)) for _ in range(30)]
    for key, pt in vecs:
        c, hw, kregs = expected(key, pt)
        got_k, got = await run_op(dut, key, pt)
        assert got == hw, f"K={key:0{N // 4}x} P={pt:0{N // 4}x}: got {got:0{N // 4}x} exp {hw:0{N // 4}x}"
        assert got_k == kregs, "key registers not restored"
        # ciphertext as defined in the paper = halves swapped
        assert swap_halves(got) == c


@cocotb.test()
async def test_busy_ignores_inputs(dut):
    """Shifting / start while busy must not disturb a running encryption."""
    await reset(dut)
    key, pt = 0x0F1E2D3C4B5A, 0x6978879695A4
    c, hw, _ = expected(key, pt)
    await shift_in(dut, key)
    await shift_in(dut, pt)
    dut.ui_in.value = START
    await tick(dut)
    dut.ui_in.value = SHIFT | SIN | START     # garbage while busy
    for _ in range(10):
        await tick(dut)
    dut.ui_in.value = 0
    await wait_done(dut, 100)
    await shift_out(dut)                      # key regs
    assert await shift_out(dut) == hw


@cocotb.test()
async def test_decrypt_vs_model(dut):
    """Decrypt mode against the reference model's decryption."""
    await reset(dut)
    rnd = random.Random(11)
    vecs = [(0, 0), (2**N - 1, 2**N - 1), (0x123456789ABC, 0x043337043337)]
    vecs += [(rnd.getrandbits(N), rnd.getrandbits(N)) for _ in range(30)]
    for key, ct in vecs:
        _, hw, kregs = expected(key, ct, decrypt=True)
        got_k, got = await run_op(dut, key, ct, dec=True)
        assert got == hw, f"K={key:0{N // 4}x} C={ct:0{N // 4}x}: got {got:0{N // 4}x} exp {hw:0{N // 4}x}"
        assert got_k == kregs, "key registers not restored"


@cocotb.test()
async def test_roundtrip_on_chip(dut):
    """Encrypt on the chip, feed the ciphertext back in decrypt mode."""
    await reset(dut)
    rnd = random.Random(23)
    for _ in range(30):
        key, pt = rnd.getrandbits(N), rnd.getrandbits(N)
        _, stream = await run_op(dut, key, pt)             # stream = L_nr & R_nr
        ct = swap_halves(stream)                            # SEA ciphertext C
        _, dstream = await run_op(dut, key, ct, dec=True)
        assert swap_halves(dstream) == pt, f"roundtrip failed K={key:0{N // 4}x} P={pt:0{N // 4}x}"

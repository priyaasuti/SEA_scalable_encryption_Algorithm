<!---
This file is used to generate your project datasheet.
-->

## How it works

This project implements **SEA(24,4)**, the smallest member of the *Scalable Encryption
Algorithm* family (Standaert, Piret, Gershenfeld, Quisquater, CARDIS 2006). SEA(n,b) is a
Feistel cipher parameterised by block/key size `n` and word size `b`; here `b = 4` and
`n = 6b = 24`, so the block and the key are both 24 bits and the cipher runs `nr = 29` rounds
(the paper's minimum `3n/4 + 2(nb + floor(b/2))`, rounded up to an odd number).

Each round uses only XOR, 4-bit modular addition, a 3-bit S-box applied bit-sliced across
three words, a word rotation and a bit rotation. The round key is derived **on the fly**: the
key register is itself run through a key-round every cycle (the master key is "encrypted" for
half the rounds and "decrypted" for the other half, so the key registers return to the master
key, halves swapped, when the run ends).

The hardware does one encryption round **and** one key round per clock cycle (29 cycles per
block). Encryption only. State is 48 flops, loaded and read as a single serial shift chain
`{KL, KR, L, R}`.

> **Security note:** 24-bit blocks and keys are far too small to be secure. This is a
> demonstration of an ultra-low-area lightweight cipher, not a production cryptosystem.

## How to test

Pins: `ui[0]`=SIN, `ui[1]`=SHIFT_EN, `ui[2]`=START, `uo[0]`=SOUT, `uo[1]`=BUSY, `uo[2]`=DONE,
`uo[7:3]`=round counter.

1. Reset (`rst_n` low for a few clocks, then high).
2. Hold `SHIFT_EN=1` for **48 clocks**, presenting on `SIN` first the 24 key bits (MSB first),
   then the 24 plaintext bits (MSB first).
3. Set `SHIFT_EN=0` and pulse `START=1` for one clock. `BUSY` goes high for 29 clocks, then
   `DONE` goes high.
4. Hold `SHIFT_EN=1` for **48 clocks**, sampling `SOUT` before each clock edge. The first 24 bits
   are the key registers (the master key with its two 12-bit halves swapped - a handy sanity
   check). The last 24 bits are `L_nr & R_nr`.
5. The SEA ciphertext `C = R_nr & L_nr` is those last 24 bits with the two 12-bit halves swapped.

Shifting or START while `BUSY` is ignored.

**Test vector** (hex): key `123456`, plaintext `ABCDEF` -> last 24 bits streamed out
`337043`, i.e. ciphertext `C = 043337`.

A bit-exact Python reference model (`test/sea_ref.py`) follows the paper's pseudo-code literally
and is used by the cocotb test; it also checks that its own decryption inverts encryption.

## External hardware

None. Any microcontroller (e.g. the RP2040 on the Tiny Tapeout demo board) can drive the
three input pins and read the outputs.

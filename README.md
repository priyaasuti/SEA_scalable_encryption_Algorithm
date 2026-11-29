# SEA-24/4 lightweight block cipher - Tiny Tapeout (SKY26e)

SEA(24,4) (Standaert et al., CARDIS 2006): 24-bit block and key, 29 rounds, one round per
clock, encrypt-only, serial load/read. See `docs/info.md` for the pin protocol.

| Check | Result |
|---|---|
| RTL vs. Python reference (205 vectors, iverilog) | pass |
| cocotb (`cd test && make`) | 2/2 pass |
| Yosys + Sky130 HD synthesis | 399 cells, 3388 um^2 (~900 NAND2-equivalents) |

Run tests: `cd test && pip install -r requirements.txt && make`
Synthesis estimate: `yosys synth/synth.ys` (needs the sky130_fd_sc_hd tt liberty file).
The official numbers come from the Tiny Tapeout GitHub "gds" action (LibreLane).

/*
 * SEA_{6b,b} block cipher -- encrypt and decrypt, one round per clock cycle,
 * serial load / serial read-out.  Tiny Tapeout (Sky130) top level.
 *
 * This build: b = 8  ->  SEA_{48,8}: 48-bit block, 48-bit key, nr = 51 rounds.
 * (b = 4 gives the smaller SEA_{24,4}, nr = 29, 24-bit block/key.)
 *
 * Spec: Standaert, Piret, Gershenfeld, Quisquater, "SEA: a Scalable
 * Encryption Algorithm for Small Embedded Applications", CARDIS 2006.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
`default_nettype none

// ---------------------------------------------------------------------------
// Core
// ---------------------------------------------------------------------------
module sea_core #(
    parameter B = 4                         // word size; block = key = 6*B bits
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       sin,                  // serial data in  (MSB first)
    input  wire       shift_en,             // 1 = shift chain by one bit
    input  wire       start,                // 1 = begin operation
    input  wire       dec,                  // 0 = encrypt, 1 = decrypt (sampled at start)
    output wire       sout,                 // serial data out (MSB first)
    output wire       busy,
    output wire       done,
    output wire [5:0] rnd                   // current round number (debug)
);
    localparam W  = 3 * B;                              // bits per half block
    localparam NR0 = (3 * 6 * B) / 4 + 2 * (3 + B / 2); // paper, sec. 3.3
    localparam NR = (NR0 % 2) ? NR0 : NR0 + 1;          // nr must be odd
    localparam M  = NR / 2;                             // floor(nr/2)
    localparam CW = $clog2(NR + 1);                     // round counter width

    // ---- state: one 4W-bit shift chain {KL, KR, L, R} ---------------------
    reg [W-1:0] L, R, KL, KR;
    reg [CW-1:0] cnt;                                   // round number 1..NR
    reg run, fin, decm;

    // ---- word-vector primitives (3 words of B bits, word 0 = LSB) ---------
    function [W-1:0] addw(input [W-1:0] x, input [W-1:0] y);   // word-wise mod 2^B
        addw = { x[3*B-1:2*B] + y[3*B-1:2*B],
                 x[2*B-1:B]   + y[2*B-1:B],
                 x[B-1:0]     + y[B-1:0] };
    endfunction

    function [W-1:0] sb(input [W-1:0] x);                      // bit-sliced S-box
        reg [B-1:0] a, b, c;
        begin
            a = x[B-1:0]; b = x[2*B-1:B]; c = x[3*B-1:2*B];
            a = (c & b) ^ a;
            b = (c & a) ^ b;
            c = (a | b) ^ c;
            sb = {c, b, a};
        end
    endfunction

    function [W-1:0] rb(input [W-1:0] x);                      // bit rotation r
        rb = { {x[3*B-2:2*B], x[3*B-1]},                       // word 2: rol 1
                x[2*B-1:B],                                    // word 1: unchanged
               {x[0], x[B-1:1]} };                             // word 0: ror 1
    endfunction

    function [W-1:0] wr(input [W-1:0] x);                      // word rotation R
        wr = { x[2*B-1:B], x[B-1:0], x[3*B-1:2*B] };           // y1=x0 y2=x1 y0=x2
    endfunction

    function [W-1:0] wri(input [W-1:0] x);                     // inverse word rotation
        wri = { x[B-1:0], x[3*B-1:2*B], x[2*B-1:B] };          // y2=x0 y1=x2 y0=x1
    endfunction

    // ---- round-key constant C(i): i for i<=M, nr-i afterwards -------------
    wire [B-1:0] cword = (cnt <= M) ? cnt : (NR - cnt);

    // ---- encryption round: R' = R(L) ^ r(S(R + K)),   L' = R
    // ---- decryption round: R' = R^-1(L ^ r(S(R + K))), L' = R
    // key = KR while i<=M, KL afterwards (key halves are swapped after round M).
    // The key schedule and key order are identical for both directions.
    wire [W-1:0] ek = (cnt > M) ? KL : KR;
    wire [W-1:0] fe = rb(sb(addw(R, ek)));
    wire [W-1:0] Rn = decm ? wri(L ^ fe) : (wr(L) ^ fe);

    // ---- key round: KR' = KL ^ R(r(S(KR + C))), KL' = KR -------------------
    wire [W-1:0] KRn = KL ^ wr(rb(sb(addw(KR, {{(2*B){1'b0}}, cword}))));
    wire         swap = (cnt == M);                            // switch KL/KR after key round M

    // ---- sequential ---------------------------------------------------------
    always @(posedge clk) begin
        if (run) begin
            L <= R;
            R <= Rn;
            if (cnt != NR) begin                               // no key round after the last round
                KL <= swap ? KRn : KR;
                KR <= swap ? KR  : KRn;
            end
        end else if (shift_en) begin
            {KL, KR, L, R} <= {KL[W-2:0], KR, L, R, sin};      // 1-bit left shift of the chain
        end
    end

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            run <= 1'b0; fin <= 1'b0; decm <= 1'b0; cnt <= {CW{1'b0}};
        end else if (run) begin
            if (cnt == NR) begin run <= 1'b0; fin <= 1'b1; end
            else           cnt <= cnt + 1'b1;
        end else if (shift_en) begin
            fin <= 1'b0;
        end else if (start) begin
            run <= 1'b1; fin <= 1'b0; decm <= dec; cnt <= {{(CW-1){1'b0}}, 1'b1};
        end
    end

    assign sout = KL[W-1];
    assign busy = run;
    assign done = fin;
    assign rnd  = cnt;
endmodule

// ---------------------------------------------------------------------------
// Tiny Tapeout top level
//
//  ui_in[0] sin       serial data in (MSB first)
//  ui_in[1] shift_en  1 = shift the 96-bit chain one position per clock
//  ui_in[2] start     pulse (while shift_en = 0) to start the operation
//  ui_in[3] dec       0 = encrypt, 1 = decrypt (sampled when start is pulsed)
//
//  uo_out[0] sout     serial data out (chain MSB)
//  uo_out[1] busy
//  uo_out[2] done
//  uo_out[7:3] round counter bits [4:0] (debug; counter is 6 bits wide, nr = 51)
// ---------------------------------------------------------------------------
module tt_um_priyaasuti_sea (
    input  wire [7:0] ui_in,
    output wire [7:0] uo_out,
    input  wire [7:0] uio_in,
    output wire [7:0] uio_out,
    output wire [7:0] uio_oe,
    input  wire       ena,
    input  wire       clk,
    input  wire       rst_n
);
    wire [5:0] rnd;

    sea_core #(.B(8)) u_core (
        .clk(clk), .rst_n(rst_n),
        .sin(ui_in[0]), .shift_en(ui_in[1]), .start(ui_in[2]), .dec(ui_in[3]),
        .sout(uo_out[0]), .busy(uo_out[1]), .done(uo_out[2]),
        .rnd(rnd)
    );

    assign uo_out[7:3] = rnd[4:0];
    assign uio_out = 8'h00;
    assign uio_oe  = 8'h00;

    wire _unused = &{ena, uio_in, ui_in[7:4], rnd[5], 1'b0};
endmodule

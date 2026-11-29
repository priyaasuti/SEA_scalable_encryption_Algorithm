#!/usr/bin/env python3
"""
Reference model of SEA_{n,b} with n = 6*b (nb = 3 words per Feistel branch).
Written literally from Standaert et al., "SEA: a Scalable Encryption
Algorithm for Small Embedded Applications" (CARDIS 2006), section 2.

Word 0 is the least-significant word of a half-block.
"""
import random
import sys

NB = 3


def params(b):
    n = 6 * b
    nr = (3 * n) // 4 + 2 * (NB + b // 2)   # minimum rounds from paper sec. 3.3
    if nr % 2 == 0:
        nr += 1                              # nr must be odd
    return n, nr


# ---- word-vector helpers (list of 3 words, index 0 = LSW) -----------------
def split_words(x, b):
    m = (1 << b) - 1
    return [(x >> (b * i)) & m for i in range(NB)]


def join_words(w, b):
    return sum(w[i] << (b * i) for i in range(NB))


def add(x, y, b):
    m = (1 << b) - 1
    return [(x[i] + y[i]) & m for i in range(NB)]


def sbox(x):
    a, bb, c = x                      # sequential ("recursive") definition
    a = (c & bb) ^ a
    bb = (c & a) ^ bb
    c = (a | bb) ^ c
    return [a, bb, c]


def rbit(x, b):
    m = (1 << b) - 1
    ror1 = lambda v: ((v >> 1) | ((v & 1) << (b - 1))) & m
    rol1 = lambda v: ((v << 1) | (v >> (b - 1))) & m
    return [ror1(x[0]), x[1], rol1(x[2])]


def wrot(x):                          # y[i+1] = x[i], y[0] = x[nb-1]
    return [x[NB - 1], x[0], x[1]]


def wrot_inv(x):
    return [x[1], x[2], x[0]]


def xor(x, y):
    return [x[i] ^ y[i] for i in range(NB)]


def const(i, b):
    return [i & ((1 << b) - 1), 0, 0]


# ---- rounds ---------------------------------------------------------------
def FE(L, R, K, b):
    return R, xor(wrot(L), rbit(sbox(add(R, K, b)), b))      # (L', R')


def FD(L, R, K, b):
    return R, wrot_inv(xor(L, rbit(sbox(add(R, K, b)), b)))


def FK(KL, KR, C, b):
    return KR, xor(KL, wrot(rbit(sbox(add(KR, C, b)), b)))


# ---- full cipher (literal pseudo-code of section 2.4) ---------------------
def sea(P, K, b, decrypt=False):
    n, nr = params(b)
    half = 3 * b
    L = split_words(P >> half, b)
    R = split_words(P & ((1 << half) - 1), b)
    KL = split_words(K >> half, b)
    KR = split_words(K & ((1 << half) - 1), b)
    fl, ce = nr // 2, (nr + 1) // 2

    keys = [None] * nr            # keys[i] = (KL_i, KR_i)
    keys[0] = (KL, KR)
    for i in range(1, fl + 1):
        keys[i] = FK(*keys[i - 1], const(i, b), b)
    kr_before_switch = keys[fl][1]
    keys[fl] = (keys[fl][1], keys[fl][0])                     # switch
    for i in range(ce, nr):
        keys[i] = FK(*keys[i - 1], const(nr - i, b), b)

    F = FD if decrypt else FE
    for i in range(1, ce + 1):
        k = kr_before_switch if i - 1 == fl else keys[i - 1][1]
        L, R = F(L, R, k, b)
    for i in range(ce + 1, nr + 1):
        L, R = F(L, R, keys[i - 1][0], b)

    C = (join_words(R, b) << half) | join_words(L, b)         # C = R_nr & L_nr
    final_keys = keys[nr - 1]                                  # (KL_{nr-1}, KR_{nr-1})
    return C, (join_words(L, b), join_words(R, b)), final_keys


if __name__ == "__main__":
    b = int(sys.argv[1]) if len(sys.argv) > 1 else 4
    n, nr = params(b)
    print(f"SEA_{{{n},{b}}}: nr = {nr}")
    # S-box sanity: must equal ST = {0,5,6,7,4,3,1,2} on every bit slice
    ST = [0, 5, 6, 7, 4, 3, 1, 2]
    for v in range(8):
        o = sbox([v & 1, (v >> 1) & 1, (v >> 2) & 1])
        assert o[0] | (o[1] << 1) | (o[2] << 2) == ST[v], v
    print("S-box matches the paper's table: OK")
    rnd = random.Random(1)
    for _ in range(20000):
        P, K = rnd.getrandbits(n), rnd.getrandbits(n)
        C, _, _ = sea(P, K, b)
        Pd, _, _ = sea(C, K, b, decrypt=True)
        assert Pd == P, (hex(P), hex(K))
    print("decrypt(encrypt(P)) == P for 20000 random (P,K): OK")
    # does the key schedule return to the master key (after the final switch)?
    P, K = rnd.getrandbits(n), rnd.getrandbits(n)
    _, _, (kl, kr) = sea(P, K, b)
    kl, kr = join_words(kl, b), join_words(kr, b)
    print("K_{nr-1} regs == master key, (KL,KR) order?", ((kl << 3 * b) | kr) == K,
          "| swapped order?", ((kr << 3 * b) | kl) == K)

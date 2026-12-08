# Experiment 31 — CMAC Subkey Generation

## Question

Write a C program for CMAC subkey generation (encrypting an all-zero block, left-shifting by 1 bit, and conditionally XORing a block-size constant): **(a)** what constants are needed for 64-bit and 128-bit blocks, and **(b)** how the left shift and XOR accomplish the desired result.

Doubling shifts left and conditionally reduces modulo the field polynomial. The low-byte constants are 0x1B for x⁶⁴ + x⁴ + x³ + x + 1 and 0x87 for x¹²⁸ + x⁷ + x² + x + 1. OpenSSL must have AES and three-key 3DES enabled. [NIST SP 800-38B](https://csrc.nist.gov/pubs/sp/800/38/b/upd1/final)

## Build and run

Requires OpenSSL 3.x development headers and libcrypto (Ubuntu/Debian package libssl-dev).

```sh
cc -std=c11 -Wall -Wextra experiment.c -lcrypto -o experiment
./experiment
```

## Sample input

No standard input. Zero blocks encrypted with fixed 3DES and AES keys.

## Sample output

```text
64-bit 3DES, reduction constant 0x1B
L:  4EBA739C998BCB60
K1: 9D74E739331796C0
K2: 3AE9CE72662F2D9B
128-bit AES, reduction constant 0x87
L:  7DF76B0C1AB899B33E42F047B91B546F
K1: FBEED618357133667C85E08F7236A8DE
K2: F7DDAC306AE266CCF90BC11EE46D513B
The shift multiplies by x in GF(2^b).
If the high bit was 1, XOR applies the polynomial reduction.
```

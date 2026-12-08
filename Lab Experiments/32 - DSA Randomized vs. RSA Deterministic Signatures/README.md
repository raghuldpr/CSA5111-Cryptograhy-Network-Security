# Experiment 32 — DSA Randomized vs. RSA Deterministic Signatures

## Question

Write a C program demonstrating the implication of DSA generating a fresh `k` for each signature (so signing the same message twice yields different signatures), unlike RSA signatures.

This compares deterministic RSA-PKCS#1 v1.5 with randomized DSA using SHA-256. DSA ordinarily produces different valid signatures on repeated signing. RSA-PSS can also use randomness. OpenSSL must have RSA and DSA key generation enabled.

## Build and run

Requires OpenSSL 3.x development headers and libcrypto (Ubuntu/Debian package libssl-dev).

```sh
cc -std=c11 -Wall -Wextra experiment.c -lcrypto -o experiment
./experiment
```

## Sample input

No standard input. The built-in message is CNS Lab signatures. The program generates RSA and DSA keys at runtime.

## Sample output

```text
RSA-PKCS#1 v1.5: both signatures verified; signatures are equal.
Randomized DSA: both signatures verified; signatures differ.
```

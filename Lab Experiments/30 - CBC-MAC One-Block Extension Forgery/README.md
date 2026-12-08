# Experiment 30 — CBC-MAC One-Block Extension Forgery

## Question

Write a C program for CBC-MAC showing that given `T = MAC(K, X)` for a one-block message `X`, an adversary immediately knows the CBC-MAC for the two-block message `X || (X ⊕ T)`.

The program evaluates raw CBC-MAC using AES and zero IV, taking the last block as the tag. It uses an in-process laboratory message and key.

## Build and run

Requires OpenSSL 3.x development headers and libcrypto (Ubuntu/Debian package libssl-dev).

```sh
cc -std=c11 -Wall -Wextra experiment.c -lcrypto -o experiment
./experiment
```

## Sample input

No standard input. A fixed 16-byte message, an all-zero AES key and all-zero IV.

## Sample output

```text
One-block CBC-MAC: FAA9F7ACE38674491ECD35DAE6FA9D20
Two-block CBC-MAC: FAA9F7ACE38674491ECD35DAE6FA9D20
Tags equal: yes
```

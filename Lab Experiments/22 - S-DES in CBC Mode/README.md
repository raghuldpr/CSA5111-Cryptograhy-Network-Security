# Experiment 22 — S-DES in CBC Mode

## Question

Write a C program to encrypt and decrypt in CBC mode (using affine mod 256, Hill mod 256, S-DES, or DES), tested with S-DES using IV `1010 1010`, plaintext `0000 0001 0010 0011`, and key `01111 11101` to produce `1111 0100 0000 1011`.

The hexadecimal ciphertext F4 0B represents 1111 0100 0000 1011.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. Key 0111111101, IV AA, plaintext 01 23 (hex).

## Sample output

```text
Plaintext : 01 23
Ciphertext: F4 0B
Recovered : 01 23
```

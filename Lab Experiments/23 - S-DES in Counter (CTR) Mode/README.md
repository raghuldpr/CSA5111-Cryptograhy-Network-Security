# Experiment 23 — S-DES in Counter (CTR) Mode

## Question

Write a C program to encrypt and decrypt in CTR mode, tested with S-DES using starting counter `0000 0000`, plaintext `0000 0001 0000 0010 0000 0100`, and key `01111 11101` to produce `0011 1000 0100 1111 0011 0010`.

The hexadecimal ciphertext 38 4F 32 represents 0011 1000 0100 1111 0011 0010.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. Key 0111111101, starting counter 00, plaintext 01 02 04 (hex).

## Sample output

```text
Plaintext : 01 02 04
Ciphertext: 38 4F 32
Recovered : 01 02 04
```

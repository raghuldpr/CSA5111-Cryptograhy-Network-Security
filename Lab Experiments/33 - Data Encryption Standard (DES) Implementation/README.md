# Experiment 33 — Data Encryption Standard (DES) Implementation

## Question

Write a C program implementing DES (64-bit plaintext/ciphertext blocks, 56-bit key length) for both encryption and decryption.

The program implements the DES permutations, eight S-boxes, and 16 Feistel rounds in C. The 64-bit encoded key includes eight parity bits. Decryption reverses the round keys. [Archived DES specification](https://csrc.nist.gov/pubs/fips/46-3/final)

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. DES key 133457799BBCDFF1 and plaintext 0123456789ABCDEF (hex).

## Sample output

```text
Plaintext : 0123456789ABCDEF
Key       : 133457799BBCDFF1
Ciphertext: 85E813540F0AB405
Decrypted : 0123456789ABCDEF
```

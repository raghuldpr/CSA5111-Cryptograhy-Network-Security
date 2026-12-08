# Experiment 04 — Polyalphabetic Substitution Cipher

## Question

Write a C program for polyalphabetic substitution cipher using a separate monoalphabetic substitution cipher for each successive letter of plaintext, depending on a key.

Enter the menu choice, keyword, then text. The keyword advances only on letters.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
1
LEMON
ATTACK AT DAWN
```

## Sample output

```text
1. Encryption
2. Decryption
Original text: ATTACK AT DAWN
Result: LXFOPV EF RNHR
```

# Experiment 02 — Monoalphabetic Substitution Cipher

## Question

Write a C program for monoalphabetic substitution cipher mapping a plaintext alphabet to a ciphertext alphabet so that each letter of the plaintext alphabet maps to a single unique letter of the ciphertext alphabet.

Enter the menu choice, a 26-letter permutation of A–Z, then the text. The sample uses the alphabet from the CNS Lab notes.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
1
QWERTYUIOPASDFGHJKLZXCVBNM
Hello World
```

## Sample output

```text
1. Encryption
2. Decryption
Original text: Hello World
Result: Itssg Vgksr
```

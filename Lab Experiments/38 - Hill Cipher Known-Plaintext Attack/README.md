# Experiment 38 — Hill Cipher Known-Plaintext Attack

## Question

Duplicate of Experiment 13. Full working question follows.

Write a C program demonstrating that the Hill cipher succumbs to a known-plaintext (and chosen-plaintext) attack when sufficient plaintext–ciphertext pairs are provided.

Known-plaintext recovery uses two columns forming a matrix invertible modulo 26. For chosen plaintext, BA and AB are the unit columns and their ciphertexts give the key columns directly.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. Known pairs HE → BL and LP → DE. Chosen blocks BA and AB.

## Sample output

```text
Known pairs: HE -> BL, LP -> DE
Recovered as C * P^-1 modulo 26: [[9,4],[5,7]]
Chosen pairs: BA -> JF, AB -> EH
Chosen ciphertext columns give the key directly: [[9,4],[5,7]]
```

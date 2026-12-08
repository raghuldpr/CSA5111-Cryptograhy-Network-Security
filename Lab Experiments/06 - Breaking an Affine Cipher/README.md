# Experiment 06 — Breaking an Affine Cipher

## Question

Write a C program to break a ciphertext generated with an affine cipher where the most frequent ciphertext letter is `"B"` and the second most frequent is `"U"`.

Assume the most frequent plaintext letters are E and T, respectively. Find the affine key and use it to decipher a sample ciphertext.

The list gives frequency clues. The sample UKB comes from the CNS Lab notes.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
UKB
```

## Sample output

```text
Key a: 3
Key b: 15
Ciphertext: UKB
Plaintext: THE
```

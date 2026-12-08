# Experiment 08 — Keyword-Generated Monoalphabetic Cipher

## Question

Write a C program for a monoalphabetic cipher using a keyword (e.g., `CIPHER`) to generate the permuted cipher sequence (`CIPHERABDFGJKLMNOQSTUVWXYZ`).

Enter the menu choice, keyword, then text. The program removes repeated keyword letters and appends the unused alphabet in order.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
1
CIPHER
CAT
```

## Sample output

```text
1. Encryption
2. Decryption
Enter keyword: Generated key: CIPHERABDFGJKLMNOQSTUVWXYZ
Enter text: Original text: CAT
Result: PCT
```

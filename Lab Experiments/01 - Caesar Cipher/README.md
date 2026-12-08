# Experiment 01 — Caesar Cipher

## Question

Write a C program for Caesar cipher replacing each letter of the alphabet with the letter standing $k$ places further down the alphabet, for $k$ in the range 1 through 25.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
HELLO WORLD
3
```

## Sample output

```text
Encrypted text: KHOOR ZRUOG
Decrypted text: HELLO WORLD
```

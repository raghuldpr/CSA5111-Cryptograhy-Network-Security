# Experiment 03 — Playfair Cipher

## Question

Write a C program for the Playfair algorithm based on a $5 \times 5$ matrix of letters constructed using a keyword, encrypting plaintext two letters at a time.

Enter the menu choice, keyword, then text. I and J share a square position. The program uses X as filler, with Z in a digraph that would otherwise be XX.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
1
MONARCHY
HELLO
```

## Sample output

```text
1. Encryption
2. Decryption
Playfair Matrix:
M O N A R
C H Y B D
E F G I K
L P Q S T
U V W X Z
Prepared text: HELXLO
Original text: HELLO
Result: CFSUPM
```

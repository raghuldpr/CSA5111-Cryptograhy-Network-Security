# Experiment 10 — Playfair Encryption with Given Matrix

## Question

Write a C program to encrypt `"Must see you over Cadogan West. Coming at once."` using the Playfair matrix (`M F H I/J K` / `U N O P Q` / `Z V W X Y` / `E L A R G` / `D S T B C`).

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. The specified sentence and matrix are built in.

## Sample output

```text
Playfair Matrix:
M F H I K
U N O P Q
Z V W X Y
E L A R G
D S T B C
Original text: Must see you over Cadogan West. Coming at once.
Prepared text: MUSTSEEYOUOVERCADOGANWESTCOMINGATONCEX
Ciphertext: UZTBDLGZPNNWLGTGTUEROVLDBDUHFPERHWQSRZ
```

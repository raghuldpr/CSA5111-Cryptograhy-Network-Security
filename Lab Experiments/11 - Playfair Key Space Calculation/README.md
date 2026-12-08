# Experiment 11 — Playfair Key Space Calculation

## Question

Write a C program to determine how many possible keys the Playfair cipher has as an approximate power of 2, and **(a)** how many effectively unique keys it has when accounting for keys that produce identical encryption results.

The five cyclic row offsets and five cyclic column offsets give 25 equivalent squares per key. The output reports approximate base-2 exponents.

## Build and run

Links the C math library on Unix-like systems.

```sh
cc -std=c11 -Wall -Wextra experiment.c -lm -o experiment
./experiment
```

## Sample input

No standard input. The program uses a 25-letter square.

## Sample output

```text
Total keys: 1.55112e+25
Approximate power: 2^84
Unique keys: 6.20448e+23
Approximate power: 2^79
```

# Experiment 18 — DES Disjoint 24-Bit Subkey Subsets

## Question

Write a C program for DES showing that the first 24 bits of each subkey come from the same 28-bit subset of the initial key and the second 24 bits come from a disjoint 28-bit subset.

PC-2 selects the first 24 output bits from C and the last 24 from D. PC-1 forms the disjoint halves, and schedule rotations stay within each half.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. The standard DES PC-2 selector and the partition defined by PC-1.

## Sample output

```text
Bits from C: 24/24
Bits from D: 24/24
PC-1 partitions the effective 56 key bits into disjoint halves.
Round shifts are cyclic within each half.
Disjoint property verified for all 16 rounds
```

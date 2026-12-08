# Experiment 29 — SHA-3 Capacity Lane Diffusion

## Question

Write a C program for SHA-3 with a 1024-bit block size where all lanes in `P0` have at least one nonzero bit and all capacity lanes start at zero, showing how long it takes before all original capacity lanes have at least one nonzero bit.

Keep track of the original zero capacity lanes, ignoring permutation of their positions.

This theta-only experiment uses a 1024-bit rate in a 1600-bit Keccak state and keeps lane coordinates fixed. One example reaches all nine lanes after one theta step. The other has zero column parities and stays fixed under theta despite all 16 input lanes being nonzero. The exercise rate is outside the standardized SHA-3 digest configurations. The measurement applies to theta alone. [NIST FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. Two built-in states with 16 nonzero rate lanes and nine initially zero capacity lanes each.

## Sample output

```text
Distinct-bit example, zero lanes before theta: 9
Distinct-bit example, zero lanes after one theta: 0
Zero-parity example, zero lanes after one theta: 9
Zero column parities make theta leave the entire second state unchanged.
```

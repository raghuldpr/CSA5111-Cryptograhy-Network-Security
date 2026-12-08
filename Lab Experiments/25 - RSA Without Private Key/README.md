# Experiment 25 — RSA Without Private Key

## Question

**Truncated source.** The surviving text appears below. The remainder of the original question is unavailable.

Write a C program for a set of blocks encoded with the RSA algorithm when the private key is not available.

**Recovered lab scope.** Given two example RSA moduli with a common prime, use their public keys to find the common factor and decode ciphertext blocks.

The recovered example requires two moduli with a reused prime. The program finds the common factor using gcd, computes the private exponents and decodes both blocks.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. Public keys (e, n) = (7, 77) and (5, 91), with one example block per key.

## Sample output

```text
Common prime=7
Other primes=11 13
Private exponents=43 29
Ciphertext blocks=60 23
Recovered blocks=4 4
```

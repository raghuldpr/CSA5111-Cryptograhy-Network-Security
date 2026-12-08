# Experiment 24 — RSA Private Key Recovery

## Question

Write a C program for an RSA system where `e = 31` and `n = 3599`, using trial-and-error to find `p` and `q` and the extended Euclidean algorithm to find the private key `d` modulo $\phi(n)$.

The program uses trial division to factor n and extended Euclid to invert e modulo φ(n).

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. RSA e = 31, n = 3599, with plaintext block 42 for the round trip.

## Sample output

```text
p=59 q=61
phi=3480 d=3031
Ciphertext=2543
Recovered=42
```

# Experiment 28 — Diffie-Hellman Protocol & \\(x^a\\) Variation

## Question

Write a C program for Diffie-Hellman (`a^x mod q`), analyzing what happens if participants send `x^a` instead, giving a method for Alice and Bob to agree on a key, and determining if Eve can break the system without finding the secret numbers or find the secret numbers directly.

In the modified exchange, anyone who sees both public values can compute their product modulo q. If gcd(a, q−1) = 1, inverse exponentiation also recovers each x modulo q.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. Public q = 23 and a = 5. The private x values are 3 and 4.

## Sample output

```text
Standard Diffie-Hellman
Alice public value: 10
Bob public value: 4
Alice shared key: 18
Bob shared key: 18

Modified Diffie-Hellman
Alice public value: 13
Bob public value: 12
Shared key: 18

Eve shared key: 18
Modular inverse: 9
Alice private number: 3
Bob private number: 4
```

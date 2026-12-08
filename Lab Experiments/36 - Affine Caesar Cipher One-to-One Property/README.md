# Experiment 36 — Affine Caesar Cipher One-to-One Property

## Question

Duplicate of Experiment 05. Full working question follows.

Write a C program for the affine Caesar cipher $C = E([a, b], p) = (ap + b) \pmod{26}$, ensuring one-to-one mapping (noting $a = 2, b = 3$ maps both 0 and 13 to 3): **(a)** Are there any limitations on $b$? **(b)** Determine which values of $a$ are not allowed.

The one-to-one condition is gcd(a, 26) = 1. When g = gcd(a, 26) > 1, indices 0 and 26/g collide for every b. Any integer b is represented by a residue from 0 through 25. Enter the menu choice, text, and both key values.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
1
AFFINE CIPHER
5 8
```

## Sample output

```text
Allowed a: 1 3 5 7 9 11 15 17 19 21 23 25
Disallowed a: 0 2 4 6 8 10 12 13 14 16 18 20 22 24
Allowed b: every residue from 0 to 25
Collision for a=2, b=3: E(0)=3, E(13)=3
1. Encryption
2. Decryption
Original text: AFFINE CIPHER
Result: IHHWVC SWFRCP
```

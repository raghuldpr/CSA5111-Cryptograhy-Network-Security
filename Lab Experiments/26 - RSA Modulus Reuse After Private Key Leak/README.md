# Experiment 26 — RSA Modulus Reuse After Private Key Leak

## Question

Write a C program analyzing whether it is safe if Bob leaks his private key `d` and generates a new `(e, d)` pair while keeping the same modulus `n`.

The simulation uses the leaked e·d − 1 multiple to recover the factors of n. Those factors give the replacement private exponent and allow decryption under the replacement key.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. RSA n = 3599, old e = 31, leaked d = 3031, and replacement e = 17.

## Sample output

```text
Recovered factors=59 61
phi=3480
New e=17 New d=1433
New ciphertext=3472; recovered plaintext=42
Reusing modulus is unsafe
```

# Experiment 17 — DES Reverse Key Schedule for Decryption

## Question

Write a C program for DES decryption where the 16 keys (`K1, K2, ..., K16`) are used in reverse order, designing a key-generation scheme with the appropriate shift schedule.

The forward shifts total 28, so C16 and D16 equal C0 and D0. Select K16 first, then undo each round’s left shift with a right rotation. The program checks every subkey against the forward schedule.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. DES key 133457799BBCDFF1 and ciphertext 85E813540F0AB405 (hex).

## Sample output

```text
K16 = CB3D8B0E17F5
K15 = BF918D3D3F0A
K14 = 5F43B7F2E73A
K13 = 97C5D1FABA41
K12 = 7571F59467E9
K11 = 215FD3DED386
K10 = B1F347BA464F
K9 = E0DBEBEDE781
K8 = F78A3AC13BFB
K7 = EC84B7F618BC
K6 = 63A53E507B2F
K5 = 7CEC07EB53A8
K4 = 72ADD6DB351D
K3 = 55FC8A42CF99
K2 = 79AED9DBC9E5
K1 = 1B02EFFC7072
Decrypted block: 0123456789ABCDEF
```

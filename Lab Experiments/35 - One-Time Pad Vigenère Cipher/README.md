# Experiment 35 — One-Time Pad Vigenère Cipher

## Question

**Truncated source.** The list identifies this as a duplicate of Experiment 14. The working question uses the complete wording from Experiment 14.

Write a C program for the one-time pad Vigenère cipher with a random number key stream between 0 and 26: **(a)** encrypt `"send more money"` with key stream `9 0 1 7 23 15 21 14 11 11 2 8 9`, and **(b)** find a key so the ciphertext decrypts to `"cash not needed"`.

The program uses the supplied stream for reproducibility. Shift residues are 0–25, with 26 equivalent to 0. Spaces are removed before processing.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

No standard input. The two messages and 13-number stream from the question.

## Sample output

```text
Plaintext: sendmoremoney
Ciphertext: beokjdmsxzpmh
Target plaintext: cashnotneeded
New key: 25 4 22 3 22 15 19 5 19 21 12 8 4
Decrypted text: cashnotneeded
```

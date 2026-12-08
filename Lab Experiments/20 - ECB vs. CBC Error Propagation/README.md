# Experiment 20 — ECB vs. CBC Error Propagation

## Question

Write a C program analyzing error propagation in ECB vs. CBC mode (where an error in `C1` corrupts `P1` and `P2`): **(a)** Are any blocks beyond `P2` affected? **(b)** If there is a bit error in source `P1`, through how many ciphertext blocks does it propagate and what is the effect at the receiver?

A flip in CBC ciphertext C1 changes P1 and the corresponding bit of P2, then resumes at P3. A source bit flip in P1 changes every CBC ciphertext block from C1 onward. Successful decryption yields the modified source, so only that original bit differs at the receiver. [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## Build and run

Requires OpenSSL 3.x development headers and libcrypto (Ubuntu/Debian package libssl-dev).

```sh
cc -std=c11 -Wall -Wextra experiment.c -lcrypto -o experiment
./experiment
```

## Sample input

No standard input. Three fixed 16-byte plaintext blocks, one bit flip, and a fixed AES key and IV.

## Sample output

```text
AES-ECB
Flip a ciphertext bit in C1; changed bits in P1/P2/P3: 55 0 0
Flip a source bit in P1; changed bits in C1/C2/C3: 68 0 0
After decryption; changed bits in P1/P2/P3: 1 0 0
AES-CBC
Flip a ciphertext bit in C1; changed bits in P1/P2/P3: 55 1 0
Flip a source bit in P1; changed bits in C1/C2/C3: 68 54 67
After decryption; changed bits in P1/P2/P3: 1 0 0
```

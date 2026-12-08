# Experiment 34 — Block Cipher Padding Motivation

## Question

Duplicate of Experiment 21. Full working question follows.

Write a C program for ECB, CBC, and CFB modes using padding (`1` bit followed by `0` bits), and explain the motivation for including a padding block even when the final message block is already complete.

The 0x80 byte represents a 1 bit followed by seven 0 bits. The program adds zero bytes to the boundary and validates the marker during unpadding. An aligned message gets a full padding block. CFB128 uses this padding to demonstrate the exercise convention. [NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final)

## Build and run

Requires OpenSSL 3.x development headers and libcrypto (Ubuntu/Debian package libssl-dev).

```sh
cc -std=c11 -Wall -Wextra experiment.c -lcrypto -o experiment
./experiment
```

## Sample input

No standard input. 15- and 16-byte versions of 1234567890ABCDEF, with a fixed AES key and IV.

## Sample output

```text
AES-ECB
Original bytes: 15; padded bytes: 16
Padded:     31323334353637383930414243444580
Ciphertext: 633E296927CB9D1AE981151E58B4E6F0
Recovered:  1234567890ABCDE
Original bytes: 16; padded bytes: 32
Padded:     3132333435363738393041424344454680000000000000000000000000000000
Ciphertext: 85859A6DCACE91534B5F924A94FE41FE3AD78E726C1EC02B7EBFE92B23D9EC34
Recovered:  1234567890ABCDEF
AES-CBC
Original bytes: 15; padded bytes: 16
Padded:     31323334353637383930414243444580
Ciphertext: 633E296927CB9D1AE981151E58B4E6F0
Recovered:  1234567890ABCDE
Original bytes: 16; padded bytes: 32
Padded:     3132333435363738393041424344454680000000000000000000000000000000
Ciphertext: 85859A6DCACE91534B5F924A94FE41FEFD4D657B05068DD2772A8F2A7176DFF2
Recovered:  1234567890ABCDEF
AES-CFB128
Original bytes: 15; padded bytes: 16
Padded:     31323334353637383930414243444580
Ciphertext: 57DB78E0DABC1B03B17CBB1B89706EAE
Recovered:  1234567890ABCDE
Original bytes: 16; padded bytes: 32
Padded:     3132333435363738393041424344454680000000000000000000000000000000
Ciphertext: 57DB78E0DABC1B03B17CBB1B89706E68D798872F84B476813396F486956D6B70
Recovered:  1234567890ABCDEF
Always append the padding marker so a full final block can be unpadded unambiguously.
```

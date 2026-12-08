# Lab Experiments

Extract the ZIP and open this README in a Markdown viewer. Select an experiment to open its folder and find the C program, full question, sample input, and sample output.

| No. | Experiment folder | Question at a glance |
| ---: | --- | --- |
| 01 | [Caesar cipher](./01%20-%20Caesar%20Cipher/) | Shift letters by a key from 1 to 25 and reverse the shift to recover the plaintext. |
| 02 | [Monoalphabetic substitution](./02%20-%20Monoalphabetic%20Substitution%20Cipher/) | Encrypt and decrypt using an alphabet of 26 unique substitute letters. |
| 03 | [Playfair cipher](./03%20-%20Playfair%20Cipher/) | Build a 5 × 5 square from a keyword and use its row, column, and rectangle rules to encrypt letter pairs. |
| 04 | [Polyalphabetic substitution](./04%20-%20Polyalphabetic%20Substitution%20Cipher/) | Use a repeating Vigenère keyword to change the substitution at each letter position. |
| 05 | [Affine cipher key conditions](./05%20-%20Affine%20Caesar%20Cipher%20Conditions/) | Find which multipliers make (ap + b) mod 26 one-to-one and explain the collision for a = 2 and b = 3. |
| 06 | [Affine cipher frequency analysis](./06%20-%20Breaking%20an%20Affine%20Cipher/) | Use ciphertext frequencies B and U and assumed plaintext frequencies E and T to recover the affine key. |
| 07 | [The Gold-Bug cryptogram](./07%20-%20Simple%20Substitution%20Frequency%20Decipherment/) | Use repeated symbols and the likely word THE to decipher Poe’s substitution cryptogram. |
| 08 | [Keyword-generated substitution](./08%20-%20Keyword-Generated%20Monoalphabetic%20Cipher/) | Build a cipher alphabet from CIPHER by removing repeated letters and appending unused letters. |
| 09 | [PT-109 Playfair decryption](./09%20-%20Playfair%20PT-109%20Decryption/) | Decipher the PT-109 message using the keyword ROYAL NEW ZEALAND NAVY. |
| 10 | [Playfair with a supplied matrix](./10%20-%20Playfair%20Encryption%20with%20Given%20Matrix/) | Use the given square to encrypt the message beginning “Must see you over Cadogan West.” |
| 11 | [Playfair key space](./11%20-%20Playfair%20Key%20Space%20Calculation/) | Estimate the total number of key squares and count the effectively distinct keys after accounting for equivalent squares. |
| 12 | [Hill cipher encryption and decryption](./12%20-%20Hill%20Cipher%20Encryption%20%26%20Decryption/) | Encrypt the meeting message with the 2 × 2 key [[9,4],[5,7]] and show the calculations for decryption. |
| 13 | [Hill cipher plaintext analysis](./13%20-%20Hill%20Cipher%20Known-Plaintext%20Attack/) | Recover a 2 × 2 Hill key from known plaintext–ciphertext pairs and compare with chosen plaintext blocks. |
| 14 | [One-time-pad Vigenère](./14%20-%20One-Time%20Pad%20Vigen%C3%A8re%20Cipher/) | Encrypt SEND MORE MONEY with the given stream, then find a stream that makes the same ciphertext decrypt to CASH NOT NEEDED. |
| 15 | [Additive cipher frequency analysis](./15%20-%20Additive%20Cipher%20Frequency%20Attack/) | Rank plaintext candidates across Caesar shifts and return the requested number. The source prompt is truncated. |
| 16 | [Automated substitution frequency analysis](./16%20-%20Automated%20Monoalphabetic%20Frequency%20Attack/) | Use letter frequencies and English patterns to rank candidate plaintexts for a monoalphabetic cipher. |
| 17 | [DES reverse key schedule](./17%20-%20DES%20Reverse%20Key%20Schedule%20for%20Decryption/) | Generate round keys from K16 to K1 by undoing the DES rotations, then decrypt a test block. |
| 18 | [DES subkey bit origins](./18%20-%20DES%20Disjoint%2024-Bit%20Subkey%20Subsets/) | Show that the two 24-bit halves of each DES subkey draw from disjoint 28-bit halves of the effective key. |
| 19 | [AES and 3DES in CBC mode](./19%20-%20CBC%20Mode%20with%20Stronger%20Algorithm%20than%20DES%20-%203DES/) | Run CBC encryption with AES and 3DES, then compare security and performance. |
| 20 | [ECB and CBC error propagation](./20%20-%20ECB%20vs.%20CBC%20Error%20Propagation/) | Flip one bit in the first plaintext or ciphertext block and track which blocks change in each mode. |
| 21 | [Padding in ECB, CBC, and CFB](./21%20-%20Block%20Cipher%20Padding%20Motivation/) | Apply a 1 bit followed by zeros and explain why aligned input still receives a full padding block. |
| 22 | [S-DES in CBC mode](./22%20-%20S-DES%20in%20CBC%20Mode/) | Encrypt and decrypt two blocks with the given key and IV, and check the F4 0B ciphertext. |
| 23 | [S-DES in CTR mode](./23%20-%20S-DES%20in%20Counter%20%28CTR%29%20Mode/) | Use S-DES to encrypt successive counters and check the resulting 38 4F 32 ciphertext. |
| 24 | [RSA private key recovery](./24%20-%20RSA%20Private%20Key%20Recovery/) | Factor n = 3599 by trial division and use extended Euclid to find d for e = 31. |
| 25 | [RSA with a shared prime](./25%20-%20RSA%20Without%20Private%20Key/) | Use the common factor of two example RSA moduli to recover their private exponents and decode blocks. The source prompt is truncated. |
| 26 | [RSA modulus reuse after a leak](./26%20-%20RSA%20Modulus%20Reuse%20After%20Private%20Key%20Leak/) | Test whether changing the exponents protects RSA when the modulus stays the same after d leaks. |
| 27 | [RSA encryption one letter at a time](./27%20-%20Character-by-Character%20RSA%20Vulnerability/) | Explain how a 26-entry public-key dictionary identifies letters encoded individually with textbook RSA. |
| 28 | [Modified Diffie–Hellman](./28%20-%20Diffie-Hellman%20Protocol%20%26%20--%28x%5Ea--%29%20Variation/) | Compare standard Diffie–Hellman with exchanging x raised to a modulo q, and analyze what an observer can recover. |
| 29 | [SHA-3 capacity lane diffusion](./29%20-%20SHA-3%20Capacity%20Lane%20Diffusion/) | Track the nine initially zero capacity lanes through Keccak’s theta step and test whether they all become nonzero. |
| 30 | [CBC-MAC message extension](./30%20-%20CBC-MAC%20One-Block%20Extension%20Forgery/) | Test whether a one-block message and the two-block extension from the question produce the same raw CBC-MAC tag. |
| 31 | [CMAC subkeys](./31%20-%20CMAC%20Subkey%20Generation/) | Encrypt a zero block and derive K1 and K2 by shifting and applying the reduction constant for 64- or 128-bit blocks. |
| 32 | [DSA and RSA signatures](./32%20-%20DSA%20Randomized%20vs.%20RSA%20Deterministic%20Signatures/) | Sign the same message twice with randomized DSA and deterministic RSA-PKCS#1 v1.5, then verify and compare the signatures. |
| 33 | [DES implementation](./33%20-%20Data%20Encryption%20Standard%20%28DES%29%20Implementation/) | Implement the 16 DES rounds and verify encryption and decryption with a known block and key. |
| 34 | [Padding in ECB, CBC, and CFB](./34%20-%20Block%20Cipher%20Padding%20Motivation/) | Check how mandatory padding distinguishes aligned input during decryption. Repeats Experiment 21. |
| 35 | [One-time-pad Vigenère](./35%20-%20One-Time%20Pad%20Vigen%C3%A8re%20Cipher/) | Derive a second key stream that gives a different plaintext for the same ciphertext. Repeats Experiment 14. The source prompt is truncated. |
| 36 | [Affine cipher one-to-one property](./36%20-%20Affine%20Caesar%20Cipher%20One-to-One%20Property/) | Use gcd(a, 26) to decide whether an affine key is reversible. Repeats Experiment 05. |
| 37 | [Automated substitution frequency analysis](./37%20-%20Automated%20Monoalphabetic%20Frequency%20Attack/) | Rank candidate plaintexts for a monoalphabetic substitution and request the top ten. Repeats Experiment 16. |
| 38 | [Hill cipher plaintext analysis](./38%20-%20Hill%20Cipher%20Known-Plaintext%20Attack/) | Recover a Hill key using known and chosen plaintext pairs. Repeats Experiment 13. |
| 39 | [Additive cipher frequency analysis](./39%20-%20Additive%20Cipher%20Frequency%20Attack/) | Try the nonzero Caesar shifts and rank candidate plaintexts by English patterns, with a top-ten option. |
| 40 | [Automated substitution frequency analysis](./40%20-%20Automated%20Monoalphabetic%20Frequency%20Attack/) | Generate and rank substitution plaintext candidates automatically. Repeats Experiments 16 and 37. |

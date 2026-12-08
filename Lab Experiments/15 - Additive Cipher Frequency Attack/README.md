# Experiment 15 — Additive Cipher Frequency Attack

## Question

**Truncated source.** The supplied PDF preserves only the ending "good if your user interface allowed the user to specify 'give me the top 10 possible plaintexts.'" The working question below is recovered from Experiment 39 and the CNS Lab notes.

Write a C program that performs a letter frequency attack on an additive cipher without human intervention, producing plaintexts in rough order of likelihood (with an option for the top 10).

Enter ciphertext and the number of candidates from 1 to 25. The program ranks the 25 nonzero shifts using common English letters and patterns.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
PHHW PH DIWHU WKH WRJD SDUWB
10
```

## Sample output

```text
Rank: 1
Key: 3
Text: MEET ME AFTER THE TOGA PARTY
Score: 26

Rank: 2
Key: 14
Text: BTTI BT PUITG IWT IDVP EPGIN
Score: 15

Rank: 3
Key: 7
Text: IAAP IA WBPAN PDA PKCW LWNPU
Score: 12

Rank: 4
Key: 15
Text: ASSH AS OTHSF HVS HCUO DOFHM
Score: 9

Rank: 5
Key: 22
Text: TLLA TL HMALY AOL AVNH WHYAF
Score: 9

Rank: 6
Key: 25
Text: QIIX QI EJXIV XLI XSKE TEVXC
Score: 9

Rank: 7
Key: 20
Text: VNNC VN JOCNA CQN CXPJ YJACH
Score: 8

Rank: 8
Key: 21
Text: UMMB UM INBMZ BPM BWOI XIZBG
Score: 8

Rank: 9
Key: 9
Text: GYYN GY UZNYL NBY NIAU JULNS
Score: 7

Rank: 10
Key: 8
Text: HZZO HZ VAOZM OCZ OJBV KVMOT
Score: 7
```

# Experiment 07 — Simple Substitution Frequency Decipherment

## Question

Write a C program to decrypt the ciphertext `53‡‡†305))6*;4826)4‡.)4‡);806*;48†8¶60))85;;]8*;:‡*8†83(88)5*†;46(;88*96*?;8)*‡(;485);5*†2:*‡(;4956*2(5*—4)8¶8*;4069285);)6†8)4‡‡;1(‡9;48081;8:8‡1;48†85;4)485†528806*81 (‡9;48;(88;4(‡?34;48)4‡;161;:188;‡?;` using English frequency of `e`, pairs, and `"the"` to deduce `t` and `h`.

The question preserves the supplied transcription. The sample uses the CNS Lab notes’ corrected ASCII transcription, with ‡ → =, † → +, ¶ → @ and — → -. The supplied segment 85;;]8* becomes 85;1=( in the sample. The program counts symbol frequencies and recurring pairs, then applies the worked substitution recovered for this cryptogram.

## Build and run

```sh
cc -std=c11 -Wall -Wextra experiment.c -o experiment
./experiment
```

## Sample input

```text
53==+305))6*;4826)4=.)4=);806*;48+8@60))85;1=(;:=*8+83(88)5*+;46(;88*96*?;8)*=(;485);5*+2:*=(;4956*2(5*-4)8@8*;4069285);)6+8)4==;1(=9;48081;8:8=1;48+85;4)485+528806*81(=9;48;(88;4(=?34;48)4=;161;:188;=?;
```

## Sample output

```text
Symbol frequencies:
( : 10
) : 16
* : 13
+ : 8
- : 1
. : 1
0 : 6
1 : 8
2 : 5
3 : 4
4 : 19
5 : 12
6 : 11
8 : 33
9 : 5
: : 4
; : 26
= : 16
? : 3
@ : 2
Recurring pairs 48 and ;4: 8 and 12
Candidate for THE (;48): 7 occurrences
Working deductions: 8 -> E, ; -> T, 4 -> H
Plaintext: AGOODGLASSINTHEBISHOPSHOSTELINTHEDEVILSSEATFORTYONEDEGREESANDTHIRTEENMINUTESNORTHEASTANDBYNORTHMAINBRANCHSEVENTHLIMBEASTSIDESHOOTFROMTHELEFTEYEOFTHEDEATHSHEADABEELINEFROMTHETREETHROUGHTHESHOTFIFTYFEETOUT
```

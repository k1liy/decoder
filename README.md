# decoder

throws every decoding method at a string and tells you what works. handles base64, hex, ROT13, URL encoding, binary, octal, ASCII85, base32, atbash, and more. can chain them too for nested encoding.

built for CTFs where the flag is wrapped in 3 layers of encoding and you just want the damn answer.

## what it does

- auto-detects encoding and decodes it
- chains decoders for nested encoding (base64 of hex of rot13, etc.)
- lets you specify a manual decode chain
- tries all methods individually with --all
- reads from file or command line

## install

no dependencies beyond python 3. colorama is optional for colors:

```
pip3 install colorama
```

## usage

auto-decode something:

```
python3 decoder.py 'SGVsbG8gV29ybGQ='
```

try all methods individually:

```
python3 decoder.py 'Uryyb Jbeyq' --all
```

specify a decode chain:

```
python3 decoder.py 'NTI2NTZjNmM2Zg==' --chain base64 hex
```

read from file:

```
python3 decoder.py -f encoded.txt
```

## supported methods

- base64 (standard and URL-safe)
- base32
- hex (with or without 0x prefix)
- URL encoding (%20 etc.)
- ROT13 (and ROT1-ROT25)
- binary (01100001 01100010)
- decimal ASCII (72 101 108 108 111)
- octal
- ASCII85
- atbash cipher
- simple reversal

## example output

```
input: VXJ5eWIgSmJleXE=
length: 16

decode chain:

  [base64]
    Uryyb Jbeyq

  [rot13]
    Hello World

final result: Hello World
```

neat, right? two layers deep and it figured it out automatically.

## all options

```
encoded            the encoded string (positional)
-f, --file         read encoded data from file
--auto             try all methods automatically (this is the default)
--chain            specify decode order (e.g., --chain base64 hex rot13)
--all              show results from every individual method
```

## tips

- if auto-decode doesn't get it, try --all to see what each method produces individually
- for ROT-N where N isn't 13, use --chain rot7 or whatever the rotation is
- if it's a hash, not encoded text, use hash-cracker instead

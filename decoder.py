#!/usr/bin/env python3

import argparse
import sys
import base64
import codecs
import binascii
import urllib.parse
import re
import string

try:
    from colorama import Fore, Style, init
    init()
except ImportError:
    class Fore:
        RED = GREEN = YELLOW = CYAN = WHITE = MAGENTA = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''


def try_base64(data):
    """try base64 decoding"""
    try:
        # standard base64
        decoded = base64.b64decode(data).decode('utf-8', errors='replace')
        if is_readable(decoded):
            return decoded, 'base64'
    except Exception:
        pass

    try:
        # base64url
        decoded = base64.urlsafe_b64decode(data + '==').decode('utf-8', errors='replace')
        if is_readable(decoded):
            return decoded, 'base64url'
    except Exception:
        pass

    return None, None


def try_hex(data):
    """try hex decoding"""
    # strip common prefixes
    clean = data.strip()
    if clean.startswith('0x') or clean.startswith('0X'):
        clean = clean[2:]
    clean = clean.replace(' ', '').replace(':', '')

    try:
        if all(c in '0123456789abcdefABCDEF' for c in clean) and len(clean) % 2 == 0:
            decoded = bytes.fromhex(clean).decode('utf-8', errors='replace')
            if is_readable(decoded):
                return decoded, 'hex'
    except Exception:
        pass
    return None, None


def try_rot13(data):
    """try ROT13"""
    try:
        decoded = codecs.decode(data, 'rot_13')
        if decoded != data and is_readable(decoded):
            return decoded, 'rot13'
    except Exception:
        pass
    return None, None


def try_rot(data, n):
    """try ROT-N (any rotation)"""
    result = []
    for c in data:
        if c.isalpha():
            base = ord('A') if c.isupper() else ord('a')
            result.append(chr((ord(c) - base + n) % 26 + base))
        else:
            result.append(c)
    decoded = ''.join(result)
    if decoded != data:
        return decoded, f'rot{n}'
    return None, None


def try_url_decode(data):
    """try URL decoding"""
    try:
        decoded = urllib.parse.unquote(data)
        if decoded != data:
            return decoded, 'url'
    except Exception:
        pass
    return None, None


def try_binary(data):
    """try binary (01100001 style) decoding"""
    clean = data.replace(' ', '')
    if all(c in '01' for c in clean) and len(clean) % 8 == 0:
        try:
            chars = [chr(int(clean[i:i+8], 2)) for i in range(0, len(clean), 8)]
            decoded = ''.join(chars)
            if is_readable(decoded):
                return decoded, 'binary'
        except Exception:
            pass
    return None, None


def try_decimal(data):
    """try decimal ASCII decoding (e.g., 72 101 108 108 111)"""
    parts = data.strip().split()
    try:
        nums = [int(p) for p in parts]
        if all(0 <= n <= 127 for n in nums) and len(nums) > 1:
            decoded = ''.join(chr(n) for n in nums)
            if is_readable(decoded):
                return decoded, 'decimal ascii'
    except (ValueError, TypeError):
        pass
    return None, None


def try_octal(data):
    """try octal decoding"""
    parts = re.findall(r'\\?0?([0-7]{2,3})', data)
    if parts and len(parts) > 2:
        try:
            decoded = ''.join(chr(int(p, 8)) for p in parts)
            if is_readable(decoded):
                return decoded, 'octal'
        except Exception:
            pass
    return None, None


def try_ascii85(data):
    """try ASCII85 decoding"""
    try:
        clean = data.strip()
        if clean.startswith('<~') and clean.endswith('~>'):
            clean = clean[2:-2]
        decoded = base64.a85decode(clean).decode('utf-8', errors='replace')
        if is_readable(decoded):
            return decoded, 'ascii85'
    except Exception:
        pass
    return None, None


def try_base32(data):
    """try base32 decoding"""
    try:
        padding = 8 - (len(data) % 8) if len(data) % 8 != 0 else 0
        decoded = base64.b32decode(data.upper() + '=' * padding).decode('utf-8', errors='replace')
        if is_readable(decoded):
            return decoded, 'base32'
    except Exception:
        pass
    return None, None


def try_reverse(data):
    """try simple reversal"""
    decoded = data[::-1]
    if decoded != data and is_readable(decoded):
        return decoded, 'reversed'
    return None, None


def try_atbash(data):
    """try atbash cipher"""
    result = []
    for c in data:
        if c.isalpha():
            if c.isupper():
                result.append(chr(ord('Z') - (ord(c) - ord('A'))))
            else:
                result.append(chr(ord('z') - (ord(c) - ord('a'))))
        else:
            result.append(c)
    decoded = ''.join(result)
    if decoded != data:
        return decoded, 'atbash'
    return None, None


def is_readable(text):
    """check if decoded text looks like actual readable content"""
    if not text or len(text) < 2:
        return False
    printable_count = sum(1 for c in text if c in string.printable)
    ratio = printable_count / len(text)
    return ratio > 0.8


ALL_DECODERS = [
    ('base64', try_base64),
    ('hex', try_hex),
    ('url', try_url_decode),
    ('base32', try_base32),
    ('binary', try_binary),
    ('decimal', try_decimal),
    ('rot13', try_rot13),
    ('octal', try_octal),
    ('ascii85', try_ascii85),
    ('reverse', try_reverse),
    ('atbash', try_atbash),
]


def auto_decode(data, max_depth=5):
    """try all decoders and chain them if possible"""
    results = []
    current = data

    for depth in range(max_depth):
        found = False
        for name, decoder in ALL_DECODERS:
            decoded, method = decoder(current)
            if decoded and decoded != current:
                results.append({
                    'depth': depth + 1,
                    'method': method,
                    'input': current[:60] + ('...' if len(current) > 60 else ''),
                    'output': decoded,
                })
                current = decoded
                found = True
                break

        # also try all ROT values
        if not found:
            for n in range(1, 26):
                if n == 13:
                    continue  # already tried
                decoded, method = try_rot(current, n)
                if decoded and is_readable(decoded):
                    # only count as success if it produces something that looks like words
                    words = decoded.split()
                    if any(len(w) > 2 for w in words):
                        results.append({
                            'depth': depth + 1,
                            'method': method,
                            'input': current[:60],
                            'output': decoded,
                        })
                        current = decoded
                        found = True
                        break

        if not found:
            break

    return results, current


def specific_decode(data, methods):
    """decode using specific methods in order"""
    current = data
    results = []

    method_map = {name: fn for name, fn in ALL_DECODERS}

    for method in methods:
        method = method.lower()
        if method.startswith('rot') and method != 'rot13':
            try:
                n = int(method[3:])
                decoded, m = try_rot(current, n)
            except ValueError:
                print(f"{Fore.RED}invalid rotation: {method}{Style.RESET_ALL}")
                continue
        elif method in method_map:
            decoded, m = method_map[method](current)
        else:
            print(f"{Fore.RED}unknown method: {method}{Style.RESET_ALL}")
            print(f"available: {', '.join(name for name, _ in ALL_DECODERS)}, rot1-rot25")
            continue

        if decoded:
            results.append({'method': m or method, 'input': current[:60], 'output': decoded})
            current = decoded
        else:
            print(f"{Fore.YELLOW}{method} decoding failed on current data{Style.RESET_ALL}")
            break

    return results, current


def main():
    parser = argparse.ArgumentParser(
        description="decode encoded strings. tries everything or chains specific methods."
    )
    parser.add_argument('encoded', nargs='?', help='the encoded string')
    parser.add_argument('-f', '--file', help='read encoded data from file')
    parser.add_argument('--auto', action='store_true', help='try all methods automatically (default)')
    parser.add_argument('--chain', nargs='+', help='specify decode chain (e.g., --chain base64 hex rot13)')
    parser.add_argument('--all', action='store_true', help='show results from every individual method')

    args = parser.parse_args()

    if not args.encoded and not args.file:
        parser.print_help()
        print(f"\n{Fore.CYAN}examples:{Style.RESET_ALL}")
        print(f"  python3 decoder.py 'SGVsbG8gV29ybGQ='")
        print(f"  python3 decoder.py '48656c6c6f' --chain hex")
        print(f"  python3 decoder.py 'Uryyb' --chain rot13")
        sys.exit(1)

    data = args.encoded
    if args.file:
        with open(args.file, 'r') as f:
            data = f.read().strip()

    print(f"\n{Style.BRIGHT}input:{Style.RESET_ALL} {data[:80]}{'...' if len(data) > 80 else ''}")
    print(f"{Style.BRIGHT}length:{Style.RESET_ALL} {len(data)}\n")

    if args.all:
        print(f"{Style.BRIGHT}trying all methods individually:{Style.RESET_ALL}\n")
        for name, decoder in ALL_DECODERS:
            decoded, method = decoder(data)
            if decoded:
                print(f"  {Fore.GREEN}{method:<15}{Style.RESET_ALL} {decoded[:80]}")
            else:
                print(f"  {Fore.YELLOW}{name:<15}{Style.RESET_ALL} failed")
        print()
        return

    if args.chain:
        results, final = specific_decode(data, args.chain)
    else:
        results, final = auto_decode(data)

    if results:
        print(f"{Style.BRIGHT}decode chain:{Style.RESET_ALL}\n")
        for r in results:
            depth_marker = '  ' * r.get('depth', 1)
            print(f"  {Fore.CYAN}[{r['method']}]{Style.RESET_ALL}")
            print(f"    {r['output'][:100]}")
            print()

        print(f"{Fore.GREEN}{Style.BRIGHT}final result:{Style.RESET_ALL} {final}")
    else:
        print(f"{Fore.YELLOW}couldn't decode this with any method.{Style.RESET_ALL}")
        print("if you know the method, try --chain. if it's a hash, try hash-cracker instead.")

    print()


if __name__ == '__main__':
    main()

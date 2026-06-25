# coding: utf-8
"""

加密方案(逆向 PluginLoader.so 的 __aes_decrypt_module 得到):
    源码按行处理, 每一行(连同行尾 \\n):
        明文行 --PKCS7补齐16--> AES-128-CBC 加密 --> base64 --> 写成一行
    解密即逆过程:
        每行 base64 解码 --> AES-128-CBC 解密 --> PKCS7 去填充 --> 拼接
    参数(硬编码在 .so 里):
        KEY = b"Z2B87NEAS2BkxTrh"   (AES-128)
        IV  = b"WwadH66EGWpeeTT6"   (CBC, 每行重置为同一个 IV)

用法:
    python bt_decrypt.py <文件>                 # 解密并打印到屏幕
    python bt_decrypt.py <文件> <输出文件/目录>  # 解密写出
    python bt_decrypt.py <目录>  [输出目录]      # 递归解密目录下所有 .py
    python bt_decrypt.py <文件> -e               # 反向: 把明文加密成宝塔加密形态
"""
import sys, os, base64

KEY = b"Z2B87NEAS2BkxTrh"
IV  = b"WwadH66EGWpeeTT6"


try:
    from Crypto.Cipher import AES as _AES

    def aes_cbc_decrypt(key, iv, ct):
        return _AES.new(key, _AES.MODE_CBC, iv).decrypt(ct)

    def aes_cbc_encrypt(key, iv, pt):
        return _AES.new(key, _AES.MODE_CBC, iv).encrypt(pt)

except Exception:
    _SBOX = bytes.fromhex(
        "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
        "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
        "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
        "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
        "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
        "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
        "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
        "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")
    _INV = [0] * 256
    for _i, _v in enumerate(_SBOX):
        _INV[_v] = _i
    _RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

    def _mul(a, b):
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xff
            if hi:
                a ^= 0x1b
            b >>= 1
        return p

    def _expand(key):
        w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
        for i in range(4, 44):
            t = list(w[i - 1])
            if i % 4 == 0:
                t = t[1:] + t[:1]
                t = [_SBOX[x] for x in t]
                t[0] ^= _RCON[i // 4 - 1]
            w.append([w[i - 4][j] ^ t[j] for j in range(4)])
        return [sum((w[4 * r + c] for c in range(4)), []) for r in range(11)]

    def _add(s, rk):
        for i in range(16):
            s[i] ^= rk[i]

    def _inv_shift_rows(s):
        # state byte index = row + 4*col
        for r in range(1, 4):
            row = [s[r + 4 * c] for c in range(4)]
            row = row[-r:] + row[:-r]
            for c in range(4):
                s[r + 4 * c] = row[c]

    def _shift_rows(s):
        for r in range(1, 4):
            row = [s[r + 4 * c] for c in range(4)]
            row = row[r:] + row[:r]
            for c in range(4):
                s[r + 4 * c] = row[c]

    def _inv_mix(s):
        for c in range(4):
            a = [s[4 * c + i] for i in range(4)]
            s[4 * c + 0] = _mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9)
            s[4 * c + 1] = _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13)
            s[4 * c + 2] = _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11)
            s[4 * c + 3] = _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)

    def _mix(s):
        for c in range(4):
            a = [s[4 * c + i] for i in range(4)]
            s[4 * c + 0] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
            s[4 * c + 1] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
            s[4 * c + 2] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
            s[4 * c + 3] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)

    def _dec_block(rk, block):
        s = list(block)
        _add(s, rk[10])
        for rnd in range(9, 0, -1):
            _inv_shift_rows(s)
            for i in range(16):
                s[i] = _INV[s[i]]
            _add(s, rk[rnd])
            _inv_mix(s)
        _inv_shift_rows(s)
        for i in range(16):
            s[i] = _INV[s[i]]
        _add(s, rk[0])
        return bytes(s)

    def _enc_block(rk, block):
        s = list(block)
        _add(s, rk[0])
        for rnd in range(1, 10):
            for i in range(16):
                s[i] = _SBOX[s[i]]
            _shift_rows(s)
            _mix(s)
            _add(s, rk[rnd])
        for i in range(16):
            s[i] = _SBOX[s[i]]
        _shift_rows(s)
        _add(s, rk[10])
        return bytes(s)

    def aes_cbc_decrypt(key, iv, ct):
        rk = _expand(key)
        out = bytearray()
        prev = iv
        for i in range(0, len(ct), 16):
            blk = ct[i:i + 16]
            dec = _dec_block(rk, blk)
            out += bytes(d ^ p for d, p in zip(dec, prev))
            prev = blk
        return bytes(out)

    def aes_cbc_encrypt(key, iv, pt):
        rk = _expand(key)
        out = bytearray()
        prev = iv
        for i in range(0, len(pt), 16):
            blk = bytes(b ^ p for b, p in zip(pt[i:i + 16], prev))
            enc = _enc_block(rk, blk)
            out += enc
            prev = enc
        return bytes(out)

def _pkcs7_unpad(d):
    if not d:
        return d
    n = d[-1]
    if 1 <= n <= 16 and d[-n:] == bytes([n]) * n:
        return d[:-n]
    return d 


def _pkcs7_pad(d):
    n = 16 - (len(d) % 16)
    return d + bytes([n]) * n


def decrypt_bytes(data: bytes) -> bytes:
    out = bytearray()
    for line in data.split(b"\n"):
        s = line.strip()
        if not s:
            out += b"\n"
            continue
        ct = base64.b64decode(s)
        out += _pkcs7_unpad(aes_cbc_decrypt(KEY, IV, ct))
    return bytes(out)


def encrypt_bytes(data: bytes) -> bytes:
    lines = []
    for line in data.split(b"\n"):
        ct = aes_cbc_encrypt(KEY, IV, _pkcs7_pad(line + b"\n"))
        lines.append(base64.b64encode(ct).decode())
    return ("\n".join(lines)).encode()



def process_file(path, in_root, out_dir, do_encrypt, report):
    data = open(path, "rb").read()
    try:
        result = encrypt_bytes(data) if do_encrypt else decrypt_bytes(data)
    except Exception as e:
        report.append((path, "ERROR: %r" % e))
        return
    if out_dir is None:
        sys.stdout.buffer.write(result)
        return
    rel = os.path.relpath(path, in_root) if in_root else os.path.basename(path)
    dst = os.path.join(out_dir, rel)
    os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
    with open(dst, "wb") as f:
        f.write(result)
    report.append((path, "%s -> %s (%d 字节)" % ("加密" if do_encrypt else "解密", dst, len(result))))


def main():
    rest = [a for a in sys.argv[1:] if a not in ("-e", "--encrypt")]
    do_encrypt = ("-e" in sys.argv[1:]) or ("--encrypt" in sys.argv[1:])
    if not rest:
        print(__doc__)
        sys.exit(1)
    target = rest[0]
    out_arg = rest[1] if len(rest) > 1 else None
    report = []

    if os.path.isdir(target):
        out_dir = out_arg or (target.rstrip("/\\") + ("_encrypted" if do_encrypt else "_decrypted"))
        for root, _, files in os.walk(target):
            for fn in files:
                if fn.endswith(".py"):
                    process_file(os.path.join(root, fn), target, out_dir, do_encrypt, report)
    else:
        if out_arg is None:
            process_file(target, None, None, do_encrypt, report)
        elif os.path.isdir(out_arg):
            process_file(target, os.path.dirname(target) or ".", out_arg, do_encrypt, report)
        else:
            data = open(target, "rb").read()
            result = encrypt_bytes(data) if do_encrypt else decrypt_bytes(data)
            with open(out_arg, "wb") as f:
                f.write(result)
            report.append((target, "%s -> %s (%d 字节)" % ("加密" if do_encrypt else "解密", out_arg, len(result))))

    if report:
        print("\n==== 结果 ====", file=sys.stderr)
        for p, m in report:
            print("  [%s] %s" % (os.path.basename(p), m), file=sys.stderr)
        print("  共 %d 个文件。" % len(report), file=sys.stderr)


if __name__ == "__main__":
    main()

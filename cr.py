#!/usr/bin/env python3
# auto_exploit.py
# Usage: python3 auto_exploit.py <host> <port>
# Requires: pip install pwntools

import sys
import os
import time
import hashlib
import binascii
from pwn import remote

# ed25519 group order (l)
L = 2**252 + 27742317777372353535851937790883648493

MESSAGE = b"gimme the flag"

def md5_bytes(x):
    return hashlib.md5(x).digest()

def H_concat_md5(m):
    # According to ed25519.py in challenge: H(m) = md5(m+0) || md5(m+1) || md5(m+2) || md5(m+3)
    parts = []
    for i in range(4):
        parts.append(md5_bytes(m + bytes([i])))
    return b"".join(parts)

def Hint_int(m):
    # interpret concatenated md5 result as little-endian integer mod L
    h = H_concat_md5(m)
    # little-endian integer
    val = int.from_bytes(h, 'little')
    return val % L

def parse_pk(startup_bytes):
    # parse "pk (hex): <hex>"
    for line in startup_bytes.splitlines():
        if b"pk" in line and b"hex" in line:
            parts = line.split(b":")
            if len(parts) >= 2:
                hx = parts[-1].strip()
                try:
                    return binascii.unhexlify(hx)
                except Exception:
                    return None
    return None

def recv_startup(r):
    # read until prompt "command: "
    data = b""
    try:
        data += r.recvuntil(b"command: ", timeout=2)
    except Exception:
        # try to read some bytes
        try:
            data += r.recv(4096, timeout=1)
        except Exception:
            pass
    return data

def send_sign_and_get_sig(r, hexmsg):
    r.sendline(b"sign")
    r.recvuntil(b"message (hex): ")
    r.sendline(hexmsg.encode())
    # read next lines until either we see "signature (hex):" or next prompt
    out = b""
    try:
        out += r.recvline(timeout=2)
        # possibly read until next prompt
        try:
            out += r.recvuntil(b"command: ", timeout=0.2)
        except Exception:
            pass
    except Exception:
        pass
    # search for hex blob of len >= 128 chars (64 bytes)
    import re
    m = re.search(rb"([0-9a-fA-F]{128,})", out)
    if m:
        sighex = m.group(1).decode()
        return sighex
    # fallback: sometimes server prints hex after newline
    s = out.strip().decode(errors='ignore')
    if s:
        return s
    return None

def send_verify_and_read(r, hexsig):
    r.sendline(b"verify")
    r.recvuntil(b"signature (hex): ")
    r.sendline(hexsig.encode())
    # read one or two lines of response
    try:
        line = r.recvline(timeout=4)
        rest = b""
        try:
            rest = r.recvuntil(b"command: ", timeout=0.5)
        except Exception:
            pass
        out = line + rest
        return out.decode(errors='ignore')
    except Exception as e:
        return f"[no response] {e}"

def extract_R_S_from_sighex(sighex):
    # sighex is hex R(32) || S(32) => 64 bytes => 128 hex chars (maybe longer)
    sighex = sighex.strip()
    if len(sighex) < 128:
        return None, None
    try:
        raw = binascii.unhexlify(sighex[:128])
        R = raw[:32]
        S = raw[32:64]
        return R, S
    except Exception:
        return None, None

def int_le(b):
    return int.from_bytes(b, 'little')

def int_to_le_bytes(x, n):
    return (x % (1 << (8*n))).to_bytes(n, 'little')

def inv_mod(a, m):
    # modular inverse
    return pow(a, -1, m)

def try_nonce_reuse_attack(r, pk, attempts=12):
    print("[*] Trying nonce-reuse / repeated-R attack with {} sign requests...".format(attempts))
    seen = {}
    for i in range(attempts):
        msg = ("CTF_TEST_%d" % i).encode()
        hexmsg = binascii.hexlify(msg).decode()
        print(f"[*] Requesting sign for message #{i}: {msg}")
        sig = send_sign_and_get_sig(r, hexmsg)
        if not sig:
            print("[!] No signature returned for request", i)
            continue
        R, S = extract_R_S_from_sighex(sig)
        if not R:
            print("[!] Failed to parse signature from server output:", sig[:200])
            continue
        Rhex = binascii.hexlify(R).decode()
        print(f"    got R={Rhex} S=... (len sighex {len(sig)})")
        if Rhex in seen:
            # we found repeated R with different message
            prev = seen[Rhex]
            print("[+] Detected repeated R on two different messages!")
            return {
                'first': prev,
                'second': (msg, sig, R, S)
            }
        seen[Rhex] = (msg, sig, R, S)
        time.sleep(0.2)
    print("[*] No repeated R detected in {} attempts".format(attempts))
    return None

def forge_with_reuse(pk, rec):
    # rec contains two entries with same R: each is (msg, sighex, R, S)
    a_entry = rec['first']
    b_entry = rec['second']
    msg1, sighex1, R1, S1 = a_entry
    msg2, sighex2, R2, S2 = b_entry
    assert R1 == R2
    print("[*] Computing scalar 'a' (derived from secret) using two signatures with same R.")
    # compute h1 = Hint(R||pk||msg1), h2 = Hint(R||pk||msg2)
    h1 = Hint_int(R1 + pk + msg1)
    h2 = Hint_int(R1 + pk + msg2)
    s1 = int_le(S1)
    s2 = int_le(S2)
    dh = (h1 - h2) % L
    if dh == 0:
        print("[!] h1 == h2 (mod L) — cannot invert. Abort.")
        return None
    inv_dh = inv_mod(dh, L)
    a = ((s1 - s2) * inv_dh) % L
    print(f"    h1={h1}\n    h2={h2}\n    s1={s1}\n    s2={s2}\n    a={a}")
    # compute r = s1 - h1*a (mod L)
    r_scalar = (s1 - (h1 * a)) % L
    print(f"    recovered r = {r_scalar}")
    # compute target h
    h_target = Hint_int(R1 + pk + MESSAGE)
    S_target = (r_scalar + h_target * a) % L
    sig_target = binascii.hexlify(R1 + int_to_le_bytes(S_target, 32)).decode()
    print("[*] Forged signature (hex):", sig_target)
    return sig_target

def prepare_prefix_files(pk, R, m_base=b"NOT_FLAG_1"):
    # write prefix1.bin = R||pk||MESSAGE
    # and prefix2.bin = R||pk||m_base
    if not os.path.exists("prefix_work"):
        os.makedirs("prefix_work")
    prefix1 = R + pk + MESSAGE
    prefix2 = R + pk + m_base
    open("prefix_work/prefix1.bin", "wb").write(prefix1)
    open("prefix_work/prefix2.bin", "wb").write(prefix2)
    print("[*] Wrote prefix_work/prefix1.bin and prefix2.bin")
    print("[*] prefix1 = R||pk||'gimme the flag' (len {})".format(len(prefix1)))
    print("[*] prefix2 = R||pk||m_base (len {})".format(len(prefix2)))
    print("""
Next step (choose one of the following):
A) If you have HashClash (chosen-prefix MD5) installed, run something like:
   ./cpc-md5 prefix_work/prefix1.bin prefix_work/prefix2.bin prefix_work/out1.bin prefix_work/out2.bin

   (Exact CLI depends on your HashClash build. The goal: produce out1.bin and out2.bin
    such that md5(out1) == md5(out2). Because H uses 4 md5 variants (m+0..m+3),
    you'll need to adapt the strategy to ensure collisions for all four -- this is the advanced step.)

B) If you cannot run HashClash, provide the files in prefix_work/ to someone who can,
   or tell me the server's pk and one signature and I'll prepare more guidance.

After you have out2.bin (the prefix2 extended with suffix), that's your m'_final:
   m_final = contents of prefix_work/out2.bin

Then:
 - hexmsg = hex(m_final)
 - Use the script interactive mode to send 'sign <hexmsg>' to the server to obtain R||S for m_final
 - Then send verify with the signature on 'gimme the flag' (usually the same R, or use the signature you obtained)
""")

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 auto_exploit.py <host> <port>")
        return
    host = sys.argv[1]
    port = int(sys.argv[2])
    print(f"[*] Connecting to {host}:{port} ...")
    r = remote(host, port, timeout=10)
    startup = recv_startup(r)
    print("[server] startup:\n", startup.decode(errors='ignore'))
    pk = parse_pk(startup)
    if pk:
        print("[*] Parsed pk (hex):", binascii.hexlify(pk).decode())
    else:
        print("[!] Could not parse pk automatically. Please paste the startup text here or run interactively.")
    # try repeated-R attack
    rec = try_nonce_reuse_attack(r, pk, attempts=12)
    if rec:
        sig_target = forge_with_reuse(pk, rec)
        if sig_target:
            print("[*] Sending verify with forged signature...")
            out = send_verify_and_read(r, sig_target)
            print("[verify output]\n", out)
            if "flag" in out.lower() or "FLAG" in out:
                print("[+] Looks like we got the flag above.")
                return
            else:
                print("[!] verify didn't return flag. Here's server output above.")
                return
    # if no reuse found, prepare prefix files for chosen-prefix MD5
    print("[*] Preparing prefix files for chosen-prefix MD5 workflow (see instructions).")
    # For prefix we need an R. We can get a signature once to obtain R.
    # Request 1 sign for arbitrary message and extract R
    msg = b"INIT_PREFIX"
    sig = send_sign_and_get_sig(r, binascii.hexlify(msg).decode())
    if not sig:
        print("[!] Could not get initial signature to obtain R. Exiting.")
        return
    R, S = extract_R_S_from_sighex(sig)
    if not R:
        print("[!] Could not parse R from initial signature. Exiting.")
        return
    print("[*] Using R from initial signature to build prefix files.")
    prepare_prefix_files(pk, R, m_base=b"NOT_FLAG_1")
    print("[*] Done. If you produce collided out2.bin, re-run this script and then use interactive mode to send sign/verify as described.")

if __name__ == "__main__":
    main()

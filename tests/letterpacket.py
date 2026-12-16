"""Independent Python implementation of LetterPacket (src/LetterPacket.h in ArsPandCore and ArsPandServer), for the tests.
The spec is in ArsPandServer's docs/PROTOCOL.md; this file is not derived from the C++ code, so a test that talks both is a real check."""
import random

B = 26
MAX_CONTENT = 512
MAX_PAYLOAD = 2 + 2 * MAX_CONTENT + 256
GOLDEN_CONTENT = b"\x05alice\x06secret"
GOLDEN_PACKET = "HAQIZAIVKJRPRNCOIJZKMGKVFOYMRFJQRGKZGKULDMRFEENQXNP"     # salt 123456, padding 3,1,4,1,5,9,2,6,5,3


def _keys(salt):
    state = ((salt * 2654435761 + 0x9E3779B9) & 0xFFFFFFFF) | 1
    while True:
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        yield (state >> 8) % B


def _check(salt_digits, plain):
    h = 2166136261
    for x in salt_digits + plain:
        h ^= x
        h = (h * 16777619) & 0xFFFFFFFF
    return h % B ** 6


def encode(content, salt, padding):
    salt_digits = [(salt // B ** (3 - i)) % B for i in range(4)]
    payload = [len(content) // B, len(content) % B]
    for byte in content:
        payload += [byte // B, byte % B]
    payload += [d % B for d in padding]
    m = len(payload)
    plain = [m // (B * B), (m // B) % B, m % B] + payload
    check = _check(salt_digits, plain)
    plain += [(check // B ** (5 - i)) % B for i in range(6)]
    keys = _keys(salt)
    return "".join(chr(65 + d) for d in salt_digits) + "".join(chr(65 + (d + next(keys)) % B) for d in plain)


def encode_random(content, min_padding=0, max_padding=96):
    return encode(content, random.randrange(B ** 4), [random.randrange(B) for _ in range(random.randint(min_padding, max_padding))]).encode()


def _letters(data, start, count):
    return all(65 <= c <= 90 for c in data[start:start + count])


def parse_at(data, offset=0):
    """('complete', consumed, content) / ('incomplete',) / ('invalid',)"""
    data = bytes(data)
    avail = len(data) - offset
    run = 0
    while offset + run < len(data) and 65 <= data[offset + run] <= 90:
        run += 1
    reaches_end = offset + run == len(data)
    if run < 7:
        return ("incomplete",) if reaches_end else ("invalid",)
    salt_digits = [data[offset + i] - 65 for i in range(4)]
    salt = 0
    for d in salt_digits:
        salt = salt * B + d
    keys = _keys(salt)
    m = 0
    for i in range(3):
        m = m * B + (data[offset + 4 + i] - 65 - next(keys)) % B
    if m < 2 or m > MAX_PAYLOAD:
        return ("invalid",)
    total = 4 + 3 + m + 6
    if run < total:
        return ("incomplete",) if reaches_end else ("invalid",)
    keys = _keys(salt)
    plain = [(data[offset + 4 + i] - 65 - next(keys)) % B for i in range(total - 4)]
    checked = 3 + m
    expected = 0
    for d in plain[checked:]:
        expected = expected * B + d
    if expected != _check(salt_digits, plain[:checked]):
        return ("invalid",)
    payload = plain[3:3 + m]
    n = payload[0] * B + payload[1]
    if n > MAX_CONTENT or 2 + 2 * n > m:
        return ("invalid",)
    content = bytearray()
    for i in range(n):
        v = payload[2 + 2 * i] * B + payload[3 + 2 * i]
        if v > 255:
            return ("invalid",)
        content.append(v)
    return ("complete", total, bytes(content))


def scan(data):
    """('found', start, consumed, content) / ('pending',) / ('none',)"""
    data = bytes(data)
    pending = False
    for i in range(len(data)):
        if not 65 <= data[i] <= 90:
            continue
        r = parse_at(data, i)
        if r[0] == "complete":
            return ("found", i, r[1], r[2])
        if r[0] == "incomplete":
            pending = True
    return ("pending",) if pending else ("none",)


def request(user, password):
    user, password = user.encode(), password.encode()
    return encode_random(bytes([len(user)]) + user + bytes([len(password)]) + password, 0, 96)


def response(accepted):
    return encode_random(b"\x00" if accepted else b"\x01", 0, 24)


def decode_response(data):
    """None while incomplete, else True (accepted) / False (refused or not an answer)"""
    r = parse_at(data, 0)
    if r[0] == "incomplete":
        return None
    return r[0] == "complete" and r[2][:1] == b"\x00"


assert encode(GOLDEN_CONTENT, 123456, [3, 1, 4, 1, 5, 9, 2, 6, 5, 3]) == GOLDEN_PACKET

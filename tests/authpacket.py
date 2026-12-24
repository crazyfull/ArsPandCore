"""Independent Python implementation of AuthPacket (src/AuthPacket.h in ArsPandCore and ArsPandServer), for the tests.
The spec is in ArsPandServer's docs/PROTOCOL.md; this file is not derived from the C++ code, so a test that talks both is a real check.

A packet is bytes in 0..254 (255 never appears), a different size and different bytes every time."""
import random

B = 255
MAX_CONTENT = 512
MAX_PAYLOAD = 2 + 2 * MAX_CONTENT + 256
GOLDEN_CONTENT = b"\x05alice\x06secret"
GOLDEN_PADDING = [3, 1, 4, 1, 5, 9, 2, 6, 5, 3]
GOLDEN_SALT = 123456
GOLDEN_PACKET = None        # set below


def _keys(salt):
    state = ((salt * 2654435761 + 0x9E3779B9) & 0xFFFFFFFF) | 1
    while True:
        state ^= (state << 13) & 0xFFFFFFFF
        state ^= state >> 17
        state ^= (state << 5) & 0xFFFFFFFF
        yield (state >> 8) % B


def _hash(salt_digits, digits):
    h = 2166136261
    for x in list(salt_digits) + list(digits):
        h ^= x
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def _number(digits):
    value = 0
    for d in digits:
        value = value * B + d
    return value


def _digits(value, count):
    return [(value // B ** (count - 1 - i)) % B for i in range(count)]


def encode(content, salt, padding):
    salt_digits = _digits(salt, 4)
    payload = [len(content) // B, len(content) % B]
    for byte in content:
        payload += [byte // B, byte % B]
    payload += [d % B for d in padding]
    length = _digits(len(payload), 3)
    plain = length + _digits(_hash(salt_digits, length) % B ** 2, 2) + payload
    plain += _digits(_hash(salt_digits, plain) % B ** 4, 4)
    keys = _keys(salt)
    return bytes(salt_digits + [(d + next(keys)) % B for d in plain])


def encode_random(content, min_padding=0, max_padding=96):
    return encode(content, random.randrange(B ** 4), [random.randrange(B) for _ in range(random.randint(min_padding, max_padding))])


def parse_at(data, offset=0):
    """('complete', consumed, content) / ('incomplete',) / ('invalid',)"""
    data = bytes(data)
    run = 0
    while offset + run < len(data) and run < 1300 and data[offset + run] != 255:
        run += 1
    reaches_end = offset + run == len(data)
    if run < 9:
        return ("incomplete",) if reaches_end else ("invalid",)
    salt_digits = list(data[offset:offset + 4])
    salt = _number(salt_digits)
    keys = _keys(salt)
    prefix = [(data[offset + 4 + i] - next(keys)) % B for i in range(5)]
    m = _number(prefix[:3])
    if m < 2 or m > MAX_PAYLOAD or _number(prefix[3:]) != _hash(salt_digits, prefix[:3]) % B ** 2:
        return ("invalid",)
    total = 9 + m + 4
    if run < total:
        return ("incomplete",) if reaches_end else ("invalid",)
    keys = _keys(salt)
    plain = [(data[offset + 4 + i] - next(keys)) % B for i in range(total - 4)]
    checked = 5 + m
    if _number(plain[checked:]) != _hash(salt_digits, plain[:checked]) % B ** 4:
        return ("invalid",)
    payload = plain[5:5 + m]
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
        if data[i] == 255:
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


def response(accepted, status=1):
    return encode_random(b"\x00" if accepted else bytes([status]), 0, 24)


def decode_response(data):
    """None while incomplete, else True (accepted) / False (refused or not an answer)"""
    r = parse_at(data, 0)
    if r[0] == "incomplete":
        return None
    return r[0] == "complete" and r[2][:1] == b"\x00"


GOLDEN_PACKET = encode(GOLDEN_CONTENT, GOLDEN_SALT, GOLDEN_PADDING)
if __name__ == "__main__":
    print(GOLDEN_PACKET.hex())

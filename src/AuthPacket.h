#ifndef AUTHPACKET_H
#define AUTHPACKET_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// The login packets of the tunnel (user name + password to the server, and the server's answer) are strings of bytes in the range
// 0..254 (the value 255 never appears), a different string every time and of a different length every time, so that they have no
// fixed bytes and no fixed size that a filter could look for. The same file is in ArsPandCore and ArsPandServer
// (src/AuthPacket.{h,cpp}); the algorithm is written down in ArsPandServer's docs/PROTOCOL.md. It is NOT encryption (the passwords
// cross the network in a form anybody who has this file can read): only TLS protects them. It hides the pattern, not the content.
//
//   packet   = SALT (4 digits) | BODY
//   digit    = one byte, 0..254; numbers are written in base 255, most significant digit first
//   plain    = LEN3 (M, 3 digits) | LCHECK (2 digits) | P (M digits) | CHECK (4 digits)
//   P        = LEN2 (n, 2 digits) | n bytes, each as two digits (byte / 255, byte % 255) | padding (random digits)
//   BODY[i]  = (plain[i] + key[i]) mod 255      key[i]: xorshift32 stream that starts from the salt (see KeyStream)
//   LCHECK   = FNV-1a (32 bit) over the 4 salt digits and the 3 LEN3 digits, taken modulo 255^2
//   CHECK    = FNV-1a (32 bit) over the 4 salt digits and LEN3 | LCHECK | P, taken modulo 255^4
//
// The receiver can tell a packet from anything else (a handshake, garbage): no byte is 255, the length is bounded and checked
// (LCHECK) as soon as the first 9 bytes are there, and the check of the whole packet must fit.
namespace AuthPacket {

constexpr size_t SaltDigits = 4;
constexpr size_t LengthDigits = 3;
constexpr size_t LengthCheckDigits = 2;
constexpr size_t CheckDigits = 4;
constexpr size_t PrefixDigits = SaltDigits + LengthDigits + LengthCheckDigits;     // enough to know the size of the packet
constexpr size_t MaxContentBytes = 512;
constexpr size_t MaxPaddingDigits = 256;
constexpr size_t MaxPayloadDigits = 2 + 2 * MaxContentBytes + MaxPaddingDigits;   // the largest M accepted
constexpr size_t MaxPacketBytes = PrefixDigits + MaxPayloadDigits + CheckDigits;

// The packet for |content| with the given salt (0 .. 255^4 - 1) and padding digits (each 0..254). Deterministic: for tests.
// Empty string when |content| is longer than MaxContentBytes or the padding is longer than MaxPaddingDigits.
std::string encode(const std::string& content, uint32_t salt, const std::vector<uint8_t>& padding);

// A packet with a random salt and between |minPadding| and |maxPadding| random padding digits.
std::string encodeRandom(const std::string& content, size_t minPadding, size_t maxPadding);

enum class Parse {
    Incomplete,     // nothing contradicts a packet so far: wait for more bytes
    Complete,       // a valid packet: |consumed| bytes, |content| decoded
    Invalid         // not a packet (a byte of 255, too long, wrong length check, wrong check)
};

// The packet has to start exactly at |offset| of |buffer|.
Parse parseAt(std::string_view buffer, size_t offset, size_t& consumed, std::string& content);

enum class Scan {
    Found,          // a valid packet starts at |start|, |consumed| bytes long
    Pending,        // none yet, but a packet that starts somewhere in the buffer and reaches its end may still complete
    None            // none, and none can complete
};

// The first valid packet anywhere in |buffer| (bytes before it, such as the rest of a handshake, are skipped).
Scan scan(std::string_view buffer, size_t& start, size_t& consumed, std::string& content);

} // namespace AuthPacket

#endif // AUTHPACKET_H

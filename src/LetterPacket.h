#ifndef LETTERPACKET_H
#define LETTERPACKET_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// The login packets of the tunnel (user name + password to the server, and the server's answer) are strings of the capital letters
// A..Z only, a different string every time and of a different length every time, so that they have no fixed bytes and no fixed size
// that a filter could look for. The same file is in ArsPandCore and ArsPandServer (src/LetterPacket.{h,cpp}); the algorithm is
// written down in ArsPandServer's docs/PROTOCOL.md. It is NOT encryption (the passwords cross the network in a form anybody who has
// this file can read): only TLS protects them. It hides the pattern, not the content.
//
//   packet   = SALT (4 letters) | BODY (3 + M + 6 letters)
//   digit    = letter - 'A' (0..25); numbers are written in base 26, most significant digit first
//   plain    = LEN3 (M, 3 digits) | P (M digits) | CHECK (6 digits)
//   P        = LEN2 (n, 2 digits) | n bytes, each as two digits (byte / 26, byte % 26) | padding (random digits)
//   BODY[i]  = (plain[i] + key[i]) mod 26      key[i]: xorshift32 stream that starts from the salt (see keyStream())
//   CHECK    = FNV-1a (32 bit) over the 4 salt digits and LEN3 | P, taken modulo 26^6
//
// The receiver can tell a packet from anything else (a handshake text, garbage): the length is bounded, every letter must be
// A..Z and the check must fit.
namespace LetterPacket {

constexpr size_t SaltLetters = 4;
constexpr size_t LengthDigits = 3;
constexpr size_t CheckDigits = 6;
constexpr size_t MaxContentBytes = 512;
constexpr size_t MaxPaddingDigits = 256;
constexpr size_t MaxPayloadDigits = 2 + 2 * MaxContentBytes + MaxPaddingDigits;   // the largest M accepted
constexpr size_t MaxPacketLetters = SaltLetters + LengthDigits + MaxPayloadDigits + CheckDigits;

// The packet for |content| with the given salt (0 .. 26^4 - 1) and padding digits (each 0..25). Deterministic: for tests.
// Empty string when |content| is longer than MaxContentBytes or the padding is longer than MaxPaddingDigits.
std::string encode(const std::string& content, uint32_t salt, const std::vector<uint8_t>& padding);

// A packet with a random salt and between |minPadding| and |maxPadding| random padding digits.
std::string encodeRandom(const std::string& content, size_t minPadding, size_t maxPadding);

enum class Parse {
    Incomplete,     // all letters so far, a valid packet may still follow: wait for more bytes
    Complete,       // a valid packet: |consumed| letters, |content| decoded
    Invalid         // not a packet (a byte that is not A..Z, too long, wrong check)
};

// The packet has to start exactly at |offset| of |buffer|.
Parse parseAt(std::string_view buffer, size_t offset, size_t& consumed, std::string& content);

enum class Scan {
    Found,          // a valid packet starts at |start|, |consumed| letters long
    Pending,        // none yet, but a packet that starts somewhere in the buffer and reaches its end may still complete
    None            // none, and none can complete
};

// The first valid packet anywhere in |buffer| (bytes before it, such as the rest of a handshake, are skipped).
Scan scan(std::string_view buffer, size_t& start, size_t& consumed, std::string& content);

} // namespace LetterPacket

#endif // LETTERPACKET_H

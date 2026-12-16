#include "AuthPacket.h"

#include <random>

namespace AuthPacket {

namespace {

constexpr uint32_t Base = 255;
constexpr uint32_t LengthCheckModulus = Base * Base;                // 255^2
constexpr uint32_t CheckModulus = LengthCheckModulus * LengthCheckModulus;   // 255^4 = 4228250625, fits 32 bits

// a digit is any byte but 255
bool isDigit(char c) { return static_cast<unsigned char>(c) != 255; }
uint32_t digitOf(char c) { return static_cast<unsigned char>(c); }

// key stream of a packet: xorshift32 started from the salt
class KeyStream {
public:
    explicit KeyStream(uint32_t salt) : m_state((salt * 2654435761u + 0x9E3779B9u) | 1u) {}

    uint32_t next()
    {
        m_state ^= m_state << 13;
        m_state ^= m_state >> 17;
        m_state ^= m_state << 5;
        return (m_state >> 8) % Base;
    }

private:
    uint32_t m_state;
};

uint32_t saltValue(const uint8_t* digits)
{
    uint32_t value = 0;
    for (size_t i = 0; i < SaltDigits; i++)
        value = value * Base + digits[i];
    return value;
}

// FNV-1a (32 bit) over the salt digits and the first |count| digits of |plain|
uint32_t hashOf(const uint8_t* saltDigits, const uint8_t* plain, size_t count)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < SaltDigits; i++) {
        hash ^= saltDigits[i];
        hash *= 16777619u;
    }
    for (size_t i = 0; i < count; i++) {
        hash ^= plain[i];
        hash *= 16777619u;
    }
    return hash;
}

uint32_t lengthCheck(const uint8_t* saltDigits, const uint8_t* lengthDigits) { return hashOf(saltDigits, lengthDigits, LengthDigits) % LengthCheckModulus; }

// Decodes the packet that starts at |offset| and has |run| digits (bytes that are not 255) in a row from there. |runReachesEnd|:
// the run stops at the end of the buffer, so more bytes may follow later.
Parse parseRun(std::string_view buffer, size_t offset, size_t run, bool runReachesEnd, size_t& consumed, std::string& content)
{
    if (run < PrefixDigits)
        return runReachesEnd ? Parse::Incomplete : Parse::Invalid;

    uint8_t salt[SaltDigits];
    for (size_t i = 0; i < SaltDigits; i++)
        salt[i] = static_cast<uint8_t>(digitOf(buffer[offset + i]));

    // the prefix: LEN3 | LCHECK, decoded with its own key stream
    uint8_t prefix[LengthDigits + LengthCheckDigits];
    KeyStream prefixKey(saltValue(salt));
    for (size_t i = 0; i < sizeof(prefix); i++)
        prefix[i] = static_cast<uint8_t>((digitOf(buffer[offset + SaltDigits + i]) + Base - prefixKey.next()) % Base);

    uint32_t payloadDigits = 0;
    for (size_t i = 0; i < LengthDigits; i++)
        payloadDigits = payloadDigits * Base + prefix[i];
    uint32_t declaredCheck = 0;
    for (size_t i = LengthDigits; i < sizeof(prefix); i++)
        declaredCheck = declaredCheck * Base + prefix[i];
    if (payloadDigits < 2 || payloadDigits > MaxPayloadDigits || declaredCheck != lengthCheck(salt, prefix))
        return Parse::Invalid;

    const size_t total = PrefixDigits + payloadDigits + CheckDigits;
    if (run < total)
        return runReachesEnd ? Parse::Incomplete : Parse::Invalid;

    // plain digits: LEN3 | LCHECK | P | CHECK
    KeyStream bodyKey(saltValue(salt));
    std::vector<uint8_t> plain(total - SaltDigits);
    for (size_t i = 0; i < plain.size(); i++)
        plain[i] = static_cast<uint8_t>((digitOf(buffer[offset + SaltDigits + i]) + Base - bodyKey.next()) % Base);

    const size_t checked = LengthDigits + LengthCheckDigits + payloadDigits;
    uint32_t expected = 0;
    for (size_t i = 0; i < CheckDigits; i++)
        expected = expected * Base + plain[checked + i];
    if (expected != hashOf(salt, plain.data(), checked) % CheckModulus)
        return Parse::Invalid;

    // P: LEN2 | content digits | padding
    const uint8_t* payload = plain.data() + LengthDigits + LengthCheckDigits;
    const size_t contentBytes = static_cast<size_t>(payload[0]) * Base + payload[1];
    if (contentBytes > MaxContentBytes || 2 + 2 * contentBytes > payloadDigits)
        return Parse::Invalid;

    std::string bytes;
    bytes.reserve(contentBytes);
    for (size_t i = 0; i < contentBytes; i++) {
        const uint32_t value = payload[2 + 2 * i] * Base + payload[3 + 2 * i];
        if (value > 255)
            return Parse::Invalid;
        bytes += static_cast<char>(value);
    }
    content = std::move(bytes);
    consumed = total;
    return Parse::Complete;
}

} // namespace

std::string encode(const std::string& content, uint32_t salt, const std::vector<uint8_t>& padding)
{
    if (content.size() > MaxContentBytes || padding.size() > MaxPaddingDigits)
        return std::string();
    salt %= CheckModulus;                       // 255^4 values

    uint8_t saltDigits[SaltDigits];
    uint32_t rest = salt;
    for (size_t i = SaltDigits; i-- > 0;) {
        saltDigits[i] = static_cast<uint8_t>(rest % Base);
        rest /= Base;
    }

    std::vector<uint8_t> payload;
    payload.push_back(static_cast<uint8_t>(content.size() / Base));
    payload.push_back(static_cast<uint8_t>(content.size() % Base));
    for (unsigned char byte : content) {
        payload.push_back(static_cast<uint8_t>(byte / Base));
        payload.push_back(static_cast<uint8_t>(byte % Base));
    }
    for (uint8_t digit : padding)
        payload.push_back(static_cast<uint8_t>(digit % Base));

    const size_t m = payload.size();
    std::vector<uint8_t> plain;
    plain.push_back(static_cast<uint8_t>(m / (Base * Base)));
    plain.push_back(static_cast<uint8_t>((m / Base) % Base));
    plain.push_back(static_cast<uint8_t>(m % Base));
    uint32_t lcheck = lengthCheck(saltDigits, plain.data());
    plain.push_back(static_cast<uint8_t>(lcheck / Base));
    plain.push_back(static_cast<uint8_t>(lcheck % Base));
    plain.insert(plain.end(), payload.begin(), payload.end());

    uint32_t check = hashOf(saltDigits, plain.data(), plain.size()) % CheckModulus;
    uint8_t checkDigits[CheckDigits];
    for (size_t i = CheckDigits; i-- > 0;) {
        checkDigits[i] = static_cast<uint8_t>(check % Base);
        check /= Base;
    }
    plain.insert(plain.end(), checkDigits, checkDigits + CheckDigits);

    std::string packet;
    packet.reserve(SaltDigits + plain.size());
    for (uint8_t digit : saltDigits)
        packet += static_cast<char>(digit);
    KeyStream key(salt);
    for (uint8_t digit : plain)
        packet += static_cast<char>((digit + key.next()) % Base);
    return packet;
}

std::string encodeRandom(const std::string& content, size_t minPadding, size_t maxPadding)
{
    static thread_local std::mt19937 generator { std::random_device {}() };
    if (maxPadding > MaxPaddingDigits)
        maxPadding = MaxPaddingDigits;
    if (minPadding > maxPadding)
        minPadding = maxPadding;

    const uint32_t salt = std::uniform_int_distribution<uint32_t>(0, CheckModulus - 1)(generator);
    std::vector<uint8_t> padding(std::uniform_int_distribution<size_t>(minPadding, maxPadding)(generator));
    std::uniform_int_distribution<int> digit(0, static_cast<int>(Base) - 1);
    for (uint8_t& value : padding)
        value = static_cast<uint8_t>(digit(generator));
    return encode(content, salt, padding);
}

Parse parseAt(std::string_view buffer, size_t offset, size_t& consumed, std::string& content)
{
    if (offset > buffer.size())
        return Parse::Invalid;
    size_t run = 0;
    while (offset + run < buffer.size() && run < MaxPacketBytes && isDigit(buffer[offset + run]))
        run++;
    const bool reachesEnd = offset + run == buffer.size();
    return parseRun(buffer, offset, run, reachesEnd, consumed, content);
}

Scan scan(std::string_view buffer, size_t& start, size_t& consumed, std::string& content)
{
    // runs[i]: the number of digits in a row from i on
    std::vector<uint32_t> runs(buffer.size() + 1, 0);
    for (size_t i = buffer.size(); i-- > 0;)
        runs[i] = isDigit(buffer[i]) ? runs[i + 1] + 1 : 0;

    bool pending = false;
    for (size_t i = 0; i < buffer.size(); i++) {
        if (runs[i] == 0)
            continue;
        const bool reachesEnd = i + runs[i] == buffer.size();
        switch (parseRun(buffer, i, runs[i], reachesEnd, consumed, content)) {
        case Parse::Complete:
            start = i;
            return Scan::Found;
        case Parse::Incomplete:
            pending = true;
            break;
        case Parse::Invalid:
            break;
        }
    }
    return pending ? Scan::Pending : Scan::None;
}

} // namespace AuthPacket

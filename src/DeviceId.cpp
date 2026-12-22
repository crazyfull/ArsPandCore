#include "DeviceId.h"

#include <chrono>
#include <random>

namespace DeviceId {

std::string generate()
{
    std::random_device device;      // the operating system's entropy; one call gives 32 bits
    std::string id;
    for (int attempt = 0; attempt < 8; attempt++) {
        id.clear();
        for (size_t i = 0; i < Length; i += 4) {
            const uint32_t word = device();
            for (size_t b = 0; b < 4 && id.size() < Length; b++)
                id += static_cast<char>((word >> (8 * b)) & 0xFF);
        }
        bool zero = true;
        for (char c : id)
            zero &= c == '\0';
        if (!zero)
            return id;
    }
    // a broken random source: mix the clock in, so that at least two cores do not share it
    const auto now = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) | 1u;
    id.clear();
    for (size_t i = 0; i < Length; i++)
        id += static_cast<char>((now >> (8 * i)) & 0xFF);
    return id;
}

std::string toHex(const std::string& id)
{
    if (id.size() != Length)
        return std::string();
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (unsigned char c : id) {
        text += digits[c >> 4];
        text += digits[c & 0x0F];
    }
    return text;
}

} // namespace DeviceId

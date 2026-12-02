#include "JsonValue.h"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

const JsonValue kNull;
const std::string kEmptyKey;
constexpr int MaxDepth = 100;

class Parser
{
public:
    Parser(const std::string& text) : m_text(text) {}

    bool run(JsonValue& result, std::string& error)
    {
        skipSpace();
        bool ok = parseValue(result, 0);
        if (ok) {
            skipSpace();
            if (m_pos != m_text.size())
                ok = fail("unexpected data after the value");
        }
        if (!ok) {
            result = JsonValue();
            error = m_error;
            return false;
        }
        return true;
    }

private:
    bool fail(const char* message)
    {
        if (m_error.empty())
            m_error = std::string(message) + " at offset " + std::to_string(m_pos);
        return false;
    }

    void skipSpace()
    {
        while (m_pos < m_text.size() && (m_text[m_pos] == ' ' || m_text[m_pos] == '\t' || m_text[m_pos] == '\n' || m_text[m_pos] == '\r'))
            m_pos++;
    }

    bool literal(const char* word)
    {
        const size_t length = std::strlen(word);
        if (m_text.compare(m_pos, length, word) != 0)
            return false;
        m_pos += length;
        return true;
    }

    bool parseValue(JsonValue& value, int depth)
    {
        if (depth > MaxDepth)
            return fail("nesting too deep");
        if (m_pos >= m_text.size())
            return fail("unexpected end");

        const char c = m_text[m_pos];
        if (c == '{')
            return parseObject(value, depth);
        if (c == '[')
            return parseArray(value, depth);
        if (c == '"') {
            std::string text;
            if (!parseString(text))
                return false;
            value = JsonValue(text);
            return true;
        }
        if (c == 't') {
            if (!literal("true"))
                return fail("invalid literal");
            value = JsonValue(true);
            return true;
        }
        if (c == 'f') {
            if (!literal("false"))
                return fail("invalid literal");
            value = JsonValue(false);
            return true;
        }
        if (c == 'n') {
            if (!literal("null"))
                return fail("invalid literal");
            value = JsonValue();
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9'))
            return parseNumber(value);
        return fail("unexpected character");
    }

    bool parseNumber(JsonValue& value)
    {
        const size_t start = m_pos;
        bool integer = true;
        if (m_text[m_pos] == '-')
            m_pos++;
        if (m_pos >= m_text.size())
            return fail("invalid number");
        if (m_text[m_pos] == '0') {
            m_pos++;
        } else if (m_text[m_pos] >= '1' && m_text[m_pos] <= '9') {
            while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9')
                m_pos++;
        } else {
            return fail("invalid number");
        }
        if (m_pos < m_text.size() && m_text[m_pos] == '.') {
            integer = false;
            m_pos++;
            const size_t digits = m_pos;
            while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9')
                m_pos++;
            if (m_pos == digits)
                return fail("invalid number");
        }
        if (m_pos < m_text.size() && (m_text[m_pos] == 'e' || m_text[m_pos] == 'E')) {
            integer = false;
            m_pos++;
            if (m_pos < m_text.size() && (m_text[m_pos] == '+' || m_text[m_pos] == '-'))
                m_pos++;
            const size_t digits = m_pos;
            while (m_pos < m_text.size() && m_text[m_pos] >= '0' && m_text[m_pos] <= '9')
                m_pos++;
            if (m_pos == digits)
                return fail("invalid number");
        }

        const std::string token = m_text.substr(start, m_pos - start);
        if (integer) {
            errno = 0;
            const long long number = std::strtoll(token.c_str(), nullptr, 10);
            if (errno == 0) {
                value = JsonValue(number);
                return true;
            }
            // does not fit in 64 bits: keep it as a double
        }
        value = JsonValue(std::strtod(token.c_str(), nullptr));
        return true;
    }

    static void appendUtf8(std::string& out, unsigned code)
    {
        if (code < 0x80) {
            out += static_cast<char>(code);
        } else if (code < 0x800) {
            out += static_cast<char>(0xC0 | (code >> 6));
            out += static_cast<char>(0x80 | (code & 0x3F));
        } else if (code < 0x10000) {
            out += static_cast<char>(0xE0 | (code >> 12));
            out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (code & 0x3F));
        } else {
            out += static_cast<char>(0xF0 | (code >> 18));
            out += static_cast<char>(0x80 | ((code >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (code & 0x3F));
        }
    }

    bool hex4(unsigned& code)
    {
        if (m_pos + 4 > m_text.size())
            return fail("invalid \\u escape");
        code = 0;
        for (int i = 0; i < 4; i++) {
            const char c = m_text[m_pos++];
            code <<= 4;
            if (c >= '0' && c <= '9')
                code |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f')
                code |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                code |= static_cast<unsigned>(c - 'A' + 10);
            else
                return fail("invalid \\u escape");
        }
        return true;
    }

    bool parseString(std::string& out)
    {
        m_pos++;    // opening quote
        out.clear();
        while (true) {
            if (m_pos >= m_text.size())
                return fail("unterminated string");
            const unsigned char c = static_cast<unsigned char>(m_text[m_pos++]);
            if (c == '"')
                return true;
            if (c < 0x20)
                return fail("control character in string");
            if (c != '\\') {
                out += static_cast<char>(c);
                continue;
            }
            if (m_pos >= m_text.size())
                return fail("unterminated string");
            const char escape = m_text[m_pos++];
            switch (escape) {
            case '"': out += '"'; break;
            case '\\': out += '\\'; break;
            case '/': out += '/'; break;
            case 'b': out += '\b'; break;
            case 'f': out += '\f'; break;
            case 'n': out += '\n'; break;
            case 'r': out += '\r'; break;
            case 't': out += '\t'; break;
            case 'u': {
                unsigned code = 0;
                if (!hex4(code))
                    return false;
                if (code >= 0xD800 && code <= 0xDBFF) {         // high surrogate: the low one must follow
                    unsigned low = 0;
                    if (m_pos + 2 > m_text.size() || m_text[m_pos] != '\\' || m_text[m_pos + 1] != 'u')
                        return fail("unpaired surrogate");
                    m_pos += 2;
                    if (!hex4(low))
                        return false;
                    if (low < 0xDC00 || low > 0xDFFF)
                        return fail("unpaired surrogate");
                    code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                } else if (code >= 0xDC00 && code <= 0xDFFF) {
                    return fail("unpaired surrogate");
                }
                appendUtf8(out, code);
                break;
            }
            default:
                m_pos--;
                return fail("invalid escape");
            }
        }
    }

    bool parseArray(JsonValue& value, int depth)
    {
        m_pos++;    // [
        value = JsonValue::array();
        skipSpace();
        if (m_pos < m_text.size() && m_text[m_pos] == ']') {
            m_pos++;
            return true;
        }
        while (true) {
            skipSpace();
            JsonValue item;
            if (!parseValue(item, depth + 1))
                return false;
            value.push(item);
            skipSpace();
            if (m_pos >= m_text.size())
                return fail("unterminated array");
            if (m_text[m_pos] == ',') {
                m_pos++;
                continue;
            }
            if (m_text[m_pos] == ']') {
                m_pos++;
                return true;
            }
            return fail("expected ',' or ']'");
        }
    }

    bool parseObject(JsonValue& value, int depth)
    {
        m_pos++;    // {
        value = JsonValue::object();
        skipSpace();
        if (m_pos < m_text.size() && m_text[m_pos] == '}') {
            m_pos++;
            return true;
        }
        while (true) {
            skipSpace();
            if (m_pos >= m_text.size() || m_text[m_pos] != '"')
                return fail("expected a member name");
            std::string key;
            if (!parseString(key))
                return false;
            skipSpace();
            if (m_pos >= m_text.size() || m_text[m_pos] != ':')
                return fail("expected ':'");
            m_pos++;
            skipSpace();
            JsonValue item;
            if (!parseValue(item, depth + 1))
                return false;
            value.set(key, item);
            skipSpace();
            if (m_pos >= m_text.size())
                return fail("unterminated object");
            if (m_text[m_pos] == ',') {
                m_pos++;
                continue;
            }
            if (m_text[m_pos] == '}') {
                m_pos++;
                return true;
            }
            return fail("expected ',' or '}'");
        }
    }

    const std::string& m_text;
    size_t m_pos = 0;
    std::string m_error;
};

void appendEscaped(std::string& out, const std::string& text)
{
    out += '"';
    for (const char ch : text) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buffer[8];
                std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                out += buffer;
            } else {
                out += ch;
            }
        }
    }
    out += '"';
}

} // namespace

JsonValue::JsonValue(bool value) : m_type(Type::Bool), m_bool(value) {}
JsonValue::JsonValue(int value) : JsonValue(static_cast<long long>(value)) {}
JsonValue::JsonValue(long long value) : m_type(Type::Number), m_isInteger(true), m_int(value), m_double(static_cast<double>(value)) {}
JsonValue::JsonValue(double value) : m_type(Type::Number), m_double(value) {}
JsonValue::JsonValue(const char* value) : m_type(Type::String), m_string(value ? value : "") {}
JsonValue::JsonValue(const std::string& value) : m_type(Type::String), m_string(value) {}

JsonValue JsonValue::object()
{
    JsonValue value;
    value.m_type = Type::Object;
    return value;
}

JsonValue JsonValue::array()
{
    JsonValue value;
    value.m_type = Type::Array;
    return value;
}

bool JsonValue::parse(const std::string& text, JsonValue& result, std::string& error)
{
    error.clear();
    Parser parser(text);
    return parser.run(result, error);
}

bool JsonValue::asBool(bool fallback) const
{
    return m_type == Type::Bool ? m_bool : fallback;
}

long long JsonValue::asInt(long long fallback) const
{
    if (m_type != Type::Number)
        return fallback;
    if (m_isInteger)
        return m_int;
    if (!std::isfinite(m_double) || m_double >= 9.2e18 || m_double <= -9.2e18)
        return fallback;
    return static_cast<long long>(m_double);
}

double JsonValue::asDouble(double fallback) const
{
    return m_type == Type::Number ? m_double : fallback;
}

std::string JsonValue::asString(const std::string& fallback) const
{
    return m_type == Type::String ? m_string : fallback;
}

size_t JsonValue::size() const
{
    return (m_type == Type::Object || m_type == Type::Array) ? m_items.size() : 0;
}

const JsonValue* JsonValue::find(const std::string& key) const
{
    if (m_type != Type::Object)
        return nullptr;
    for (size_t i = 0; i < m_keys.size(); i++) {
        if (m_keys[i] == key)
            return &m_items[i];
    }
    return nullptr;
}

bool JsonValue::has(const std::string& key) const
{
    return find(key) != nullptr;
}

const JsonValue& JsonValue::operator[](const std::string& key) const
{
    const JsonValue* value = find(key);
    return value ? *value : kNull;
}

const JsonValue& JsonValue::operator[](size_t index) const
{
    if (m_type != Type::Array || index >= m_items.size())
        return kNull;
    return m_items[index];
}

const JsonValue& JsonValue::path(const std::string& dotted) const
{
    const JsonValue* current = this;
    size_t start = 0;
    while (start <= dotted.size()) {
        size_t end = dotted.find('.', start);
        if (end == std::string::npos)
            end = dotted.size();
        const std::string part = dotted.substr(start, end - start);

        if (current->m_type == Type::Array) {
            char* stop = nullptr;
            const unsigned long index = std::strtoul(part.c_str(), &stop, 10);
            if (part.empty() || *stop != '\0' || index >= current->m_items.size())
                return kNull;
            current = &current->m_items[index];
        } else {
            current = current->find(part);
            if (!current)
                return kNull;
        }
        start = end + 1;
    }
    return *current;
}

const std::string& JsonValue::keyAt(size_t index) const
{
    return (m_type == Type::Object && index < m_keys.size()) ? m_keys[index] : kEmptyKey;
}

const JsonValue& JsonValue::valueAt(size_t index) const
{
    if ((m_type != Type::Object && m_type != Type::Array) || index >= m_items.size())
        return kNull;
    return m_items[index];
}

JsonValue& JsonValue::set(const std::string& key, const JsonValue& value)
{
    if (m_type != Type::Object) {
        *this = JsonValue::object();
    }
    for (size_t i = 0; i < m_keys.size(); i++) {
        if (m_keys[i] == key) {
            m_items[i] = value;
            return *this;
        }
    }
    m_keys.push_back(key);
    m_items.push_back(value);
    return *this;
}

JsonValue& JsonValue::push(const JsonValue& value)
{
    if (m_type != Type::Array)
        *this = JsonValue::array();
    m_items.push_back(value);
    return *this;
}

std::string JsonValue::dump(int indent) const
{
    std::string out;
    dumpTo(out, indent, 0);
    return out;
}

void JsonValue::dumpTo(std::string& out, int indent, int level) const
{
    const auto newline = [&](int depth) {
        if (indent > 0) {
            out += '\n';
            out.append(static_cast<size_t>(indent * depth), ' ');
        }
    };

    switch (m_type) {
    case Type::Null:
        out += "null";
        break;
    case Type::Bool:
        out += m_bool ? "true" : "false";
        break;
    case Type::Number:
        if (m_isInteger) {
            out += std::to_string(m_int);
        } else if (!std::isfinite(m_double)) {
            out += "null";
        } else {
            char buffer[40];
            std::snprintf(buffer, sizeof(buffer), "%.17g", m_double);
            out += buffer;
        }
        break;
    case Type::String:
        appendEscaped(out, m_string);
        break;
    case Type::Array:
        if (m_items.empty()) {
            out += "[]";
            break;
        }
        out += '[';
        for (size_t i = 0; i < m_items.size(); i++) {
            if (i)
                out += ',';
            newline(level + 1);
            m_items[i].dumpTo(out, indent, level + 1);
        }
        newline(level);
        out += ']';
        break;
    case Type::Object:
        if (m_items.empty()) {
            out += "{}";
            break;
        }
        out += '{';
        for (size_t i = 0; i < m_items.size(); i++) {
            if (i)
                out += ',';
            newline(level + 1);
            appendEscaped(out, m_keys[i]);
            out += indent > 0 ? ": " : ":";
            m_items[i].dumpTo(out, indent, level + 1);
        }
        newline(level);
        out += '}';
        break;
    }
}

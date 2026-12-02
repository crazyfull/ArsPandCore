#ifndef JSONVALUE_H
#define JSONVALUE_H

#include <string>
#include <vector>

// A small JSON document model: parse, read, build, serialize. Used for the authentication request and
// for the answer of the server, which an application can read here or take as text (AuthResult::json).
// No dependencies; objects keep the order of their members.
class JsonValue
{
public:
    enum class Type { Null, Bool, Number, String, Array, Object };

    JsonValue() = default;                       // null
    JsonValue(bool value);
    JsonValue(int value);
    JsonValue(long long value);
    JsonValue(double value);
    JsonValue(const char* value);
    JsonValue(const std::string& value);

    static JsonValue object();
    static JsonValue array();

    // Parses |text| (RFC 8259, nesting up to 100 levels). On failure returns false and fills |error|
    // ("... at offset N"); |result| is then null.
    static bool parse(const std::string& text, JsonValue& result, std::string& error);

    // ---- reading (never throws; a missing member or a wrong type gives null / the default)
    Type type() const { return m_type; }
    bool isNull() const { return m_type == Type::Null; }
    bool isBool() const { return m_type == Type::Bool; }
    bool isNumber() const { return m_type == Type::Number; }
    bool isString() const { return m_type == Type::String; }
    bool isArray() const { return m_type == Type::Array; }
    bool isObject() const { return m_type == Type::Object; }

    bool asBool(bool fallback = false) const;
    long long asInt(long long fallback = 0) const;
    double asDouble(double fallback = 0) const;
    std::string asString(const std::string& fallback = std::string()) const;

    size_t size() const;                                        // members of an object, items of an array, else 0
    bool has(const std::string& key) const;
    const JsonValue* find(const std::string& key) const;        // nullptr when absent
    const JsonValue& operator[](const std::string& key) const;  // null value when absent
    const JsonValue& operator[](size_t index) const;            // null value when out of range
    // "settings.dns.0.address": members by name, array items by number. Null value when anything is missing.
    const JsonValue& path(const std::string& dotted) const;
    const std::string& keyAt(size_t index) const;               // object member names, in order
    const JsonValue& valueAt(size_t index) const;               // object members or array items, by position

    // ---- building
    JsonValue& set(const std::string& key, const JsonValue& value);     // object member (replaces the same name)
    JsonValue& push(const JsonValue& value);                            // array item

    // Compact JSON text, or indented when |indent| > 0. NaN / infinity become null.
    std::string dump(int indent = 0) const;

private:
    void dumpTo(std::string& out, int indent, int level) const;

    Type m_type = Type::Null;
    bool m_bool = false;
    bool m_isInteger = false;
    long long m_int = 0;
    double m_double = 0;
    std::string m_string;
    std::vector<std::string> m_keys;        // objects
    std::vector<JsonValue> m_items;         // object values (same order as m_keys) or array items
};

#endif // JSONVALUE_H

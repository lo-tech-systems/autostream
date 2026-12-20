// autostream_json.h -- a small strict JSON parser for control commands.
//
// The control protocol's commands are short flat objects, with one array of
// flat objects (EQ bands). They used to be read by searching the raw text for
// "key": patterns, which a key appearing inside a nested value, a null, or a
// key in a string could mislead. Commands are now parsed once into a tree and
// read by key from the top-level object.
//
// Strict RFC 8259: no bare NaN or Infinity, no trailing commas, no comments,
// nothing after the value but whitespace. Nesting is limited to
// kJsonMaxDepth. \uXXXX escapes (surrogate pairs included) become UTF-8; an
// unpaired surrogate is an error. A duplicate key keeps its first value.
// Numbers must be finite.
//
// Control threads only: it allocates freely.
//
// Header-only, tested in tests/test_json.cpp.

#pragma once

#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <climits>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

inline constexpr int kJsonMaxDepth = 8;

struct JsonValue
{
    enum class Type : uint8_t { Null, Bool, Number, String, Array, Object };

    Type        type = Type::Null;
    bool        b    = false;
    double      num  = 0.0;
    std::string str;
    std::vector<JsonValue> items;                              // Array
    std::vector<std::pair<std::string, JsonValue>> members;    // Object, source order

    bool is_object() const { return type == Type::Object; }

    // The member named `key` of an object; nullptr if absent or not an object.
    const JsonValue* find(std::string_view key) const
    {
        if (type != Type::Object)
            return nullptr;
        for (const auto& m : members)
            if (m.first == key)
                return &m.second;
        return nullptr;
    }
};

namespace json_detail
{
class Parser
{
public:
    explicit Parser(std::string_view text) : _s(text) {}

    std::optional<JsonValue> parse_document(std::string* error)
    {
        JsonValue v;
        skip_ws();
        if (!parse_value(v, 0) || (skip_ws(), _pos != _s.size()))
        {
            if (error)
                *error = _error.empty() ? "trailing characters" : _error;
            return std::nullopt;
        }
        return v;
    }

private:
    std::string_view _s;
    size_t           _pos = 0;
    std::string      _error;

    bool fail(const char* what)
    {
        if (_error.empty())
            _error = std::string(what) + " at offset " + std::to_string(_pos);
        return false;
    }

    void skip_ws()
    {
        while (_pos < _s.size()
               && (_s[_pos] == ' ' || _s[_pos] == '\t' || _s[_pos] == '\n' || _s[_pos] == '\r'))
            ++_pos;
    }

    bool literal(std::string_view word)
    {
        if (_s.substr(_pos, word.size()) != word)
            return fail("invalid literal");
        _pos += word.size();
        return true;
    }

    bool parse_value(JsonValue& v, int depth)
    {
        if (_pos >= _s.size())
            return fail("unexpected end");
        switch (_s[_pos])
        {
            case '{': return parse_object(v, depth + 1);
            case '[': return parse_array(v, depth + 1);
            case '"': v.type = JsonValue::Type::String; return parse_string(v.str);
            case 't': v.type = JsonValue::Type::Bool; v.b = true;  return literal("true");
            case 'f': v.type = JsonValue::Type::Bool; v.b = false; return literal("false");
            case 'n': v.type = JsonValue::Type::Null; return literal("null");
            default:  return parse_number(v);
        }
    }

    bool parse_object(JsonValue& v, int depth)
    {
        if (depth > kJsonMaxDepth)
            return fail("nested too deeply");
        v.type = JsonValue::Type::Object;
        ++_pos;   // '{'
        skip_ws();
        if (_pos < _s.size() && _s[_pos] == '}')
        {
            ++_pos;
            return true;
        }
        for (;;)
        {
            skip_ws();
            if (_pos >= _s.size() || _s[_pos] != '"')
                return fail("expected a key");
            std::string key;
            if (!parse_string(key))
                return false;
            skip_ws();
            if (_pos >= _s.size() || _s[_pos] != ':')
                return fail("expected ':'");
            ++_pos;
            skip_ws();
            JsonValue member;
            if (!parse_value(member, depth))
                return false;
            if (!v.find(key))   // a duplicate keeps its first value
                v.members.emplace_back(std::move(key), std::move(member));
            skip_ws();
            if (_pos < _s.size() && _s[_pos] == ',')
            {
                ++_pos;
                continue;
            }
            if (_pos < _s.size() && _s[_pos] == '}')
            {
                ++_pos;
                return true;
            }
            return fail("expected ',' or '}'");
        }
    }

    bool parse_array(JsonValue& v, int depth)
    {
        if (depth > kJsonMaxDepth)
            return fail("nested too deeply");
        v.type = JsonValue::Type::Array;
        ++_pos;   // '['
        skip_ws();
        if (_pos < _s.size() && _s[_pos] == ']')
        {
            ++_pos;
            return true;
        }
        for (;;)
        {
            skip_ws();
            JsonValue item;
            if (!parse_value(item, depth))
                return false;
            v.items.push_back(std::move(item));
            skip_ws();
            if (_pos < _s.size() && _s[_pos] == ',')
            {
                ++_pos;
                continue;
            }
            if (_pos < _s.size() && _s[_pos] == ']')
            {
                ++_pos;
                return true;
            }
            return fail("expected ',' or ']'");
        }
    }

    bool hex4(uint32_t& out)
    {
        if (_pos + 4 > _s.size())
            return fail("short \\u escape");
        out = 0;
        for (int i = 0; i < 4; ++i)
        {
            char c = _s[_pos + i];
            out <<= 4;
            if (c >= '0' && c <= '9')      out |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') out |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') out |= static_cast<uint32_t>(c - 'A' + 10);
            else return fail("bad \\u escape");
        }
        _pos += 4;
        return true;
    }

    static void put_utf8(std::string& out, uint32_t cp)
    {
        if (cp < 0x80)
            out += static_cast<char>(cp);
        else if (cp < 0x800)
        {
            out += static_cast<char>(0xC0 | (cp >> 6));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
        else if (cp < 0x10000)
        {
            out += static_cast<char>(0xE0 | (cp >> 12));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
        else
        {
            out += static_cast<char>(0xF0 | (cp >> 18));
            out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
            out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
            out += static_cast<char>(0x80 | (cp & 0x3F));
        }
    }

    bool parse_string(std::string& out)
    {
        ++_pos;   // opening quote
        for (;;)
        {
            if (_pos >= _s.size())
                return fail("unterminated string");
            const unsigned char c = static_cast<unsigned char>(_s[_pos]);
            if (c == '"')
            {
                ++_pos;
                return true;
            }
            if (c < 0x20)
                return fail("control character in string");
            if (c != '\\')
            {
                out += static_cast<char>(c);
                ++_pos;
                continue;
            }
            if (++_pos >= _s.size())
                return fail("unterminated escape");
            const char e = _s[_pos++];
            switch (e)
            {
                case '"':  out += '"';  break;
                case '\\': out += '\\'; break;
                case '/':  out += '/';  break;
                case 'b':  out += '\b'; break;
                case 'f':  out += '\f'; break;
                case 'n':  out += '\n'; break;
                case 'r':  out += '\r'; break;
                case 't':  out += '\t'; break;
                case 'u':
                {
                    uint32_t cp;
                    if (!hex4(cp))
                        return false;
                    if (cp >= 0xDC00 && cp <= 0xDFFF)
                        return fail("unpaired low surrogate");
                    if (cp >= 0xD800 && cp <= 0xDBFF)
                    {
                        uint32_t lo;
                        if (_s.substr(_pos, 2) != "\\u")
                            return fail("unpaired high surrogate");
                        _pos += 2;
                        if (!hex4(lo))
                            return false;
                        if (lo < 0xDC00 || lo > 0xDFFF)
                            return fail("unpaired high surrogate");
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    }
                    put_utf8(out, cp);
                    break;
                }
                default:
                    return fail("unknown escape");
            }
        }
    }

    bool parse_number(JsonValue& v)
    {
        const size_t start = _pos;
        auto digit = [this]() { return _pos < _s.size() && _s[_pos] >= '0' && _s[_pos] <= '9'; };

        if (_pos < _s.size() && _s[_pos] == '-')
            ++_pos;
        if (!digit())
            return fail("invalid value");
        if (_s[_pos] == '0')
            ++_pos;
        else
            while (digit())
                ++_pos;
        if (_pos < _s.size() && _s[_pos] == '.')
        {
            ++_pos;
            if (!digit())
                return fail("invalid number");
            while (digit())
                ++_pos;
        }
        if (_pos < _s.size() && (_s[_pos] == 'e' || _s[_pos] == 'E'))
        {
            ++_pos;
            if (_pos < _s.size() && (_s[_pos] == '+' || _s[_pos] == '-'))
                ++_pos;
            if (!digit())
                return fail("invalid number");
            while (digit())
                ++_pos;
        }
        // The grammar above has already been checked, so strtod() (the C
        // locale's '.' is the daemon's) reads exactly this span.
        const std::string text(_s.substr(start, _pos - start));
        const double d = std::strtod(text.c_str(), nullptr);
        if (!std::isfinite(d))
            return fail("number out of range");
        v.type = JsonValue::Type::Number;
        v.num  = d;
        return true;
    }
};
}   // namespace json_detail

// Escape a string for safe inclusion in a JSON value (RFC 8259 section 7):
// backslash, double-quote and U+0000..U+001F, with named escapes where the
// spec defines them and the \uXXXX form for the rest.
inline std::string json_escape(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s)
    {
        switch (c)
        {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        case '\b': out += "\\b";  break;
        case '\f': out += "\\f";  break;
        default:
            if (c < 0x20)
            {
                char buf[7];
                std::snprintf(buf, sizeof(buf), "\\u%04x",
                              static_cast<unsigned>(c));
                out += buf;
            }
            else
            {
                out += static_cast<char>(c);
            }
            break;
        }
    }
    return out;
}

// Parses one JSON document. nullopt, with a reason in *error if given, when
// the text is not valid JSON.
inline std::optional<JsonValue> json_parse(std::string_view text, std::string* error = nullptr)
{
    return json_detail::Parser(text).parse_document(error);
}

// Typed readers of an object's member. A member of the wrong type reads as
// absent, exactly as a missing one does.
inline std::optional<std::string> json_string(const JsonValue& obj, std::string_view key)
{
    const JsonValue* v = obj.find(key);
    if (!v || v->type != JsonValue::Type::String)
        return std::nullopt;
    return v->str;
}

inline std::optional<double> json_number(const JsonValue& obj, std::string_view key)
{
    const JsonValue* v = obj.find(key);
    if (!v || v->type != JsonValue::Type::Number)
        return std::nullopt;
    return v->num;   // finite: the parser refuses anything else
}

// A number with no fractional part, within int's range (30.0 reads as 30).
inline std::optional<int> json_int(const JsonValue& obj, std::string_view key)
{
    const std::optional<double> d = json_number(obj, key);
    if (!d || std::trunc(*d) != *d || *d < static_cast<double>(INT_MIN)
        || *d > static_cast<double>(INT_MAX))
        return std::nullopt;
    return static_cast<int>(*d);
}

inline std::optional<bool> json_bool(const JsonValue& obj, std::string_view key)
{
    const JsonValue* v = obj.find(key);
    if (!v || v->type != JsonValue::Type::Bool)
        return std::nullopt;
    return v->b;
}

inline const JsonValue* json_array(const JsonValue& obj, std::string_view key)
{
    const JsonValue* v = obj.find(key);
    return (v && v->type == JsonValue::Type::Array) ? v : nullptr;
}

// =============================================================================
// Command readers
//
// A command line is parsed once (autostream_json.h) and its members read from
// the top-level object by these. Each takes the default the protocol has
// always used for a missing member; a member of the wrong type counts as
// missing.
// =============================================================================

inline std::string json_get_string(const JsonValue& obj, const char* key)
{
    return json_string(obj, key).value_or("");
}

inline int json_get_int(const JsonValue& obj, const char* key, int default_val = 0)
{
    return json_int(obj, key).value_or(default_val);
}

inline float json_get_float(const JsonValue& obj, const char* key, float default_val = 0.0f)
{
    const std::optional<double> d = json_number(obj, key);
    return d ? static_cast<float>(*d) : default_val;
}

inline bool json_get_bool(const JsonValue& obj, const char* key, bool default_val = false)
{
    return json_bool(obj, key).value_or(default_val);
}

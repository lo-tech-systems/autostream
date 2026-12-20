// =============================================================================
// test_json.cpp
//
// Copyright (c) 2026 Lo-tech Systems Limited. All rights reserved.
//
// json_parse() and the typed readers: every value type, nesting, escapes,
// the strictness rules, and the cases the old text search got wrong (a null
// followed by another string, a key that also appears inside a nested
// object). Every prefix of a real command must fail cleanly, never crash.
// Run under the sanitizers as well.
// =============================================================================

#include "autostream_json.h"

#include <climits>
#include <cstdio>
#include <string>

static int g_tests  = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    ++g_tests; \
    if (!(cond)) { \
        ++g_failed; \
        std::fprintf(stderr, "FAIL [%s:%d] %s -- %s\n", \
                     __FILE__, __LINE__, #cond, (msg)); \
    } \
} while (0)

static bool parses(const std::string& s)
{
    return json_parse(s).has_value();
}

static void test_value_types()
{
    auto v = json_parse(R"({"s":"x","n":-12.5e1,"t":true,"f":false,"z":null,"a":[1,"two",{}],"o":{"k":1}})");
    CHECK(v && v->is_object(), "types: an object");
    CHECK(json_string(*v, "s") == std::string("x"), "types: string");
    CHECK(json_number(*v, "n") == -125.0, "types: number with exponent");
    CHECK(json_bool(*v, "t") == true && json_bool(*v, "f") == false, "types: bools");
    CHECK(v->find("z") && v->find("z")->type == JsonValue::Type::Null, "types: null");
    const JsonValue* a = json_array(*v, "a");
    CHECK(a && a->items.size() == 3 && a->items[1].str == "two"
          && a->items[2].is_object(), "types: array of mixed values");
    CHECK(v->find("o") && json_int(*v->find("o"), "k") == 1, "types: nested object");

    CHECK(parses("0") && parses("-0") && parses("\"x\"") && parses("[]") && parses("{}")
          && parses(" \t\r\n{ } \n"), "types: any value at the root, whitespace around");
}

static void test_wrong_type_reads_as_absent()
{
    auto v = json_parse(R"({"codec":null,"x":"y","n":"5","b":1,"i":2.5,"big":3e9,"whole":30.0})");
    CHECK(v.has_value(), "absent: parses");
    // The old text search read "y" for codec here.
    CHECK(!json_string(*v, "codec"), "absent: null is not a string");
    CHECK(!json_number(*v, "n"), "absent: a string is not a number");
    CHECK(!json_bool(*v, "b"), "absent: 1 is not a bool");
    CHECK(!json_int(*v, "i"), "absent: 2.5 is not an int");
    CHECK(!json_int(*v, "big"), "absent: outside int range");
    CHECK(json_int(*v, "whole") == 30, "absent: 30.0 reads as 30");
    CHECK(!json_string(*v, "missing") && !json_array(*v, "x"), "absent: missing, or not an array");
}

static void test_top_level_only()
{
    // A key that also appears inside a nested object or a string is read
    // from the top level only.
    auto v = json_parse(R"({"bands":[{"type":"peak","input":9}],"note":"\"input\":7","type":"set_eq","input":2})");
    CHECK(v.has_value(), "top level: parses");
    CHECK(json_string(*v, "type") == std::string("set_eq"), "top level: type");
    CHECK(json_int(*v, "input") == 2, "top level: input");
    CHECK(!json_int(*json_parse(R"({"bands":[{"input":9}]})"), "input"),
          "top level: a nested key is not seen");
}

static void test_escapes()
{
    auto v = json_parse(R"({"s":"a\"b\\c\/d\b\f\n\r\t","u":"é€🎵"})");
    CHECK(v.has_value(), "escapes: parse");
    CHECK(json_string(*v, "s") == std::string("a\"b\\c/d\b\f\n\r\t"), "escapes: named");
    CHECK(json_string(*v, "u") == std::string("\xc3\xa9\xe2\x82\xac\xf0\x9f\x8e\xb5"),
          "escapes: \\u to UTF-8, surrogate pair included");
    CHECK(!parses(R"("\ud83c")"), "escapes: unpaired high surrogate");
    CHECK(!parses(R"("\udfb5")"), "escapes: unpaired low surrogate");
    CHECK(!parses(R"("\x41")"), "escapes: unknown escape");
    CHECK(!parses(R"("\u12g4")"), "escapes: bad hex");
    CHECK(!parses(std::string("\"a\tb\"")), "escapes: raw control character");
}

static void test_strictness()
{
    CHECK(!parses("NaN") && !parses("{\"x\":NaN}") && !parses("{\"x\":Infinity}")
          && !parses("{\"x\":-Infinity}"), "strict: no NaN or Infinity");
    CHECK(!parses("[1,]") && !parses("{\"a\":1,}"), "strict: no trailing commas");
    CHECK(!parses("{\"a\":1} x") && !parses("{} {}"), "strict: nothing after the value");
    CHECK(!parses("01") && !parses("1.") && !parses(".5") && !parses("1e") && !parses("+1")
          && !parses("-"), "strict: number grammar");
    CHECK(!parses("1e999") && !parses("-1e999"), "strict: an overflowing number");
    CHECK(!parses("{a:1}") && !parses("{'a':1}") && !parses("{\"a\" 1}"), "strict: keys");
    CHECK(!parses("") && !parses("   ") && !parses("tru") && !parses("nul"), "strict: incomplete");
    CHECK(!parses("// x\n{}"), "strict: no comments");
}

static void test_depth_and_size()
{
    std::string deep(65536, '[');
    std::string err;
    CHECK(!json_parse(deep, &err) && !err.empty(), "depth: 64 KiB of '[' fails, with a reason");

    std::string eight = std::string(8, '[') + std::string(8, ']');
    std::string nine  = std::string(9, '[') + std::string(9, ']');
    CHECK(parses(eight), "depth: eight levels parse");
    CHECK(!parses(nine), "depth: nine do not");
}

static void test_duplicates_and_limits()
{
    auto v = json_parse(R"({"a":1,"a":2,"i":2147483647,"j":-2147483648,"k":2147483648})");
    CHECK(v && json_int(*v, "a") == 1, "duplicates: the first value is kept");
    CHECK(v && v->members.size() == 4, "duplicates: one member per key");
    CHECK(json_int(*v, "i") == INT_MAX && json_int(*v, "j") == INT_MIN, "limits: int range ends");
    CHECK(!json_int(*v, "k"), "limits: one past INT_MAX");
}

static void test_every_prefix_of_a_command()
{
    const std::string cmd =
        R"({"type":"set_eq","input":1,"bands":[{"type":"peak","freq_hz":1000.0,"gain_db":-3.5,"q":0.707},)"
        R"({"type":"low_shelf","freq_hz":80,"gain_db":2,"q":0.7}],"note":"é"})";
    CHECK(parses(cmd), "prefix: the whole command parses");
    bool all_fail = true;
    for (size_t n = 0; n < cmd.size(); ++n)
        if (parses(cmd.substr(0, n)))
            all_fail = false;
    CHECK(all_fail, "prefix: every truncation is an error");
}

static void test_escape()
{
    CHECK(json_escape("plain") == "plain", "escape: plain text untouched");
    CHECK(json_escape("a\"b\\c") == "a\\\"b\\\\c",
          "escape: quote and backslash");
    CHECK(json_escape("\n\r\t\b\f") == "\\n\\r\\t\\b\\f",
          "escape: named control escapes");
    CHECK(json_escape(std::string("\x01\x1f", 2)) == "\\u0001\\u001f",
          "escape: other controls as \\uXXXX");
    // Escaped output parses back to the original string.
    const std::string raw = "x\"y\\z\n\x01";
    auto v = json_parse("{\"s\":\"" + json_escape(raw) + "\"}");
    CHECK(v && json_string(*v, "s") == raw, "escape: round-trips");
}

int main()
{
    test_value_types();
    test_wrong_type_reads_as_absent();
    test_top_level_only();
    test_escapes();
    test_strictness();
    test_depth_and_size();
    test_duplicates_and_limits();
    test_every_prefix_of_a_command();
    test_escape();

    std::printf("%d tests, %d failed\n", g_tests, g_failed);
    return g_failed == 0 ? 0 : 1;
}

// =============================================================================
// autostream_dvr_debug_store.h
//
// DVR (Buffered Playback Controls): the on-disk debug formats.
//
// Pure, header-only: a named snapshot is a magic line, a one-line JSON
// manifest (this header), then the raw encoded audio; the current-state
// file is one JSON object with the transport position and flags. The
// controller owns the files; this header owns the formats, so they
// unit-test with a bare g++.
// =============================================================================
#pragma once

#include <cmath>
#include <cstdint>
#include <sstream>
#include <string>
#include <vector>

#include "autostream_dvr_model.h"
#include "autostream_json.h"

namespace dvr {

inline constexpr int kDebugStoreVersion = 1;
inline constexpr const char* kDebugStoreMagic = "AUTOSTREAM_DVR_DEBUG";

struct DebugManifest
{
    int version = kDebugStoreVersion;
    std::string codec;
    int sample_rate_hz = 0;
    int origin_input = 0;
    double origin_s = 0.0;
    double position_s = 0.0;
    std::string loop_mode = "once";
    int evicted_tracks = 0;
    uint64_t audio_bytes = 0;
    uint64_t audio_checksum = 0;
    std::vector<Track> tracks;
    std::vector<Track> deleted_ranges;
    std::vector<SideBreak> side_breaks;
    std::string names_json = "{}";
};

// A snapshot name is one path component of [A-Za-z0-9._-], never a
// dot segment.
inline bool debug_name_valid(const std::string& name)
{
    if (name.empty() || name.size() > 64 || name == "." || name == "..")
        return false;
    for (char c : name)
    {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
            || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return name.find("..") == std::string::npos;
}

// FNV-1a-style 64-bit checksum (the seed is not the FNV offset
// basis; do not "correct" it -- saved snapshots carry checksums
// computed with these exact constants). Catches a truncated or
// edited snapshot, nothing more.
inline uint64_t debug_checksum(const uint8_t* data, size_t len)
{
    uint64_t hash = 1469598103934665603ull;
    for (size_t i = 0; i < len; ++i)
    {
        hash ^= data[i];
        hash *= 1099511628211ull;
    }
    return hash;
}

inline std::string debug_manifest_json(const DebugManifest& m)
{
    std::ostringstream oss;
    oss.setf(std::ios::fixed);
    oss.precision(6);
    oss << "{\"version\":" << m.version
        << ",\"codec\":\"" << json_escape(m.codec) << "\""
        << ",\"sample_rate_hz\":" << m.sample_rate_hz
        << ",\"origin_input\":" << m.origin_input
        << ",\"origin_s\":" << m.origin_s
        << ",\"position_s\":" << m.position_s
        << ",\"loop_mode\":\"" << json_escape(m.loop_mode) << "\""
        << ",\"evicted_tracks\":" << m.evicted_tracks
        << ",\"audio_bytes\":" << m.audio_bytes
        << ",\"audio_checksum\":\"" << m.audio_checksum << "\"";
    const auto write_ranges = [&oss](const char* key, const auto& items,
                                     auto first, auto second)
    {
        oss << ",\"" << key << "\":[";
        bool comma = false;
        for (const auto& item : items)
        {
            if (comma)
                oss << ",";
            comma = true;
            oss << "[" << first(item) << "," << second(item) << "]";
        }
        oss << "]";
    };
    const auto track_start = [](const Track& t) { return t.start_s; };
    const auto track_end = [](const Track& t) { return t.end_s; };
    write_ranges("segments", m.tracks, track_start, track_end);
    write_ranges("deleted_ranges", m.deleted_ranges, track_start, track_end);
    write_ranges("side_breaks", m.side_breaks,
                 [](const SideBreak& b) { return b.at_s; },
                 [](const SideBreak& b) { return b.gap_s; });
    oss << ",\"names_json\":\"" << json_escape(m.names_json) << "\"}";
    return oss.str();
}

inline bool debug_manifest_parse(const std::string& text, DebugManifest& m,
                                 std::string& error)
{
    const auto parsed = json_parse(text, &error);
    if (!parsed || !parsed->is_object())
    {
        if (error.empty())
            error = "invalid manifest";
        return false;
    }
    const auto number = [&parsed](const char* key, double& out)
    {
        const JsonValue* v = parsed->find(key);
        if (!v || v->type != JsonValue::Type::Number || !std::isfinite(v->num))
            return false;
        out = v->num;
        return true;
    };
    const auto string = [&parsed](const char* key, std::string& out)
    {
        const JsonValue* v = parsed->find(key);
        if (!v || v->type != JsonValue::Type::String)
            return false;
        out = v->str;
        return true;
    };
    double version = 0, rate = 0, input = 0, evicted = 0, bytes = 0;
    std::string checksum;
    if (!number("version", version) || !string("codec", m.codec)
        || !number("sample_rate_hz", rate) || !number("origin_input", input)
        || !number("origin_s", m.origin_s)
        || !number("position_s", m.position_s)
        || !string("loop_mode", m.loop_mode)
        || !number("evicted_tracks", evicted)
        || !number("audio_bytes", bytes)
        || !string("audio_checksum", checksum)
        || !string("names_json", m.names_json))
    {
        error = "missing manifest field";
        return false;
    }
    m.version = static_cast<int>(version);
    if (m.version != kDebugStoreVersion)
    {
        error = "unsupported version";
        return false;
    }
    m.sample_rate_hz = static_cast<int>(rate);
    m.origin_input = static_cast<int>(input);
    m.evicted_tracks = static_cast<int>(evicted);
    if (bytes < 0 || bytes > 9007199254740991.0)
    {
        error = "invalid audio size";
        return false;
    }
    m.audio_bytes = static_cast<uint64_t>(bytes);
    try
    {
        size_t used = 0;
        m.audio_checksum = std::stoull(checksum, &used);
        if (used != checksum.size())
            throw std::invalid_argument("checksum");
    }
    catch (...)
    {
        error = "invalid checksum";
        return false;
    }
    // [first, second] number pairs; ordered ranges also need
    // second >= first (a side break is [at, gap], so it is not one).
    const auto ranges = [&parsed](const char* key, bool ordered,
                                  std::vector<Track>& out)
    {
        const JsonValue* v = parsed->find(key);
        if (!v || v->type != JsonValue::Type::Array)
            return false;
        for (const auto& item : v->items)
        {
            if (item.type != JsonValue::Type::Array || item.items.size() != 2
                || item.items[0].type != JsonValue::Type::Number
                || item.items[1].type != JsonValue::Type::Number)
                return false;
            Track range{item.items[0].num, item.items[1].num, true};
            if (!std::isfinite(range.start_s) || !std::isfinite(range.end_s)
                || range.start_s < 0.0 || range.end_s < 0.0
                || (ordered && range.end_s < range.start_s))
                return false;
            out.push_back(range);
        }
        return true;
    };
    std::vector<Track> breaks;
    if (!ranges("segments", true, m.tracks)
        || !ranges("deleted_ranges", true, m.deleted_ranges))
    {
        error = "invalid ranges";
        return false;
    }
    if (!ranges("side_breaks", false, breaks))
    {
        error = "invalid side breaks";
        return false;
    }
    for (const auto& b : breaks)
        m.side_breaks.push_back({b.start_s, b.end_s});
    if (m.codec.empty() || m.sample_rate_hz <= 0 || m.origin_s < 0.0
        || m.position_s < 0.0 || m.evicted_tracks < 0)
    {
        error = "invalid manifest values";
        return false;
    }
    return true;
}

struct CurrentState
{
    double position_s = 0.0;
    bool paused = false;
    bool rendering = false;
    bool ended = false;
    LiveMode live_mode = LiveMode::Live;
};

inline std::string current_state_json(const CurrentState& s)
{
    std::ostringstream oss;
    oss.setf(std::ios::fixed);
    oss.precision(6);
    oss << "{\"position_s\":" << s.position_s
        << ",\"paused\":" << (s.paused ? "true" : "false")
        << ",\"rendering\":" << (s.rendering ? "true" : "false")
        << ",\"ended\":" << (s.ended ? "true" : "false")
        << ",\"live_mode\":\"" << live_mode_name(s.live_mode) << "\"}";
    return oss.str();
}

inline bool current_state_parse(const std::string& text, CurrentState& s)
{
    std::string error;
    const auto parsed = json_parse(text, &error);
    if (!parsed || !parsed->is_object())
        return false;
    const JsonValue* pos = parsed->find("position_s");
    if (!pos || pos->type != JsonValue::Type::Number)
        return false;
    s.position_s = pos->num;
    const auto boolean = [&parsed](const char* key, bool& out)
    {
        const JsonValue* v = parsed->find(key);
        if (!v || v->type != JsonValue::Type::Bool)
            return false;
        out = v->b;
        return true;
    };
    if (!boolean("paused", s.paused) || !boolean("rendering", s.rendering)
        || !boolean("ended", s.ended))
        return false;
    const JsonValue* mode = parsed->find("live_mode");
    if (!mode || mode->type != JsonValue::Type::String
        || !live_mode_from_name(mode->str.c_str(), s.live_mode))
        return false;
    return true;
}

} // namespace dvr

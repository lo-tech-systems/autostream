// =============================================================================
// autostream_monitor.cpp
//
// Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
//
// Top-level translation unit: ControlServer, AudioMonitor, and main().
// See autostream_monitor.h for the full design description.
//
// Build:
//   g++ -std=c++17 -O2 -o autostream_monitor \
//       autostream_monitor.cpp \
//       autostream_monitor_dsp.cpp \
//       autostream_monitor_io.cpp \
//       autostream_monitor_utils.cpp \
//       -lasound -lsamplerate -lpthread
// =============================================================================

#include "autostream_monitor.h"
#include "autostream_control_validation.h"
#include "autostream_control_accept.h"
#include "autostream_json.h"

#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <optional>
#include <sstream>
#include <iomanip>
#include <limits>

#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>


// =============================================================================
// Global shutdown flag
//
// Set by the signal handler; the AudioMonitor::run() loop checks it.
//
// Declared volatile sig_atomic_t rather than std::atomic<bool> because POSIX
// only guarantees that volatile sig_atomic_t accesses are async-signal-safe.
// std::atomic<bool>::store() is not listed as async-signal-safe, so using it
// from a signal handler is technically undefined behaviour even though it
// compiles to a single instruction on common architectures.
// =============================================================================

static volatile sig_atomic_t g_shutdown_requested = 0;

static void signal_handler(int /*signum*/)
{
    g_shutdown_requested = 1;
}


// =============================================================================
// Command readers
//
// A command line is parsed once (autostream_json.h) and its members read from
// the top-level object by these. Each takes the default the protocol has
// always used for a missing member; a member of the wrong type counts as
// missing.
// =============================================================================

static std::string json_get_string(const JsonValue& obj, const char* key)
{
    return json_string(obj, key).value_or("");
}

static int json_get_int(const JsonValue& obj, const char* key, int default_val = 0)
{
    return json_int(obj, key).value_or(default_val);
}

static float json_get_float(const JsonValue& obj, const char* key, float default_val = 0.0f)
{
    const std::optional<double> d = json_number(obj, key);
    return d ? static_cast<float>(*d) : default_val;
}

static bool json_get_bool(const JsonValue& obj, const char* key, bool default_val = false)
{
    return json_bool(obj, key).value_or(default_val);
}

// Convert an EqBand type string to the enum value.
// Returns std::nullopt for unrecognised strings so callers can reject them
// rather than silently treating them as Peak.
static std::optional<EqBand::Type> parse_eq_band_type(const std::string& type_str)
{
    if (type_str == "peak")       return EqBand::Type::Peak;
    if (type_str == "low_shelf")  return EqBand::Type::LowShelf;
    if (type_str == "high_shelf") return EqBand::Type::HighShelf;
    if (type_str == "low_pass")   return EqBand::Type::LowPass;
    if (type_str == "high_pass")  return EqBand::Type::HighPass;
    return std::nullopt;
}

// Parse the "bands" array from a set_eq command.
// Returns std::nullopt if any band contains an unrecognised type string. No
// "bands" member is an empty list (a flat EQ); an element that is not an
// object is skipped.
static std::optional<std::vector<EqBand>> parse_eq_bands(const JsonValue& cmd)
{
    std::vector<EqBand> bands;

    const JsonValue* array = json_array(cmd, "bands");
    if (!array)
        return bands;

    for (const JsonValue& obj : array->items)
    {
        if (!obj.is_object())
            continue;
        auto type = parse_eq_band_type(json_get_string(obj, "type"));
        if (!type)
            return std::nullopt;

        EqBand band;
        band.type    = *type;
        band.freq_hz = json_get_float(obj, "freq_hz", 1000.0f);
        band.gain_db = json_get_float(obj, "gain_db", 0.0f);
        band.q       = json_get_float(obj, "q", 0.707f);
        bands.push_back(band);
    }

    return bands;
}

// =============================================================================
// ControlServer
// =============================================================================

ControlServer::ControlServer(AudioMonitor& monitor)
    : _monitor(monitor)
{
}

ControlServer::~ControlServer()
{
    stop();
}

bool ControlServer::start(const std::string& socket_path)
{
    // Validate that the path fits in sockaddr_un.sun_path before we truncate it.
    // On Linux, sun_path is 108 bytes including the null terminator.
    struct sockaddr_un addr_check;
    if (socket_path.size() >= sizeof(addr_check.sun_path))
    {
        LOG_WARN("[control] Socket path too long (max %zu chars): '%s'",
                 sizeof(addr_check.sun_path) - 1, socket_path.c_str());
        return false;
    }

    _socket_path = socket_path;

    // Remove a stale socket file from a previous run, but only if the path
    // is actually a socket.  Blindly unlinking any file at the configured
    // path would silently delete unrelated files on misconfiguration.
    {
        struct stat st;
        if (stat(socket_path.c_str(), &st) == 0)
        {
            if (S_ISSOCK(st.st_mode))
            {
                // A socket something still accepts on belongs to a running
                // monitor: taking it over would cut that one off from its
                // clients. Only a stale one (connection refused) is removed.
                int probe = socket(AF_UNIX, SOCK_STREAM, 0);
                bool live = false;
                if (probe >= 0)
                {
                    struct sockaddr_un pa;
                    memset(&pa, 0, sizeof(pa));
                    pa.sun_family = AF_UNIX;
                    strncpy(pa.sun_path, socket_path.c_str(), sizeof(pa.sun_path) - 1);
                    live = connect(probe, reinterpret_cast<struct sockaddr*>(&pa), sizeof(pa)) == 0;
                    ::close(probe);
                }
                if (live)
                {
                    LOG_WARN("[control] Another process is listening on '%s'; not taking it over",
                             socket_path.c_str());
                    return false;
                }
                unlink(socket_path.c_str());
            }
            else
                LOG_WARN("[control] Path '%s' exists but is not a socket; not removing",
                         socket_path.c_str());
        }
    }

    _server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (_server_fd < 0)
    {
        LOG_WARN("[control] socket() failed: %s", strerror(errno));
        return false;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);

    if (bind(_server_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0)
    {
        LOG_WARN("[control] bind() on '%s' failed: %s",
                 socket_path.c_str(), strerror(errno));
        ::close(_server_fd);
        _server_fd = -1;
        return false;
    }

    if (listen(_server_fd, /*backlog=*/4) < 0)
    {
        LOG_WARN("[control] listen() failed: %s", strerror(errno));
        ::close(_server_fd);
        _server_fd = -1;
        return false;
    }

    _running.store(true);
    _accept_thread = std::thread(&ControlServer::accept_loop, this);

    LOG_INFO("[control] Listening on '%s'", socket_path.c_str());
    return true;
}

void ControlServer::stop()
{
    if (!_running.exchange(false))
        return;

    // Step 1 — Unblock accept().
    // shutdown(SHUT_RDWR) on the listening socket wakes a thread blocked in
    // accept() (it returns -1 with EINVAL). close() alone does NOT do this
    // on Linux -- a blocked accept() keeps sleeping after another thread
    // closes the fd, which leaves _accept_thread.join() below hanging
    // forever: every SIGTERM stop of the daemon (including systemd's) hangs
    // until SIGKILL. See docs/AUTOSTREAM-MONITOR.md "Notes And Caveats".
    if (_server_fd >= 0)
    {
        ::shutdown(_server_fd, SHUT_RDWR);
        ::close(_server_fd);
        _server_fd = -1;
    }

    // Step 2 — Unblock all connected clients. shutdown(SHUT_RDWR) causes
    // recv() / send() to return immediately without transferring fd ownership.
    // Each worker thread still owns its fd lifetime and closes it after
    // handle_client() returns, so there is no double-close hazard here.
    {
        std::lock_guard<std::mutex> lock(_clients_mutex);
        for (int fd : _client_fds)
            shutdown(fd, SHUT_RDWR);
    }

    if (_accept_thread.joinable())
        _accept_thread.join();

    for (ClientThread& ct : _client_threads)
    {
        if (ct.thread.joinable())
            ct.thread.join();
    }
    _client_threads.clear();

    unlink(_socket_path.c_str());
}

void ControlServer::accept_loop()
{
    while (_running.load())
    {
        int client_fd = accept(_server_fd, nullptr, nullptr);

        if (client_fd < 0)
        {
            const int err = errno;
            if (!_running.load())
                break;   // stop() shut the socket down
            switch (accept_error_action(err))
            {
                case AcceptErrorAction::RetryNow:
                    continue;
                case AcceptErrorAction::RetryLater:
                    LOG_WARN_EVERY(log_key(LogKey::ControlAcceptFailed), 60.0,
                                   "[control] accept() failed: %s; retrying", strerror(err));
                    std::this_thread::sleep_for(std::chrono::milliseconds(kAcceptRetryLaterMs));
                    continue;
                case AcceptErrorAction::Stop:
                    break;
            }
            LOG_WARN("[control] accept() failed: %s; the control socket stops accepting",
                     strerror(err));
            break;
        }

        // Impose receive and send timeouts so a misbehaving client (one that
        // stops reading responses) cannot wedge the server indefinitely.
        // recv() / send() will return -1 with errno EAGAIN/EWOULDBLOCK after
        // CLIENT_TIMEOUT_SECONDS seconds of blocking.
        struct timeval tv;
        tv.tv_sec  = CLIENT_TIMEOUT_SECONDS;
        tv.tv_usec = 0;
        setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        {
            std::lock_guard<std::mutex> lock(_clients_mutex);
            _client_fds.insert(client_fd);
        }

        // _client_threads is only accessed from this thread (accept_loop) and
        // from stop() after _accept_thread.join(), so no mutex is needed here.
        // Before adding the new connection, reap threads that finished since
        // the last accept(): this bounds the vector at roughly (live clients +
        // threads that finished between accepts), instead of growing by one
        // entry per connection for the life of the process.
        for (size_t i = 0; i < _client_threads.size(); )
        {
            if (_client_threads[i].done->load())
            {
                if (_client_threads[i].thread.joinable())
                    _client_threads[i].thread.join();
                _client_threads[i] = std::move(_client_threads.back());
                _client_threads.pop_back();
            }
            else
            {
                ++i;
            }
        }

        auto done = std::make_shared<std::atomic<bool>>(false);
        std::thread worker([this, client_fd, done]()
        {
            LOG_DEBUG("[control] Client connected (fd=%d)", client_fd);
            handle_client(client_fd);
            LOG_DEBUG("[control] Client disconnected (fd=%d)", client_fd);

            {
                std::lock_guard<std::mutex> lock(_clients_mutex);
                _client_fds.erase(client_fd);
            }
            ::close(client_fd);

            // Last action: signals accept_loop() that this thread's entry may
            // now be joined and reaped. Must come after everything above so a
            // set flag always means the thread is done doing real work.
            done->store(true);
        });
        _client_threads.push_back({std::move(worker), done});
    }
}

void ControlServer::handle_client(int client_fd)
{
    // Read newline-delimited commands from the client.
    std::string line_buf;

    // Binary payload for get_id_snapshot responses.  Allocated here once and
    // reused across commands to avoid repeated heap allocations.
    std::vector<int16_t> snapshot_data;

    // Per-command deadline: the wall-clock time by which the current
    // newline-terminated command must be fully received.  This defeats
    // byte-trickling attacks where a client sends one byte every
    // (CLIENT_TIMEOUT_SECONDS - 1) seconds to keep recv() returning
    // before SO_RCVTIMEO fires, monopolising the connection indefinitely.
    // Reset to "no deadline" (0.0) when no command is in progress.
    double command_deadline = 0.0;

    // Read-ahead buffer: recv() fills this in chunks rather than one byte at a
    // time, eliminating per-character system-call overhead.  Characters are
    // consumed one at a time from the buffer so all command-processing logic
    // below remains unchanged.
    static constexpr size_t RECV_BUF_SIZE = 4096;
    char   recv_buf[RECV_BUF_SIZE];
    size_t recv_buf_len = 0;   // bytes currently available in recv_buf
    size_t recv_buf_pos = 0;   // index of the next byte to consume

    while (_running.load())
    {
        // Enforce the per-command deadline before blocking on recv().
        // SO_RCVTIMEO ensures recv() returns within CLIENT_TIMEOUT_SECONDS
        // even if the client goes silent, so the deadline check runs at
        // least that often.
        if (command_deadline > 0.0 && get_monotonic_time() > command_deadline)
        {
            LOG_WARN("[control] Command deadline exceeded; disconnecting");
            break;
        }

        // Refill the read-ahead buffer when empty.
        if (recv_buf_pos == recv_buf_len)
        {
            ssize_t n = recv(client_fd, recv_buf, RECV_BUF_SIZE, 0);
            if (n == 0)
            {
                // Clean EOF — client closed the connection.
                break;
            }
            if (n < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                    LOG_WARN("[control] Client timed out after %d s of inactivity",
                             CLIENT_TIMEOUT_SECONDS);
                // Timeout, shutdown() interrupt, or read error — stop serving.
                break;
            }
            recv_buf_len = static_cast<size_t>(n);
            recv_buf_pos = 0;
        }

        // Consume one character from the buffer — identical logic to before.
        char ch = recv_buf[recv_buf_pos++];

        if (ch == '\n')
        {
            command_deadline = 0.0;  // command received; cancel the deadline

            // We have a complete command line.
            if (!line_buf.empty())
            {
                snapshot_data.clear();
                std::string response = dispatch_command(line_buf, &snapshot_data);
                // Ensure the response ends with a newline.
                if (response.empty() || response.back() != '\n')
                    response += '\n';

                // Loop until all bytes are sent.  A single send() call may
                // write fewer bytes than requested if the socket buffer is full.
                const char* resp_ptr  = response.c_str();
                size_t      resp_left = response.size();
                while (resp_left > 0)
                {
                    // MSG_NOSIGNAL prevents SIGPIPE if the client disconnects
                    // mid-send (SIGPIPE is also ignored globally, but this is
                    // cleaner for socket writes).
                    ssize_t sent = send(client_fd, resp_ptr, resp_left, MSG_NOSIGNAL);
                    if (sent <= 0)
                        break;
                    resp_ptr  += sent;
                    resp_left -= static_cast<size_t>(sent);
                }

                // If the send loop did not deliver all bytes (SO_SNDTIMEO fired
                // or the client closed), the client is unresponsive.  Disconnect
                // rather than continuing to read further commands.
                if (resp_left > 0)
                {
                    LOG_WARN("[control] Send incomplete; disconnecting unresponsive client");
                    break;
                }

                // For get_id_snapshot, send the raw binary payload immediately
                // after the JSON ack line.  The client must read exactly
                // frames*2 bytes (as declared in the "frames" field of the ack).
                if (!snapshot_data.empty())
                {
                    const char* bin_ptr  = reinterpret_cast<const char*>(snapshot_data.data());
                    size_t      bin_left = snapshot_data.size() * sizeof(int16_t);
                    while (bin_left > 0)
                    {
                        ssize_t sent = send(client_fd, bin_ptr, bin_left, MSG_NOSIGNAL);
                        if (sent <= 0)
                            break;
                        bin_ptr  += sent;
                        bin_left -= static_cast<size_t>(sent);
                    }

                    if (bin_left > 0)
                    {
                        LOG_WARN("[control] Binary send incomplete; disconnecting unresponsive client");
                        break;
                    }
                }
            }
            line_buf.clear();
        }
        else
        {
            // First byte of a new command: start the deadline clock.
            if (line_buf.empty())
                command_deadline = get_monotonic_time() + CLIENT_TIMEOUT_SECONDS;

            line_buf += ch;

            // Guard against unexpectedly large command strings.
            if (line_buf.size() > 65536)
            {
                LOG_WARN("[control] Command too long; dropping");
                line_buf.clear();
                command_deadline = 0.0;
            }
        }
    }
}

std::string ControlServer::dispatch_command(const std::string& line,
                                             std::vector<int16_t>* snapshot_out)
{
    std::string parse_error;
    const std::optional<JsonValue> parsed = json_parse(line, &parse_error);
    if (!parsed || !parsed->is_object())
    {
        LOG_WARN("[control] Invalid JSON command: %s",
                 parsed ? "not an object" : parse_error.c_str());
        return "{\"type\":\"ack\",\"command\":\"unknown\","
               "\"ok\":false,\"error\":\"invalid JSON\"}";
    }
    const JsonValue& cmd = *parsed;

    std::string type = json_get_string(cmd, "type");
    LOG_SPAM("[control] Dispatching command type='%s'",
             type.empty() ? "<unknown>" : type.c_str());

    if (type == "get_status")
    {
        // Both optional: a plain get_status reads without resetting the
        // peak windows, and carries the VU history.
        bool reset_peaks = json_get_bool(cmd, "reset_peaks", false);
        bool vu_history  = json_get_bool(cmd, "vu_history", true);
        return _monitor.api_get_status(reset_peaks, vu_history);
    }
    else if (type == "get_id_snapshot")
    {
        int idx         = json_get_int(cmd, "input", 0);
        int max_seconds = json_get_int(cmd, "max_seconds", 20);
        return _monitor.api_get_id_snapshot(idx, max_seconds, snapshot_out);
    }
    else if (type == "list_devices")
    {
        return _monitor.api_list_devices();
    }
    else if (type == "configure_input")
    {
        int idx = json_get_int(cmd, "input", 0);
        InputConfig cfg;
        cfg.alsa_device             = json_get_string(cmd, "device");
        cfg.input_type              = json_get_string(cmd, "input_type");
        // dynamic_rate_matching is optional; an older coordinator that omits it
        // keeps the fixed-rate behaviour.
        cfg.dynamic_rate_matching   = json_get_bool(cmd, "dynamic_rate_matching", false);
        cfg.silence_threshold_dbfs  = json_get_float(cmd, "silence_threshold_dbfs", -66.0f);
        cfg.silence_seconds         = json_get_int(cmd, "silence_seconds", 30);
        // track_change_silence_seconds is optional; -1 sentinel means "not provided".
        float raw_tcs = json_get_float(cmd, "track_change_silence_seconds", -1.0f);
        if (raw_tcs >= 0.0f)
            cfg.track_change_silence_seconds = raw_tcs;
        // minimum_playback_seconds is optional; -1 sentinel means "not provided"
        // (older clients / tests that omit it keep today's 30 s default).
        int raw_mps = json_get_int(cmd, "minimum_playback_seconds", -1);
        if (raw_mps >= 0)
            cfg.minimum_playback_seconds = raw_mps;
        // start_after_ms is optional; -1 sentinel means "not provided", which
        // keeps the default.
        int raw_sa = json_get_int(cmd, "start_after_ms", -1);
        if (raw_sa >= 0)
            cfg.start_after_ms = raw_sa;
        return _monitor.api_configure_input(idx, cfg);
    }
    else if (type == "set_fifo")
    {
        std::string path = json_get_string(cmd, "path");
        return _monitor.api_set_fifo(path);
    }
    else if (type == "start_input")
    {
        int idx = json_get_int(cmd, "input", 0);
        return _monitor.api_start_input(idx);
    }
    else if (type == "stop_input")
    {
        int idx = json_get_int(cmd, "input", 0);
        return _monitor.api_stop_input(idx);
    }
    else if (type == "set_allow_capture")
    {
        int  idx   = json_get_int(cmd, "input", 0);
        bool allow = json_get_bool(cmd, "allow", false);
        return _monitor.api_set_allow_capture(idx, allow);
    }
    else if (type == "set_eq")
    {
        int  idx   = json_get_int(cmd, "input", 0);
        auto bands = parse_eq_bands(cmd);
        if (!bands)
        {
            LOG_WARN("[control] set_eq rejected: unknown EQ band type");
            return "{\"type\":\"ack\",\"command\":\"set_eq\","
                   "\"ok\":false,\"error\":\"unknown EQ band type\"}";
        }
        return _monitor.api_set_eq(idx, *bands);
    }
    else if (type == "set_output_eq")
    {
        auto bands = parse_eq_bands(cmd);
        if (!bands)
        {
            LOG_WARN("[control] set_output_eq rejected: unknown EQ band type");
            return "{\"type\":\"ack\",\"command\":\"set_output_eq\","
                   "\"ok\":false,\"error\":\"unknown EQ band type\"}";
        }
        return _monitor.api_set_output_eq(*bands);
    }
    else if (type == "set_gain")
    {
        int   idx     = json_get_int(cmd, "input", 0);
        float gain_db = json_get_float(cmd, "gain_db", 0.0f);
        return _monitor.api_set_gain(idx, gain_db);
    }
    else if (type == "set_hiss_reduction")
    {
        int  idx      = json_get_int(cmd, "input", 0);
        bool enabled  = json_get_bool(cmd, "enabled", false);
        // -1 when absent, so a missing strength is refused rather than guessed.
        int  strength = json_get_int(cmd, "strength", -1);
        return _monitor.api_set_hiss_reduction(idx, enabled, strength);
    }
    else if (type == "set_test_noise")
    {
        int   idx   = json_get_int(cmd, "input", 0);
        bool  off   = json_get_bool(cmd, "off", false);
        // 0 when absent: outside the accepted range, so it is refused.
        float level = json_get_float(cmd, "level_dbfs", 0.0f);
        return _monitor.api_set_test_noise(idx, off, level);
    }
    else if (type == "set_output_gain")
    {
        float gain_db = json_get_float(cmd, "gain_db", 0.0f);
        return _monitor.api_set_output_gain(gain_db);
    }
    else if (type == "set_output_auto_trim")
    {
        bool enabled = json_get_bool(cmd, "enabled", false);
        return _monitor.api_set_output_auto_trim(enabled);
    }
    else if (type == "set_log_level")
    {
        std::string level_text = json_get_string(cmd, "level");
        return _monitor.api_set_log_level(level_text);
    }
    else if (type == "start_output_dump")
    {
        std::string path = json_get_string(cmd, "path");
        bool overwrite   = json_get_bool(cmd, "overwrite", false);
        return _monitor.api_start_output_dump(path, overwrite);
    }
    else if (type == "stop_output_dump")
    {
        return _monitor.api_stop_output_dump();
    }
    else if (type == "set_repeat_enabled")
    {
        bool enabled = json_get_bool(cmd, "enabled", false);
        std::string codec = json_get_string(cmd, "codec");
        // Optional target-duration goal in minutes; -1 means "field
        // omitted" (RepeatController::set_enabled() leaves the
        // currently-configured value unchanged in that case).
        int target_minutes = json_get_int(cmd, "target_minutes", -1);
        return _monitor.api_set_repeat_enabled(enabled, codec, target_minutes);
    }
    else if (type == "set_repeat_armed")
    {
        bool armed = json_get_bool(cmd, "armed", false);
        return _monitor.api_set_repeat_armed(armed);
    }
    else if (type == "repeat_stop")
    {
        return _monitor.api_repeat_stop();
    }
    else if (type == "repeat_seek")
    {
        // A missing field means seek 0, which is Start.
        float pos = json_get_float(cmd, "position_seconds", -1.0f); // clear-all
        return _monitor.api_repeat_seek(static_cast<double>(pos));
    }
    else if (type == "set_dvr_enabled")
    {
        bool enabled = json_get_bool(cmd, "enabled", false);
        // Optional; -1 sentinel means "not provided" (keep current).
        float max_silence = json_get_float(
            cmd, "max_recorded_silence_seconds", -1.0f);
        // auto_clear_seconds: omitted keeps current (-1), null is
        // never (+infinity), a number is the interval; anything
        // else is NaN, which the controller rejects.
        double auto_clear = -1.0;
        if (const JsonValue* v = cmd.find("auto_clear_seconds"))
        {
            if (v->type == JsonValue::Type::Null)
                auto_clear = std::numeric_limits<double>::infinity();
            else if (v->type == JsonValue::Type::Number)
                auto_clear = v->num;
            else
                auto_clear = std::numeric_limits<double>::quiet_NaN();
        }
        return _monitor.api_set_dvr_enabled(
            enabled, static_cast<double>(max_silence), auto_clear);
    }
    else if (type == "dvr_transport")
    {
        std::string command = json_get_string(cmd, "command");
        float pos = json_get_float(cmd, "position_seconds", -1.0f); // clear-all
        float from = json_get_float(cmd, "from_position_seconds", -1.0f);
        return _monitor.api_dvr_transport(command, static_cast<double>(pos),
                                          static_cast<double>(from));
    }
    else if (type == "dvr_loop")
    {
        std::string mode = json_get_string(cmd, "mode");
        return _monitor.api_dvr_loop(mode);
    }
    else if (type == "dvr_debug")
    {
        return _monitor.api_dvr_debug(json_get_string(cmd, "action"),
                                      json_get_string(cmd, "name"),
                                      json_get_string(cmd, "names_json"));
    }
    else if (type == "get_dvr_segment_snapshot")
    {
        float start_seconds = json_get_float(cmd, "start_seconds", 0.0f);
        int max_seconds     = json_get_int(cmd, "max_seconds", 20);
        return _monitor.api_get_dvr_track_snapshot(
            static_cast<double>(start_seconds), max_seconds, snapshot_out);
    }
    else if (type == "debug_fail_input")
    {
        int idx = json_get_int(cmd, "input", 0);
        return _monitor.api_debug_fail_input(idx);
    }
#ifdef AUTOSTREAM_REPEAT_TEST_HOOKS
    else if (type == "debug_dump_repeat_buffer")
    {
        std::string path = json_get_string(cmd, "path");
        return _monitor.api_debug_dump_repeat_buffer(path);
    }
#endif
    else
    {
        std::string escaped = json_escape(type.empty() ? line : type);
        LOG_WARN("[control] Unknown command received: %s",
                 type.empty() ? "<unparseable>" : type.c_str());
        return "{\"type\":\"ack\",\"command\":\"unknown\","
               "\"ok\":false,\"error\":\"unknown command: " + escaped + "\"}";
    }
}


// =============================================================================
// AudioMonitor
// =============================================================================

AudioMonitor::AudioMonitor(const std::string& socket_path, bool test_hooks_enabled)
    : _socket_path(socket_path)
    , _test_hooks_enabled(test_hooks_enabled)
    , _mixer(g_output_format.rate, static_cast<size_t>(g_output_format.rate / 50))
    , _repeat_controller(g_output_format.rate, _mixer)
    , _control_server(*this)
{
    // Create one InputChannel per input.  They are not started here;
    // that happens only when api_start_input() is called.
    for (int i = 0; i < NUM_INPUTS; ++i)
    {
        _inputs[i] = std::make_unique<InputChannel>(
            i + 1,             // 1-based index
            _mixer,
            _repeat_controller
        );
        // See InputChannel::set_session_end_hook()'s comment: this is the
        // one place an InputChannel reaches back into AudioMonitor, via a
        // callback rather than a stored reference, so InputChannel itself
        // stays independent of AudioMonitor's existence (e.g. constructible
        // directly by a test).
        _inputs[i]->set_session_end_hook([this]() { log_memory_line("capture session ended"); });
        _lifecycle[i].set_timing(kWatchdogQuickDeathSeconds, RESTART_BACKOFF_SECONDS);
    }

    // Memory-usage log line cadence (see log_memory_line()/run()): start
    // "already due", so the first line is emitted at run()'s first due-check
    // whatever the interval in force, rather than after a full 300 s/3600 s
    // wait. run() holds that first check back by one check interval, so the
    // coordinator has set this daemon's log level by then.
    int64_t now_s = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count();
    _memory_last_logged.store(now_s - MEMORY_LOG_INTERVAL_IDLE_SECONDS - 1,
                               std::memory_order_relaxed);

    // Repeat feature: the values ReplayEngine needs to seed its own
    // TrackGapDetector, snapshotted once at each recording's
    // notify_capture_started() rather than read live during
    // replay (the origin InputChannel may itself be stopped by then).
    _repeat_controller.set_input_params_query([this](int input_index) -> RepeatController::InputParams
    {
        RepeatController::InputParams p;
        InputChannel* ch = get_input(input_index);
        if (ch)
        {
            p.silence_threshold_sample     = ch->silence_threshold_sample();
            p.track_change_silence_seconds = ch->track_change_silence_seconds();
            p.silence_seconds              = ch->silence_seconds();
        }
        return p;
    });

    // Pull-model live DSP parameters -- ReplayEngine queries this every
    // staging refill (~1 s) throughout a replay session, unlike InputParams
    // above (snapshotted once at recording start). Returns flat/unity
    // defaults if the origin input no longer exists (should not happen in
    // practice: notify_input_stopped() aborts any active replay before an
    // InputChannel is torn down).
    _repeat_controller.set_live_dsp_query([this](int input_index) -> RepeatController::LiveDspParams
    {
        RepeatController::LiveDspParams p;
        InputChannel* ch = get_input(input_index);
        if (ch)
        {
            p.gain_linear    = ch->gain_linear();
            p.eq_chain       = &ch->eq_chain();
            p.hiss_enabled   = ch->hiss_enabled();
            p.hiss_strength  = ch->hiss_strength();
            p.test_noise_on   = ch->test_noise_on();
            p.test_noise_dbfs = ch->test_noise_dbfs();
        }
        return p;
    });

    // Starts the recorder and replay worker threads; both park until the
    // feature is enabled/armed.
    _repeat_controller.start();
}

AudioMonitor::~AudioMonitor()
{
    stop();
}

void AudioMonitor::log_memory_line(const char* reason)
{
    MemorySnapshot snap;
    read_memory_snapshot(snap);   // best-effort; a false return leaves snap zeroed

    size_t arena_chunks = 0, arena_spare = 0, arena_target = 0, arena_chunk_bytes = 0;
    _repeat_controller.arena_stats(arena_chunks, arena_spare, arena_target, arena_chunk_bytes);

    int capturing_inputs = 0;
    for (int i = 0; i < NUM_INPUTS; ++i)
    {
        if (_inputs[i] && _inputs[i]->is_capturing())
            ++capturing_inputs;
    }

    LOG_INFO("%s", format_memory_line(snap, arena_chunks, arena_spare, arena_target,
                                       arena_chunk_bytes, capturing_inputs, reason).c_str());

    int64_t now_s = std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count();
    _memory_last_logged.store(now_s, std::memory_order_relaxed);
}

bool AudioMonitor::run()
{
    _running.store(true);

    // Idles (no writes) until a source activates -- see OutputStage's class
    // comment. Started here rather than in the constructor so it is running
    // before any input can start or a replay can be armed.
    _output_stage.start();

    if (!_control_server.start(_socket_path))
    {
        // Nothing can reach this daemon. Stop what was started (the output
        // stage) and report failure, so main() exits non-zero and systemd
        // restarts it after RestartSec.
        LOG_WARN("[monitor] Failed to start control server; exiting");
        stop();
        return false;
    }

    LOG_INFO("[monitor] Ready on socket '%s'", _socket_path.c_str());

    // Throttles the memory-line due-check below to once every
    // MEMORY_LOG_CHECK_INTERVAL_SECONDS: the check itself is cheap (two
    // timestamp reads and an is_capturing() scan), but there is no reason to
    // run it on every 100 ms wake. The first check is held back by one
    // interval: the coordinator sets this daemon's log level over the
    // control socket shortly after start, and a line emitted before that
    // arrives would be dropped at the default level.
    double next_memory_check_time = get_monotonic_time() + MEMORY_LOG_CHECK_INTERVAL_SECONDS;

    // Main loop: poll for shutdown and auto-restart crashed inputs.
    while (_running.load() && !g_shutdown_requested)
    {
        // Sleep up to 100 ms, but wake immediately if stop() is called.
        {
            std::unique_lock<std::mutex> lk(_run_cv_mutex);
            _run_cv.wait_for(lk, std::chrono::milliseconds(100),
                [this]() { return !_running.load() || g_shutdown_requested != 0; });
        }

        // Periodic memory-usage log line: 300 s cadence while any input is
        // capturing, 3600 s otherwise. See log_memory_line()/
        // _memory_last_logged's own comments for the thread-safety argument
        // (this call can interleave with a concurrent end-of-session call
        // from an InputChannel's own process thread).
        double loop_now = get_monotonic_time();
        if (loop_now >= next_memory_check_time)
        {
            next_memory_check_time = loop_now + MEMORY_LOG_CHECK_INTERVAL_SECONDS;

            bool any_capturing = false;
            for (int i = 0; i < NUM_INPUTS; ++i)
            {
                if (_inputs[i] && _inputs[i]->is_capturing())
                {
                    any_capturing = true;
                    break;
                }
            }
            int interval = any_capturing ? MEMORY_LOG_INTERVAL_CAPTURING_SECONDS
                                          : MEMORY_LOG_INTERVAL_IDLE_SECONDS;

            int64_t now_s = std::chrono::duration_cast<std::chrono::seconds>(
                                std::chrono::steady_clock::now().time_since_epoch()).count();
            if (now_s - _memory_last_logged.load(std::memory_order_relaxed) >= interval)
                log_memory_line(nullptr);
        }

        // Restart any wanted input whose capture thread gave up after an
        // unrecoverable ALSA error, through its lifecycle (see drive_input()):
        // a failed restart is retried after RESTART_BACKOFF_SECONDS for as
        // long as the input is wanted, and a stop_input always wins. The
        // try-lock keeps this thread from queuing behind a client mid-stop;
        // the next pass, 100 ms on, tries again.
        for (int i = 0; i < NUM_INPUTS; ++i)
        {
            if (!_inputs[i])
                continue;
            std::string err;
            const InputLifecycle::Result r =
                drive_input(i, InputLifeEvent::Tick, &err, /*try_only=*/true);
            if (r.skipped)
                continue;

            if (r.waiting_until > 0.0)
            {
                if (r.quick_death && !_quick_death_noted[i])
                {
                    LOG_WARN_EVERY(log_key(LogKey::WatchdogQuickDeath, i + 1), 60.0,
                                   "[monitor] Input %d stopped within %.0f s of a restart; next attempt in %.0f s",
                                   i + 1, kWatchdogQuickDeathSeconds,
                                   r.waiting_until - get_monotonic_time());
                    _quick_death_noted[i] = true;
                }
                continue;
            }
            if (r.action != InputLifeAction::StopThenStart)
                continue;

            _quick_death_noted[i] = false;
            if (r.action_ok)
                LOG_INFO_EVERY(log_key(LogKey::WatchdogRestarted, i + 1), 60.0,
                               "[monitor] Input %d stopped unexpectedly; restarted", i + 1);
            else
                LOG_WARN_EVERY(log_key(LogKey::WatchdogRestartFailed, i + 1), 60.0,
                               "[monitor] Input %d stopped unexpectedly; restart failed: %s; will retry in %.0f s",
                               i + 1, err.c_str(), RESTART_BACKOFF_SECONDS);
        }
    }

    stop();
    return true;
}

void AudioMonitor::stop()
{
    if (!_running.exchange(false))
        return;

    // Wake run() immediately so it does not wait out the 100 ms poll interval.
    _run_cv.notify_all();

    LOG_INFO("[monitor] Shutting down");

    // Close the door first: a start_input arriving after the inputs below
    // were stopped would restart one that nothing stops again. Joins the
    // client threads, so a command already running finishes first.
    _control_server.stop();

    // Stop all input channels, through their lifecycles so a stop cannot
    // race a watchdog restart or a client's start.
    for (int i = 0; i < NUM_INPUTS; ++i)
    {
        if (_inputs[i])
            drive_input(i, InputLifeEvent::Shutdown, nullptr);
    }

    // Stop any active engineering output dump.  Inputs are already stopped so
    // no new frames will be submitted; the writer thread drains quickly.
    _dump_writer.stop();

    // Stop the repeat feature's recorder worker thread and free any
    // recording.  Inputs are already stopped so no new blocks are submitted.
    _repeat_controller.stop();

    // Stop the output stage -- every producer (inputs, replay) is already
    // stopped above, so this just joins its thread -- before closing the
    // FIFO it writes.
    _output_stage.stop();

    // The output stage has stopped, so this thread is the writer's only user.
    _fifo_writer.close();

    LOG_INFO("[monitor] Shutdown complete");
}

InputChannel* AudioMonitor::get_input(int input_index)
{
    if (input_index < 1 || input_index > NUM_INPUTS)
        return nullptr;
    return _inputs[input_index - 1].get();
}

// ── stop_input_with_teardown ─────────────────────────────────────────────────
//
// Shared teardown sequence for stopping an input. `i` is the 0-based
// _inputs[] index; caller must have already verified _inputs[i] is non-null.
// This is the single blessed stop path: api_stop_input() and the watchdog
// auto-restart loop in run() both call it, so there is exactly one place
// that must stay correct instead of two hand-maintained copies.
bool AudioMonitor::stop_input_with_teardown(int i)
{
    InputChannel* ch = _inputs[i].get();

    // Read _allow_capture *before* stop() so we know whether this was the
    // active FIFO writer.  stop() joins the process thread, which is safe to
    // do with _allow_capture still set; the thread exits cleanly.  We must not
    // reset the shared auto-trim for the inactive (monitoring-only) input,
    // because doing so would discard the trim that was learned for the currently
    // active input's session -- exactly the bug the fix is designed to prevent.
    const bool was_active = ch->allow_capture_enabled();

    // stop_input on the repeat feature's current origin
    // input discards the buffer and cancels any active replay, belt and
    // braces alongside Python's own reload-path disarm+discard. No-op if
    // this input is not the origin (RepeatController checks internally).
    // notify_input_stopped() takes the 1-based input index.
    _repeat_controller.notify_input_stopped(i + 1);

    ch->stop();

    // Reset auto-trim only when the stopped input was the one feeding the FIFO.
    // Stopping the idle monitoring input must not disturb trim accumulated by
    // the active session on the other input.
    if (was_active)
        _output_processor.reset_auto_trim();

    return was_active;
}


// ── drive_input ──────────────────────────────────────────────────────────────
//
// The input's lifecycle decides; this supplies the three operations it runs.
// The lifecycle lock is held while they run, so the 250 ms the repeat
// feature can take in stop_input_with_teardown() is spent on a control or
// main thread, never on an audio thread (none of them takes this lock).
InputLifecycle::Result AudioMonitor::drive_input(int i, InputLifeEvent ev, std::string* err,
                                                 bool try_only)
{
    InputChannel* ch = _inputs[i].get();
    InputLifecycle::Ops ops;
    ops.start = [ch](std::string* e) { return ch->start(e); };
    ops.stop  = [this, i]() { return stop_input_with_teardown(i); };
    ops.alive = [ch]() { return ch->is_running(); };
    return _lifecycle[i].drive(ev, get_monotonic_time(), ops, err, try_only);
}


// Name of a RateLockState (passed as its int value) for the status JSON.
static const char* rate_lock_name(int state)
{
    switch (static_cast<RateLockState>(state))
    {
        case RateLockState::Acquiring: return "acquiring";
        case RateLockState::Locked:    return "locked";
        case RateLockState::Mismatch:  return "mismatch";
    }
    return "acquiring";   // unreachable; keeps -Wreturn-type happy on all compilers
}


// ── api_get_status ────────────────────────────────────────────────────────────
//
// Returns a JSON status snapshot for all inputs and top-level daemon metadata.
// Called in response to a {"type":"get_status"} command.  Python polls this
// at whatever rate the UI requires.
//
std::string AudioMonitor::api_get_status(bool reset_peaks, bool vu_history)
{
    LOG_SPAM("[monitor] get_status requested");

    // The output clip accumulator, reset only when asked (the coordinator's
    // poll). The dBFS conversion happens here rather than on the hot path.
    float clip_dbfs = reset_peaks ? _output_processor.poll_clip_overshoot_dbfs()
                                  : _output_processor.peek_clip_overshoot_dbfs();

    // Snapshot the current output gain state.
    OutputGainState gs = _output_processor.get_gain_state();

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"status\",\"monitor_build\":\""
        << json_escape(AUTOSTREAM_MONITOR_BUILD)
        << "\",\"log_level\":\""
        << protocol_log_level_name(logger_get_level())
        // The output pipe format is set at startup (native by default, or
        // 44100/16/2 via --compatible) and reported at runtime so the
        // Python layer reads it instead of assuming it (see
        // docs/AUTOSTREAM-MONITOR-API.md).
        << "\",\"output_rate\":"                << g_output_format.rate
        << ",\"output_bits\":"                  << g_output_format.bits
        << ",\"output_channels\":"              << g_output_format.channels
        << ",\"output_format\":\""              << output_format_mode_name(g_output_format.mode) << "\""
        // SRC quality tier is fixed at startup (--src flag or CPU-part
        // auto-detect, never switched at runtime -- see g_src_quality's doc
        // comment in autostream_monitor_utils.h) and reported here so the
        // Python layer can surface it without re-deriving it.
        << ",\"src_quality\":\""                << src_quality_tier_name(g_src_quality.tier) << "\""
        << ",\"src_source\":\""                 << src_quality_source_name(g_src_quality.source) << "\""
        << ",\"output_clip_dbfs\":"           << clip_dbfs
        << ",\"output_gain_db\":"               << gs.manual_gain_db
        << ",\"output_auto_trim_enabled\":"     << (gs.auto_trim_enabled ? "true" : "false")
        << ",\"output_auto_trim_db\":"          << gs.auto_trim_db
        << ",\"effective_output_gain_db\":"     << gs.effective_gain_db;

    {
        OutputDumpWriter::Status ds = _dump_writer.get_status();
        oss << ",\"output_dump\":{"
            << "\"active\":"         << (ds.active ? "true" : "false") << ","
            << "\"path\":\""         << json_escape(ds.path)            << "\","
            << "\"frames_written\":" << ds.frames_written               << ","
            << "\"dropped_frames\":" << ds.dropped_frames               << "}";
    }

    {
        // A backend-hang watchdog signal for the coordinator: seconds since
        // the FIFO writer, the output stage's single writer for every source,
        // last moved a byte into the pipe while it had audio to send (see
        // FifoWriter::stalled_seconds()'s doc comment).
        double fifo_stalled_seconds = _fifo_writer.stalled_seconds();
        // Cumulative ways the writer lost or queued audio, from relaxed
        // atomic reads (see FifoWriter::counters()); pipe_bytes and the
        // backlog figures are current, the rest count since daemon start.
        FifoWriter::Counters fc = _fifo_writer.counters();
        oss << ",\"fifo\":{"
            << "\"stalled_seconds\":"     << fifo_stalled_seconds    << ","
            << "\"no_reader_bytes\":"     << fc.no_reader_bytes      << ","
            << "\"overflow_bytes\":"      << fc.overflow_bytes       << ","
            << "\"overflow_events\":"     << fc.overflow_events      << ","
            << "\"error_bytes\":"         << fc.error_bytes          << ","
            << "\"write_errors\":"        << fc.write_errors         << ","
            << "\"stranded_bytes\":"      << fc.stranded_bytes       << ","
            << "\"opens\":"               << fc.opens                << ","
            << "\"stall_events\":"        << fc.stall_events         << ","
            << "\"stall_max_seconds\":"   << fc.stall_max_seconds    << ","
            << "\"pipe_bytes\":"          << fc.pipe_bytes           << ","
            << "\"backlog_bytes\":"       << fc.backlog_bytes        << ","
            << "\"backlog_peak_bytes\":"  << fc.backlog_peak_bytes   << ","
            << "\"backlog_capacity_bytes\":" << _fifo_writer.backlog_capacity_bytes() << "}";
    }

    {
        // Cumulative output-side underrun frame counts, one per mixer
        // source: a source's ring came up short in mix_block() and was
        // padded with silence. Distinguishes playback-time starvation from
        // loss recorded at capture (see InputChannel's capture_overruns/
        // capture_ring_drops below).
        OutputMixer::Counters oc = _mixer.counters();
        auto per_source = [&oss](const char* key, const uint64_t* frames)
        {
            oss << ",\"" << key << "\":{";
            for (size_t i = 0; i < OutputMixer::kNumSources; ++i)
                oss << (i ? "," : "") << "\"" << source_name(static_cast<OutputSource>(i))
                    << "\":" << frames[i];
            oss << "}";
        };
        per_source("underruns", oc.underrun_frames);

        // Frames a producer could not push because its ring was full.
        per_source("ring_drops", oc.dropped_frames);

        // The clock source's pads settled: late audio skipped once its pad
        // had stood in for it, and pads whose audio never came.
        per_source("repaid", oc.repaid_frames);
        per_source("forgiven", oc.forgiven_frames);

        // The output thread's own timing and loss counters; the mean lock
        // wait is over the blocks that had to wait at all.
        OutputThreadStats::Counters ot = _output_stage.counters();
        oss << ",\"output_thread\":{"
            << "\"sched_late_max_us\":"     << ot.sched_late_max_us     << ","
            << "\"live_wait_timeouts\":"    << ot.live_wait_timeouts    << ","
            << "\"live_late_takes\":"       << ot.live_late_takes       << ","
            << "\"live_cushion_takes\":"    << ot.live_cushion_takes    << ","
            << "\"live_wake_late_max_us\":" << ot.live_wake_late_max_us << ","
            << "\"prefill_dropped_bytes\":" << ot.prefill_dropped_bytes << "}";

        // Whether the real-time setup took: the coordinator warns when a
        // thread was refused SCHED_FIFO or memory is not locked.
        RealtimeStatus rt = realtime_status();
        oss << ",\"realtime\":{"
            << "\"threads\":"        << rt.threads        << ","
            << "\"threads_failed\":" << rt.threads_failed << ","
            << "\"memory_locked\":"  << (rt.memory_locked ? "true" : "false") << "}";
    }

    {
        RepeatStatus rs = _repeat_controller.get_status();
        oss << ",\"repeat\":{"
            << "\"enabled\":"              << (rs.enabled ? "true" : "false") << ","
            << "\"armed\":"                << (rs.armed   ? "true" : "false") << ","
            << "\"codec\":\""              << json_escape(rs.codec)           << "\","
            << "\"target_minutes\":"      << rs.target_minutes               << ","
            << "\"requested_minutes\":"   << rs.requested_minutes            << ","
            << "\"max_recording_seconds\":" << rs.max_recording_seconds       << ","
            << "\"effective_codec\":\""   << json_escape(rs.effective_codec) << "\","
            << "\"recording\":{"
            << "\"active\":"          << (rs.recording.active ? "true" : "false") << ","
            << "\"seconds\":"         << rs.recording.seconds                     << ","
            << "\"bytes\":"           << rs.recording.bytes                      << ","
            << "\"truncated_head\":"  << (rs.recording.truncated_head ? "true" : "false") << ","
            << "\"origin_input\":"    << rs.recording.origin_input               << ","
            << "\"dropped_frames\":"  << rs.recording.dropped_frames             << ","
            << "\"full\":"            << (rs.recording.full ? "true" : "false")   << ","
            << "\"full_dropped_bytes\":" << rs.recording.full_dropped_bytes       << ","
            << "\"unavailable_reason\":"
            << (rs.recording.unavailable_reason.empty()
                    ? std::string("null")
                    : ("\"" + json_escape(rs.recording.unavailable_reason) + "\""))
            << "},"
            << "\"replay\":{"
            << "\"active\":"            << (rs.replay.active ? "true" : "false") << ","
            << "\"fading_out\":"        << (rs.replay.fading_out ? "true" : "false") << ","
            << "\"position_seconds\":"  << rs.replay.position_seconds            << ","
            << "\"duration_seconds\":"  << rs.replay.duration_seconds            << ","
            << "\"loop_count\":"        << rs.replay.loop_count                  << ","
            << "\"failures\":"          << rs.replay.failures                    << ","
            << "\"given_up\":"          << (rs.replay.given_up ? "true" : "false") << "},"
            << "\"queue\":{"
            << "\"edges_dropped\":"       << rs.queue.edges_dropped       << ","
            << "\"edge_latency_max_us\":" << rs.queue.edge_latency_max_us << "}"
            << "}";

        // DVR block (additive; inert while disabled).
        oss << ",\"dvr\":{"
            << "\"enabled\":"    << (rs.dvr.enabled ? "true" : "false") << ","
            << "\"rendering\":"  << (rs.dvr.rendering ? "true" : "false") << ","
            << "\"paused\":"     << (rs.dvr.paused ? "true" : "false") << ","
            << "\"live_mode\":\"" << rs.dvr.live_mode << "\","
            << "\"state\":\""    << rs.dvr.state << "\","
            << "\"loop_mode\":\"" << rs.dvr.loop_mode << "\","
            << "\"position_seconds\":"    << rs.dvr.position_seconds << ","
            << "\"live_edge_seconds\":"   << rs.dvr.live_edge_seconds << ","
            << "\"behind_live_seconds\":" << rs.dvr.behind_live_seconds << ","
            << "\"segment_index\":"       << rs.dvr.track_index << ","
            << "\"epoch\":"               << rs.dvr.epoch << ","
            << "\"evicted_tracks\":"      << rs.dvr.evicted_tracks << ","
            << "\"side_breaks\":[";
        for (size_t i = 0; i < rs.dvr.side_breaks.size(); ++i)
        {
            if (i > 0) oss << ",";
            oss << "{\"at_seconds\":" << rs.dvr.side_breaks[i].at_seconds
                << ",\"gap_seconds\":" << rs.dvr.side_breaks[i].gap_seconds << "}";
        }
        oss << "],\"deleted_ranges\":[";
        for (size_t i = 0; i < rs.dvr.deleted_ranges.size(); ++i)
        {
            if (i > 0) oss << ",";
            const auto& r = rs.dvr.deleted_ranges[i];
            oss << "{\"start_seconds\":" << r.start_seconds
                << ",\"end_seconds\":" << r.end_seconds << "}";
        }
        oss << "],\"segments\":[";
        for (size_t i = 0; i < rs.dvr.tracks.size(); ++i)
        {
            if (i > 0) oss << ",";
            const auto& track = rs.dvr.tracks[i];
            oss << "{\"start_seconds\":" << track.start_seconds
                << ",\"end_seconds\":"   << track.end_seconds
                << ",\"closed\":"        << (track.closed ? "true" : "false") << "}";
        }
        oss << "]}";
    }

    oss << ",\"inputs\":[";

    for (int i = 0; i < NUM_INPUTS; ++i)
    {
        if (i > 0)
            oss << ",";

        InputChannelStatus s = _inputs[i]->get_status(reset_peaks);

        std::vector<VuBin> vu = _inputs[i]->get_vu_history();
        uint32_t latest_seq = vu.empty() ? 0u : vu.back().seq;

        // Repeat-feature track-ID routing: while
        // replay owns the FIFO for this input's recording, track_change_seq
        // is served from ReplayEngine's own tap (the InputChannel's own
        // detector is silent -- capture has stopped), not from the
        // InputChannel's own counter. Python's track-ID scheduling keys on
        // (input index, track_change_seq) unmodified.
        uint32_t effective_track_change_seq = s.track_change_seq;
        if (_repeat_controller.is_replay_sourcing_input(s.index))
            effective_track_change_seq = _repeat_controller.replay_track_change_seq();

        // Developer test noise: the level, or null while it is off.
        std::string noise_json = "null";
        if (_inputs[i]->test_noise_on())
        {
            char level_text[24];
            std::snprintf(level_text, sizeof(level_text), "%.1f", _inputs[i]->test_noise_dbfs());
            noise_json = level_text;
        }

        oss << "{"
            << "\"index\":"               << s.index                << ","
            << "\"level_dbfs\":"          << s.level_dbfs            << ","
            << "\"poll_peak_dbfs\":"      << s.poll_peak_dbfs        << ","
            << "\"silent\":"              << (s.is_silent    ? "true" : "false") << ","
            << "\"capturing\":"           << (s.is_capturing ? "true" : "false") << ","
            << "\"detected_hz\":"         << s.detected_hz           << ","
            << "\"negotiated_hz\":"       << s.negotiated_hz         << ","
            << "\"rate_lock\":\""         << rate_lock_name(s.rate_lock) << "\","
            << "\"relock_count\":"        << s.relock_count          << ","
            << "\"rate_mismatch_hz\":"    << s.rate_mismatch_hz      << ","
            << "\"dynamic_rate_matching\":" << (s.dynamic_rate_matching ? "true" : "false") << ","
            << "\"raw_peak_dbfs\":"       << s.raw_peak_dbfs         << ","
            << "\"effective_peak_dbfs\":" << s.effective_peak_dbfs   << ","
            << "\"started\":"             << (s.is_started   ? "true" : "false") << ","
            << "\"running\":"             << (s.is_running   ? "true" : "false") << ","
            << "\"lifecycle\":\""          << input_life_name(_lifecycle[i].state()) << "\","
            << "\"wanted\":"              << (_lifecycle[i].wanted() ? "true" : "false") << ","
            << "\"delivery\":\""           << (_inputs[i]->offline() ? "offline" : "flowing") << "\","
            << "\"track_change_seq\":"    << effective_track_change_seq << ","
            << "\"capture_overruns\":"    << _inputs[i]->capture_overruns()   << ","
            << "\"capture_ring_drops\":"  << _inputs[i]->capture_ring_drops() << ","
            << "\"read_gap_max_us\":"     << _inputs[i]->read_gaps().max_us()  << ","
            << "\"late_reads\":"          << _inputs[i]->read_gaps().over()    << ","
            << "\"push_gap_max_us\":"     << _inputs[i]->push_gaps().max_us()  << ","
            << "\"late_pushes\":"         << _inputs[i]->push_gaps().over()    << ","
            << "\"hiss_reduction\":"      << (_inputs[i]->hiss_enabled() ? "true" : "false") << ","
            << "\"hiss_strength\":"       << _inputs[i]->hiss_strength()      << ","
            << "\"hiss_corner_hz\":"      << _inputs[i]->hiss_corner_hz()     << ","
            << "\"test_noise_dbfs\":"     << noise_json                       << ","
            << "\"vu_history\":{\"bin_ms\":100,\"latest_seq\":" << latest_seq << ",\"bins\":[";

        for (size_t j = 0; vu_history && j < vu.size(); ++j)
        {
            if (j > 0) oss << ",";
            oss << "{\"seq\":"  << vu[j].seq
                << ",\"l\":"    << vu[j].left_dbfs
                << ",\"r\":"    << vu[j].right_dbfs << "}";
        }

        oss << "]}}";
    }

    oss << "]}";
    return oss.str();
}


// ── Validation helpers ────────────────────────────────────────────────────────

// Return an error string describing why path is invalid as a FIFO path, or "".
static std::string validate_fifo_path(const std::string& path)
{
    if (path.empty())
        return "path is empty";

    if (path[0] != '/')
        return "path must be absolute (start with /)";

    // Reject traversal sequences.
    if (path.find("..") != std::string::npos)
        return "path must not contain ..";

    // Eagerly verify the path exists and is a named pipe.  This surfaces
    // misconfiguration at set_fifo time rather than silently on first write.
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
    {
        // Use strerror to distinguish ENOENT, EACCES, etc.
        return std::string("cannot stat path: ") + strerror(errno);
    }

    if (!S_ISFIFO(st.st_mode))
        return "path exists but is not a named pipe (FIFO)";

    if (access(path.c_str(), W_OK) != 0)
        return std::string("path is not writable: ") + strerror(errno);

    return "";
}

// Return an error string if path is invalid as a WAV dump output path, or "".
// overwrite: if false, rejects the call when a file already exists at path.
static std::string validate_dump_path(const std::string& path, bool overwrite)
{
    if (path.empty())
        return "path is empty";

    if (path[0] != '/')
        return "path must be absolute (start with /)";

    if (path.find("..") != std::string::npos)
        return "path must not contain ..";

    struct stat st;
    if (stat(path.c_str(), &st) == 0)
    {
        // Path already exists — must be a regular file.
        if (!S_ISREG(st.st_mode))
            return "path exists but is not a regular file";
        if (!overwrite)
            return "file already exists; use \"overwrite\":true to replace";
    }

    // Verify the parent directory is writable so the open() in start() will
    // not fail with EACCES.  rfind('/') always finds at least the leading '/'.
    std::string parent = path.substr(0, path.rfind('/'));
    if (parent.empty())
        parent = "/";
    if (access(parent.c_str(), W_OK) != 0)
        return std::string("parent directory is not writable: ") + strerror(errno);

    return "";
}

// ── API methods ───────────────────────────────────────────────────────────────

std::string AudioMonitor::api_list_devices()
{
    std::vector<AlsaDeviceInfo> devices = list_alsa_capture_devices();
    LOG_DEBUG("[monitor] list_devices returning %zu device(s)", devices.size());

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"list_devices\",\"ok\":true,\"devices\":[";

    for (size_t i = 0; i < devices.size(); ++i)
    {
        if (i > 0) oss << ",";
        oss << "{"
            << "\"hw\":\""   << json_escape(devices[i].hw_name)    << "\","
            << "\"card\":\""  << json_escape(devices[i].card_name)  << "\","
            << "\"name\":\""  << json_escape(devices[i].device_name) << "\""
            << "}";
    }

    oss << "]}";
    return oss.str();
}

std::string AudioMonitor::invalid_input_ack(const char* command)
{
    static const std::string kError =
        "input index must be 1 to " + std::to_string(NUM_INPUTS);
    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"" << command << "\","
        << "\"ok\":false,\"error\":\"" << kError << "\"}";
    return oss.str();
}

std::string AudioMonitor::api_configure_input(int input_index, const InputConfig& cfg)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] configure_input rejected for invalid input index %d", input_index);
        return invalid_input_ack("configure_input");
    }

    // Validate all supplied values before touching any channel state.
    std::string validation_error =
        validate_input_config(cfg, /*allow_any_device=*/_test_hooks_enabled);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] configure_input(%d) rejected: %s",
                 input_index, validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"configure_input\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    // configure() enforces the startup-only / runtime-tunable distinction.
    if (!ch->configure(cfg))
    {
        LOG_WARN("[monitor] configure_input(%d) rejected: stop input before changing device",
                 input_index);
        return "{\"type\":\"ack\",\"command\":\"configure_input\","
               "\"ok\":false,\"error\":\"stop the input before changing device\"}";
    }

    // DVR borrows this input's track-change / silence-timeout knobs;
    // a live change reaches the recording origin without a restart.
    _repeat_controller.note_input_config(
        input_index, cfg.track_change_silence_seconds, cfg.silence_seconds);

    LOG_INFO("[monitor] configure_input(%d) applied", input_index);

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"configure_input\","
        << "\"input\":" << input_index << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_fifo(const std::string& path)
{
    std::string validation_error = validate_fifo_path(path);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_fifo rejected: %s", validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_fifo\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    // The output thread owns the writer: it swaps the path in between blocks.
    {
        OutputCommand cmd;
        cmd.kind = OutputCommand::Kind::SetFifoPath;
        cmd.path = path;
        if (!_output_stage.post(cmd))
        {
            LOG_WARN("[monitor] set_fifo: the output thread did not take the change within 1 s");
            return "{\"type\":\"ack\",\"command\":\"set_fifo\","
                   "\"ok\":false,\"error\":\"output thread busy; try again\"}";
        }
    }

    LOG_INFO("[monitor] FIFO path set to '%s'", path.c_str());
    return "{\"type\":\"ack\",\"command\":\"set_fifo\",\"ok\":true}";
}

std::string AudioMonitor::api_start_input(int input_index)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] start_input rejected for invalid input index %d", input_index);
        return invalid_input_ack("start_input");
    }

    std::string start_error;
    const InputLifecycle::Result r =
        drive_input(input_index - 1, InputLifeEvent::CmdStart, &start_error);
    if (r.ack == InputLifeAck::AlreadyRunning || r.ack == InputLifeAck::NeedsStop)
    {
        LOG_WARN("[monitor] start_input(%d) rejected: input already started", input_index);
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"start_input\","
            << "\"input\":" << input_index << ","
            << "\"ok\":false,\"error\":"
            << (r.ack == InputLifeAck::AlreadyRunning
                    ? "\"input is already running\""
                    : "\"input stopped unexpectedly; call stop_input first\"")
            << "}";
        return oss.str();
    }

    const bool started = r.action == InputLifeAction::Start && r.action_ok;
    if (started)
        LOG_INFO("[monitor] start_input(%d) succeeded", input_index);
    else
        LOG_WARN("[monitor] start_input(%d) failed: %s",
                 input_index, start_error.empty() ? "failed to start input" : start_error.c_str());

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"start_input\","
        << "\"input\":" << input_index << ","
        << "\"ok\":" << (started ? "true" : "false");
    if (!started)
        oss << ",\"error\":\""
            << json_escape(start_error.empty() ? "failed to start input" : start_error)
            << "\"";
    oss << "}";
    return oss.str();
}

std::string AudioMonitor::api_stop_input(int input_index)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] stop_input rejected for invalid input index %d", input_index);
        return invalid_input_ack("stop_input");
    }

    const bool was_active =
        drive_input(input_index - 1, InputLifeEvent::CmdStop, nullptr).stop_was_active;

    LOG_INFO("[monitor] stop_input(%d) completed (was_active=%s)",
             input_index, was_active ? "true" : "false");

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"stop_input\","
        << "\"input\":" << input_index << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_allow_capture(int input_index, bool allow)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] set_allow_capture rejected for invalid input index %d", input_index);
        return invalid_input_ack("set_allow_capture");
    }

    // Only one input's OutputSource may be active on the output mixer at a
    // time (the mixer itself can run a brief two-source crossfade, but only
    // ever between replay and one live input -- never between two live
    // inputs). Enforce mutual exclusion here: enabling capture on one input
    // disables it on all others.
    //
    // Sequence for a handoff (allow == true):
    //   1. Read which other inputs, if any, are currently marked as the active
    //      writer.  This determines whether this call is a true handoff (a
    //      different source is taking over) or an idempotent reassertion of the
    //      already-active input.  Auto-trim must only be reset on a true handoff;
    //      resetting on an idempotent call would discard the trim learned for the
    //      session that is still running.
    //   2. Store _allow_capture = false on all other inputs.  Each input's own
    //      process thread re-checks this flag every block (sync_output_source()
    //      deactivates its source, deliver_output() stops pushing), so the
    //      outgoing input's audio stops reaching the mixer within one block of
    //      this store -- no mutex involved on that side.
    //   3. If this is a true handoff, have the output thread take the
    //      auto-trim between blocks (OutputStage::post()). apply(), and with
    //      it the trim's CAS update, runs on that thread only, so once the
    //      post returns no later block applies the stale negative trim.
    //   4. Enable the new input only after that, so its first block cannot
    //      be mixed before the trim reset has taken effect.
    //   5. Log both changes. No lock is shared with the output thread.
    if (allow)
    {
        // Step 1: detect a real handoff before mutating any state.
        bool is_handoff = false;
        for (int i = 0; i < NUM_INPUTS; ++i)
        {
            if (_inputs[i].get() != ch && _inputs[i]->allow_capture_enabled())
                is_handoff = true;
        }

        // Step 2: disable all other inputs.
        for (int i = 0; i < NUM_INPUTS; ++i)
        {
            if (_inputs[i].get() != ch)
                _inputs[i]->set_allow_capture(false);
        }

        // Steps 3-4: the trim reset on the output thread, then the new input.
        float previous_trim_db = 0.0f;
        if (is_handoff)
        {
            OutputCommand cmd;
            cmd.kind = OutputCommand::Kind::TakeAutoTrim;
            if (_output_stage.post(cmd))
                previous_trim_db = cmd.previous_trim_db;
            else
                LOG_WARN("[monitor] set_allow_capture: the output thread did not take the "
                         "trim reset within 1 s; the new input starts with the old trim");
        }
        ch->store_allow_capture(true);

        // Step 5: the log lines.
        if (is_handoff)
            OutputProcessor::log_auto_trim_reset(previous_trim_db);
        ch->log_allow_capture(true);
    }
    else
    {
        ch->set_allow_capture(false);
    }

    LOG_DEBUG("[monitor] set_allow_capture(%d, %s) applied",
              input_index, allow ? "true" : "false");

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_allow_capture\","
        << "\"input\":"  << input_index << ","
        << "\"allow\":"  << (allow ? "true" : "false") << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_eq(int input_index, const std::vector<EqBand>& bands)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] set_eq rejected for invalid input index %d", input_index);
        return invalid_input_ack("set_eq");
    }

    std::string validation_error = validate_eq_bands(bands, AudioMonitor::output_rate_hz());
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_eq(%d) rejected: %s",
                 input_index, validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_eq\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    ch->set_eq(bands);
    LOG_DEBUG("[monitor] set_eq(%d) applied %zu band(s)", input_index, bands.size());

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_eq\","
        << "\"input\":"        << input_index << ","
        << "\"bands_applied\":" << bands.size() << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_output_eq(const std::vector<EqBand>& bands)
{
    std::string validation_error = validate_eq_bands(bands, AudioMonitor::output_rate_hz());
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_output_eq rejected: %s", validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_output_eq\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    _output_processor.set_bands(bands, static_cast<float>(g_output_format.rate));
    LOG_DEBUG("[monitor] set_output_eq applied %zu band(s)", bands.size());

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_output_eq\","
        << "\"bands_applied\":" << bands.size() << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_output_gain(float gain_db)
{
    std::string validation_error = validate_output_gain_db(gain_db);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_output_gain rejected: %s", validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_output_gain\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    _output_processor.set_manual_gain(gain_db);

    OutputGainState gs = _output_processor.get_gain_state();
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"set_output_gain\","
        << "\"ok\":true,"
        << "\"output_gain_db\":"           << gs.manual_gain_db    << ","
        << "\"output_auto_trim_db\":"      << gs.auto_trim_db      << ","
        << "\"effective_output_gain_db\":" << gs.effective_gain_db << "}";
    return oss.str();
}

std::string AudioMonitor::api_set_output_auto_trim(bool enabled)
{
    _output_processor.set_auto_trim_enabled(enabled);

    // A block already being processed when auto-trim was switched off may
    // still have added a cut after the reset above. Taking the trim again on
    // the output thread, between blocks, makes the release certain.
    if (!enabled)
    {
        OutputCommand cmd;
        cmd.kind = OutputCommand::Kind::TakeAutoTrim;
        _output_stage.post(cmd);
    }

    OutputGainState gs = _output_processor.get_gain_state();
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"set_output_auto_trim\","
        << "\"ok\":true,"
        << "\"output_auto_trim_enabled\":"  << (gs.auto_trim_enabled ? "true" : "false") << ","
        << "\"output_auto_trim_db\":"       << gs.auto_trim_db      << ","
        << "\"effective_output_gain_db\":"  << gs.effective_gain_db << "}";
    return oss.str();
}

std::string AudioMonitor::api_set_gain(int input_index, float gain_db)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] set_gain rejected for invalid input index %d", input_index);
        return invalid_input_ack("set_gain");
    }

    std::string validation_error = validate_gain_db(gain_db);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_gain(%d) rejected: %s",
                 input_index, validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_gain\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    ch->set_gain(gain_db);
    LOG_DEBUG("[monitor] set_gain(%d) applied %.2f dB", input_index, gain_db);

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_gain\","
        << "\"input\":"   << input_index << ","
        << "\"gain_db\":" << gain_db     << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_hiss_reduction(int input_index, bool enabled, int strength)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] set_hiss_reduction rejected for invalid input index %d", input_index);
        return invalid_input_ack("set_hiss_reduction");
    }

    std::string validation_error = validate_hiss_strength(strength);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_hiss_reduction(%d) rejected: %s",
                 input_index, validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_hiss_reduction\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    ch->set_hiss_reduction(enabled, strength);

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_hiss_reduction\","
        << "\"input\":"    << input_index << ","
        << "\"enabled\":"  << (enabled ? "true" : "false") << ","
        << "\"strength\":" << strength << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_test_noise(int input_index, bool off, float level_dbfs)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] set_test_noise rejected for invalid input index %d", input_index);
        return invalid_input_ack("set_test_noise");
    }

    if (off)
    {
        ch->set_test_noise(false, ch->test_noise_dbfs());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_test_noise\","
            << "\"input\":" << input_index << ","
            << "\"off\":true,\"ok\":true}";
        return oss.str();
    }

    std::string validation_error = validate_test_noise_dbfs(level_dbfs);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] set_test_noise(%d) rejected: %s",
                 input_index, validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_test_noise\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    ch->set_test_noise(true, level_dbfs);

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_test_noise\","
        << "\"input\":"       << input_index << ","
        << "\"level_dbfs\":"  << level_dbfs  << ","
        << "\"ok\":true}";
    return oss.str();
}

std::string AudioMonitor::api_set_log_level(const std::string& level_text)
{
    MonitorLogLevel level;
    if (!parse_monitor_log_level(level_text, &level))
    {
        LOG_WARN("[monitor] set_log_level rejected: unsupported level %s",
                 level_text.empty() ? "<empty>" : level_text.c_str());
        return "{\"type\":\"ack\",\"command\":\"set_log_level\","
               "\"ok\":false,\"error\":\"unsupported log level\"}";
    }

    logger_set_level(level);
    LOG_INFO("[monitor] Log level changed to %s", protocol_log_level_name(level));

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"set_log_level\","
        << "\"ok\":true,"
        << "\"level\":\"" << protocol_log_level_name(level) << "\"}";
    return oss.str();
}


// ── api_get_id_snapshot ───────────────────────────────────────────────────────
//
// Copies up to max_seconds * ID_BUF_RATE frames from the rolling ID snapshot
// buffer into *binary_out and returns a JSON ack with metadata.
//
// On success the JSON line has "ok":true followed by raw binary data (s16le mono
// 16000 Hz) sent by handle_client().  On error the JSON line has "ok":false and
// no binary data follows.
//
std::string AudioMonitor::api_get_id_snapshot(int input_index, int max_seconds,
                                               std::vector<int16_t>* binary_out)
{
    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] get_id_snapshot rejected for invalid input index %d", input_index);
        return invalid_input_ack("get_id_snapshot");
    }

    // Clamp max_seconds to a sane range so the caller cannot request an
    // unbounded allocation.
    if (max_seconds < 1)  max_seconds = 1;
    if (max_seconds > 32) max_seconds = 32;

    unsigned max_frames = static_cast<unsigned>(max_seconds) * InputChannel::ID_BUF_RATE;

    binary_out->resize(max_frames);
    // Repeat-feature routing: while replay owns
    // this input's origin recording, serve the snapshot from ReplayEngine's
    // own 16 kHz tap instead of the (now-silent) InputChannel -- ID_BUF_RATE
    // matches between the two so max_frames needs no adjustment.
    unsigned frames = _repeat_controller.is_replay_sourcing_input(input_index)
        ? _repeat_controller.replay_get_id_snapshot(binary_out->data(), max_frames)
        : ch->get_id_snapshot(binary_out->data(), max_frames);
    binary_out->resize(frames);

    if (frames == 0)
    {
        LOG_DEBUG("[monitor] get_id_snapshot(%d) has no snapshot data", input_index);
        return "{\"type\":\"ack\",\"command\":\"get_id_snapshot\","
               "\"input\":"  + std::to_string(input_index) + ","
               "\"ok\":false,\"error\":\"no snapshot data available\"}";
    }

    LOG_DEBUG("[monitor] get_id_snapshot(%d) returning %u frame(s)", input_index, frames);

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"get_id_snapshot\","
        << "\"input\":"    << input_index   << ","
        << "\"ok\":true,"
        << "\"format\":\"s16le\","
        << "\"rate\":"     << InputChannel::ID_BUF_RATE << ","
        << "\"channels\":1,"
        << "\"frames\":"   << frames        << "}";
    return oss.str();
}


// ── api_start_output_dump ─────────────────────────────────────────────────────
//
// Validates path, then delegates to OutputDumpWriter::start().  The dump tap
// in InputChannel::process_thread_func() is gated by OutputDumpWriter::is_active(),
// so recording begins on the next processed audio block after this returns.
//
std::string AudioMonitor::api_start_output_dump(const std::string& path, bool overwrite)
{
    std::string validation_error = validate_dump_path(path, overwrite);
    if (!validation_error.empty())
    {
        LOG_WARN("[monitor] start_output_dump rejected: %s", validation_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"start_output_dump\","
            << "\"ok\":false,\"error\":\"" << json_escape(validation_error) << "\"}";
        return oss.str();
    }

    std::string start_error = _dump_writer.start(path, overwrite);
    if (!start_error.empty())
    {
        LOG_WARN("[monitor] start_output_dump failed: %s", start_error.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"start_output_dump\","
            << "\"ok\":false,\"error\":\"" << json_escape(start_error) << "\"}";
        return oss.str();
    }

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"start_output_dump\","
        << "\"ok\":true,"
        << "\"path\":\"" << json_escape(path) << "\"}";
    return oss.str();
}


// ── api_stop_output_dump ──────────────────────────────────────────────────────
//
// Signals OutputDumpWriter to stop, waits for the writer thread to drain and
// exit, patches the WAV header, and closes the file.  Returns a JSON ack
// with the final frame and drop counts regardless of whether a dump was active.
//
std::string AudioMonitor::api_stop_output_dump()
{
    bool was_active = false;
    _dump_writer.stop(&was_active);

    OutputDumpWriter::Status s = _dump_writer.get_status();

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"stop_output_dump\","
        << "\"ok\":true,"
        << "\"was_active\":"     << (was_active ? "true" : "false") << ","
        << "\"frames_written\":" << s.frames_written                << ","
        << "\"dropped_frames\":" << s.dropped_frames                << "}";
    return oss.str();
}


// ── api_set_repeat_enabled ────────────────────────────────────────────────────
//
// Repeat feature global enable + codec policy.
// A "live setter", not a debounced reload: takes effect immediately for the
// disable/free path and at the next capture session for the enable path
// (RepeatController::set_enabled()).
//
std::string AudioMonitor::api_set_repeat_enabled(bool enabled, const std::string& codec,
                                                  int target_minutes)
{
    std::string err = _repeat_controller.set_enabled(enabled, codec, target_minutes);
    if (!err.empty())
    {
        LOG_WARN("[monitor] set_repeat_enabled rejected: %s", err.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_repeat_enabled\","
            << "\"ok\":false,\"error\":\"" << json_escape(err) << "\"}";
        return oss.str();
    }

    LOG_INFO("[monitor] set_repeat_enabled(enabled=%s, codec=%s, target_minutes=%d) applied",
             enabled ? "true" : "false", codec.c_str(), target_minutes);
    return "{\"type\":\"ack\",\"command\":\"set_repeat_enabled\",\"ok\":true}";
}

std::string AudioMonitor::transport_ack_json(const char* command,
                                              const RepeatController::TransportAck& a)
{
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"" << command << "\","
        << "\"ok\":" << (a.ok ? "true" : "false") << ",";
    if (!a.ok)
        oss << "\"error\":\"" << json_escape(a.error) << "\",";
    oss << "\"state\":\"" << repeat_state_name(a.state) << "\","
        << "\"armed\":" << (a.armed ? "true" : "false") << ","
        << "\"position_seconds\":" << a.position_seconds << "}";
    return oss.str();
}

std::string AudioMonitor::api_set_repeat_armed(bool armed)
{
    auto a = _repeat_controller.set_armed(armed);
    LOG_INFO("[monitor] set_repeat_armed(armed=%s) applied", armed ? "true" : "false");
    return transport_ack_json("set_repeat_armed", a);
}

std::string AudioMonitor::api_repeat_stop()
{
    auto a = _repeat_controller.request_stop();
    LOG_INFO("[monitor] repeat_stop applied (state=%s, armed=%s)",
             repeat_state_name(a.state), a.armed ? "true" : "false");
    return transport_ack_json("repeat_stop", a);
}

std::string AudioMonitor::api_repeat_seek(double position_seconds)
{
    auto a = _repeat_controller.request_seek(position_seconds);
    if (!a.ok)
        LOG_INFO("[monitor] repeat_seek(%.1f) rejected: %s", position_seconds, a.error.c_str());
    else
        LOG_INFO("[monitor] repeat_seek(%.1f) applied (state=%s, armed=%s)",
                 position_seconds, repeat_state_name(a.state), a.armed ? "true" : "false");
    return transport_ack_json("repeat_seek", a);
}

std::string AudioMonitor::dvr_ack_json(const char* command,
                                       const RepeatController::DvrAck& a)
{
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"" << command << "\","
        << "\"ok\":" << (a.ok ? "true" : "false") << ",";
    if (!a.ok)
        oss << "\"error\":\"" << json_escape(a.error) << "\",";
    oss << "\"state\":\"" << a.state << "\","
        << "\"loop_mode\":\"" << a.loop_mode << "\","
        << "\"paused\":" << (a.paused ? "true" : "false") << ","
        << "\"live_mode\":\"" << a.live_mode << "\","
        << "\"position_seconds\":" << a.position_seconds << ","
        << "\"live_edge_seconds\":" << a.live_edge_seconds << "}";
    return oss.str();
}

std::string AudioMonitor::api_set_dvr_enabled(
    bool enabled, double max_recorded_silence_seconds,
    double auto_clear_seconds)
{
    std::string err = _repeat_controller.set_dvr_enabled(
        enabled, max_recorded_silence_seconds, auto_clear_seconds);
    if (!err.empty())
    {
        LOG_WARN("[monitor] set_dvr_enabled rejected: %s", err.c_str());
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"set_dvr_enabled\","
            << "\"ok\":false,\"error\":\"" << json_escape(err) << "\"}";
        return oss.str();
    }
    LOG_INFO("[monitor] set_dvr_enabled(enabled=%s) applied",
             enabled ? "true" : "false");
    return "{\"type\":\"ack\",\"command\":\"set_dvr_enabled\",\"ok\":true}";
}

std::string AudioMonitor::api_dvr_transport(const std::string& command,
                                            double position_seconds,
                                            double from_position_seconds)
{
    auto a = _repeat_controller.dvr_transport(command, position_seconds,
                                              from_position_seconds);
    LOG_INFO("[monitor] dvr_transport(%s) %s (state=%s pos=%.1f/%.1f)",
             command.c_str(), a.ok ? "applied" : a.error.c_str(),
             a.state.c_str(), a.position_seconds, a.live_edge_seconds);
    return dvr_ack_json("dvr_transport", a);
}

std::string AudioMonitor::api_dvr_loop(const std::string& mode)
{
    auto a = _repeat_controller.dvr_set_loop(mode);
    LOG_INFO("[monitor] dvr_loop(%s) %s (loop=%s)", mode.c_str(),
             a.ok ? "applied" : a.error.c_str(), a.loop_mode.c_str());
    return dvr_ack_json("dvr_loop", a);
}

std::string AudioMonitor::api_dvr_debug(const std::string& action,
                                        const std::string& name,
                                        const std::string& names_json)
{
    auto a = _repeat_controller.dvr_debug(action, name, names_json);
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1);
    oss << "{\"type\":\"ack\",\"command\":\"dvr_debug\",\"ok\":"
        << (a.ok ? "true" : "false") << ",";
    if (!a.ok)
        oss << "\"error\":\"" << json_escape(a.error) << "\",";
    oss << "\"names\":[";
    bool first = true;
    for (const auto& item : a.names)
    {
        if (!first)
            oss << ",";
        first = false;
        oss << "\"" << json_escape(item) << "\"";
    }
    oss << "],\"names_json\":\"" << json_escape(a.names_json) << "\""
        << ",\"paused\":" << (a.paused ? "true" : "false")
        << ",\"audio_bytes\":" << a.audio_bytes
        << ",\"position_seconds\":" << a.position_seconds
        << ",\"live_edge_seconds\":" << a.live_edge_seconds << "}";
    return oss.str();
}

std::string AudioMonitor::api_get_dvr_track_snapshot(
    double start_seconds, int max_seconds,
    std::vector<int16_t>* binary_out)
{
    max_seconds = std::clamp(max_seconds, 1, 32);
    const unsigned max_frames =
        static_cast<unsigned>(max_seconds) * InputChannel::ID_BUF_RATE;
    binary_out->assign(max_frames, 0);
    const unsigned frames = _repeat_controller.dvr_track_snapshot(
        start_seconds, max_frames, binary_out->data());
    binary_out->resize(frames);
    if (frames == 0)
    {
        return "{\"type\":\"ack\",\"command\":\"get_dvr_segment_snapshot\","
               "\"ok\":false,\"error\":\"no segment audio available\"}";
    }
    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"get_dvr_segment_snapshot\","
        << "\"ok\":true,"
        << "\"format\":\"s16le\","
        << "\"rate\":"   << InputChannel::ID_BUF_RATE << ","
        << "\"channels\":1,"
        << "\"frames\":" << frames << "}";
    return oss.str();
}

std::string AudioMonitor::api_debug_fail_input(int input_index)
{
    if (!_test_hooks_enabled)
    {
        LOG_WARN("[monitor] debug_fail_input rejected: test hooks not enabled");
        return "{\"type\":\"ack\",\"command\":\"debug_fail_input\","
               "\"ok\":false,\"error\":\"test hooks not enabled\"}";
    }

    InputChannel* ch = get_input(input_index);
    if (!ch)
    {
        LOG_WARN("[monitor] debug_fail_input rejected for invalid input index %d", input_index);
        return invalid_input_ack("debug_fail_input");
    }

    ch->debug_inject_capture_failure();
    LOG_WARN("[monitor] [test-hooks] debug_fail_input(%d): injection armed", input_index);

    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"debug_fail_input\","
        << "\"input\":" << input_index << ",\"ok\":true}";
    return oss.str();
}

#ifdef AUTOSTREAM_REPEAT_TEST_HOOKS
std::string AudioMonitor::api_debug_dump_repeat_buffer(const std::string& path)
{
    std::string err = _repeat_controller.debug_dump_buffer(path);
    if (!err.empty())
    {
        std::ostringstream oss;
        oss << "{\"type\":\"ack\",\"command\":\"debug_dump_repeat_buffer\","
            << "\"ok\":false,\"error\":\"" << json_escape(err) << "\"}";
        return oss.str();
    }
    std::ostringstream oss;
    oss << "{\"type\":\"ack\",\"command\":\"debug_dump_repeat_buffer\","
        << "\"ok\":true,\"path\":\"" << json_escape(path) << "\"}";
    return oss.str();
}
#endif


// =============================================================================
// main
// =============================================================================

int main(int argc, char* argv[])
{
    // Parse command-line arguments.
    // Usage: autostream_monitor [--socket PATH] [--log-level LEVEL] [--test-hooks]
    //                            [--compatible] [--src LEVEL]
    std::string socket_path = "/tmp/autostream_monitor.sock";
    std::string log_level_arg;
    std::string src_arg;
    bool test_hooks_enabled = false;
    bool pin_src_ratio      = false;
    bool compatible_mode    = false;

    for (int i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc)
        {
            socket_path = argv[++i];
        }
        else if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc)
        {
            log_level_arg = argv[++i];
        }
        else if (strcmp(argv[i], "--test-hooks") == 0)
        {
            // Test-only: enables the debug_fail_input socket command (see
            // AudioMonitor::api_debug_fail_input()). Never set by
            // autostream_install.sh's production systemd unit -- only by
            // dev/test harnesses running a standalone daemon instance.
            test_hooks_enabled = true;
        }
        else if (strcmp(argv[i], "--test-pin-src-ratio") == 0)
        {
            // Test-only (requires --test-hooks, enforced below): pins the SRC
            // ratio to the nominal value so the audio pipeline is a pure
            // function of the input samples -- the determinism the
            // golden-reference byte-compare gate depends on (see
            // g_test_pin_src_ratio in autostream_monitor_dsp.cpp).
            pin_src_ratio = true;
        }
        else if (strcmp(argv[i], "--compatible") == 0)
        {
            // Output the FIFO as 44.1kHz/16-bit stereo instead of the native
            // 48kHz/32-bit stream, for stock (upstream) OwnTone and pre-48k
            // owntone-mini builds whose named-pipe input is fixed at 44.1k/16
            // and cannot be reconfigured. See the interim-guard note below.
            compatible_mode = true;
        }
        else if (strcmp(argv[i], "--src") == 0 && i + 1 < argc)
        {
            // Validated below, after logger_init() so the invalid-value
            // WARN actually reaches the log sink; an unparseable value
            // fails open to auto-detect rather than exiting (see below) --
            // unlike an unrecognised flag, which still exits with usage.
            src_arg = argv[++i];
        }
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)
        {
            fputs(monitor_help_text(socket_path).c_str(), stdout);
            return 0;
        }
        else
        {
            // Direct fprintf(stderr, ...) is fine here: this runs before
            // logger_init() (no logging thread exists yet) and the process
            // exits immediately after, so there is no daemon-lifetime lock
            // contention risk (all logger_log()/LOG_* call sites during
            // actual daemon operation route through the bounded queue
            // instead).
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            return 1;
        }
    }

    MonitorLogLevel log_level = MonitorLogLevel::Warn;
    if (!log_level_arg.empty())
    {
        if (!parse_monitor_log_level(log_level_arg, &log_level))
        {
            // Also pre-logger_init(); see comment above on the sibling
            // fprintf(stderr, ...) a few lines up.
            fprintf(stderr, "Invalid --log-level value: %s\n", log_level_arg.c_str());
            return 1;
        }
    }

    logger_init(log_level);

    // Install signal handlers so we shut down cleanly on Ctrl-C or systemd stop.
    // sigaction() is used instead of signal() for deterministic behaviour:
    // signal() has implementation-defined SA_RESETHAND/SA_RESTART semantics,
    // while sigaction() lets us specify them explicitly.  SA_RESTART causes
    // the kernel to restart interrupted syscalls where possible (e.g. ALSA
    // reads), avoiding spurious EINTR errors in normal operation.
    {
        struct sigaction sa;
        sa.sa_handler = signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        sigaction(SIGINT,  &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
    }

    // SIGPIPE would terminate the process if writing to a broken pipe (e.g. the
    // FIFO has no reader).  We handle that in FifoWriter::write() instead.
    {
        struct sigaction sa_ign;
        sa_ign.sa_handler = SIG_IGN;
        sigemptyset(&sa_ign.sa_mask);
        sa_ign.sa_flags = 0;
        sigaction(SIGPIPE, &sa_ign, nullptr);
    }

    LOG_INFO("[monitor] autostream_monitor starting (socket: %s)",
             socket_path.c_str());
    LOG_INFO("[monitor] Log level set to %s (%s)",
             protocol_log_level_name(log_level),
             log_level_arg.empty() ? "default" : "command line");

    // Resolve the SRC quality tier: --src override if given and valid,
    // otherwise CPU-part auto-detect. An invalid --src value fails open to
    // auto-detect (with a WARN) rather than exiting -- the appliance must
    // not stay down because of a bad env file (see the parse_src_quality_
    // tier() doc comment in autostream_monitor_utils.h). Unknown *flags*
    // still exit with usage above; this is validation of a flag's *value*.
    SrcQualityTier  src_tier;
    SrcQualitySource src_source;
    std::string     src_auto_label;
    if (!src_arg.empty() && parse_src_quality_tier(src_arg, &src_tier))
    {
        src_source = SrcQualitySource::Flag;
    }
    else
    {
        if (!src_arg.empty())
        {
            LOG_WARN("[monitor] Invalid --src value '%s' (expected fast|medium|best); "
                      "falling back to CPU auto-detect", src_arg.c_str());
        }
        SrcAutoDetectResult detected = detect_src_tier_from_proc_cpuinfo();
        src_tier       = detected.tier;
        src_source     = SrcQualitySource::Auto;
        src_auto_label = detected.label;
    }

    if (src_source == SrcQualitySource::Flag)
    {
        LOG_INFO("[monitor] SRC quality: %s (--src override)",
                 src_quality_tier_name(src_tier));
    }
    else
    {
        LOG_INFO("[monitor] SRC quality: %s (auto: %s)",
                 src_quality_tier_name(src_tier), src_auto_label.c_str());
    }

    if (test_hooks_enabled)
        LOG_WARN("[monitor] --test-hooks enabled: debug_fail_input is active (dev/test only)");

    if (pin_src_ratio)
    {
        if (!test_hooks_enabled)
        {
            fprintf(stderr, "--test-pin-src-ratio requires --test-hooks\n");
            // The async logger thread is already running by this point;
            // shut it down before returning or its joinable
            // std::thread member terminates the process from a global
            // destructor.
            logger_shutdown();
            return 1;
        }
        // Set before AudioMonitor exists (so before any thread can call
        // RateEstimator::feed()); read-only from here on.
        g_test_pin_src_ratio = true;
        LOG_WARN("[monitor] --test-pin-src-ratio enabled: rate-drift correction "
                 "is OFF, SRC ratio pinned to nominal (golden-run determinism, "
                 "dev/test only)");
    }

    // Publish the process-wide output format descriptor. Written here,
    // strictly before AudioMonitor (and therefore every capture/process/
    // control/repeat thread) is constructed below -- the same publication
    // argument as g_test_pin_src_ratio above (see g_output_format's doc
    // comment in autostream_monitor_utils.h). Default-constructed
    // g_output_format is already native (48000/32/2), so the else branch is
    // a no-op left implicit.
    if (compatible_mode)
    {
        g_output_format.rate     = 44100;
        g_output_format.bits     = 16;
        g_output_format.channels = 2;
        g_output_format.mode     = OutputFormatMode::Compatible;
        LOG_WARN("[monitor] --compatible enabled: FIFO output format is "
                 "44100 Hz / 16-bit / stereo (native default is 48000 Hz / "
                 "32-bit)");
    }

    // Publish the process-wide SRC quality state -- same publication
    // argument as g_output_format immediately above: written here, strictly
    // before AudioMonitor (and therefore InputChannel::start()'s src_new()
    // call) exists, then read-only for the rest of the process.
    g_src_quality.tier   = src_tier;
    g_src_quality.source = src_source;

    // Lock this process's memory before AudioMonitor (and therefore any
    // capture/process/control/repeat thread, and the repeat arena those
    // threads fill) is constructed below, so nothing the daemon touches
    // from this point on can be paged out from under it. MCL_ONFAULT locks
    // a page only once something actually touches it, so the cost tracks
    // the working set actually in use rather than every mapped page (e.g.
    // the unused parts of shared libraries stay unlocked); MCL_FUTURE
    // extends that to allocations made after this call, which is what
    // covers the arena as it is built. This is the only way to keep the
    // real-time capture path off the page-fault path under memory
    // pressure -- memory cgroup limits are not relied on here.
#ifdef MCL_ONFAULT
    if (mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) == 0)
    {
        record_memory_locked(true);
        LOG_INFO("[monitor] Process memory locked (mlockall MCL_CURRENT|MCL_FUTURE|MCL_ONFAULT)");
    }
    else
    {
        LOG_WARN("[monitor] mlockall failed: %s; continuing unlocked", strerror(errno));
    }
#else
    LOG_WARN("[monitor] MCL_ONFAULT not available on this platform; continuing unlocked");
#endif

    AudioMonitor monitor(socket_path, test_hooks_enabled);
    const bool ran = monitor.run();
    logger_shutdown();

    // 1 when the control socket could not start (another monitor holds it,
    // or the path is not writable): systemd's Restart=on-failure retries.
    return ran ? 0 : 1;
}

#include "safebox/process_launcher.hpp"

#include <chrono>
#include <cstdio>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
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
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " [--timeout-ms N] [--max-output-bytes N] [--cwd DIR]"
              << " [--env KEY=VALUE]... -- <executable> [args...]\n";
}

bool parse_positive_int(const char* s, std::size_t& out) {
    try {
        std::size_t pos = 0;
        unsigned long long val = std::stoull(s, &pos);
        if (pos == 0 || s[pos] != '\0' || val == 0) {
            return false;
        }
        out = static_cast<std::size_t>(val);
        return true;
    } catch (...) {
        return false;
    }
}

void print_result_json(const safebox::LaunchResult& res) {
    std::cout << "{\n"
              << "  \"ok\": " << (res.ok() ? "true" : "false") << ",\n"
              << "  \"error\": \"" << json_escape(res.error_message) << "\",\n"
              << "  \"exited\": " << (res.exited ? "true" : "false") << ",\n"
              << "  \"exit_code\": " << res.exit_code << ",\n"
              << "  \"signaled\": " << (res.signaled ? "true" : "false") << ",\n"
              << "  \"term_signal\": " << res.term_signal << ",\n"
              << "  \"timed_out\": " << (res.timed_out ? "true" : "false") << ",\n"
              << "  \"elapsed_ms\": " << res.elapsed.count() << ",\n"
              << "  \"stdout_truncated\": " << (res.stdout_truncated ? "true" : "false") << ",\n"
              << "  \"stderr_truncated\": " << (res.stderr_truncated ? "true" : "false") << ",\n"
              << "  \"stdout\": \"" << json_escape(res.stdout_data) << "\",\n"
              << "  \"stderr\": \"" << json_escape(res.stderr_data) << "\",\n"
              << "  \"isolation\": {\n"
              << "    \"user_ns\": false,\n"
              << "    \"mount_ns\": false,\n"
              << "    \"pid_ns\": false,\n"
              << "    \"net_ns\": false,\n"
              << "    \"landlock\": false,\n"
              << "    \"seccomp\": false\n"
              << "  }\n"
              << "}\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    safebox::LaunchConfig config;
    // Minimal sanitized default environment: never inherit host credentials.
    config.env = {
        "PATH=/usr/local/bin:/usr/bin:/bin",
        "LANG=C.UTF-8",
        "PYTHONDONTWRITEBYTECODE=1",
        "PYTHONNOUSERSITE=1",
    };

    int cmd_start = -1;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--") {
            cmd_start = i + 1;
            break;
        }
        if (arg == "--timeout-ms" && i + 1 < argc) {
            std::size_t ms = 0;
            if (!parse_positive_int(argv[++i], ms)) {
                std::cerr << "Invalid --timeout-ms value\n";
                return 2;
            }
            config.timeout = std::chrono::milliseconds(static_cast<std::int64_t>(ms));
        } else if (arg == "--max-output-bytes" && i + 1 < argc) {
            std::size_t limit = 0;
            if (!parse_positive_int(argv[++i], limit)) {
                std::cerr << "Invalid --max-output-bytes value\n";
                return 2;
            }
            config.max_output_bytes = limit;
        } else if (arg == "--cwd" && i + 1 < argc) {
            config.working_directory = argv[++i];
        } else if (arg == "--env" && i + 1 < argc) {
            config.env.emplace_back(argv[++i]);
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (cmd_start < 0 || cmd_start >= argc) {
        print_usage(argv[0]);
        return 2;
    }

    config.executable = argv[cmd_start];
    for (int i = cmd_start + 1; i < argc; ++i) {
        config.args.emplace_back(argv[i]);
    }

    std::cerr << "[safebox-run] WARNING: Step 2 launcher only — isolation is NOT enabled yet.\n";

    safebox::LaunchResult result = safebox::run_process(config);
    print_result_json(result);

    if (!result.ok()) {
        return 125;
    }
    if (result.timed_out) {
        return 124;
    }
    if (result.signaled) {
        return 128 + result.term_signal;
    }
    return result.exit_code;
}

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

bool parse_pair(const char* s, std::string& left, std::string& right) {
    std::string_view sv(s);
    const auto sep = sv.find(':');
    if (sep == std::string_view::npos || sep == 0 || sep + 1 >= sv.size()) {
        return false;
    }
    left = std::string(sv.substr(0, sep));
    right = std::string(sv.substr(sep + 1));
    return true;
}

void print_usage(const char* prog) {
    std::cerr << "Usage: " << prog
              << " [--timeout-ms N] [--max-output-bytes N] [--cwd DIR]"
              << " [--env KEY=VALUE]... [--user-ns]"
              << " [--user-ns-uid N] [--user-ns-gid N]"
              << " [--user-ns-host-uid N] [--user-ns-host-gid N]"
              << " [--mount-ns] [--mount-tmpfs DIR] [--pid-ns] [--net-ns]"
              << " [--rootfs] [--rootfs-staging-parent DIR]"
              << " [--rootfs-bind-ro SRC:DST] [--rootfs-bind-rx SRC:DST]"
              << " [--rootfs-bind-rw SRC:DST] [--rootfs-bind-rwx SRC:DST]"
              << " [--rootfs-symlink LINK:TARGET]"
              << " [--rootfs-root-size-mb N] [--rootfs-tmp-size-mb N]"
              << " [--rootfs-no-tmp] [--rootfs-no-proc] [--rootfs-no-dev] [--rootfs-run]"
              << " [--landlock] [--landlock-ro PATH] [--landlock-rw PATH]"
              << " [--landlock-rx PATH] [--landlock-rwx PATH]"
              << " [--landlock-min-abi N]"
              << " [--seccomp] [--seccomp-profile default|disabled]"
              << " [--cgroups] [--require-cgroups] [--cgroup-parent PATH]"
              << " [--rlimits] [--require-rlimits]"
              << " [--cpu-seconds N] [--cpu-quota-us N] [--cpu-period-us N]"
              << " [--memory-bytes N] [--memory-swap-bytes N] [--address-space-bytes N]"
              << " [--max-pids N] [--rlimit-nproc N] [--max-open-files N]"
              << " [--max-file-size-bytes N] [--max-core-bytes N]"
              << " -- <executable> [args...]\n";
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

bool parse_nonneg_id(const char* s, unsigned int& out) {
    if (s == nullptr || *s == '\0' || *s == '-' || *s == '+') {
        return false;
    }
    try {
        std::size_t pos = 0;
        unsigned long long val = std::stoull(s, &pos);
        if (pos == 0 || s[pos] != '\0' || val > 0xFFFFFFFFULL) {
            return false;
        }
        out = static_cast<unsigned int>(val);
        return true;
    } catch (...) {
        return false;
    }
}

bool parse_u64(const char* s, std::uint64_t& out) {
    if (s == nullptr || *s == '\0' || *s == '-' || *s == '+') {
        return false;
    }
    try {
        std::size_t pos = 0;
        unsigned long long val = std::stoull(s, &pos);
        if (pos == 0 || s[pos] != '\0') {
            return false;
        }
        out = static_cast<std::uint64_t>(val);
        return true;
    } catch (...) {
        return false;
    }
}

void print_result_json(const safebox::LaunchResult& res) {
    const auto& r = res.resources;
    std::cout << "{\n"
              << "  \"ok\": " << (res.ok() ? "true" : "false") << ",\n"
              << "  \"error\": \"" << json_escape(res.error_message) << "\",\n"
              << "  \"child_pid\": " << res.child_pid << ",\n"
              << "  \"landlock_abi\": " << res.landlock_abi << ",\n"
              << "  \"rootfs_staging_dir\": \"" << json_escape(res.rootfs_staging_dir) << "\",\n"
              << "  \"rootfs_staging_cleaned_up\": " << (res.rootfs_staging_cleaned_up ? "true" : "false") << ",\n"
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
              << "    \"user_ns\": " << (res.isolation.user_ns ? "true" : "false") << ",\n"
              << "    \"mount_ns\": " << (res.isolation.mount_ns ? "true" : "false") << ",\n"
              << "    \"pid_ns\": " << (res.isolation.pid_ns ? "true" : "false") << ",\n"
              << "    \"net_ns\": " << (res.isolation.net_ns ? "true" : "false") << ",\n"
              << "    \"rootfs\": " << (res.isolation.rootfs ? "true" : "false") << ",\n"
              << "    \"landlock\": " << (res.isolation.landlock ? "true" : "false") << ",\n"
              << "    \"seccomp\": " << (res.isolation.seccomp ? "true" : "false") << ",\n"
              << "    \"cgroups\": " << (res.isolation.cgroups ? "true" : "false") << ",\n"
              << "    \"rlimits\": " << (res.isolation.rlimits ? "true" : "false") << "\n"
              << "  },\n"
              << "  \"resources\": {\n"
              << "    \"cgroup_v2_mounted\": " << (r.cgroup_v2_mounted ? "true" : "false") << ",\n"
              << "    \"cgroup_delegated\": " << (r.cgroup_delegated ? "true" : "false") << ",\n"
              << "    \"cgroup_parent\": \"" << json_escape(r.cgroup_parent) << "\",\n"
              << "    \"cgroup_path\": \"" << json_escape(r.cgroup_path) << "\",\n"
              << "    \"cgroup_controllers\": \"" << json_escape(r.cgroup_controllers) << "\",\n"
              << "    \"cgroup_kill_available\": " << (r.cgroup_kill_available ? "true" : "false") << ",\n"
              << "    \"cgroup_kill_used\": " << (r.cgroup_kill_used ? "true" : "false") << ",\n"
              << "    \"cgroup_cleaned_up\": " << (r.cgroup_cleaned_up ? "true" : "false") << ",\n"
              << "    \"cgroup_unavailable_reason\": \"" << json_escape(r.cgroup_unavailable_reason) << "\",\n"
              << "    \"limits\": {\n"
              << "      \"cgroup_cpu_max\": \"" << safebox::limit_state_name(r.cgroup_cpu_max) << "\",\n"
              << "      \"cgroup_memory_max\": \"" << safebox::limit_state_name(r.cgroup_memory_max) << "\",\n"
              << "      \"cgroup_memory_swap_max\": \"" << safebox::limit_state_name(r.cgroup_memory_swap_max) << "\",\n"
              << "      \"cgroup_pids_max\": \"" << safebox::limit_state_name(r.cgroup_pids_max) << "\",\n"
              << "      \"rlimit_cpu\": \"" << safebox::limit_state_name(r.rlimit_cpu) << "\",\n"
              << "      \"rlimit_as\": \"" << safebox::limit_state_name(r.rlimit_as) << "\",\n"
              << "      \"rlimit_nofile\": \"" << safebox::limit_state_name(r.rlimit_nofile) << "\",\n"
              << "      \"rlimit_fsize\": \"" << safebox::limit_state_name(r.rlimit_fsize) << "\",\n"
              << "      \"rlimit_core\": \"" << safebox::limit_state_name(r.rlimit_core) << "\",\n"
              << "      \"rlimit_nproc\": \"" << safebox::limit_state_name(r.rlimit_nproc) << "\"\n"
              << "    },\n"
              << "    \"telemetry\": {\n"
              << "      \"oom_killed\": " << (r.oom_killed ? "true" : "false") << ",\n"
              << "      \"pids_max_hit\": " << (r.pids_max_hit ? "true" : "false") << ",\n"
              << "      \"memory_peak_bytes\": " << r.memory_peak_bytes << ",\n"
              << "      \"pids_peak\": " << r.pids_peak << ",\n"
              << "      \"cpu_usage_usec\": " << r.cpu_usage_usec << "\n"
              << "    },\n"
              << "    \"warnings\": [";
    for (std::size_t i = 0; i < r.warnings.size(); ++i) {
        if (i > 0) std::cout << ", ";
        std::cout << "\"" << json_escape(r.warnings[i]) << "\"";
    }
    std::cout << "]\n"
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
        } else if (arg == "--user-ns") {
            config.enable_user_ns = true;
        } else if (arg == "--user-ns-uid" && i + 1 < argc) {
            unsigned int id = 0;
            if (!parse_nonneg_id(argv[++i], id)) {
                std::cerr << "Invalid --user-ns-uid value\n";
                return 2;
            }
            config.user_ns_uid = static_cast<uid_t>(id);
        } else if (arg == "--user-ns-gid" && i + 1 < argc) {
            unsigned int id = 0;
            if (!parse_nonneg_id(argv[++i], id)) {
                std::cerr << "Invalid --user-ns-gid value\n";
                return 2;
            }
            config.user_ns_gid = static_cast<gid_t>(id);
        } else if (arg == "--user-ns-host-uid" && i + 1 < argc) {
            unsigned int id = 0;
            if (!parse_nonneg_id(argv[++i], id)) {
                std::cerr << "Invalid --user-ns-host-uid value\n";
                return 2;
            }
            config.user_ns_host_uid = static_cast<uid_t>(id);
        } else if (arg == "--user-ns-host-gid" && i + 1 < argc) {
            unsigned int id = 0;
            if (!parse_nonneg_id(argv[++i], id)) {
                std::cerr << "Invalid --user-ns-host-gid value\n";
                return 2;
            }
            config.user_ns_host_gid = static_cast<gid_t>(id);
        } else if (arg == "--mount-ns") {
            config.enable_mount_ns = true;
        } else if (arg == "--mount-tmpfs" && i + 1 < argc) {
            config.mount_tmpfs_target = argv[++i];
        } else if (arg == "--pid-ns") {
            config.enable_pid_ns = true;
        } else if (arg == "--net-ns") {
            config.enable_net_ns = true;
        } else if (arg == "--rootfs") {
            config.rootfs.enabled = true;
        } else if (arg == "--rootfs-staging-parent" && i + 1 < argc) {
            config.rootfs.enabled = true;
            config.rootfs.staging_parent = argv[++i];
        } else if ((arg == "--rootfs-bind-ro" || arg == "--rootfs-bind-rx" ||
                    arg == "--rootfs-bind-rw" || arg == "--rootfs-bind-rwx") &&
                   i + 1 < argc) {
            std::string src, dst;
            if (!parse_pair(argv[++i], src, dst)) {
                std::cerr << "Invalid " << arg << " value (expected SRC:DST)\n";
                return 2;
            }
            config.rootfs.enabled = true;
            const bool writable = (arg == "--rootfs-bind-rw" || arg == "--rootfs-bind-rwx");
            const bool allow_exec = (arg == "--rootfs-bind-rx" || arg == "--rootfs-bind-rwx");
            config.rootfs.mounts.push_back({std::move(src), std::move(dst), writable, allow_exec, false});
        } else if (arg == "--rootfs-symlink" && i + 1 < argc) {
            std::string link_path, target;
            if (!parse_pair(argv[++i], link_path, target)) {
                std::cerr << "Invalid --rootfs-symlink value (expected LINK:TARGET)\n";
                return 2;
            }
            config.rootfs.enabled = true;
            config.rootfs.symlinks.push_back({std::move(link_path), std::move(target)});
        } else if (arg == "--rootfs-root-size-mb" && i + 1 < argc) {
            std::size_t mb = 0;
            if (!parse_positive_int(argv[++i], mb)) {
                std::cerr << "Invalid --rootfs-root-size-mb value\n";
                return 2;
            }
            config.rootfs.enabled = true;
            config.rootfs.root_size_mb = mb;
        } else if (arg == "--rootfs-tmp-size-mb" && i + 1 < argc) {
            std::size_t mb = 0;
            if (!parse_positive_int(argv[++i], mb)) {
                std::cerr << "Invalid --rootfs-tmp-size-mb value\n";
                return 2;
            }
            config.rootfs.enabled = true;
            config.rootfs.tmp_size_mb = mb;
        } else if (arg == "--rootfs-no-tmp") {
            config.rootfs.mount_tmp = false;
        } else if (arg == "--rootfs-no-proc") {
            config.rootfs.mount_proc = false;
        } else if (arg == "--rootfs-no-dev") {
            config.rootfs.mount_dev = false;
        } else if (arg == "--rootfs-run") {
            config.rootfs.mount_run = true;
        } else if (arg == "--landlock") {
            config.landlock.enabled = true;
        } else if (arg == "--landlock-ro" && i + 1 < argc) {
            config.landlock.enabled = true;
            config.landlock.rules.push_back({argv[++i], true, false, false});
        } else if (arg == "--landlock-rw" && i + 1 < argc) {
            config.landlock.enabled = true;
            config.landlock.rules.push_back({argv[++i], true, true, false});
        } else if (arg == "--landlock-rx" && i + 1 < argc) {
            config.landlock.enabled = true;
            config.landlock.rules.push_back({argv[++i], true, false, true});
        } else if (arg == "--landlock-rwx" && i + 1 < argc) {
            config.landlock.enabled = true;
            config.landlock.rules.push_back({argv[++i], true, true, true});
        } else if (arg == "--landlock-min-abi" && i + 1 < argc) {
            std::size_t abi = 0;
            if (!parse_positive_int(argv[++i], abi)) {
                std::cerr << "Invalid --landlock-min-abi value\n";
                return 2;
            }
            config.landlock.enabled = true;
            config.landlock.min_abi_version = static_cast<int>(abi);
        } else if (arg == "--seccomp") {
            config.seccomp.profile = safebox::SeccompProfile::Default;
        } else if (arg == "--seccomp-profile" && i + 1 < argc) {
            std::string_view profile = argv[++i];
            if (profile == "default") {
                config.seccomp.profile = safebox::SeccompProfile::Default;
            } else if (profile == "disabled") {
                config.seccomp.profile = safebox::SeccompProfile::Disabled;
            } else {
                std::cerr << "Unknown --seccomp-profile value: " << profile << "\n";
                return 2;
            }
        } else if (arg == "--cgroups") {
            config.resources.enable_cgroups = true;
        } else if (arg == "--require-cgroups") {
            config.resources.enable_cgroups = true;
            config.resources.require_cgroups = true;
        } else if (arg == "--cgroup-parent" && i + 1 < argc) {
            config.resources.cgroup_parent = argv[++i];
            config.resources.enable_cgroups = true;
        } else if (arg == "--rlimits") {
            config.resources.enable_rlimits = true;
        } else if (arg == "--require-rlimits") {
            config.resources.enable_rlimits = true;
            config.resources.require_rlimits = true;
        } else if (arg == "--cpu-seconds" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --cpu-seconds value\n";
                return 2;
            }
            config.resources.enable_rlimits = true;
            config.resources.cpu_seconds = val;
        } else if (arg == "--cpu-quota-us" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --cpu-quota-us value\n";
                return 2;
            }
            config.resources.enable_cgroups = true;
            config.resources.cpu_quota_us = val;
        } else if (arg == "--cpu-period-us" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --cpu-period-us value\n";
                return 2;
            }
            config.resources.cpu_period_us = val;
        } else if (arg == "--memory-bytes" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --memory-bytes value\n";
                return 2;
            }
            config.resources.enable_cgroups = true;
            config.resources.memory_bytes = val;
        } else if (arg == "--memory-swap-bytes" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --memory-swap-bytes value\n";
                return 2;
            }
            config.resources.enable_cgroups = true;
            config.resources.memory_swap_bytes = val;
        } else if (arg == "--address-space-bytes" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --address-space-bytes value\n";
                return 2;
            }
            config.resources.enable_rlimits = true;
            config.resources.address_space_bytes = val;
        } else if (arg == "--max-pids" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --max-pids value\n";
                return 2;
            }
            config.resources.enable_cgroups = true;
            config.resources.max_pids = val;
        } else if (arg == "--rlimit-nproc" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --rlimit-nproc value\n";
                return 2;
            }
            config.resources.enable_rlimits = true;
            config.resources.rlimit_nproc = val;
        } else if (arg == "--max-open-files" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --max-open-files value\n";
                return 2;
            }
            config.resources.enable_rlimits = true;
            config.resources.max_open_files = val;
        } else if (arg == "--max-file-size-bytes" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --max-file-size-bytes value\n";
                return 2;
            }
            config.resources.enable_rlimits = true;
            config.resources.max_file_size_bytes = val;
        } else if (arg == "--max-core-bytes" && i + 1 < argc) {
            std::uint64_t val = 0;
            if (!parse_u64(argv[++i], val)) {
                std::cerr << "Invalid --max-core-bytes value\n";
                return 2;
            }
            config.resources.enable_rlimits = true;
            config.resources.max_core_bytes = val;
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

    if (config.enable_user_ns || config.enable_mount_ns || config.enable_pid_ns ||
        config.enable_net_ns || config.rootfs.enabled || config.landlock.enabled ||
        config.seccomp.enabled() || config.resources.enable_cgroups ||
        config.resources.enable_rlimits) {
        std::string requested;
        auto append = [&](std::string_view name) {
            if (!requested.empty()) {
                requested += " + ";
            }
            requested += name;
        };
        if (config.enable_user_ns) append("user_ns");
        if (config.enable_mount_ns) append("mount_ns");
        if (config.enable_pid_ns) append("pid_ns");
        if (config.enable_net_ns) append("net_ns");
        if (config.rootfs.enabled) append("rootfs");
        if (config.landlock.enabled) append("landlock");
        if (config.seccomp.enabled()) append("seccomp");
        if (config.resources.enable_cgroups) append("cgroups");
        if (config.resources.enable_rlimits) append("rlimits");
        std::cerr << "[safebox-run] Isolation requested: " << requested << "\n";
    } else {
        std::cerr << "[safebox-run] WARNING: isolation is NOT enabled for this run.\n";
    }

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

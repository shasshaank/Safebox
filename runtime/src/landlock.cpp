#include "safebox/landlock.hpp"

#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <unistd.h>

namespace safebox {
namespace {

// Landlock filesystem access-right evolution by ABI version (linux/landlock.h):
//   ABI 1: bits 0..12  (EXECUTE, WRITE_FILE, READ_FILE, READ_DIR, REMOVE_DIR,
//                       REMOVE_FILE, MAKE_CHAR, MAKE_DIR, MAKE_REG, MAKE_SOCK,
//                       MAKE_FIFO, MAKE_BLOCK, MAKE_SYM)
//   ABI 2: bit 13      (REFER - always denied by default unless explicitly
//                       handled and allowed on both source and destination)
//   ABI 3: bit 14      (TRUNCATE - needed for open(..., O_TRUNC), creat, truncate)
//   ABI 4: net rights  (LANDLOCK_ACCESS_NET_BIND_TCP / CONNECT_TCP; not handled
//                       here because network isolation uses CLONE_NEWNET)
//   ABI 5: bit 15      (IOCTL_DEV)
//   ABI 6: scope flags (LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET / SIGNAL; unused here)
constexpr std::uint64_t kFsAbi1Mask =
    LANDLOCK_ACCESS_FS_EXECUTE |
    LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_READ_FILE |
    LANDLOCK_ACCESS_FS_READ_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_DIR |
    LANDLOCK_ACCESS_FS_REMOVE_FILE |
    LANDLOCK_ACCESS_FS_MAKE_CHAR |
    LANDLOCK_ACCESS_FS_MAKE_DIR |
    LANDLOCK_ACCESS_FS_MAKE_REG |
    LANDLOCK_ACCESS_FS_MAKE_SOCK |
    LANDLOCK_ACCESS_FS_MAKE_FIFO |
    LANDLOCK_ACCESS_FS_MAKE_BLOCK |
    LANDLOCK_ACCESS_FS_MAKE_SYM;

constexpr std::uint64_t kFileRightsMask =
    LANDLOCK_ACCESS_FS_EXECUTE |
    LANDLOCK_ACCESS_FS_WRITE_FILE |
    LANDLOCK_ACCESS_FS_READ_FILE
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_TRUNCATE
#endif
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    | LANDLOCK_ACCESS_FS_IOCTL_DEV
#endif
    ;

std::uint64_t supported_fs_rights_for_abi(int abi) noexcept {
    std::uint64_t rights = kFsAbi1Mask;
#ifdef LANDLOCK_ACCESS_FS_REFER
    if (abi >= 2) {
        rights |= LANDLOCK_ACCESS_FS_REFER;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
    if (abi >= 3) {
        rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
#endif
#ifdef LANDLOCK_ACCESS_FS_IOCTL_DEV
    if (abi >= 5) {
        rights |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
#endif
    return rights;
}

std::size_t ruleset_attr_size_for_abi(int abi) noexcept {
#if defined(LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET)
    if (abi >= 6) {
        return sizeof(struct landlock_ruleset_attr);
    }
    if (abi >= 4) {
        return offsetof(struct landlock_ruleset_attr, scoped);
    }
    return offsetof(struct landlock_ruleset_attr, handled_access_net);
#elif defined(LANDLOCK_ACCESS_NET_BIND_TCP)
    if (abi >= 4) {
        return sizeof(struct landlock_ruleset_attr);
    }
    return offsetof(struct landlock_ruleset_attr, handled_access_net);
#else
    (void)abi;
    return sizeof(struct landlock_ruleset_attr);
#endif
}

std::uint64_t rule_access_mask(const LandlockRuleRaw& rule,
                               bool is_dir,
                               std::uint64_t handled_fs) noexcept {
    std::uint64_t access = 0;
    if (rule.read) {
        access |= LANDLOCK_ACCESS_FS_READ_FILE;
        if (is_dir) {
            access |= LANDLOCK_ACCESS_FS_READ_DIR;
        }
    }
    if (rule.exec) {
        access |= LANDLOCK_ACCESS_FS_EXECUTE;
    }
    if (rule.write) {
        access |= LANDLOCK_ACCESS_FS_WRITE_FILE;
#ifdef LANDLOCK_ACCESS_FS_TRUNCATE
        access |= LANDLOCK_ACCESS_FS_TRUNCATE;
#endif
        if (is_dir) {
            // Deliberately exclude MAKE_CHAR, MAKE_BLOCK, MAKE_SOCK, REFER,
            // and IOCTL_DEV so writable directories cannot create device nodes,
            // sockets, or reparent hierarchies across directories.
            access |= LANDLOCK_ACCESS_FS_REMOVE_DIR |
                      LANDLOCK_ACCESS_FS_REMOVE_FILE |
                      LANDLOCK_ACCESS_FS_MAKE_DIR |
                      LANDLOCK_ACCESS_FS_MAKE_REG |
                      LANDLOCK_ACCESS_FS_MAKE_SYM |
                      LANDLOCK_ACCESS_FS_MAKE_FIFO;
        }
    }
    // Mask to handled rights (and drop directory-only rights for regular files,
    // which would otherwise cause landlock_add_rule(2) to return EINVAL).
    access &= handled_fs;
    if (!is_dir) {
        access &= kFileRightsMask;
    }
    return access;
}

int sys_landlock_create_ruleset(const struct landlock_ruleset_attr* attr,
                                std::size_t size,
                                std::uint32_t flags) noexcept {
    return static_cast<int>(::syscall(__NR_landlock_create_ruleset, attr, size, flags));
}

int sys_landlock_add_rule(int ruleset_fd,
                          enum landlock_rule_type rule_type,
                          const void* rule_attr,
                          std::uint32_t flags) noexcept {
    return static_cast<int>(::syscall(__NR_landlock_add_rule, ruleset_fd, rule_type, rule_attr, flags));
}

int sys_landlock_restrict_self(int ruleset_fd, std::uint32_t flags) noexcept {
    return static_cast<int>(::syscall(__NR_landlock_restrict_self, ruleset_fd, flags));
}

}  // namespace

int probe_landlock_abi(int& errno_out) noexcept {
    const int abi = sys_landlock_create_ruleset(nullptr, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        errno_out = errno;
        return -1;
    }
    errno_out = 0;
    return abi;
}

bool validate_landlock_policy(const LandlockPolicy& policy,
                              std::string& error,
                              bool check_host_exists) {
    if (!policy.enabled) {
        return true;
    }
    if (policy.min_abi_version < 1) {
        error = "landlock min_abi_version must be >= 1";
        return false;
    }
    for (const auto& rule : policy.rules) {
        if (rule.path.empty() || rule.path.front() != '/') {
            error = "landlock rule path must be a non-empty absolute path: " + rule.path;
            return false;
        }
        if (!rule.read && !rule.write && !rule.exec) {
            error = "landlock rule must grant at least one permission (read/write/exec): " + rule.path;
            return false;
        }
        if (check_host_exists) {
            struct stat st{};
            if (::stat(rule.path.c_str(), &st) != 0) {
                error = "landlock rule path does not exist or is inaccessible: " + rule.path;
                return false;
            }
        }
    }
    return true;
}

bool apply_landlock_policy(const LandlockRuleRaw* rules,
                           std::size_t rule_count,
                           int min_abi_version,
                           int& abi_out,
                           int& errno_out) noexcept {
    abi_out = 0;
    errno_out = 0;

    const int abi = probe_landlock_abi(errno_out);
    if (abi < 1) {
        if (errno_out == 0) {
            errno_out = ENOSYS;
        }
        return false;
    }
    abi_out = abi;

    if (abi < min_abi_version) {
        errno_out = EOPNOTSUPP;
        return false;
    }

    const std::uint64_t handled_fs = supported_fs_rights_for_abi(abi);
    struct landlock_ruleset_attr attr{};
    attr.handled_access_fs = handled_fs;

    const int ruleset_fd =
        sys_landlock_create_ruleset(&attr, ruleset_attr_size_for_abi(abi), 0);
    if (ruleset_fd < 0) {
        errno_out = errno;
        return false;
    }

    for (std::size_t i = 0; i < rule_count; ++i) {
        const LandlockRuleRaw& rule = rules[i];
        if (rule.path == nullptr || rule.path[0] != '/') {
            ::close(ruleset_fd);
            errno_out = EINVAL;
            return false;
        }

        // O_PATH follows symlinks on the configured rule path and binds the
        // rule to the target inode. Malicious symlinks created later inside a
        // writable dir cannot escape because Landlock checks target inodes.
        const int path_fd = ::open(rule.path, O_PATH | O_CLOEXEC);
        if (path_fd < 0) {
            errno_out = errno;
            ::close(ruleset_fd);
            return false;
        }

        struct stat st{};
        if (::fstat(path_fd, &st) != 0) {
            errno_out = errno;
            ::close(path_fd);
            ::close(ruleset_fd);
            return false;
        }

        const std::uint64_t allowed = rule_access_mask(rule, S_ISDIR(st.st_mode), handled_fs);
        if (allowed == 0) {
            ::close(path_fd);
            ::close(ruleset_fd);
            errno_out = EINVAL;
            return false;
        }

        struct landlock_path_beneath_attr path_beneath{};
        path_beneath.allowed_access = allowed;
        path_beneath.parent_fd = path_fd;

        const int rc = sys_landlock_add_rule(ruleset_fd, LANDLOCK_RULE_PATH_BENEATH,
                                             &path_beneath, 0);
        const int add_err = errno;
        ::close(path_fd);
        if (rc != 0) {
            errno_out = add_err;
            ::close(ruleset_fd);
            return false;
        }
    }

    // PR_SET_NO_NEW_PRIVS is required for unprivileged landlock_restrict_self(2).
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        errno_out = errno;
        ::close(ruleset_fd);
        return false;
    }

    if (sys_landlock_restrict_self(ruleset_fd, 0) != 0) {
        errno_out = errno;
        ::close(ruleset_fd);
        return false;
    }

    ::close(ruleset_fd);
    return true;
}

}  // namespace safebox

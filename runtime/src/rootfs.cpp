#include "safebox/rootfs.hpp"

#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <string_view>

namespace safebox {
namespace {

constexpr std::size_t kPathBufSize = 4096;
constexpr const char* kOldRootName = ".old_root";

constexpr std::array<const char*, 4> kMinimalDevices = {
    "null",
    "zero",
    "random",
    "urandom",
};

std::string format_errno(const std::string& context, int err) {
    return context + ": " + std::strerror(err) + " (errno=" + std::to_string(err) + ")";
}

bool has_dotdot_segment(std::string_view path) noexcept {
    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') {
            ++pos;
        }
        std::size_t end = pos;
        while (end < path.size() && path[end] != '/') {
            ++end;
        }
        if (path.substr(pos, end - pos) == "..") {
            return true;
        }
        pos = end;
    }
    return false;
}

bool is_safe_inner_path(std::string_view path) noexcept {
    if (path.empty() || path.front() != '/') {
        return false;
    }
    if (path.find('\0') != std::string_view::npos) {
        return false;
    }
    if (path.find_first_not_of('/') == std::string_view::npos) {
        return false;
    }
    if (has_dotdot_segment(path)) {
        return false;
    }
    return true;
}

bool is_reserved_rootfs_dest(std::string_view path) noexcept {
    return path == "/.old_root" || path.rfind("/.old_root/", 0) == 0;
}

bool join_path(const char* base, const char* rel, char* out, std::size_t out_size) noexcept {
    if (base == nullptr || rel == nullptr) {
        return false;
    }
    while (*rel == '/') {
        ++rel;
    }
    const int written = (*rel == '\0')
        ? std::snprintf(out, out_size, "%s", base)
        : std::snprintf(out, out_size, "%s/%s", base, rel);
    return written > 0 && static_cast<std::size_t>(written) < out_size;
}

bool mkdir_p(const char* path, mode_t mode, int& err_out) noexcept {
    char buf[kPathBufSize];
    const std::size_t len = std::strlen(path);
    if (len == 0 || len >= sizeof(buf)) {
        err_out = ENAMETOOLONG;
        return false;
    }
    std::memcpy(buf, path, len + 1);

    for (std::size_t i = 1; i < len; ++i) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            if (::mkdir(buf, mode) != 0 && errno != EEXIST) {
                err_out = errno;
                return false;
            }
            buf[i] = '/';
        }
    }
    if (::mkdir(buf, mode) != 0 && errno != EEXIST) {
        err_out = errno;
        return false;
    }
    return true;
}

bool mkdir_parent(const char* path, mode_t mode, int& err_out) noexcept {
    char buf[kPathBufSize];
    const std::size_t len = std::strlen(path);
    if (len == 0 || len >= sizeof(buf)) {
        err_out = ENAMETOOLONG;
        return false;
    }
    std::memcpy(buf, path, len + 1);
    char* slash = std::strrchr(buf, '/');
    if (slash == nullptr || slash == buf) {
        return true;
    }
    *slash = '\0';
    return mkdir_p(buf, mode, err_out);
}

bool create_empty_file(const char* path, mode_t mode, int& err_out) noexcept {
    const int fd = ::open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        err_out = errno;
        return false;
    }
    ::close(fd);
    return true;
}

int sys_pivot_root(const char* new_root, const char* put_old) noexcept {
    return static_cast<int>(::syscall(__NR_pivot_root, new_root, put_old));
}

bool mount_tmpfs(const char* target,
                 unsigned long flags,
                 std::size_t size_mb,
                 const char* mode_str,
                 int& err_out) noexcept {
    char opts[128];
    const int n = std::snprintf(opts, sizeof(opts), "size=%zum,mode=%s", size_mb, mode_str);
    if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(opts)) {
        err_out = EINVAL;
        return false;
    }
    if (::mount("tmpfs", target, "tmpfs", flags, opts) != 0) {
        err_out = errno;
        return false;
    }
    return true;
}

bool bind_mount_entry(const char* staging_dir,
                      const RootfsBindMountRaw& entry,
                      int& err_out) noexcept {
    struct stat src_st{};
    if (::stat(entry.source, &src_st) != 0) {
        err_out = errno;
        return false;
    }
    struct statvfs vfs{};
    if (::statvfs(entry.source, &vfs) != 0) {
        err_out = errno;
        return false;
    }

    // Fail closed if caller requested write/exec on a host mount that forbids it.
    if (entry.writable && (vfs.f_flag & ST_RDONLY)) {
        err_out = EROFS;
        return false;
    }
    if (entry.allow_exec && (vfs.f_flag & ST_NOEXEC)) {
        err_out = EACCES;
        return false;
    }

    char dst[kPathBufSize];
    if (!join_path(staging_dir, entry.destination, dst, sizeof(dst))) {
        err_out = ENAMETOOLONG;
        return false;
    }

    if (S_ISDIR(src_st.st_mode)) {
        if (!mkdir_p(dst, 0755, err_out)) {
            return false;
        }
    } else if (S_ISREG(src_st.st_mode) || S_ISSOCK(src_st.st_mode)) {
        struct stat dst_st{};
        const int lst = ::lstat(dst, &dst_st);
        if (lst == 0) {
            if (!S_ISREG(dst_st.st_mode)) {
                err_out = ELOOP;
                return false;
            }
        } else if (errno == ENOENT) {
            if (!mkdir_parent(dst, 0755, err_out) || !create_empty_file(dst, 0644, err_out)) {
                return false;
            }
        } else {
            err_out = errno;
            return false;
        }
    } else {
        err_out = EINVAL;
        return false;
    }

    unsigned long bind_flags = MS_BIND;
    if (entry.recursive) {
        bind_flags |= MS_REC;
    }
    if (::mount(entry.source, dst, nullptr, bind_flags, nullptr) != 0) {
        err_out = errno;
        return false;
    }

    if (entry.recursive) {
        if (::mount(nullptr, dst, nullptr, MS_REC | MS_PRIVATE, nullptr) != 0) {
            err_out = errno;
            return false;
        }
    }

    // Second mount(2) call is required on Linux because MS_BIND ignores
    // MS_RDONLY/MS_NOSUID/MS_NODEV/MS_NOEXEC on the initial bind.
    // Preserve locked mount flags from the source mount so unprivileged
    // remounts inside CLONE_NEWUSER do not fail with EPERM.
    unsigned long remount_flags = MS_REMOUNT | MS_BIND | MS_NOSUID | MS_NODEV;
    if (!entry.writable) {
        remount_flags |= MS_RDONLY;
    }
    if (!entry.allow_exec) {
        remount_flags |= MS_NOEXEC;
    }
    if (vfs.f_flag & ST_RDONLY) {
        remount_flags |= MS_RDONLY;
    }
    if (vfs.f_flag & ST_NOEXEC) {
        remount_flags |= MS_NOEXEC;
    }
    if (vfs.f_flag & ST_NOATIME) {
        remount_flags |= MS_NOATIME;
    }
    if (vfs.f_flag & ST_NODIRATIME) {
        remount_flags |= MS_NODIRATIME;
    }
    if (vfs.f_flag & ST_RELATIME) {
        remount_flags |= MS_RELATIME;
    }

    if (::mount(nullptr, dst, nullptr, remount_flags, nullptr) != 0) {
        err_out = errno;
        return false;
    }
    return true;
}

bool setup_minimal_dev(const char* staging_dir, int& err_out) noexcept {
    char dev_dir[kPathBufSize];
    if (!join_path(staging_dir, "dev", dev_dir, sizeof(dev_dir))) {
        err_out = ENAMETOOLONG;
        return false;
    }
    if (!mkdir_p(dev_dir, 0755, err_out)) {
        return false;
    }
    // Deliberately omit MS_NODEV on /dev so the minimal bind-mounted character
    // devices remain usable, while enforcing MS_NOSUID | MS_NOEXEC.
    if (!mount_tmpfs(dev_dir, MS_NOSUID | MS_NOEXEC, 1, "0755", err_out)) {
        return false;
    }

    for (const char* name : kMinimalDevices) {
        char host_dev[128];
        char dst_dev[kPathBufSize];
        const int hn = std::snprintf(host_dev, sizeof(host_dev), "/dev/%s", name);
        if (hn <= 0 || static_cast<std::size_t>(hn) >= sizeof(host_dev)) {
            err_out = EINVAL;
            return false;
        }
        if (!join_path(dev_dir, name, dst_dev, sizeof(dst_dev))) {
            err_out = ENAMETOOLONG;
            return false;
        }
        struct stat st{};
        if (::stat(host_dev, &st) != 0 || !S_ISCHR(st.st_mode)) {
            err_out = (errno != 0) ? errno : ENOENT;
            return false;
        }
        if (!create_empty_file(dst_dev, 0666, err_out)) {
            return false;
        }
        if (::mount(host_dev, dst_dev, nullptr, MS_BIND, nullptr) != 0) {
            err_out = errno;
            return false;
        }
    }
    return true;
}

}  // namespace

bool validate_rootfs_policy(const RootfsPolicy& policy,
                            bool enable_user_ns,
                            bool enable_mount_ns,
                            bool enable_pid_ns,
                            std::string& error) {
    if (!policy.enabled) {
        return true;
    }
    if (!enable_user_ns || !enable_mount_ns) {
        error = "controlled rootfs requires both enable_user_ns and enable_mount_ns";
        return false;
    }
    if (policy.mount_proc && !enable_pid_ns) {
        error = "fresh /proc mount inside rootfs requires enable_pid_ns";
        return false;
    }
    if (policy.staging_parent.empty() || policy.staging_parent.front() != '/') {
        error = "rootfs staging_parent must be an absolute directory path";
        return false;
    }
    struct stat parent_st{};
    if (::stat(policy.staging_parent.c_str(), &parent_st) != 0 || !S_ISDIR(parent_st.st_mode)) {
        error = "rootfs staging_parent does not exist or is not a directory: " + policy.staging_parent;
        return false;
    }
    if (policy.root_size_mb == 0) {
        error = "rootfs root_size_mb must be positive";
        return false;
    }
    if (policy.mount_tmp && policy.tmp_size_mb == 0) {
        error = "rootfs tmp_size_mb must be positive";
        return false;
    }

    for (const auto& entry : policy.mounts) {
        if (entry.source.empty() || entry.source.front() != '/') {
            error = "rootfs mount source must be an absolute path: " + entry.source;
            return false;
        }
        if (!is_safe_inner_path(entry.destination) || is_reserved_rootfs_dest(entry.destination)) {
            error = "rootfs mount destination must be a non-root absolute path without '..' or '/.old_root': " +
                    entry.destination;
            return false;
        }
        struct stat st{};
        if (::stat(entry.source.c_str(), &st) != 0) {
            error = "rootfs mount source does not exist or is inaccessible: " + entry.source;
            return false;
        }
        if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode) && !S_ISSOCK(st.st_mode)) {
            error = "rootfs mount source must be a regular file, directory, or socket: " + entry.source;
            return false;
        }
    }

    for (const auto& link : policy.symlinks) {
        if (!is_safe_inner_path(link.link_path)) {
            error = "rootfs symlink path must be a non-root absolute path without '..': " +
                    link.link_path;
            return false;
        }
        if (link.target.empty()) {
            error = "rootfs symlink target must not be empty for " + link.link_path;
            return false;
        }
    }
    return true;
}

RootfsStagingDir::~RootfsStagingDir() noexcept {
    if (created_ && !cleaned_up_) {
        cleanup();
    }
}

bool RootfsStagingDir::create(const std::string& parent_dir, std::string& error) {
    std::string tmpl = parent_dir + "/safebox-root-XXXXXX";
    if (::mkdtemp(tmpl.data()) == nullptr) {
        error = format_errno("mkdtemp(" + parent_dir + ")", errno);
        return false;
    }
    if (::chmod(tmpl.c_str(), 0700) != 0) {
        const int err = errno;
        ::rmdir(tmpl.c_str());
        error = format_errno("chmod(" + tmpl + ")", err);
        return false;
    }
    path_ = std::move(tmpl);
    created_ = true;
    cleaned_up_ = false;
    return true;
}

bool RootfsStagingDir::cleanup() noexcept {
    if (!created_ || cleaned_up_) {
        return true;
    }
    if (::rmdir(path_.c_str()) == 0 || errno == ENOENT) {
        cleaned_up_ = true;
        return true;
    }
    cleaned_up_ = true;
    return false;
}

bool apply_rootfs(const RootfsSpecRaw& spec, int& errno_out) noexcept {
    errno_out = 0;
    if (spec.staging_dir == nullptr || spec.staging_dir[0] != '/') {
        errno_out = EINVAL;
        return false;
    }

    // 1. Mount a fresh bounded tmpfs at the staging directory so it is a
    //    distinct mount point suitable as new_root for pivot_root(2).
    if (!mount_tmpfs(spec.staging_dir, MS_NOSUID | MS_NODEV, spec.root_size_mb, "0755",
                     errno_out)) {
        return false;
    }

    // 1b. Optional minimal /run (0755, MS_NOSUID | MS_NODEV | MS_NOEXEC) mounted
    //     BEFORE bind mounts so entries under /run (e.g. /run/safebox/egress.sock)
    //     are not shadowed by the tmpfs.
    if (spec.mount_run) {
        char run_dir[kPathBufSize];
        if (!join_path(spec.staging_dir, "run", run_dir, sizeof(run_dir)) ||
            !mkdir_p(run_dir, 0755, errno_out) ||
            !mount_tmpfs(run_dir, MS_NOSUID | MS_NODEV | MS_NOEXEC, 1, "0755", errno_out)) {
            return false;
        }
    }

    // 2. Bind-mount explicitly approved runtime dependencies and workspace.
    for (std::size_t i = 0; i < spec.mount_count; ++i) {
        if (!bind_mount_entry(spec.staging_dir, spec.mounts[i], errno_out)) {
            return false;
        }
    }

    // 3. Create explicit symlinks inside the new root (e.g. /bin -> usr/bin).
    for (std::size_t i = 0; i < spec.symlink_count; ++i) {
        char link_dst[kPathBufSize];
        if (!join_path(spec.staging_dir, spec.symlinks[i].link_path, link_dst, sizeof(link_dst))) {
            errno_out = ENAMETOOLONG;
            return false;
        }
        if (!mkdir_parent(link_dst, 0755, errno_out)) {
            return false;
        }
        if (::symlink(spec.symlinks[i].target, link_dst) != 0) {
            errno_out = errno;
            return false;
        }
    }

    // 4. Mount isolated /tmp (1777, MS_NOSUID | MS_NODEV).
    if (spec.mount_tmp) {
        char tmp_dir[kPathBufSize];
        if (!join_path(spec.staging_dir, "tmp", tmp_dir, sizeof(tmp_dir)) ||
            !mkdir_p(tmp_dir, 0755, errno_out) ||
            !mount_tmpfs(tmp_dir, MS_NOSUID | MS_NODEV, spec.tmp_size_mb, "1777", errno_out)) {
            return false;
        }
    }

    // 5. Minimal /dev with null, zero, random, urandom bind mounts only.
    if (spec.mount_dev) {
        if (!setup_minimal_dev(spec.staging_dir, errno_out)) {
            return false;
        }
    }

    // 7. Mount a fresh procfs bound to the candidate's PID namespace BEFORE
    //    pivot_root(2) while the parent's un-obscured /proc is still visible
    //    (required by Linux's rootless proc_mount visibility check).
    if (spec.mount_proc) {
        char proc_dir[kPathBufSize];
        if (!join_path(spec.staging_dir, "proc", proc_dir, sizeof(proc_dir)) ||
            !mkdir_p(proc_dir, 0555, errno_out)) {
            return false;
        }
        if (::mount("proc", proc_dir, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, nullptr) != 0) {
            errno_out = errno;
            return false;
        }
    }

    // 8. Prepare put_old and switch root via pivot_root(2).
    char old_root_dir[kPathBufSize];
    if (!join_path(spec.staging_dir, kOldRootName, old_root_dir, sizeof(old_root_dir)) ||
        !mkdir_p(old_root_dir, 0700, errno_out)) {
        return false;
    }
    if (::chdir(spec.staging_dir) != 0) {
        errno_out = errno;
        return false;
    }
    if (sys_pivot_root(spec.staging_dir, old_root_dir) != 0) {
        errno_out = errno;
        return false;
    }
    if (::chdir("/") != 0) {
        errno_out = errno;
        return false;
    }

    // 9. Detach and remove the old host root mount completely so it is
    //    unreachable from inside the candidate namespace.
    if (::umount2("/.old_root", MNT_DETACH) != 0) {
        errno_out = errno;
        return false;
    }
    if (::rmdir("/.old_root") != 0) {
        errno_out = errno;
        return false;
    }

    // 10. Confirm /.old_root no longer exists.
    struct stat check_st{};
    if (::stat("/.old_root", &check_st) == 0 || errno != ENOENT) {
        errno_out = (errno == 0) ? EEXIST : errno;
        return false;
    }
    return true;
}

}  // namespace safebox

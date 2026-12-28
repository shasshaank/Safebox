# Third-Party Notices

SafeBox does **not** vendor third-party source code inside this repository.
The components below are external system or development dependencies and are
owned and licensed by their respective copyright holders.

## Runtime / Linked Dependencies

| Component | Host Version Checked | License (from RPM / Package Metadata) | Usage |
| --- | --- | --- | --- |
| OpenSSL (`openssl-libs`, `openssl-devel`) | `3.5.10-1.el9_9` | `Apache-2.0` | Dynamically linked `libcrypto` for SHA-256 and Ed25519 signing/verification (`EVP_*`). |
| glibc (`glibc`) | `2.34-290.el9_9.3` | `LGPL-2.1-or-later` (and component licenses per RPM) | Standard C/POSIX runtime library dynamically linked on Linux. |
| libstdc++ / libgcc (GCC runtime) | `11.5.0-17.el9_9` | `GPLv3+` with GCC Runtime Library Exception | Standard C++20 runtime library. |
| Git (`git`) | `2.52.1-1.el9_9` | `GPLv2` | Invoked externally as a subprocess (`/usr/bin/git`); not linked. |
| Linux kernel UAPI headers | `5.14.0-687.57.1.el9_8` | `GPL-2.0 WITH Linux-syscall-note` | Syscall numbers, structs, and constants (`linux/landlock.h`, `linux/seccomp.h`, etc.). |

## Build & Development Dependencies

| Component | Host Version Checked | License | Usage |
| --- | --- | --- | --- |
| CMake (`cmake`) | `3.31.8-3.el9` | `BSD-3-Clause AND MIT-open-group AND Zlib AND Apache-2.0` | Build configuration tool. |
| GCC (`gcc-c++`) | `11.5.0-17.el9_9` | `GPLv3+` (with exceptions) | C++20 compiler. |
| `setuptools` / `wheel` | Build-time only (PEP 517) | `MIT` | Python package build backend (`pyproject.toml`). Not installed in offline `.venv`. |
| `pytest` | `9.2.0` | `MIT` | Optional test runner (`[project.optional-dependencies].dev`). |
| `packaging` | `26.4` | `Apache-2.0 OR BSD-2-Clause` | Transitive dependency of `pytest`. |
| `pluggy` | `1.7.0` | `MIT` | Transitive dependency of `pytest`. |
| `iniconfig` | `2.3.1` | `MIT` | Transitive dependency of `pytest`. |

## Attribution & Redistribution Notes

- `safebox-sdk` (Python package) has **zero mandatory runtime dependencies**.
- If you redistribute compiled SafeBox binaries statically linked with OpenSSL or other libraries, include any notices required by those libraries' licenses (for OpenSSL 3.x under Apache-2.0, retain its license and NOTICE terms).
- Do not copy third-party license texts into SafeBox's root `LICENSE` file.

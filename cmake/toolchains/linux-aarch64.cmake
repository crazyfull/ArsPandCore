# Cross-compiling for 64-bit ARM Linux on an x86_64 host (Debian / Ubuntu):
#   sudo apt install clang lld gcc-aarch64-linux-gnu g++-aarch64-linux-gnu qemu-user-static
#   cmake -S . -B build-arm64 -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-aarch64.cmake
#
# clang, not gcc: BoringSSL's inline asm uses the DIT register (armv8.4) which GNU as rejects for the
# default armv8-a; clang's integrated assembler accepts it and the code still runs on any armv8-a CPU.
# The libc / libstdc++ headers and libraries come from the gcc cross packages.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(_gcc_cross_dir "")
file(GLOB _gcc_versions "/usr/lib/gcc-cross/aarch64-linux-gnu/*")
list(SORT _gcc_versions)
list(REVERSE _gcc_versions)
list(GET _gcc_versions 0 _gcc_cross_dir)

set(CMAKE_C_COMPILER clang)
set(CMAKE_CXX_COMPILER clang++)
set(CMAKE_ASM_COMPILER clang)        # BoringSSL assembles its .S files with this
set(CMAKE_C_COMPILER_TARGET aarch64-linux-gnu)
set(CMAKE_ASM_COMPILER_TARGET aarch64-linux-gnu)
set(CMAKE_CXX_COMPILER_TARGET aarch64-linux-gnu)
set(_flags "--gcc-install-dir=${_gcc_cross_dir} -isystem /usr/aarch64-linux-gnu/include")
set(CMAKE_C_FLAGS_INIT "${_flags}")
set(CMAKE_CXX_FLAGS_INIT "${_flags}")
set(CMAKE_ASM_FLAGS_INIT "${_flags}")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-fuse-ld=lld -L/usr/aarch64-linux-gnu/lib")
set(CMAKE_AR aarch64-linux-gnu-ar CACHE FILEPATH "")
set(CMAKE_RANLIB aarch64-linux-gnu-ranlib CACHE FILEPATH "")
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_CROSSCOMPILING_EMULATOR qemu-aarch64-static -L /usr/aarch64-linux-gnu)

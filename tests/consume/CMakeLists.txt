# Checks that an installed ArsPandCore prefix is usable the way an application uses it:
#   cmake -S tests/consume -B build-consume -DCMAKE_PREFIX_PATH=<install prefix> && cmake --build build-consume
cmake_minimum_required(VERSION 3.16)
project(ArsPandCoreConsume LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
find_package(ArsPandCore REQUIRED)
add_executable(consume main.cpp)
target_link_libraries(consume PRIVATE ArsPandCore::ArsPandCore)

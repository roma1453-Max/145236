cmake_minimum_required(VERSION 3.20)
# 关键：必须同时启用 C，因为 sqlite3.c 是 C 文件
project(totp LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 99)

set(SQLITE3_SRC "D:/sqlite3/sqlite3")

set(TOTP_SOURCES
        src/totp.cpp
        src/secret_store.cpp
        src/replay_guard.cpp
        src/http_client.cpp
        src/main.cpp
        ${SQLITE3_SRC}/sqlite3.c
)

add_executable(totp ${TOTP_SOURCES})

target_include_directories(totp PRIVATE
        include
        ${SQLITE3_SRC}
)

if(MSVC)
    target_compile_options(totp PRIVATE /utf-8 /W4 /permissive-)
else()
    target_compile_options(totp PRIVATE -Wall -Wextra
            -finput-charset=UTF-8 -fexec-charset=UTF-8)
endif()

target_link_libraries(totp PRIVATE
        bcrypt      # CNG
        crypt32     # DPAPI
        winhttp     # HTTPS
)
cmake_minimum_required(VERSION 3.20)
project(reconstructed_stealer C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_executable(reconstructed_stealer
    src/main.c
    src/vm_crypto.c
    src/vm_data.c
    src/util.c
    src/evasion.c
    src/recon.c
    src/grabber.c
    src/loader.c
    src/stealer.c
    src/c2.c
    src/chromium.c
    src/v20.c
    src/discord.c
    src/steam.c
)

if (MSVC)
    target_compile_definitions(reconstructed_stealer PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(reconstructed_stealer PRIVATE /W3)
    # the 10.0.26100.0 UCRT install on this box is missing corecrt_memcpy_s.h;
    # take the UCRT headers from the complete 10.0.22621.0 SDK
    if (EXISTS "C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/ucrt/corecrt_memcpy_s.h")
        target_include_directories(reconstructed_stealer BEFORE PRIVATE
            "C:/Program Files (x86)/Windows Kits/10/Include/10.0.22621.0/ucrt")
    endif()
endif()

cmake_minimum_required(VERSION 3.25)

project(RivalsSkinLoader VERSION 0.1.0 LANGUAGES C CXX)

if(NOT WIN32)
    message(FATAL_ERROR "RivalsSkinLoader is Windows-only")
endif()

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "RivalsSkinLoader must be built as x64")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(MSVC)
    # AppCert loads very early and in many host processes. Avoid requiring a
    # separately installed Visual C++ runtime DLL in those processes.
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(krunkhook STATIC
    src/krunkhook/krunk.cpp
)
target_include_directories(krunkhook PUBLIC src)
target_compile_definitions(krunkhook PUBLIC UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)

add_library(rsl_core STATIC
    src/common/native_api.cpp
    src/common/patch_builder.cpp
    src/common/pattern.cpp
    src/common/startup_marker.cpp
    src/common/target_filter.cpp
)
target_include_directories(rsl_core PUBLIC src)
target_compile_definitions(rsl_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    "$<$<CONFIG:Debug>:RSL_DEBUG_APPCERT_TESTING>"
)

add_library(RivalsSkinLoader SHARED
    src/dll/appcert.cpp
    src/dll/create_process_hook.cpp
    src/dll/remote_patcher.cpp
    src/dll/RivalsSkinLoader.def
)
target_include_directories(RivalsSkinLoader PRIVATE src)
target_compile_definitions(RivalsSkinLoader PRIVATE
    "$<$<CONFIG:Debug>:RSL_DEBUG_APPCERT_TESTING>"
)
target_link_libraries(RivalsSkinLoader PRIVATE rsl_core krunkhook)
set_target_properties(RivalsSkinLoader PROPERTIES OUTPUT_NAME "RivalsSkinLoader")

add_executable(RivalsSkinLoaderInstaller
    src/installer/installer.cpp
    src/installer/main.cpp
    src/installer/pe_verify.cpp
)
target_include_directories(RivalsSkinLoaderInstaller PRIVATE src)
target_compile_definitions(RivalsSkinLoaderInstaller PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_link_libraries(RivalsSkinLoaderInstaller PRIVATE advapi32 shell32)
if(MSVC)
    target_link_options(RivalsSkinLoaderInstaller PRIVATE
        "/MANIFEST:EMBED"
        "/MANIFESTUAC:NO"
        "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/src/installer/installer.manifest"
    )
endif()

foreach(target krunkhook rsl_core RivalsSkinLoader RivalsSkinLoaderInstaller)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /permissive- /utf-8 /guard:cf)
        target_link_options(${target} PRIVATE /DYNAMICBASE /NXCOMPAT /guard:cf)
    endif()
endforeach()

include(CTest)
if(BUILD_TESTING)
    enable_language(ASM_MASM)

    add_executable(rsl_tests
        tests/core_tests.cpp
    )
    target_link_libraries(rsl_tests PRIVATE rsl_core krunkhook)
    target_compile_definitions(rsl_tests PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    if(MSVC)
        target_compile_options(rsl_tests PRIVATE /W4 /WX /permissive- /utf-8)
    endif()
    add_test(NAME rsl_core_tests COMMAND rsl_tests)

    add_executable(pe_verify_tests
        tests/pe_verify_tests.cpp
        src/installer/pe_verify.cpp
    )
    target_include_directories(pe_verify_tests PRIVATE src)
    target_compile_definitions(pe_verify_tests PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    if(MSVC)
        target_compile_options(pe_verify_tests PRIVATE /W4 /WX /permissive- /utf-8)
    endif()
    add_test(NAME appcert_export_test COMMAND pe_verify_tests $<TARGET_FILE:RivalsSkinLoader>)
    add_test(
        NAME pe_rejects_non_pe_test
        COMMAND pe_verify_tests ${CMAKE_CURRENT_SOURCE_DIR}/prompt.txt --expect-invalid
    )

    add_executable(mock_game
        tests/mock_game.cpp
        tests/mock_signature.asm
    )
    set_target_properties(mock_game PROPERTIES OUTPUT_NAME "Marvel-Win64-Shipping")
    target_compile_definitions(mock_game PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    if(MSVC)
        target_compile_options(
            mock_game PRIVATE
            "$<$<COMPILE_LANGUAGE:CXX>:/W4;/WX;/permissive-;/utf-8>"
        )
    endif()

    add_executable(mock_game_without_marker
        tests/mock_game_without_marker.cpp
        tests/mock_signature_without_marker.asm
    )
    set_target_properties(mock_game_without_marker PROPERTIES
        OUTPUT_NAME "Marvel-Win64-Shipping"
    )
    foreach(config Debug Release RelWithDebInfo MinSizeRel)
        string(TOUPPER "${config}" config_upper)
        set_target_properties(mock_game_without_marker PROPERTIES
            "RUNTIME_OUTPUT_DIRECTORY_${config_upper}"
            "${CMAKE_BINARY_DIR}/${config}/no_marker"
        )
    endforeach()
    target_compile_definitions(
        mock_game_without_marker PRIVATE
        UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    if(MSVC)
        target_compile_options(
            mock_game_without_marker PRIVATE
            "$<$<COMPILE_LANGUAGE:CXX>:/W4;/WX;/permissive-;/utf-8>"
        )
    endif()

    add_executable(hook_integration_parent tests/hook_integration_parent.cpp)
    set_target_properties(hook_integration_parent PROPERTIES OUTPUT_NAME "Marvel")
    target_compile_definitions(
        hook_integration_parent PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    if(MSVC)
        target_compile_options(hook_integration_parent PRIVATE /W4 /WX /permissive- /utf-8)
    endif()
    add_test(
        NAME transient_resume_patch_integration
        COMMAND hook_integration_parent
            $<TARGET_FILE:RivalsSkinLoader>
            $<TARGET_FILE:mock_game>
    )
    set_tests_properties(transient_resume_patch_integration PROPERTIES TIMEOUT 20)
    add_test(
        NAME missing_startup_marker_skips_patch
        COMMAND hook_integration_parent
            $<TARGET_FILE:RivalsSkinLoader>
            $<TARGET_FILE:mock_game_without_marker>
    )
    set_tests_properties(missing_startup_marker_skips_patch PROPERTIES TIMEOUT 20)

    # These helpers support the actual machine-wide AppCert load path. The
    # registry-writing runner is never registered with CTest; the two probe
    # programs also expose direct-load modes for safe automatic coverage.
    add_executable(appcert_noop_child tests/appcert_noop_child.cpp)
    set_target_properties(appcert_noop_child PROPERTIES OUTPUT_NAME "RslNoopChild")
    target_compile_definitions(
        appcert_noop_child PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)

    add_executable(appcert_cleanup_watchdog tests/appcert_cleanup_watchdog.cpp)
    set_target_properties(
        appcert_cleanup_watchdog PROPERTIES OUTPUT_NAME "RslAppCertCleanupWatchdog")
    target_include_directories(appcert_cleanup_watchdog PRIVATE src)
    target_compile_definitions(
        appcert_cleanup_watchdog PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(appcert_cleanup_watchdog PRIVATE advapi32)

    add_executable(appcert_inert_host tests/appcert_inert_host.cpp)
    set_target_properties(appcert_inert_host PROPERTIES OUTPUT_NAME "RslAppCertInertHost")
    target_compile_definitions(
        appcert_inert_host PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    add_test(
        NAME debug_inert_host_direct_load_integration
        COMMAND appcert_inert_host
            --direct-load
            $<TARGET_FILE:RivalsSkinLoader>
            $<TARGET_FILE:appcert_noop_child>
            $<TARGET_FILE:mock_game>
    )
    set_tests_properties(debug_inert_host_direct_load_integration PROPERTIES
        TIMEOUT 15
        SKIP_RETURN_CODE 77
    )

    add_executable(appcert_test_parent tests/appcert_test_parent.cpp)
    set_target_properties(appcert_test_parent PROPERTIES OUTPUT_NAME "RslAppCertTestParent")
    target_compile_definitions(
        appcert_test_parent PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    add_test(
        NAME debug_probe_direct_load_integration
        COMMAND appcert_test_parent
            --direct-load
            $<TARGET_FILE:RivalsSkinLoader>
            $<TARGET_FILE:mock_game>
            $<TARGET_FILE:appcert_noop_child>
    )
    # Release intentionally excludes the probe parent from the allowlist. Its
    # missing Debug marker is reported as a configuration skip, not a pass.
    set_tests_properties(debug_probe_direct_load_integration PROPERTIES
        TIMEOUT 45
        SKIP_RETURN_CODE 77
    )

    add_executable(appcert_debug_runner
        tests/appcert_debug_runner.cpp
        src/installer/pe_verify.cpp
    )
    set_target_properties(appcert_debug_runner PROPERTIES OUTPUT_NAME "RslAppCertDebugRunner")
    target_include_directories(appcert_debug_runner PRIVATE src)
    target_compile_definitions(
        appcert_debug_runner PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
    target_link_libraries(appcert_debug_runner PRIVATE advapi32)

    foreach(target
            appcert_noop_child
            appcert_cleanup_watchdog
            appcert_inert_host
            appcert_test_parent
            appcert_debug_runner)
        if(MSVC)
            target_compile_options(${target} PRIVATE /W4 /WX /permissive- /utf-8)
            target_link_options(${target} PRIVATE /DYNAMICBASE /NXCOMPAT /guard:cf)
        endif()
    endforeach()
    if(MSVC)
        target_link_options(appcert_debug_runner PRIVATE
            "/MANIFEST:EMBED"
            "/MANIFESTUAC:NO"
            "/MANIFESTINPUT:${CMAKE_CURRENT_SOURCE_DIR}/tests/appcert_debug_runner.manifest"
        )
    endif()
endif()

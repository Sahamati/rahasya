cmake_minimum_required(VERSION 3.13)
project(X25519 VERSION 0.3.0)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake/modules")
set(RAHASYA_SODIUM_MIN_VERSION 1.0.22)
if(NOT TARGET sodium)
    find_package(sodium ${RAHASYA_SODIUM_MIN_VERSION} REQUIRED)
endif()

option(BUILD_SHARED_LIBS "Build the Rahasya library as a shared library" OFF)
add_library(project src/X25519.c)
add_library(Rahasya::X25519 ALIAS project)
target_compile_features(project PRIVATE c_std_99)
target_include_directories(project PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/rahasya>"
)
target_link_libraries(project PUBLIC sodium)
option(RAHASYA_BUILD_V2 "Enable native Rahasya v2 HPKE using BoringSSL" OFF)
if(RAHASYA_BUILD_V2)
    if(NOT TARGET OpenSSL::Crypto)
        find_package(OpenSSL CONFIG REQUIRED)
    endif()
    target_sources(project PRIVATE src/RahasyaV2.c src/RahasyaSigning.c)
    target_link_libraries(project PRIVATE OpenSSL::Crypto)
    install(FILES src/RahasyaV2.h src/RahasyaSigning.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/rahasya")
endif()
set_target_properties(project PROPERTIES
    EXPORT_NAME X25519
    OUTPUT_NAME X25519
    ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib"
    VERSION "${PROJECT_VERSION}"
    SOVERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}"
    WINDOWS_EXPORT_ALL_SYMBOLS ON
)

include(CTest)
if(BUILD_TESTING)
    add_executable(x25519_test test.c)
    target_compile_features(x25519_test PRIVATE c_std_99)
    target_link_libraries(x25519_test PRIVATE project)
    add_test(NAME x25519_vectors COMMAND x25519_test)
    if(RAHASYA_BUILD_V2)
        add_executable(rahasya_v2_interop tests/v2_interop.c)
        target_compile_features(rahasya_v2_interop PRIVATE c_std_99)
        target_link_libraries(rahasya_v2_interop PRIVATE project)
        add_test(NAME rahasya_v2_native COMMAND rahasya_v2_interop self-test)
        add_executable(rahasya_signing_peer tests/signing_peer.c)
        target_compile_features(rahasya_signing_peer PRIVATE c_std_99)
        target_link_libraries(rahasya_signing_peer PRIVATE project)
    endif()
endif()

set(rahasya_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/Rahasya")
set(RAHASYA_STATIC_V2 OFF)
if(RAHASYA_BUILD_V2 AND NOT BUILD_SHARED_LIBS)
    set(RAHASYA_STATIC_V2 ON)
endif()
configure_package_config_file(cmake/RahasyaConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/RahasyaConfig.cmake"
    INSTALL_DESTINATION "${rahasya_package_dir}"
)
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/RahasyaConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMinorVersion
)

install(TARGETS project EXPORT RahasyaTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES src/X25519.h DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/rahasya")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE")
    install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE" DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/rahasya")
endif()
install(EXPORT RahasyaTargets NAMESPACE Rahasya:: DESTINATION "${rahasya_package_dir}")
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/RahasyaConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/RahasyaConfigVersion.cmake"
    cmake/modules/Findsodium.cmake
    DESTINATION "${rahasya_package_dir}"
)

set(CPACK_PROJECT_NAME "${PROJECT_NAME}")
set(CPACK_PROJECT_VERSION "${PROJECT_VERSION}")
include(CPack)

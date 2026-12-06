cmake_minimum_required(VERSION 3.20)

if (POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)
  set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<IF:$<AND:$<C_COMPILER_ID:MSVC>,$<CXX_COMPILER_ID:MSVC>>,$<$<CONFIG:Debug,RelWithDebInfo>:EditAndContinue>,$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>>")
endif()

if(NOT DEFINED CMAKE_TOOLCHAIN_FILE AND DEFINED ENV{VCPKG_ROOT})
  set(CMAKE_TOOLCHAIN_FILE "$ENV{VCPKG_ROOT}/scripts/buildsystems/vcpkg.cmake" CACHE STRING "Vcpkg toolchain file")
endif()

project(PasswordManager)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(vault_passwords_core STATIC
  "src/password_sync.cpp"
  "src/device_credential.cpp"
  "src/authenticator.cpp"
  "src/vault_location.cpp"
  "src/async_worker.cpp"
  "src/vault_file_store.cpp"
  "src/vault_types.cpp"
  "src/password_manager.cpp"
  "src/file_utils.cpp"
  "src/crypto_utils.cpp"
)

target_include_directories(vault_passwords_core PUBLIC
  include
  ${CMAKE_SOURCE_DIR}
)

# Dependencies

find_package(OpenSSL REQUIRED)
target_link_libraries(vault_passwords_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
target_compile_definitions(vault_passwords_core PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
if(WIN32)
  target_compile_definitions(vault_passwords_core PRIVATE _WIN32_WINNT=0x0A00 WIN32_LEAN_AND_MEAN NOMINMAX)
  target_link_libraries(vault_passwords_core PUBLIC ws2_32 crypt32)
endif()
add_executable(PasswordManager src/main.cpp src/password_screen.cpp)
target_link_libraries(PasswordManager PRIVATE vault_passwords_core)

find_package(glfw3 CONFIG REQUIRED)
find_package(OpenGL REQUIRED)
target_link_libraries(PasswordManager PRIVATE glfw OpenGL::GL)

# ImGui

file(GLOB IMGUI_SRC
    ${CMAKE_SOURCE_DIR}/external/imgui/*.cpp
    ${CMAKE_SOURCE_DIR}/external/imgui/backends/imgui_impl_glfw.cpp
    ${CMAKE_SOURCE_DIR}/external/imgui/backends/imgui_impl_opengl3.cpp
)

add_library(imgui STATIC ${IMGUI_SRC})
target_include_directories(imgui PUBLIC
    ${CMAKE_SOURCE_DIR}/external/imgui
    ${CMAKE_SOURCE_DIR}/external/imgui/backends
)
target_link_libraries(imgui PUBLIC glfw OpenGL::GL)

target_link_libraries(PasswordManager PRIVATE imgui)

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter)
  add_executable(vault_native_test tests/native_client.cpp)
  target_link_libraries(vault_native_test PRIVATE vault_passwords_core)
  if(Python3_Interpreter_FOUND)
    add_test(NAME encrypted_sync COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/sync_integration.py" $<TARGET_FILE:vault_native_test>)
  endif()
endif()
install(TARGETS PasswordManager RUNTIME DESTINATION bin)

if(MINGW)
  get_filename_component(vault_compiler_bin "${CMAKE_CXX_COMPILER}" DIRECTORY)
  file(GLOB vault_mingw_dlls
    "${vault_compiler_bin}/libstdc++-6.dll"
    "${vault_compiler_bin}/libgcc_s_*-1.dll"
    "${vault_compiler_bin}/libwinpthread-1.dll")
  if(vault_mingw_dlls)
    add_custom_target(vault_windows_runtime
      COMMAND ${CMAKE_COMMAND} -E make_directory "$<TARGET_FILE_DIR:PasswordManager>"
      COMMAND ${CMAKE_COMMAND} -E copy_if_different ${vault_mingw_dlls} "$<TARGET_FILE_DIR:PasswordManager>"
      VERBATIM)
    add_dependencies(PasswordManager vault_windows_runtime)
    if(TARGET vault_native_test)
      add_dependencies(vault_native_test vault_windows_runtime)
    endif()
  endif()
endif()

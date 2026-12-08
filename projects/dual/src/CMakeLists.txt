add_library(lc_core STATIC
  core/common.c
  core/session.c
  crypto/openssl_backend.c
  device/software_backend.c
  platform/windows/lc01_serial.c
)
target_include_directories(lc_core PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(lc_core PUBLIC OpenSSL::Crypto)
target_compile_definitions(lc_core PUBLIC _WIN32_WINNT=0x0601 WIN32_LEAN_AND_MEAN)
if(MINGW)
  target_compile_options(lc_core PRIVATE -Wall -Wextra -Wpedantic -fstack-protector-strong -fstack-usage)
endif()
add_executable(LC01_Secure_Link_v0 app/main.c ui/windows/application.c)
target_link_libraries(LC01_Secure_Link_v0 PRIVATE lc_core ws2_32 user32 gdi32 comdlg32 shell32 ole32 advapi32)
if(MINGW)
  target_compile_options(LC01_Secure_Link_v0 PRIVATE -Wall -Wextra -Wpedantic -fstack-protector-strong)
  target_link_options(LC01_Secure_Link_v0 PRIVATE -Wl,--subsystem,windows -Wl,--dynamicbase -Wl,--nxcompat)
endif()

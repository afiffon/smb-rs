cmake_minimum_required(VERSION 3.20)
project(smb_ffi_cpp CXX)

# Built by ../build.sh.
set(SMB_FFI_GENERATED "" CACHE PATH "Directory with the generated smb_ffi.{hpp,cpp}")
set(SMB_FFI_LIBRARY "" CACHE FILEPATH "The smb_ffi shared library")

add_library(smb_ffi_cpp STATIC ${SMB_FFI_GENERATED}/smb_ffi.cpp)
target_compile_features(smb_ffi_cpp PUBLIC cxx_std_20)
target_include_directories(smb_ffi_cpp PUBLIC ${SMB_FFI_GENERATED})
target_link_libraries(smb_ffi_cpp PUBLIC ${SMB_FFI_LIBRARY})

foreach(name test bench)
  add_executable(${name} ${name}.cpp)
  target_link_libraries(${name} PRIVATE smb_ffi_cpp)
endforeach()

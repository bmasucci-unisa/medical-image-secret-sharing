cmake_minimum_required(VERSION 3.18)
project(mss_practical VERSION 1.0.0 LANGUAGES C CXX)

# Lossless secret sharing for medical images, practical instantiation.
#
# Dependencies: OpenSSL >= 3.0, liboqs (>= 0.12, for ML-DSA / SLH-DSA),
# CharLS 2.x (JPEG-LS), OpenJPEG 2.x (JPEG 2000), zlib; pybind11 for the
# Python module.

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

option(MSS_BUILD_PYTHON "Build the Python extension module (_mss)" ON)
option(MSS_BUILD_TESTS "Build the C++ tests" ON)
option(MSS_FETCH_LIBOQS "Download and build liboqs if it is not installed" ON)
option(MSS_NATIVE "Compile with -march=native" OFF)
option(MSS_WITH_HTJ2K "HTJ2K codec (OpenJPH); fetched if not installed" ON)
option(MSS_WITH_JXL "JPEG XL codec (libjxl), if installed" ON)

find_package(OpenSSL 3.0 REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

# ---- liboqs ---------------------------------------------------------------
find_package(liboqs CONFIG QUIET)
if(NOT liboqs_FOUND)
  if(MSS_FETCH_LIBOQS)
    message(STATUS "liboqs not found: fetching liboqs 0.16.0")
    include(FetchContent)
    set(OQS_BUILD_ONLY_LIB ON CACHE BOOL "" FORCE)
    set(OQS_USE_OPENSSL ON CACHE BOOL "" FORCE)
    set(OQS_MINIMAL_BUILD
        "SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87;SIG_slh_dsa_pure_sha2_128s;SIG_slh_dsa_pure_sha2_128f;SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_sha2_192s;SIG_slh_dsa_pure_sha2_256s"
        CACHE STRING "" FORCE)
    FetchContent_Declare(liboqs
      GIT_REPOSITORY https://github.com/open-quantum-safe/liboqs.git
      GIT_TAG 0.16.0
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(liboqs)
    set(MSS_OQS_TARGET oqs)
  else()
    message(FATAL_ERROR "liboqs not found; install it or set -DMSS_FETCH_LIBOQS=ON")
  endif()
else()
  set(MSS_OQS_TARGET OQS::oqs)
endif()

# ---- CharLS ---------------------------------------------------------------
find_package(charls CONFIG QUIET)
if(TARGET charls)
  set(MSS_CHARLS_TARGET charls)
else()
  find_path(CHARLS_INCLUDE_DIR charls/charls.h REQUIRED)
  find_library(CHARLS_LIBRARY NAMES charls CharLS REQUIRED)
  add_library(mss_charls INTERFACE)
  target_include_directories(mss_charls INTERFACE ${CHARLS_INCLUDE_DIR})
  target_link_libraries(mss_charls INTERFACE ${CHARLS_LIBRARY})
  set(MSS_CHARLS_TARGET mss_charls)
endif()

# ---- OpenJPEG -------------------------------------------------------------
find_package(OpenJPEG CONFIG QUIET)
find_path(OPENJPEG_INC openjpeg.h HINTS ${OPENJPEG_INCLUDE_DIRS} PATH_SUFFIXES openjpeg-2.5 openjpeg-2.4 openjpeg-2.3 REQUIRED)
find_library(OPENJPEG_LIB NAMES openjp2 REQUIRED)
add_library(mss_openjpeg INTERFACE)
target_include_directories(mss_openjpeg INTERFACE ${OPENJPEG_INC})
target_link_libraries(mss_openjpeg INTERFACE ${OPENJPEG_LIB})

# ---- OpenJPH (HTJ2K), optional --------------------------------------------
set(MSS_HTJ2K_TARGET "")
if(MSS_WITH_HTJ2K)
  find_package(openjph CONFIG QUIET)
  if(TARGET openjph)
    set(MSS_HTJ2K_TARGET openjph)
  else()
    find_path(OPENJPH_INC openjph/ojph_codestream.h)
    find_library(OPENJPH_LIB NAMES openjph)
    if(OPENJPH_INC AND OPENJPH_LIB)
      add_library(mss_openjph INTERFACE)
      target_include_directories(mss_openjph INTERFACE ${OPENJPH_INC})
      target_link_libraries(mss_openjph INTERFACE ${OPENJPH_LIB})
      set(MSS_HTJ2K_TARGET mss_openjph)
    else()
      message(STATUS "OpenJPH not found: fetching OpenJPH 0.33.0")
      include(FetchContent)
      set(OJPH_BUILD_EXECUTABLES OFF CACHE BOOL "" FORCE)
      set(OJPH_BUILD_TESTS OFF CACHE BOOL "" FORCE)
      set(OJPH_ENABLE_TIFF_SUPPORT OFF CACHE BOOL "" FORCE)
      set(BUILD_SHARED_LIBS_SAVED ${BUILD_SHARED_LIBS})
      set(BUILD_SHARED_LIBS OFF)
      FetchContent_Declare(openjph
        GIT_REPOSITORY https://github.com/aous72/OpenJPH.git
        GIT_TAG 0.33.0
        GIT_SHALLOW TRUE)
      FetchContent_MakeAvailable(openjph)
      set(BUILD_SHARED_LIBS ${BUILD_SHARED_LIBS_SAVED})
      add_library(mss_openjph INTERFACE)
      target_include_directories(mss_openjph INTERFACE ${openjph_SOURCE_DIR}/src/core)
      target_link_libraries(mss_openjph INTERFACE openjph)
      set(MSS_HTJ2K_TARGET mss_openjph)
    endif()
  endif()
endif()

# ---- libjxl (JPEG XL), optional --------------------------------------------
set(MSS_JXL_LIBS "")
if(MSS_WITH_JXL)
  find_path(JXL_INC jxl/encode.h)
  find_library(JXL_LIB NAMES jxl)
  if(JXL_INC AND JXL_LIB)
    # The codec needs the bit-depth API of libjxl >= 0.9; older versions,
    # such as the 0.7 packaged with Ubuntu 24.04, are skipped.
    include(CheckSymbolExists)
    set(CMAKE_REQUIRED_INCLUDES ${JXL_INC})
    set(CMAKE_REQUIRED_LIBRARIES ${JXL_LIB})
    check_symbol_exists(JxlEncoderSetFrameBitDepth "jxl/encode.h" MSS_JXL_HAS_BIT_DEPTH)
    unset(CMAKE_REQUIRED_INCLUDES)
    unset(CMAKE_REQUIRED_LIBRARIES)
    if(MSS_JXL_HAS_BIT_DEPTH)
      add_library(mss_jxl INTERFACE)
      target_include_directories(mss_jxl INTERFACE ${JXL_INC})
      target_link_libraries(mss_jxl INTERFACE ${JXL_LIB})
      set(MSS_JXL_LIBS mss_jxl)
    else()
      message(STATUS "libjxl is older than 0.9: JPEG XL codec disabled")
    endif()
  else()
    message(STATUS "libjxl not found: JPEG XL codec disabled")
  endif()
endif()

# ---- core library ---------------------------------------------------------
add_library(mss_core STATIC
  cpp/src/gf256.cpp
  cpp/src/ida.cpp
  cpp/src/shamir.cpp
  cpp/src/crypto.cpp
  cpp/src/codec.cpp
  cpp/src/codec_extra.cpp
  cpp/src/scheme.cpp
  cpp/src/baselines.cpp
  cpp/src/fnt.cpp)
target_include_directories(mss_core PUBLIC cpp/include)
if(MSS_HTJ2K_TARGET)
  target_link_libraries(mss_core PRIVATE ${MSS_HTJ2K_TARGET})
  target_compile_definitions(mss_core PRIVATE MSS_HAVE_HTJ2K=1)
endif()
if(MSS_JXL_LIBS)
  target_link_libraries(mss_core PRIVATE ${MSS_JXL_LIBS})
  target_compile_definitions(mss_core PRIVATE MSS_HAVE_JXL=1)
endif()
message(STATUS "Codecs: HTJ2K ${MSS_HTJ2K_TARGET}; JPEG XL ${MSS_JXL_LIBS}")
target_link_libraries(mss_core PUBLIC
  OpenSSL::Crypto ${MSS_OQS_TARGET} ${MSS_CHARLS_TARGET} mss_openjpeg ZLIB::ZLIB Threads::Threads)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(mss_core PRIVATE -Wall -Wextra -O3)
  if(MSS_NATIVE)
    target_compile_options(mss_core PRIVATE -march=native)
  endif()
endif()

add_executable(mss cpp/tools/mss_cli.cpp)
target_link_libraries(mss PRIVATE mss_core)

if(MSS_BUILD_TESTS)
  enable_testing()
  add_executable(mss_tests cpp/tests/test_core.cpp)
  target_link_libraries(mss_tests PRIVATE mss_core)
  add_test(NAME mss_tests COMMAND mss_tests)
endif()

# ---- Python module --------------------------------------------------------
if(MSS_BUILD_PYTHON)
  find_package(Python COMPONENTS Interpreter Development.Module REQUIRED)
  find_package(pybind11 CONFIG QUIET)
  if(NOT pybind11_FOUND)
    execute_process(COMMAND ${Python_EXECUTABLE} -m pybind11 --cmakedir
                    OUTPUT_VARIABLE _pyb_dir OUTPUT_STRIP_TRAILING_WHITESPACE
                    RESULT_VARIABLE _pyb_rc)
    if(_pyb_rc EQUAL 0)
      find_package(pybind11 CONFIG REQUIRED HINTS ${_pyb_dir})
    else()
      message(FATAL_ERROR "pybind11 not found: pip install pybind11, or -DMSS_BUILD_PYTHON=OFF")
    endif()
  endif()
  pybind11_add_module(_mss python/bindings.cpp)
  target_link_libraries(_mss PRIVATE mss_core)
  # Place the module inside the Python package so `import mss` finds it.
  set_target_properties(_mss PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/python/mss
    LIBRARY_OUTPUT_DIRECTORY_RELEASE ${CMAKE_CURRENT_SOURCE_DIR}/python/mss)
endif()

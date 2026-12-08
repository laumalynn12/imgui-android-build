cmake_minimum_required(VERSION 3.22.1)
project(Demo)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(JNI_PATH ${CMAKE_SOURCE_DIR})

set(DOBBY_ROOT ${CMAKE_SOURCE_DIR}/Includes/Dobby)

add_subdirectory(${CMAKE_SOURCE_DIR}/Includes/ByNameModding ${CMAKE_BINARY_DIR}/ByNameModding)

set(COMMON_FLAGS
    -w -s
    -Wno-error=format-security
    -fvisibility=hidden
    -fpermissive
    -fexceptions
)

set(CPP_FLAGS
    ${COMMON_FLAGS}
    -Werror
    -Wno-error=c++11-narrowing
    -Wall
)

add_library(Demo SHARED
    ${JNI_PATH}/main.cpp
    ${JNI_PATH}/Includes/ScanEngine.cpp
    ${JNI_PATH}/ImGui/imgui.cpp
    ${JNI_PATH}/ImGui/imgui_draw.cpp
    ${JNI_PATH}/ImGui/imgui_widgets.cpp
    ${JNI_PATH}/ImGui/imgui_tables.cpp
    ${JNI_PATH}/ImGui/backends/imgui_impl_opengl3.cpp
    ${JNI_PATH}/ImGui/backends/imgui_impl_android.cpp
)

target_include_directories(Demo PRIVATE
    ${JNI_PATH}
    ${JNI_PATH}/Includes
    ${JNI_PATH}/ImGui
    ${JNI_PATH}/ImGui/backends
    ${JNI_PATH}/ImGui/FONTS
    ${DOBBY_ROOT}/include
)

target_compile_options(Demo PRIVATE
    $<$<COMPILE_LANGUAGE:C>:${COMMON_FLAGS}>
    $<$<COMPILE_LANGUAGE:CXX>:${CPP_FLAGS}>
)

target_link_options(Demo PRIVATE
    -Wl,--gc-sections,--strip-all
)

add_library(dobby STATIC IMPORTED)
set_target_properties(dobby PROPERTIES
    IMPORTED_LOCATION ${DOBBY_ROOT}/${ANDROID_ABI}/libdobby.a
)

find_library(log-lib log)
find_library(android-lib android)
find_library(egl-lib EGL)
find_library(gles2-lib GLESv2)
find_library(gles3-lib GLESv3)

target_link_libraries(Demo
    ${log-lib}
    ${android-lib}
    ${egl-lib}
    ${gles2-lib}
    ${gles3-lib}
    dobby
    BNM
)
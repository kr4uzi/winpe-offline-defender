cmake_minimum_required(VERSION 3.30)

project(defender_offline_pe VERSION 0.1.0 LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

# an installed Boost package, or (for cross builds) a directory which contains the boost/ headers. nothing is downloaded
set(DEFENDER_OFFLINE_BOOST_ROOT "" CACHE PATH "Local Boost source/header tree")
add_library(defender_offline_boost INTERFACE)
if(DEFENDER_OFFLINE_BOOST_ROOT)
	if(NOT EXISTS "${DEFENDER_OFFLINE_BOOST_ROOT}/boost/asio/awaitable.hpp")
		message(FATAL_ERROR "DEFENDER_OFFLINE_BOOST_ROOT must contain boost/asio/awaitable.hpp")
	endif()
	target_include_directories(defender_offline_boost SYSTEM INTERFACE "${DEFENDER_OFFLINE_BOOST_ROOT}")
else()
	find_package(Boost 1.86 CONFIG REQUIRED)
	target_link_libraries(defender_offline_boost INTERFACE Boost::headers)
endif()
find_package(Threads REQUIRED)
target_link_libraries(defender_offline_boost INTERFACE Threads::Threads)

if(WIN32)
	add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 WINVER=0x0A00)
	# asio initializes Winsock (WSAStartup) even though we never open a socket
	target_link_libraries(defender_offline_boost INTERFACE ws2_32)
endif()
if(MSVC)
	add_compile_options(/W4 /permissive- /EHsc /Zc:__cplusplus /utf-8)
else()
	add_compile_options(-Wall -Wextra -Wpedantic)
endif()
if(MINGW)
	# no DLLs next to the executable: Windows PE has none of them
	add_link_options(-static -static-libgcc -static-libstdc++ $<$<CONFIG:Release,MinSizeRel>:-s>)
endif()

# the application itself. it does not know Windows: the classes it uses are implemented by the sources below
set(DEFENDER_OFFLINE_SOURCES src/defender_offline.cpp src/scan_log.cpp src/estimate.cpp src/error.cpp)
set(DEFENDER_OFFLINE_WINDOWS_SOURCES
	src/main.cpp
	src/window.cpp
	src/winpe.cpp
	src/installations.cpp
	src/disks.cpp
	src/definitions.cpp
	src/scanner.cpp
	src/quarantine.cpp
	src/bitlocker.cpp
	src/subprocess.cpp
	src/log.cpp
	src/win32.cpp
)

if(WIN32)
	enable_language(RC)
	add_executable(defender-offline WIN32 ${DEFENDER_OFFLINE_SOURCES} ${DEFENDER_OFFLINE_WINDOWS_SOURCES})
	target_include_directories(defender-offline PRIVATE src)
	target_link_libraries(defender-offline PRIVATE defender_offline_boost advapi32 user32 gdi32 comctl32 version ole32 oleaut32 wbemuuid)
	if(MSVC)
		target_sources(defender-offline PRIVATE src/application.manifest)
		# a GUI application (no console window) which still starts at int main()
		target_link_options(defender-offline PRIVATE /ENTRY:mainCRTStartup)
	else()
		target_sources(defender-offline PRIVATE src/resources.rc)
	endif()

	# loaded into Microsoft's scanner: one file, no dependencies besides Windows
	add_library(sighook MODULE src/sighook.cpp)
	set_target_properties(sighook PROPERTIES PREFIX "" OUTPUT_NAME sighook)

	# a test to run in Windows PE by hand (see tests/pe/fsprobe.cpp), not part of the image
	add_executable(fsprobe tests/pe/fsprobe.cpp src/definitions.cpp src/log.cpp src/win32.cpp src/error.cpp)
	target_include_directories(fsprobe PRIVATE src)
	target_link_libraries(fsprobe PRIVATE defender_offline_boost version)
	if(MINGW)
		target_link_options(fsprobe PRIVATE -municode)
	endif()

	# a test to run in Windows PE by hand (see tests/pe/renprobe.cpp): renames, moves and links files of the boot image
	add_executable(renprobe tests/pe/renprobe.cpp)
	if(MINGW)
		target_link_options(renprobe PRIVATE -municode)
	endif()
endif()

# the tests run anywhere: tests/fake.cpp takes the place of the Windows sources
include(CTest)
if(BUILD_TESTING)
	function(add_defender_offline_test target test_name)
		add_executable(${target} ${ARGN})
		target_include_directories(${target} PRIVATE src)
		target_link_libraries(${target} PRIVATE defender_offline_boost)
		add_test(NAME ${test_name} COMMAND ${target})
		set_tests_properties(${test_name} PROPERTIES TIMEOUT 30)
	endfunction()

	add_defender_offline_test(defender-offline-scan-log-tests scan-log tests/scan_log_test.cpp src/scan_log.cpp)
	add_defender_offline_test(defender-offline-estimate-tests estimate tests/estimate_test.cpp src/estimate.cpp)
	add_defender_offline_test(defender-offline-tests defender-offline tests/defender_offline_test.cpp tests/fake.cpp ${DEFENDER_OFFLINE_SOURCES})

	# the image scripts (scripts/*.py): offline parts only, no network, Windows or QEMU
	find_package(Python3 3.9 COMPONENTS Interpreter)
	if(Python3_Interpreter_FOUND)
		add_test(NAME scripts COMMAND ${Python3_EXECUTABLE} -I -m unittest discover
			-s ${CMAKE_CURRENT_SOURCE_DIR}/tests/python -t ${CMAKE_CURRENT_SOURCE_DIR}/tests/python)
		set_tests_properties(scripts PROPERTIES TIMEOUT 60)
	endif()
endif()

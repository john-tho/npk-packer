cmake_minimum_required(VERSION 3.20)

set(PROJECT_NAME npk-packer)
project(
	${PROJECT_NAME}
	LANGUAGES C
)

find_package(ZLIB)

add_executable(
	${PROJECT_NAME}
	main.c
)

set_target_properties(
	${PROJECT_NAME}
	PROPERTIES
	C_STANDARD 23
)

target_compile_options(
	${PROJECT_NAME}
	PRIVATE
	-Wall
	-Werror
	-Wextra
	-Wno-error=unused-function
)

target_link_libraries(
	${PROJECT_NAME}
	${ZLIB_LIBRARIES}
)

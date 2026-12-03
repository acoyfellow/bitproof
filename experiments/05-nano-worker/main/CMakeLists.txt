file(GLOB WASM3_SRCS "$ENV{WASM3_DIR}/source/m3_*.c")
list(FILTER WASM3_SRCS EXCLUDE REGEX "m3_api_.*\\.c$")
idf_component_register(
    SRCS "main.c" ${WASM3_SRCS}
    INCLUDE_DIRS "." "$ENV{WASM3_DIR}/source"
)
target_compile_definitions(${COMPONENT_LIB} PRIVATE d_m3HasWASI=0 d_m3MaxFunctionStackHeight=256)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function -Wno-unused-variable -Wno-format -O2)

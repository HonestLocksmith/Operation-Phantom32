Import("env")

# The whole firmware compiles as one large translation unit (main.cpp pulls in
# every module header). On Xtensa cores the `l32r` instruction can only reach a
# literal pool within 256 KB, so once the unit grew past that the linker failed
# with "literal target out of range" in large functions (e.g. cli_routes_extended).
# `-mtext-section-literals` lets the assembler intersperse literal pools inside
# .text so every `l32r` stays in range. Xtensa-only; the RISC-V (C3/C6) and
# native toolchains reject it, so guard on the MCU.
#
# The native test envs have no board, and calling env.BoardConfig() there aborts
# the build with "Board is not defined", so bail out before touching it.
if env.get("BOARD"):
    mcu = env.BoardConfig().get("build.mcu", "")
    if mcu in ("esp32", "esp32s2", "esp32s3"):
        env.Append(CCFLAGS=["-mtext-section-literals"])

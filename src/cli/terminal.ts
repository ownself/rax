import { dlopen, FFIType, ptr } from 'bun:ffi';

export const WIN32_STD_OUTPUT_HANDLE = -11;
export const WIN32_ENABLE_PROCESSED_OUTPUT = 0x0001;
export const WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004;
export const WIN32_DISABLE_NEWLINE_AUTO_RETURN = 0x0008;

/**
 * Computes the Windows stdout console mode needed when relaying a remote POSIX PTY
 * (where raw-mode TUI apps emit bare `\n` expecting cursor-down-only without auto-CR).
 */
export function computeRawWin32StdoutMode(currentMode: number): number {
  return (
    (currentMode |
      WIN32_ENABLE_PROCESSED_OUTPUT |
      WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING |
      WIN32_DISABLE_NEWLINE_AUTO_RETURN) >>>
    0
  );
}

interface Kernel32Console {
  symbols: {
    GetStdHandle(nStdHandle: number): number | bigint | null;
    GetConsoleMode(hConsoleHandle: number | bigint, lpMode: unknown): number;
    SetConsoleMode(hConsoleHandle: number | bigint, dwMode: number): number;
  };
}

let cachedKernel32: Kernel32Console | null | undefined;

function loadKernel32(): Kernel32Console | null {
  if (cachedKernel32 !== undefined) return cachedKernel32;
  if (process.platform !== 'win32') {
    cachedKernel32 = null;
    return null;
  }
  try {
    cachedKernel32 = dlopen('kernel32.dll', {
      GetStdHandle: { args: [FFIType.i32], returns: FFIType.ptr },
      GetConsoleMode: { args: [FFIType.ptr, FFIType.ptr], returns: FFIType.i32 },
      SetConsoleMode: { args: [FFIType.ptr, FFIType.u32], returns: FFIType.i32 },
    }) as unknown as Kernel32Console;
  } catch {
    cachedKernel32 = null;
  }
  return cachedKernel32;
}

/**
 * On Windows consoles (ConHost / Windows Terminal / ConPTY), `process.stdin.setRawMode(true)`
 * only modifies the input handle and leaves `STD_OUTPUT_HANDLE` with auto-CR on `\n` enabled.
 * Remote Linux/macOS TUIs in raw mode (e.g., BubbleTea / Antigravity) rely on bare `\n`
 * moving strictly down one line without resetting the column to 0 (matching `~ONLCR`),
 * followed by relative cursor-left escapes like `CSI 34 D`. Without
 * `DISABLE_NEWLINE_AUTO_RETURN`, rows collapse to column 0 and misalign horizontally.
 *
 * Returns a cleanup callback that restores the original console mode.
 */
export function enableRawStdoutMode(): () => void {
  if (process.platform !== 'win32') {
    return () => {};
  }
  const k32 = loadKernel32();
  if (!k32) return () => {};

  try {
    const hOut = k32.symbols.GetStdHandle(WIN32_STD_OUTPUT_HANDLE);
    if (!hOut || hOut === -1 || hOut === -1n) {
      return () => {};
    }
    const modeBuf = new Uint32Array(1);
    const ok = k32.symbols.GetConsoleMode(hOut, ptr(modeBuf));
    if (!ok) {
      return () => {};
    }
    const origMode = modeBuf[0]!;
    const desiredMode = computeRawWin32StdoutMode(origMode);
    if (desiredMode === origMode) {
      return () => {};
    }
    const setOk = k32.symbols.SetConsoleMode(hOut, desiredMode);
    if (!setOk) {
      return () => {};
    }
    let restored = false;
    return () => {
      if (restored) return;
      restored = true;
      try {
        k32.symbols.SetConsoleMode(hOut, origMode);
      } catch {
        /* ignore restore errors */
      }
    };
  } catch {
    return () => {};
  }
}

pub const WIN32_STD_INPUT_HANDLE: i32 = -10;
pub const WIN32_STD_OUTPUT_HANDLE: i32 = -11;
pub const WIN32_ENABLE_PROCESSED_OUTPUT: u32 = 0x0001;
pub const WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
pub const WIN32_DISABLE_NEWLINE_AUTO_RETURN: u32 = 0x0008;
pub const WIN32_ENABLE_VIRTUAL_TERMINAL_INPUT: u32 = 0x0200;

/// Computes the Windows stdout console mode needed when relaying a remote POSIX PTY
/// (where raw-mode TUI apps emit bare `\n` expecting cursor-down-only without auto-CR).
pub fn compute_raw_win32_stdout_mode(current_mode: u32) -> u32 {
    current_mode
        | WIN32_ENABLE_PROCESSED_OUTPUT
        | WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING
        | WIN32_DISABLE_NEWLINE_AUTO_RETURN
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::ffi::c_void;

    unsafe extern "system" {
        fn GetStdHandle(nStdHandle: i32) -> *mut c_void;
        fn GetConsoleMode(hConsoleHandle: *mut c_void, lpMode: *mut u32) -> i32;
        fn SetConsoleMode(hConsoleHandle: *mut c_void, dwMode: u32) -> i32;
    }

    pub struct Win32ConsoleRestore {
        orig_out: Option<(*mut c_void, u32)>,
        orig_in: Option<(*mut c_void, u32)>,
    }

    // Console handles are process-global opaque pointers valid across threads.
    unsafe impl Send for Win32ConsoleRestore {}

    impl Win32ConsoleRestore {
        pub fn enable_raw_vt() -> Self {
            let mut orig_out = None;
            let mut orig_in = None;
            unsafe {
                let h_out = GetStdHandle(WIN32_STD_OUTPUT_HANDLE);
                if !h_out.is_null() && h_out != (-1isize as *mut c_void) {
                    let mut mode: u32 = 0;
                    if GetConsoleMode(h_out, &mut mode) != 0 {
                        let desired = compute_raw_win32_stdout_mode(mode);
                        if desired != mode && SetConsoleMode(h_out, desired) != 0 {
                            orig_out = Some((h_out, mode));
                        }
                    }
                }
                let h_in = GetStdHandle(WIN32_STD_INPUT_HANDLE);
                if !h_in.is_null() && h_in != (-1isize as *mut c_void) {
                    let mut mode: u32 = 0;
                    if GetConsoleMode(h_in, &mut mode) != 0 {
                        // Ensure VT input sequences (arrow keys, Escape, etc.) are emitted as bytes
                        let desired = mode | WIN32_ENABLE_VIRTUAL_TERMINAL_INPUT;
                        if desired != mode && SetConsoleMode(h_in, desired) != 0 {
                            orig_in = Some((h_in, mode));
                        }
                    }
                }
            }
            Self { orig_out, orig_in }
        }
    }

    impl Drop for Win32ConsoleRestore {
        fn drop(&mut self) {
            unsafe {
                if let Some((h_out, mode)) = self.orig_out.take() {
                    let _ = SetConsoleMode(h_out, mode);
                }
                if let Some((h_in, mode)) = self.orig_in.take() {
                    let _ = SetConsoleMode(h_in, mode);
                }
            }
        }
    }
}

pub fn terminal_size_or_default() -> (u16, u16) {
    crossterm::terminal::size().unwrap_or((120, 36))
}

pub struct RawTerminalGuard {
    raw_enabled: bool,
    #[cfg(windows)]
    _win32_restore: Option<win32::Win32ConsoleRestore>,
}

impl RawTerminalGuard {
    pub fn enter(tty: bool) -> Self {
        if !tty {
            return Self {
                raw_enabled: false,
                #[cfg(windows)]
                _win32_restore: None,
            };
        }
        let raw_enabled = crossterm::terminal::enable_raw_mode().is_ok();
        #[cfg(windows)]
        let win32_restore = Some(win32::Win32ConsoleRestore::enable_raw_vt());
        Self {
            raw_enabled,
            #[cfg(windows)]
            _win32_restore: win32_restore,
        }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let _ = self._win32_restore.take();
        }
        if self.raw_enabled {
            let _ = crossterm::terminal::disable_raw_mode();
            self.raw_enabled = false;
        }
    }
}

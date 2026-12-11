//! Native window chrome helpers for the frameless title bar.

#[cfg(windows)]
mod native {
    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(class: *const u16, title: *const u16) -> *mut core::ffi::c_void;
        fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
        fn GetWindowRect(hwnd: *mut core::ffi::c_void, rect: *mut Rect) -> i32;
        fn SetWindowPos(
            hwnd: *mut core::ffi::c_void,
            insert_after: *mut core::ffi::c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn SystemParametersInfoW(action: u32, param: u32, data: *mut Rect, update: u32) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
        fn IsZoomed(hwnd: *mut core::ffi::c_void) -> i32;
        fn IsIconic(hwnd: *mut core::ffi::c_void) -> i32;
        fn ShowWindow(hwnd: *mut core::ffi::c_void, command: i32) -> i32;
        fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    const SPI_GETWORKAREA: u32 = 0x0030;
    const SM_CXSCREEN: i32 = 0;
    const SM_CYSCREEN: i32 = 1;
    const SW_RESTORE: i32 = 9;
    const SW_MAXIMIZE: i32 = 3;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const HWND_NOTOPMOST: isize = -2;

    fn app_window() -> Option<*mut core::ffi::c_void> {
        let title: Vec<u16> = "Skeptical\0".encode_utf16().collect();
        let hwnd = unsafe { FindWindowW(core::ptr::null(), title.as_ptr()) };
        (!hwnd.is_null()).then_some(hwnd)
    }

    /// Opt into per-monitor DPI scaling before any window exists. This keeps
    /// text and hit targets at the size the user configured in Windows.
    pub fn enable_dpi_awareness() {
        const PER_MONITOR_AWARE_V2: isize = -4;
        unsafe {
            SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2);
        }
    }

    /// Toggle the real Win32 window state. Slint's `set_maximized` can get out
    /// of step with a frameless window: the window grows, but the scene can
    /// keep the old size. Driving the native state and reporting the actual
    /// result back keeps the title bar in sync and restores reliably.
    pub fn toggle_maximize() -> Option<bool> {
        let hwnd = app_window()?;
        unsafe {
            if IsZoomed(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_MAXIMIZE);
            }
            // A borderless window must never stay above other applications.
            SetWindowPos(
                hwnd,
                HWND_NOTOPMOST as *mut core::ffi::c_void,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
            SetForegroundWindow(hwnd);
            Some(IsZoomed(hwnd) != 0)
        }
    }

    /// Windows reports a minimised window as not maximised. Do not let the
    /// title-bar sync flip the glyph while the window is minimised.
    pub fn is_maximized() -> Option<bool> {
        let hwnd = app_window()?;
        unsafe {
            if IsIconic(hwnd) != 0 {
                None
            } else {
                Some(IsZoomed(hwnd) != 0)
            }
        }
    }

    /// Place the window in the middle of the usable desktop and make sure it
    /// fits. This prevents a high-DPI startup from creating a window that is
    /// larger than the screen and captures clicks outside the visible UI.
    pub fn center_main_window() {
        let Some(hwnd) = app_window() else { return };
        unsafe {
            // Windows can restore the last maximised placement. Start in the
            // designed windowed size instead, then let the user maximise.
            if IsZoomed(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            }
            let mut window = Rect::default();
            if GetWindowRect(hwnd, &mut window) == 0 {
                return;
            }
            let mut width = (window.right - window.left).max(1);
            let mut height = (window.bottom - window.top).max(1);

            let mut work = Rect::default();
            let has_work = SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut work, 0) != 0;
            if !has_work {
                work.right = GetSystemMetrics(SM_CXSCREEN);
                work.bottom = GetSystemMetrics(SM_CYSCREEN);
            }
            let work_width = (work.right - work.left).max(1);
            let work_height = (work.bottom - work.top).max(1);
            width = width.min(work_width);
            height = height.min(work_height);
            let x = work.left + ((work_width - width) / 2).max(0);
            let y = work.top + ((work_height - height) / 2).max(0);
            SetWindowPos(
                hwnd,
                core::ptr::null_mut(),
                x,
                y,
                width,
                height,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }
}

#[cfg(windows)]
pub use native::{center_main_window, enable_dpi_awareness, is_maximized, toggle_maximize};

#[cfg(not(windows))]
pub fn enable_dpi_awareness() {}

#[cfg(not(windows))]
pub fn center_main_window() {}

#[cfg(not(windows))]
pub fn toggle_maximize() -> Option<bool> {
    None
}

#[cfg(not(windows))]
pub fn is_maximized() -> Option<bool> {
    None
}

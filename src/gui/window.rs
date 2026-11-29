use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{ffi::c_void, mem::size_of};

const WINDOW_CORNER_PREFERENCE: u32 = 33;
const ROUND: u32 = 2;

#[link(name = "dwmapi")]
unsafe extern "system" {
    fn DwmSetWindowAttribute(
        window: *mut c_void,
        attribute: u32,
        value: *const c_void,
        size: u32,
    ) -> i32;
}

pub fn round_corners(context: &eframe::CreationContext<'_>) -> bool {
    let Ok(window) = context.window_handle() else {
        return false;
    };
    let RawWindowHandle::Win32(handle) = window.as_raw() else {
        return false;
    };
    // The context keeps the HWND alive for this call, and DWM copies the preference.
    let result = unsafe {
        DwmSetWindowAttribute(
            handle.hwnd.get() as *mut c_void,
            WINDOW_CORNER_PREFERENCE,
            (&ROUND as *const u32).cast(),
            size_of::<u32>() as u32,
        )
    };
    result >= 0
}

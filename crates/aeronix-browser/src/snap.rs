//! Windows 11 offers its window layouts when the pointer rests on a window's maximize button. Ours
//! is drawn by the toolbar page, which Windows cannot see, so an all but invisible window of our
//! own lies over it and answers "this is the maximize button". It passes the hover and the click on.

use tao::event_loop::EventLoopProxy;
use windows::core::w;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Gdi::{GetStockObject, BLACK_BRUSH, HBRUSH};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Input::KeyboardAndMouse::{TrackMouseEvent, TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, GetWindowLongPtrW, RegisterClassW, SetLayeredWindowAttributes, SetWindowLongPtrW, SetWindowPos, ShowWindow, GWLP_USERDATA, HTMAXBUTTON, HWND_TOP, LWA_ALPHA, SWP_NOACTIVATE,
    SWP_SHOWWINDOW, SW_HIDE, WM_NCHITTEST, WM_NCLBUTTONDBLCLK, WM_NCLBUTTONDOWN, WM_NCLBUTTONUP, WM_NCMOUSEMOVE, WNDCLASSW, WS_CHILD, WS_EX_LAYERED,
};

use crate::Ev;

const WM_NCMOUSELEAVE: u32 = 0x02A2;

struct State {
    proxy: EventLoopProxy<Ev>,
    over: bool,
}

pub struct Snap {
    window: Option<HWND>,
    /// Where it lies, in pixels of the browser window: x, y, width, height.
    at: Option<(i32, i32, i32, i32)>,
}

unsafe extern "system" fn handle(window: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut State;
    match message {
        WM_NCHITTEST => return LRESULT(HTMAXBUTTON as isize),
        WM_NCMOUSEMOVE => {
            if let Some(state) = state.as_mut().filter(|s| !s.over) {
                state.over = true;
                let mut track = TRACKMOUSEEVENT { cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32, dwFlags: TME_LEAVE | TME_NONCLIENT, hwndTrack: window, dwHoverTime: 0 };
                let _ = TrackMouseEvent(&mut track);
                let _ = state.proxy.send_event(Ev::MaxHover(true));
            }
        }
        WM_NCMOUSELEAVE => {
            if let Some(state) = state.as_mut() {
                state.over = false;
                let _ = state.proxy.send_event(Ev::MaxHover(false));
            }
        }
        // Answered here, or Windows would draw its old grey button over ours.
        WM_NCLBUTTONDOWN | WM_NCLBUTTONDBLCLK => return LRESULT(0),
        WM_NCLBUTTONUP => {
            if let Some(state) = state.as_ref() {
                let _ = state.proxy.send_event(Ev::MaxClick);
            }
            return LRESULT(0);
        }
        _ => {}
    }
    DefWindowProcW(window, message, wparam, lparam)
}

impl Snap {
    pub fn new(parent: HWND, proxy: EventLoopProxy<Ev>) -> Snap {
        let window = unsafe {
            let program = GetModuleHandleW(None).map(|m| HINSTANCE(m.0)).unwrap_or_default();
            let class = w!("AeronixMaximizeButton");
            RegisterClassW(&WNDCLASSW { lpfnWndProc: Some(handle), hInstance: program, lpszClassName: class, hbrBackground: HBRUSH(GetStockObject(BLACK_BRUSH).0), ..Default::default() });
            CreateWindowExW(WS_EX_LAYERED, class, w!(""), WS_CHILD, 0, 0, 0, 0, Some(parent), None, Some(program), None).ok()
        };
        if let Some(window) = window {
            unsafe {
                // One part in 255: nothing to see, but it still catches the pointer.
                let _ = SetLayeredWindowAttributes(window, COLORREF(0), 1, LWA_ALPHA);
                SetWindowLongPtrW(window, GWLP_USERDATA, Box::into_raw(Box::new(State { proxy, over: false })) as isize);
            }
        }
        Snap { window, at: None }
    }

    /// Lies over the button, or hides when there is none to be seen.
    pub fn place(&mut self, at: Option<(i32, i32, i32, i32)>) {
        self.at = at;
        self.raise();
    }

    /// Back on top after other views were moved.
    pub fn raise(&self) {
        let Some(window) = self.window else { return };
        unsafe {
            match self.at {
                Some((x, y, width, height)) => {
                    let _ = SetWindowPos(window, Some(HWND_TOP), x, y, width, height, SWP_NOACTIVATE | SWP_SHOWWINDOW);
                }
                None => {
                    let _ = ShowWindow(window, SW_HIDE);
                }
            }
        }
    }
}

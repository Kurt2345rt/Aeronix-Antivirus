//! Notification-area icon with a small menu. Events are polled from the UI thread.

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

pub enum TrayCommand {
    Open,
    QuickScan,
    Exit,
}

pub struct Tray {
    icon: TrayIcon,
    open: MenuId,
    scan: MenuId,
    exit: MenuId,
}

impl Tray {
    pub fn new() -> anyhow::Result<Self> {
        let menu = Menu::new();
        let open = MenuItem::new("Open Aeronix", true, None);
        let scan = MenuItem::new("Run a quick scan", true, None);
        let exit = MenuItem::new("Exit", true, None);
        menu.append_items(&[&open, &scan, &PredefinedMenuItem::separator(), &exit])?;
        let icon = TrayIconBuilder::new()
            .with_tooltip("Aeronix Antivirus")
            .with_icon(Icon::from_resource(1, None)?)
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()?;
        Ok(Self { icon, open: open.id().clone(), scan: scan.id().clone(), exit: exit.id().clone() })
    }

    pub fn set_tooltip(&self, text: &str) {
        let _ = self.icon.set_tooltip(Some(text));
    }

    /// Commands waiting since the last call.
    pub fn poll(&self) -> Vec<TrayCommand> {
        let mut out = Vec::new();
        while let Ok(e) = MenuEvent::receiver().try_recv() {
            if e.id == self.open {
                out.push(TrayCommand::Open);
            } else if e.id == self.scan {
                out.push(TrayCommand::QuickScan);
            } else if e.id == self.exit {
                out.push(TrayCommand::Exit);
            }
        }
        while let Ok(e) = TrayIconEvent::receiver().try_recv() {
            match e {
                TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. } => {
                    out.push(TrayCommand::Open)
                }
                _ => {}
            }
        }
        out
    }
}

//! Phím tắt cấu hình được: `%APPDATA%\MCGSRecovery\keybindings.json`.
//! Lần đầu chạy tự tạo file mẫu mặc định. File lỗi -> log 1 dòng,
//! dùng mặc định. Mỗi action nhận 1 chuỗi ("Ctrl+O") hoặc mảng
//! chuỗi (["F5", "Ctrl+Enter"]).

use std::collections::HashMap;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Binding {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub key: egui::Key,
}

impl Binding {
    pub fn parse(s: &str) -> Option<Binding> {
        let mut b = Binding { ctrl: false, alt: false, shift: false, key: egui::Key::Escape };
        let mut have_key = false;
        for part in s.split('+') {
            match part.trim().to_ascii_lowercase().as_str() {
                "ctrl" | "control" => b.ctrl = true,
                "alt" => b.alt = true,
                "shift" => b.shift = true,
                "" => return None,
                name => {
                    b.key = parse_key(name)?;
                    have_key = true;
                }
            }
        }
        if have_key { Some(b) } else { None }
    }

    pub fn label(&self) -> String {
        let mut parts = Vec::new();
        if self.ctrl { parts.push("Ctrl".to_string()); }
        if self.alt { parts.push("Alt".to_string()); }
        if self.shift { parts.push("Shift".to_string()); }
        parts.push(key_label(self.key));
        parts.join("+")
    }

    pub fn pressed(&self, ctx: &egui::Context) -> bool {
        ctx.input(|i| {
            i.modifiers.ctrl == self.ctrl
                && i.modifiers.alt == self.alt
                && i.modifiers.shift == self.shift
                && i.key_pressed(self.key)
        })
    }
}

fn parse_key(name: &str) -> Option<egui::Key> {
    use egui::Key::*;
    Some(match name {
        "a" => A, "b" => B, "c" => C, "d" => D, "e" => E, "f" => F, "g" => G,
        "h" => H, "i" => I, "j" => J, "k" => K, "l" => L, "m" => M, "n" => N,
        "o" => O, "p" => P, "q" => Q, "r" => R, "s" => S, "t" => T, "u" => U,
        "v" => V, "w" => W, "x" => X, "y" => Y, "z" => Z,
        "0" => Num0, "1" => Num1, "2" => Num2, "3" => Num3, "4" => Num4,
        "5" => Num5, "6" => Num6, "7" => Num7, "8" => Num8, "9" => Num9,
        "f1" => F1, "f2" => F2, "f3" => F3, "f4" => F4, "f5" => F5, "f6" => F6,
        "f7" => F7, "f8" => F8, "f9" => F9, "f10" => F10, "f11" => F11, "f12" => F12,
        "enter" | "return" => Enter,
        "esc" | "escape" => Escape,
        "space" => Space,
        "tab" => Tab,
        "backspace" => Backspace,
        "delete" | "del" => Delete,
        "insert" | "ins" => Insert,
        "home" => Home, "end" => End,
        "pageup" => PageUp, "pagedown" => PageDown,
        "up" => ArrowUp, "down" => ArrowDown, "left" => ArrowLeft, "right" => ArrowRight,
        _ => return None,
    })
}

fn key_label(key: egui::Key) -> String {
    use egui::Key::*;
    match key {
        Escape => "Esc".into(),
        Enter => "Enter".into(),
        Space => "Space".into(),
        ArrowUp => "Up".into(), ArrowDown => "Down".into(),
        ArrowLeft => "Left".into(), ArrowRight => "Right".into(),
        other => format!("{other:?}").trim_start_matches("Num").to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct KeyBindings {
    pub choose_folder: Vec<Binding>,
    pub choose_file: Vec<Binding>,
    pub run: Vec<Binding>,
    pub menu_file: Vec<Binding>,
    pub menu_activate: Vec<Binding>,
    pub menu_help: Vec<Binding>,
    pub clear_log: Vec<Binding>,
    pub refresh: Vec<Binding>,
    pub clear_all: Vec<Binding>,
    pub copy_log: Vec<Binding>,
    pub open_output: Vec<Binding>,
    pub close: Vec<Binding>,
}

impl Default for KeyBindings {
    fn default() -> Self {
        let p = |s: &str| Binding::parse(s).into_iter().collect::<Vec<_>>();
        Self {
            choose_folder: p("Ctrl+O"),
            choose_file: p("Ctrl+Shift+O"),
            run: vec![Binding::parse("F5").unwrap(), Binding::parse("Ctrl+Enter").unwrap()],
            menu_file: p("Alt+F"),
            menu_activate: p("Alt+K"),
            menu_help: p("Alt+U"),
            clear_log: p("Ctrl+L"),
            refresh: p("Ctrl+R"),
            clear_all: p("Ctrl+Shift+Delete"),
            copy_log: p("Ctrl+Shift+C"),
            open_output: p("Ctrl+E"),
            close: p("Esc"),
        }
    }
}

impl KeyBindings {
    pub fn pressed(&self, ctx: &egui::Context, action: &[Binding]) -> bool {
        action.iter().any(|b| b.pressed(ctx))
    }
    /// Nhãn phím tắt đầu tiên của action (hiện cạnh mục menu).
    pub fn label(action: &[Binding]) -> String {
        action.first().map(|b| b.label()).unwrap_or_default()
    }
}

pub fn config_path() -> PathBuf {
    crate::license::config_dir().join("keybindings.json")
}

const DEFAULT_JSON: &str = r#"{
  "_huong_dan": "Sua phim tat tai day. Dinh dang: Ctrl/Alt/Shift + phim (A-Z, 0-9, F1-F12, Enter, Esc, Space...). Mot action nhan 1 chuoi hoac mang chuoi. Khoi dong lai tool de ap dung.",
  "choose_folder": "Ctrl+O",
  "choose_file": "Ctrl+Shift+O",
  "run": ["F5", "Ctrl+Enter"],
  "menu_file": "Alt+F",
  "menu_activate": "Alt+K",
  "menu_help": "Alt+U",
  "clear_log": "Ctrl+L",
  "refresh": "Ctrl+R",
  "clear_all": "Ctrl+Shift+Delete",
  "copy_log": "Ctrl+Shift+C",
  "open_output": "Ctrl+E",
  "close": "Esc"
}
"#;

/// Nạp config phím. Tự tạo file mẫu lần đầu. Trả (bindings, dòng log
/// cảnh báo nếu file lỗi — khi đó dùng mặc định).
pub fn load() -> (KeyBindings, Option<String>) {
    let path = config_path();
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, DEFAULT_JSON);
        return (KeyBindings::default(), None);
    }
    let parsed = std::fs::read_to_string(&path)
        .map_err(|e| e.to_string())
        .and_then(|text| {
            serde_json::from_str::<HashMap<String, serde_json::Value>>(&text)
                .map_err(|e| e.to_string())
        });
    let map = match parsed {
        Ok(m) => m,
        Err(e) => {
            return (
                KeyBindings::default(),
                Some(format!(
                    "[!!] Không đọc được keybindings.json ({e}), dùng phím tắt mặc định."
                )),
            );
        }
    };
    let mut kb = KeyBindings::default();
    let mut bad: Vec<String> = Vec::new();
    let apply = |name: &str, slot: &mut Vec<Binding>, bad: &mut Vec<String>| {
        if let Some(v) = map.get(name) {
            let strs: Vec<&str> = match v {
                serde_json::Value::String(s) => vec![s.as_str()],
                serde_json::Value::Array(a) => {
                    a.iter().filter_map(|x| x.as_str()).collect()
                }
                _ => Vec::new(),
            };
            let bindings: Vec<Binding> =
                strs.iter().filter_map(|s| Binding::parse(s)).collect();
            if bindings.is_empty() {
                bad.push(name.to_string());
            } else {
                *slot = bindings;
            }
        }
    };
    apply("choose_folder", &mut kb.choose_folder, &mut bad);
    apply("choose_file", &mut kb.choose_file, &mut bad);
    apply("run", &mut kb.run, &mut bad);
    apply("menu_file", &mut kb.menu_file, &mut bad);
    apply("menu_activate", &mut kb.menu_activate, &mut bad);
    apply("menu_help", &mut kb.menu_help, &mut bad);
    apply("clear_log", &mut kb.clear_log, &mut bad);
    apply("refresh", &mut kb.refresh, &mut bad);
    apply("clear_all", &mut kb.clear_all, &mut bad);
    apply("copy_log", &mut kb.copy_log, &mut bad);
    apply("open_output", &mut kb.open_output, &mut bad);
    apply("close", &mut kb.close, &mut bad);
    let warn = if bad.is_empty() {
        None
    } else {
        Some(format!(
            "[!!] keybindings.json có phím không hợp lệ ({}) — các mục đó dùng mặc định.",
            bad.join(", ")
        ))
    };
    (kb, warn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_label() {
        assert_eq!(Binding::parse("Ctrl+O").unwrap().label(), "Ctrl+O");
        assert_eq!(Binding::parse("f5").unwrap().label(), "F5");
        assert_eq!(Binding::parse("Ctrl+Enter").unwrap().label(), "Ctrl+Enter");
        assert_eq!(Binding::parse("Alt+F").unwrap().label(), "Alt+F");
        assert_eq!(Binding::parse("Esc").unwrap().label(), "Esc");
        assert!(Binding::parse("Ctrl+").is_none());
        assert!(Binding::parse("Ctrl+PhimLa").is_none());
        assert!(Binding::parse("").is_none());
    }

    #[test]
    fn defaults_match_spec() {
        let kb = KeyBindings::default();
        assert_eq!(KeyBindings::label(&kb.choose_folder), "Ctrl+O");
        assert_eq!(KeyBindings::label(&kb.choose_file), "Ctrl+Shift+O");
        assert_eq!(kb.run.len(), 2);
        assert_eq!(KeyBindings::label(&kb.menu_file), "Alt+F");
        assert_eq!(KeyBindings::label(&kb.menu_activate), "Alt+K");
        assert_eq!(KeyBindings::label(&kb.menu_help), "Alt+U");
        assert_eq!(KeyBindings::label(&kb.clear_log), "Ctrl+L");
        assert_eq!(KeyBindings::label(&kb.refresh), "Ctrl+R");
        assert_eq!(KeyBindings::label(&kb.clear_all), "Ctrl+Shift+Delete");
        assert_eq!(KeyBindings::label(&kb.copy_log), "Ctrl+Shift+C");
        assert_eq!(KeyBindings::label(&kb.open_output), "Ctrl+E");
        assert_eq!(KeyBindings::label(&kb.close), "Esc");
    }
}

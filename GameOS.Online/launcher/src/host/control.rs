//! A way for the program that started the session (Game OS's Quick Guide) to steer it:
//! it appends command lines to `commands.txt` in the directory named by
//! `GAMEOS_SESSION_CONTROL`, and reads `state.json` the session writes back.
//!
//! Commands (one per line, players counted from 1): `layout <name>`, `drop <n>`,
//! `rejoin <n>`, `focus <n>`, `zoom`, `block` (renewed while the Quick Guide is open) and `unblock`.

use peerparty_protocol::session::LayoutPreset;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const ENV_DIR: &str = "GAMEOS_SESSION_CONTROL";
const POLL: Duration = Duration::from_millis(250);

#[derive(Debug, PartialEq)]
pub enum Cmd {
    Layout(LayoutPreset),
    /// Zero-based seat.
    Drop(usize),
    Rejoin(usize),
    Focus(usize),
    Zoom,
    /// Game OS's Quick Guide is open (a lease: it must be renewed) or closed.
    Guide(bool),
}

pub struct Control {
    dir: PathBuf,
    polled: Instant,
    last_state: String,
}

pub fn parse_layout(name: &str) -> Option<LayoutPreset> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "single" => LayoutPreset::Single,
        "horizontal" => LayoutPreset::Horizontal,
        "vertical" => LayoutPreset::Vertical,
        "grid2x2" | "grid" => LayoutPreset::Grid2x2,
        "top2" => LayoutPreset::TopTwo,
        "bottom2" => LayoutPreset::BottomTwo,
        _ => return None,
    })
}

pub fn parse(text: &str) -> Vec<Cmd> {
    let seat = |s: Option<&str>| s.and_then(|s| s.trim().parse::<usize>().ok()).filter(|&n| n >= 1).map(|n| n - 1);
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let verb = words.next()?.to_ascii_lowercase();
            match verb.as_str() {
                "layout" => parse_layout(words.next()?).map(Cmd::Layout),
                "drop" => seat(words.next()).map(Cmd::Drop),
                "rejoin" => seat(words.next()).map(Cmd::Rejoin),
                "focus" => seat(words.next()).map(Cmd::Focus),
                "zoom" => Some(Cmd::Zoom),
                "block" => Some(Cmd::Guide(true)),
                "unblock" => Some(Cmd::Guide(false)),
                _ => None,
            }
        })
        .collect()
}

impl Control {
    pub fn from_env() -> Option<Control> {
        let dir = PathBuf::from(std::env::var_os(ENV_DIR)?);
        std::fs::create_dir_all(&dir).ok()?;
        let _ = std::fs::remove_file(dir.join("commands.txt"));
        Some(Control { dir, polled: Instant::now() - POLL, last_state: String::new() })
    }

    /// Whether it's time to look for commands again.
    pub fn due(&mut self) -> bool {
        if self.polled.elapsed() < POLL {
            return false;
        }
        self.polled = Instant::now();
        true
    }

    /// The commands waiting; the file is taken (renamed) first so none is lost or run twice.
    pub fn take(&mut self) -> Vec<Cmd> {
        let path = self.dir.join("commands.txt");
        let taken = self.dir.join("commands.run");
        if std::fs::rename(&path, &taken).is_err() {
            return Vec::new();
        }
        let text = std::fs::read_to_string(&taken).unwrap_or_default();
        let _ = std::fs::remove_file(&taken);
        parse(&text)
    }

    /// Writes `state.json` when it changed.
    pub fn publish(&mut self, json: String) {
        if json != self.last_state {
            let tmp = self.dir.join("state.tmp");
            if std::fs::write(&tmp, &json).is_ok() && std::fs::rename(&tmp, self.dir.join("state.json")).is_ok() {
                self.last_state = json;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands() {
        let cmds = parse("layout grid2x2\ndrop 2\nrejoin 3\nfocus 1\nzoom\nnonsense\ndrop 0\n");
        assert_eq!(cmds, vec![Cmd::Layout(LayoutPreset::Grid2x2), Cmd::Drop(1), Cmd::Rejoin(2), Cmd::Focus(0), Cmd::Zoom]);
    }
}

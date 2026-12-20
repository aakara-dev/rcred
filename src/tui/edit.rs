//! A small text input with a cursor. Its text is wiped when dropped.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::Zeroizing;

use crate::vault::Secret;

pub struct TextEdit {
    text: Zeroizing<String>,
    /// Byte offset, always on a character boundary.
    pos: usize,
    pub multiline: bool,
}

impl TextEdit {
    pub fn new(s: &str) -> Self {
        // Room to type without reallocating, which would leave old copies.
        let mut text = Zeroizing::new(String::with_capacity(s.len().max(512) * 2));
        text.push_str(s);
        TextEdit {
            pos: text.len(),
            text,
            multiline: false,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn secret(&self) -> Secret {
        Secret::new(self.text.as_str())
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Text before and after the cursor.
    pub fn split(&self) -> (&str, &str) {
        self.text.split_at(self.pos)
    }

    pub fn insert(&mut self, s: &str) {
        let s: Zeroizing<String> = Zeroizing::new(
            s.replace("\r\n", "\n")
                .replace('\r', "\n")
                .chars()
                .filter(|c| !c.is_control() || (self.multiline && matches!(c, '\n' | '\t')))
                .collect(),
        );
        self.text.insert_str(self.pos, &s);
        self.pos += s.len();
    }

    fn prev(&self) -> usize {
        self.text[..self.pos]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i)
    }

    /// False if the key means nothing here.
    pub fn key(&mut self, k: KeyEvent) -> bool {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        match k.code {
            KeyCode::Char('u') if ctrl => {
                self.text.replace_range(..self.pos, "");
                self.pos = 0;
            }
            KeyCode::Char('w') if ctrl => {
                let head = self.text[..self.pos].trim_end();
                let at = head.rfind([' ', '/', '\n']).map_or(0, |i| i + 1);
                self.text.replace_range(at..self.pos, "");
                self.pos = at;
            }
            KeyCode::Home => self.pos = 0,
            KeyCode::End => self.pos = self.text.len(),
            KeyCode::Char('a') if ctrl => self.pos = 0,
            KeyCode::Char('e') if ctrl => self.pos = self.text.len(),
            KeyCode::Char(c) if !ctrl => self.insert(c.encode_utf8(&mut [0; 4])),
            KeyCode::Enter if self.multiline => self.insert("\n"),
            KeyCode::Backspace => {
                let p = self.prev();
                self.text.replace_range(p..self.pos, "");
                self.pos = p;
            }
            KeyCode::Delete => {
                if let Some(c) = self.text[self.pos..].chars().next() {
                    self.text
                        .replace_range(self.pos..self.pos + c.len_utf8(), "");
                }
            }
            KeyCode::Left => self.pos = self.prev(),
            KeyCode::Right => {
                self.pos += self.text[self.pos..]
                    .chars()
                    .next()
                    .map_or(0, char::len_utf8);
            }
            _ => return false,
        }
        true
    }
}

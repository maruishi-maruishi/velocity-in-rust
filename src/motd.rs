//! Turns the configured MOTD into a chat component.
//!
//! Supports `&a` / `§a` codes, `&#rrggbb`, and the common MiniMessage tags:
//! colors, `<#rrggbb>`, decorations, `<gradient:..>`, `<rainbow>`, `<newline>`.

use serde_json::{json, Value};

const COLORS: [(&str, u32); 16] = [
    ("black", 0x000000), ("dark_blue", 0x0000aa), ("dark_green", 0x00aa00), ("dark_aqua", 0x00aaaa),
    ("dark_red", 0xaa0000), ("dark_purple", 0xaa00aa), ("gold", 0xffaa00), ("gray", 0xaaaaaa),
    ("dark_gray", 0x555555), ("blue", 0x5555ff), ("green", 0x55ff55), ("aqua", 0x55ffff),
    ("red", 0xff5555), ("light_purple", 0xff55ff), ("yellow", 0xffff55), ("white", 0xffffff),
];
/// In the order of the codes k, l, m, n, o.
const DECORATIONS: [&str; 5] = ["obfuscated", "bold", "strikethrough", "underlined", "italic"];

#[derive(Clone, PartialEq, Default)]
struct Style {
    color: Option<String>,
    on: [bool; 5],
    /// Index of the gradient that colors this character.
    gradient: Option<usize>,
}

struct Gradient {
    start: usize,
    end: Option<usize>,
    /// Empty for a rainbow.
    stops: Vec<u32>,
}

enum Tag {
    Color(String),
    Decoration(usize, bool),
    Gradient(Vec<u32>),
    Newline,
    Reset,
}

pub fn parse(s: &str) -> Value {
    let mut chars: Vec<(char, Style)> = vec![];
    let mut gradients: Vec<Gradient> = vec![];
    let mut open: Vec<(String, Style)> = vec![];
    let mut style = Style::default();
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if c == '\\' && matches!(rest.as_bytes().get(1), Some(b'<' | b'\\' | b'&')) {
            chars.push((rest.as_bytes()[1] as char, style.clone()));
            rest = &rest[2..];
            continue;
        }
        if c == '&' || c == '§' {
            if let Some(len) = legacy(&rest[c.len_utf8()..], &mut style) {
                rest = &rest[c.len_utf8() + len..];
                continue;
            }
        }
        if let Some((inner, after)) = rest.strip_prefix('<').and_then(|r| r.split_once('>')) {
            let inner = inner.to_lowercase();
            if let Some(name) = inner.strip_prefix('/') {
                if let Some(i) = open.iter().rposition(|(n, _)| canonical(n) == canonical(name)) {
                    style = open[i].1.clone();
                    open.truncate(i);
                    // Close gradients that are no longer active.
                    for (g, x) in gradients.iter_mut().enumerate() {
                        let active = style.gradient == Some(g) || open.iter().any(|(_, s)| s.gradient == Some(g));
                        if !active {
                            x.end.get_or_insert(chars.len());
                        }
                    }
                    rest = after;
                    continue;
                }
            } else if let Some(t) = tag(&inner) {
                let before = style.clone();
                match t {
                    Tag::Newline => chars.push(('\n', style.clone())),
                    Tag::Reset => {
                        style = Style::default();
                        open.clear();
                        gradients.iter_mut().for_each(|g| {
                            g.end.get_or_insert(chars.len());
                        });
                    }
                    Tag::Color(c) => (style.color, style.gradient) = (Some(c), None),
                    Tag::Decoration(i, on) => style.on[i] = on,
                    Tag::Gradient(stops) => {
                        (style.color, style.gradient) = (None, Some(gradients.len()));
                        gradients.push(Gradient { start: chars.len(), end: None, stops });
                    }
                }
                if style != before {
                    open.push((inner, before));
                }
                rest = after;
                continue;
            }
        }
        chars.push((c, style.clone()));
        rest = &rest[c.len_utf8()..];
    }
    let total = chars.len();
    for (i, (_, s)) in chars.iter_mut().enumerate() {
        if let Some(g) = s.gradient.take() {
            let g = &gradients[g];
            let n = g.end.unwrap_or(total) - g.start;
            s.color = Some(format!("#{:06x}", g.at(i - g.start, n)));
        }
    }
    let mut parts: Vec<(String, Style)> = vec![];
    for (c, s) in chars {
        match parts.last_mut() {
            Some((t, last)) if *last == s => t.push(c),
            _ => parts.push((c.to_string(), s)),
        }
    }
    let extra: Vec<Value> = parts.into_iter().map(|(t, s)| component(t, s)).collect();
    json!({ "text": "", "extra": extra })
}

fn component(text: String, s: Style) -> Value {
    let mut v = json!({ "text": text });
    if let Some(c) = s.color {
        v["color"] = json!(c);
    }
    for (name, on) in DECORATIONS.iter().zip(s.on) {
        if on {
            v[*name] = json!(true);
        }
    }
    v
}

/// Applies the code after `&`; returns its length in bytes.
fn legacy(s: &str, style: &mut Style) -> Option<usize> {
    let color = |c: String| Style { color: Some(c), ..Default::default() };
    if let Some(rgb) = s.get(..7).and_then(hex) {
        *style = color(format!("#{rgb:06x}"));
        return Some(7);
    }
    let c = s.chars().next()?.to_ascii_lowercase();
    match c {
        '0'..='9' | 'a'..='f' => *style = color(COLORS[c.to_digit(16)? as usize].0.into()),
        'k'..='o' => style.on[c as usize - 'k' as usize] = true,
        'r' => *style = Style::default(),
        _ => return None,
    }
    Some(1)
}

/// `#rrggbb`
fn hex(s: &str) -> Option<u32> {
    let h = s.strip_prefix('#').filter(|h| h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u32::from_str_radix(h, 16).ok()
}

fn canonical(tag: &str) -> &str {
    let name = tag.split(':').next().unwrap_or(tag);
    match name {
        "b" => "bold",
        "i" | "em" => "italic",
        "u" => "underlined",
        "st" => "strikethrough",
        "obf" => "obfuscated",
        "c" | "colour" => "color",
        "grey" => "gray",
        "dark_grey" => "dark_gray",
        _ => name,
    }
}

fn color(s: &str) -> Option<(String, u32)> {
    if let Some(rgb) = hex(s) {
        return Some((s.into(), rgb));
    }
    COLORS.iter().find(|(n, _)| *n == canonical(s)).map(|(n, rgb)| (n.to_string(), *rgb))
}

fn tag(s: &str) -> Option<Tag> {
    let (off, s) = s.strip_prefix('!').map_or((false, s), |s| (true, s));
    let name = canonical(s);
    if let Some(i) = DECORATIONS.iter().position(|d| *d == name) {
        return Some(Tag::Decoration(i, !off && !s.ends_with(":false")));
    }
    let args = s.split_once(':').map(|(_, a)| a);
    match (name, args) {
        _ if off => None,
        ("color", Some(c)) => color(c).map(|c| Tag::Color(c.0)),
        ("gradient", None) => Some(Tag::Gradient(vec![0xffffff, 0x000000])),
        ("gradient", Some(a)) => {
            let stops = a.split(':').map(|c| color(c).map(|c| c.1)).collect::<Option<Vec<_>>>()?;
            (stops.len() > 1).then_some(Tag::Gradient(stops))
        }
        ("rainbow", _) => Some(Tag::Gradient(vec![])),
        ("newline" | "br", None) => Some(Tag::Newline),
        ("reset", None) => Some(Tag::Reset),
        (_, None) => color(s).map(|c| Tag::Color(c.0)),
        _ => None,
    }
}

impl Gradient {
    /// Color of character `i` of `n`.
    fn at(&self, i: usize, n: usize) -> u32 {
        let channel = |f: &dyn Fn(u32) -> f32| [16, 8, 0].iter().fold(0, |v, s| v | (f(*s).round() as u32) << s);
        if self.stops.is_empty() {
            let hue = i as f32 / n.max(1) as f32 * 6.0;
            return channel(&|shift| {
                let x = (hue + [0.0, 4.0, 2.0][(2 - shift / 8) as usize]) % 6.0;
                ((x - 3.0).abs() - 1.0).clamp(0.0, 1.0) * 255.0
            });
        }
        let pos = i as f32 / (n.max(2) - 1) as f32 * (self.stops.len() - 1) as f32;
        let k = (pos as usize).min(self.stops.len() - 2);
        let part = |rgb: u32, shift: u32| (rgb >> shift & 0xff) as f32;
        channel(&|s| {
            let (a, b) = (part(self.stops[k], s), part(self.stops[k + 1], s));
            a + (b - a) * (pos - k as f32)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(s: &str) -> Vec<Value> {
        parse(s)["extra"].as_array().unwrap().clone()
    }

    #[test]
    fn legacy_codes() {
        assert_eq!(parts("&aHi &l&nX&r!"), [
            json!({"text":"Hi ","color":"green"}),
            json!({"text":"X","color":"green","bold":true,"underlined":true}),
            json!({"text":"!"}),
        ]);
        // A color code also clears the decorations, as in the game.
        assert_eq!(parts("&l§Cx")[0], json!({"text":"x","color":"red"}));
        assert_eq!(parts("&#ff8800日本")[0], json!({"text":"日本","color":"#ff8800"}));
    }

    #[test]
    fn tags() {
        assert_eq!(parts("<red>a<b>b</bold>c</red>d"), [
            json!({"text":"a","color":"red"}),
            json!({"text":"b","color":"red","bold":true}),
            json!({"text":"c","color":"red"}),
            json!({"text":"d"}),
        ]);
        assert_eq!(parts("<#09add3>A Velocity Server")[0], json!({"text":"A Velocity Server","color":"#09add3"}));
        assert_eq!(parts("a<newline>b")[0], json!({"text":"a\nb"}));
    }

    #[test]
    fn gradients() {
        let p = parts("<gradient:#000000:#ffffff>abc</gradient>d");
        let colors: Vec<_> = p.iter().map(|x| x["color"].as_str().unwrap_or("")).collect();
        assert_eq!(colors, ["#000000", "#808080", "#ffffff", ""]);
        let p = parts("<rainbow>abc");
        let colors: Vec<_> = p.iter().map(|x| x["color"].as_str().unwrap()).collect();
        assert_eq!(colors, ["#ff0000", "#00ff00", "#0000ff"]);
        assert_eq!(parts("<gradient:red:blue>x").len(), 1);
    }

    #[test]
    fn anything_else_stays_as_text() {
        for s in ["a & b", "R&", "1 < 2 > 0", "<nope>", "</red>", "&#12", "&#日本語", "<gradient:red>x", "§"] {
            assert_eq!(parts(s)[0], json!({ "text": s }), "{s}");
        }
        assert_eq!(parts(r"\<red>\&a")[0], json!({"text":"<red>&a"}));
        assert!(parts("").is_empty());
    }
}

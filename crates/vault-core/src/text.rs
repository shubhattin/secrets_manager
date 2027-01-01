//! Text rules used on both sides.

/// Longest box name (`categories.description`), in characters.
pub const BOX_NAME_MAX: usize = 60;

/// The box name to store, or `None` if it is empty or too long.
pub fn clean_box_name(raw: &str) -> Option<String> {
  let name = raw.split_whitespace().collect::<Vec<_>>().join(" ");
  (!name.is_empty() && name.chars().count() <= BOX_NAME_MAX).then_some(name)
}

/// A box name as part of a file name, on any system: without path separators,
/// characters Windows refuses, control characters, or names Windows reserves. Never
/// empty: `fallback` stands in for a name with nothing usable left.
pub fn file_name_part(name: &str, fallback: &str) -> String {
  let cleaned: String = name
    .chars()
    .map(|c| match c {
      '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '-',
      c if c.is_control() => ' ',
      c => c,
    })
    .collect();
  let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
  let cleaned = cleaned.trim_matches(['.', ' ', '-']);
  let cleaned: String = cleaned.chars().take(BOX_NAME_MAX).collect();
  // Windows ignores spaces before the dot too: `con .bank` is still `CON`.
  let stem = cleaned.split('.').next().unwrap_or_default();
  let stem = stem.trim_end().to_ascii_uppercase();
  let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
    || (stem.len() == 4
      && (stem.starts_with("COM") || stem.starts_with("LPT"))
      && stem.as_bytes()[3].is_ascii_digit());
  // Windows looks at what comes before the first dot, so only a prefix helps.
  match cleaned.trim_end_matches(['.', ' ']) {
    "" => fallback.to_owned(),
    name if reserved => format!("_{name}"),
    name => name.to_owned(),
  }
}

/// Split a `label: value` line, so that copying can take just the value. The label
/// keeps its separator and the space after it. URLs, times and long sentences are
/// not labels.
pub fn split_label(line: &str) -> Option<(&str, &str)> {
  let at = line.find([':', '='])?;
  let (label, rest) = (&line[..at], &line[at + 1..]);
  let value = rest.trim();
  let is_label = label.chars().any(char::is_alphabetic)
    && label.trim().chars().count() <= 24
    && !value.is_empty()
    && !rest.starts_with("//");
  let start = line.trim_end().len() - value.len();
  is_label.then_some((&line[..start], value))
}

/// No look-alikes (`0O`, `1lI`), and only symbols most sites accept.
const PASSWORD_CHARS: &[u8] =
  b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_+?";

/// A random password. `random` returns uniformly random bytes.
pub fn generate_password(len: usize, mut random: impl FnMut() -> u8) -> String {
  // Bytes at or above the largest multiple are redrawn: `%` alone would favour
  // the first characters.
  let limit = 256 - 256 % PASSWORD_CHARS.len();
  let mut out = String::with_capacity(len);
  while out.len() < len {
    let byte = usize::from(random());
    if byte < limit {
      out.push(char::from(PASSWORD_CHARS[byte % PASSWORD_CHARS.len()]));
    }
  }
  out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strength {
  Weak,
  Fair,
  Good,
}

/// A rough guess at how hard a passkey is to guess, for a hint while choosing
/// one. Argon2id makes each guess dear, but a short passkey needs few guesses, so only
/// length really helps.
pub fn passkey_strength(passkey: &str) -> Strength {
  let chars: Vec<char> = passkey.chars().collect();
  let mut unique = chars.clone();
  unique.sort_unstable();
  unique.dedup();
  let has = |test: fn(&char) -> bool| chars.iter().any(test);
  let mut pool = 0u32;
  for (present, size) in [
    (has(char::is_ascii_lowercase), 26),
    (has(char::is_ascii_uppercase), 26),
    (has(char::is_ascii_digit), 10),
    (has(char::is_ascii_punctuation) || has(|c| *c == ' '), 20),
    (has(|c| !c.is_ascii()), 60),
  ] {
    pool += if present { size } else { 0 };
  }
  // Repeating a few characters adds little.
  let length = chars.len().min(unique.len() * 2);
  let bits = length as f64 * f64::from(pool.max(1)).log2();
  match bits {
    b if b < 55.0 => Strength::Weak,
    b if b < 85.0 => Strength::Fair,
    _ => Strength::Good,
  }
}

/// Format an elapsed duration (in milliseconds) in short, human-friendly words
/// similar to `pretty-ms`: `"just now"`, `"3m ago"`, `"2h 15m ago"`, `"4d ago"`,
/// `"3mo ago"`, `"1y 2mo ago"`.
pub fn format_relative_ms(elapsed_ms: i64) -> String {
  if elapsed_ms < 45_000 {
    return "just now".to_owned();
  }
  let secs = elapsed_ms / 1_000;
  let mins = secs / 60;
  if mins < 60 {
    return format!("{}m ago", mins.max(1));
  }
  let hours = mins / 60;
  let rem_mins = mins % 60;
  if hours < 24 {
    return if rem_mins == 0 {
      format!("{hours}h ago")
    } else {
      format!("{hours}h {rem_mins}m ago")
    };
  }
  let days = hours / 24;
  let rem_hours = hours % 24;
  if days < 7 {
    return if rem_hours == 0 {
      format!("{days}d ago")
    } else {
      format!("{days}d {rem_hours}h ago")
    };
  }
  if days < 30 {
    return format!("{days}d ago");
  }
  let months = days / 30;
  if months < 12 {
    return format!("{months}mo ago");
  }
  let years = days / 365;
  let rem_months = (days % 365) / 30;
  if rem_months == 0 {
    format!("{years}y ago")
  } else {
    format!("{years}y {rem_months}mo ago")
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn relative_durations_read_cleanly() {
    let min = 60_000;
    let hr = 60 * min;
    let day = 24 * hr;
    assert_eq!(format_relative_ms(-5_000), "just now");
    assert_eq!(format_relative_ms(0), "just now");
    assert_eq!(format_relative_ms(44_999), "just now");
    assert_eq!(format_relative_ms(45_000), "1m ago");
    assert_eq!(format_relative_ms(3 * min), "3m ago");
    assert_eq!(format_relative_ms(59 * min), "59m ago");
    assert_eq!(format_relative_ms(2 * hr), "2h ago");
    assert_eq!(format_relative_ms(2 * hr + 15 * min), "2h 15m ago");
    assert_eq!(format_relative_ms(23 * hr + 59 * min), "23h 59m ago");
    assert_eq!(format_relative_ms(day), "1d ago");
    assert_eq!(format_relative_ms(3 * day + 5 * hr), "3d 5h ago");
    assert_eq!(format_relative_ms(14 * day), "14d ago");
    assert_eq!(format_relative_ms(95 * day), "3mo ago");
    assert_eq!(format_relative_ms(365 * day), "1y ago");
    assert_eq!(format_relative_ms(430 * day), "1y 2mo ago");
  }

  #[test]
  fn strength_follows_length() {
    for weak in ["", "abc", "Passw0rd", &"a".repeat(80)] {
      assert_eq!(passkey_strength(weak), Strength::Weak, "{weak}");
    }
    assert_eq!(passkey_strength("tramline-fog"), Strength::Fair);
    let words = "correct horse battery staple";
    assert_eq!(passkey_strength(words), Strength::Good);
  }

  #[test]
  fn box_names() {
    assert_eq!(clean_box_name("  Work   mail "), Some("Work mail".into()));
    assert_eq!(clean_box_name(" \n "), None);
    assert_eq!(clean_box_name(&"क".repeat(60)), Some("क".repeat(60)));
    assert_eq!(clean_box_name(&"क".repeat(61)), None);
  }

  #[test]
  fn file_names() {
    assert_eq!(
      file_name_part("Bank / cards: 2024?", "box-1"),
      "Bank - cards- 2024"
    );
    assert_eq!(file_name_part("  ..hidden.. ", "box-1"), "hidden");
    assert_eq!(file_name_part("a\nb\tc", "box-1"), "a b c");
    assert_eq!(file_name_part("पासवर्ड", "box-1"), "पासवर्ड");
    assert_eq!(file_name_part("...", "box-7"), "box-7");
    assert_eq!(file_name_part("con", "box-1"), "_con");
    assert_eq!(file_name_part("LPT1.txt", "box-1"), "_LPT1.txt");
    assert_eq!(file_name_part("con.bank", "box-1"), "_con.bank");
    assert_eq!(file_name_part("con .bank", "box-1"), "_con .bank");
    assert_eq!(file_name_part("Console", "box-1"), "Console");
    assert_eq!(
      file_name_part(&"x".repeat(80), "b").chars().count(),
      BOX_NAME_MAX
    );
  }

  #[test]
  fn labels() {
    assert_eq!(split_label("pass: a:b"), Some(("pass: ", "a:b")));
    assert_eq!(split_label("API_KEY=xyz=="), Some(("API_KEY=", "xyz==")));
    assert_eq!(split_label("पासवर्ड : १२३"), Some(("पासवर्ड : ", "१२३")));
    assert_eq!(split_label("pin:\t42  "), Some(("pin:\t", "42")));
    for line in ["https://example.com", "10:30", "note:", "plain", ": x"] {
      assert_eq!(split_label(line), None, "{line}");
    }
    let sentence = "a sentence that just happens to contain one: like this";
    assert_eq!(split_label(sentence), None);
  }

  #[test]
  fn passwords_use_every_character_evenly() {
    let mut byte = 0u8;
    let all = generate_password(PASSWORD_CHARS.len() * 6, || {
      byte = byte.wrapping_add(1);
      byte
    });
    for c in PASSWORD_CHARS {
      let count = all.bytes().filter(|b| b == c).count();
      assert!((4..=8).contains(&count), "{} × {count}", char::from(*c));
    }
    assert_eq!(generate_password(20, || 5).len(), 20);
  }
}

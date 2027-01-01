//! Text rules used on both sides.

/// Longest box name (`categories.description`), in characters.
pub const BOX_NAME_MAX: usize = 60;

/// The box name to store, or `None` if it is empty or too long.
pub fn clean_box_name(raw: &str) -> Option<String> {
  let name = raw.split_whitespace().collect::<Vec<_>>().join(" ");
  (!name.is_empty() && name.chars().count() <= BOX_NAME_MAX).then_some(name)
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

#[cfg(test)]
mod tests {
  use super::*;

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

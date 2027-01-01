//! Relative duration words (`3m ago`, `2h 15m ago`) and exact local browser
//! timestamps (including timezone name such as `IST` / `GMT+5:30`).

use js_sys::{Array, Date, Intl, Object, Reflect};
use vault_core::text::format_relative_ms;
use wasm_bindgen::JsValue;

/// Relative time string against the current wall-clock time.
pub fn ago(ts_ms: i64) -> String {
  let now = Date::now() as i64;
  format_relative_ms(now.saturating_sub(ts_ms))
}

/// Exact full timestamp formatted in the user's browser locale and local timezone
/// (e.g. `1 Jan 2027, 9:42:17 am IST`).
pub fn local_full(ts_ms: i64) -> String {
  let date = Date::new(&JsValue::from_f64(ts_ms as f64));
  let opts = Object::new();
  for (key, val) in [
    ("year", "numeric"),
    ("month", "short"),
    ("day", "numeric"),
    ("hour", "numeric"),
    ("minute", "2-digit"),
    ("second", "2-digit"),
    ("timeZoneName", "short"),
  ] {
    let _ = Reflect::set(&opts, &JsValue::from_str(key), &JsValue::from_str(val));
  }
  let fmt = Intl::DateTimeFormat::new(&Array::new(), &opts);
  fmt
    .format()
    .call1(&JsValue::NULL, &date)
    .ok()
    .and_then(|v| v.as_string())
    .unwrap_or_else(|| date.to_iso_string().into())
}

/// The local date at `ts_ms`, `2027-01-01`, for file names.
pub fn local_date(ts_ms: i64) -> String {
  let now = Date::new(&JsValue::from_f64(ts_ms as f64));
  format!(
    "{:04}-{:02}-{:02}",
    now.get_full_year(),
    now.get_month() + 1,
    now.get_date()
  )
}

/// The local date and time at `ts_ms`, as a zip header wants it.
pub fn dos_time(ts_ms: i64) -> crate::export::DosTime {
  let now = Date::new(&JsValue::from_f64(ts_ms as f64));
  crate::export::DosTime::new(
    now.get_full_year(),
    now.get_month() + 1,
    now.get_date(),
    now.get_hours(),
    now.get_minutes(),
    now.get_seconds(),
  )
}

/// Formatted timestamp for an info popover row: full local time + relative suffix,
/// or `"Not recorded"` when `None`.
pub fn describe(ts_ms: Option<i64>) -> String {
  match ts_ms {
    Some(ms) => format!("{} ({})", local_full(ms), ago(ms)),
    None => "Not recorded".to_owned(),
  }
}

/// Compact multi-line tooltip text for an item's info button.
pub fn item_tooltip(id: i32, created: Option<i64>, updated: Option<i64>) -> String {
  let fmt = |ts: Option<i64>| match ts {
    Some(ms) => local_full(ms),
    None => "Not recorded".to_owned(),
  };
  format!(
    "Item #{id}\nCreated: {}\nModified: {}",
    fmt(created),
    fmt(updated)
  )
}

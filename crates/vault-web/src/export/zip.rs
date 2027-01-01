//! Zip archives of stored (uncompressed) files, which is what an export is. Encrypted
//! files don't compress, so there is no deflate. Names are UTF-8 (flag bit 11). No
//! zip64: up to 65,535 files and 4 GiB, far beyond any vault.

/// A local date and time in the format zip headers use, to the even second.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DosTime {
  time: u16,
  date: u16,
}

impl DosTime {
  /// Years before 1980 can't be written, and become 1 January 1980.
  pub fn new(year: u32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Self {
    if year < 1980 {
      return Self::new(1980, 1, 1, 0, 0, 0);
    }
    let field = |value: u32, max: u32| value.min(max);
    let years = field(year - 1980, 127);
    Self {
      time: ((field(hour, 23) << 11) | (field(minute, 59) << 5) | (field(second, 59) / 2)) as u16,
      date: ((years << 9) | (field(month.max(1), 12) << 5) | field(day.max(1), 31)) as u16,
    }
  }
}

/// Written by version 2.0 (Unix), needs 2.0.
const MADE_BY: u16 = (3 << 8) | 20;
const NEEDS: u16 = 20;
const UTF8_NAMES: u16 = 1 << 11;
/// `-rw-r--r--`, for unzip on Unix.
const FILE_MODE: u32 = 0o100_644 << 16;

/// The archive of `files`, in this order, or `None` past the limits of plain zip.
pub fn write<'a>(
  files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
  when: DosTime,
) -> Option<Vec<u8>> {
  let mut out = Vec::new();
  let mut directory = Vec::new();
  let mut count: u16 = 0;
  for (name, data) in files {
    let offset = u32::try_from(out.len()).ok()?;
    let size = u32::try_from(data.len()).ok()?;
    let name_len = u16::try_from(name.len()).ok()?;
    let crc = crc32fast::hash(data);
    let common = |out: &mut Vec<u8>| {
      for half in [NEEDS, UTF8_NAMES, 0, when.time, when.date] {
        out.extend_from_slice(&half.to_le_bytes());
      }
      for word in [crc, size, size] {
        out.extend_from_slice(&word.to_le_bytes());
      }
      out.extend_from_slice(&name_len.to_le_bytes());
      out.extend_from_slice(&0u16.to_le_bytes());
    };

    out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    common(&mut out);
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);

    directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    directory.extend_from_slice(&MADE_BY.to_le_bytes());
    common(&mut directory);
    // Comment length, disk, internal attributes.
    directory.extend_from_slice(&[0; 6]);
    directory.extend_from_slice(&FILE_MODE.to_le_bytes());
    directory.extend_from_slice(&offset.to_le_bytes());
    directory.extend_from_slice(name.as_bytes());
    count = count.checked_add(1)?;
  }
  let directory_at = u32::try_from(out.len()).ok()?;
  let directory_len = u32::try_from(directory.len()).ok()?;
  out.extend_from_slice(&directory);
  out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
  out.extend_from_slice(&[0; 4]);
  out.extend_from_slice(&count.to_le_bytes());
  out.extend_from_slice(&count.to_le_bytes());
  out.extend_from_slice(&directory_len.to_le_bytes());
  out.extend_from_slice(&directory_at.to_le_bytes());
  out.extend_from_slice(&0u16.to_le_bytes());
  u32::try_from(out.len()).ok()?;
  Some(out)
}

#[cfg(test)]
mod tests {
  use std::io::{Cursor, Read};

  use super::*;

  #[test]
  fn another_reader_opens_it() {
    let big = vec![7u8; 70_000];
    let files: [(&str, &[u8]); 4] = [
      ("export/README.txt", b"hello\n"),
      (
        "export/boxes/Bank \u{2014} \u{092c}\u{0948}\u{0902}\u{0915}.txt",
        b"xchacha20poly1305:AAAA",
      ),
      ("export/raw/empty.json", b""),
      ("export/raw/big.bin", &big),
    ];
    let when = DosTime::new(2027, 1, 1, 10, 42, 17);
    let bytes = write(files, when).unwrap();
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).unwrap();
    assert_eq!(archive.len(), files.len());
    for (i, (name, data)) in files.iter().enumerate() {
      let mut file = archive.by_index(i).unwrap();
      assert_eq!(file.name().unwrap(), *name);
      assert_eq!(file.compression(), zip::CompressionMethod::Stored);
      assert_eq!(file.unix_mode(), Some(0o100_644));
      let modified = file.last_modified().unwrap();
      assert_eq!(
        (modified.year(), modified.month(), modified.day()),
        (2027, 1, 1)
      );
      assert_eq!(
        (modified.hour(), modified.minute(), modified.second()),
        (10, 42, 16)
      );
      let mut read = Vec::new();
      file.read_to_end(&mut read).unwrap();
      assert_eq!(read, *data);
    }
  }

  #[test]
  fn an_empty_archive_is_just_the_end_record() {
    let bytes = write([], DosTime::new(2027, 1, 1, 0, 0, 0)).unwrap();
    assert_eq!(bytes.len(), 22);
    assert_eq!(zip::ZipArchive::new(Cursor::new(bytes)).unwrap().len(), 0);
  }

  #[test]
  fn dates_stay_in_range() {
    assert_eq!(
      DosTime::new(1970, 1, 1, 0, 0, 0),
      DosTime::new(1980, 1, 1, 0, 0, 0)
    );
    let latest = DosTime::new(2200, 13, 40, 25, 61, 61);
    assert_eq!(latest, DosTime::new(2107, 12, 31, 23, 59, 59));
  }
}

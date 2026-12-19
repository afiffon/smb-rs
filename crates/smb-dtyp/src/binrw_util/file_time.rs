//! FileTime is a wrapper around a u64 that represents a file time,
//! According to the FILETIME structure [MS-DTYP] 2.3.3.

use std::fmt::Display;
use std::ops::Deref;
use std::time::{Duration, SystemTime};

use binrw::prelude::*;
use time::PrimitiveDateTime;
use time::macros::datetime;

#[derive(BinRead, BinWrite, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct FileTime {
    /// 100-nanosecond intervals since January 1, 1601 (UTC)
    value: u64,
}

impl FileTime {
    const EPOCH: PrimitiveDateTime = datetime!(1601-01-01 00:00:00);
    const SCALE_VALUE_TO_NANOS: u64 = 100;
    const SCALE_VALUE_TO_SECS: u64 = 1_000_000_000 / Self::SCALE_VALUE_TO_NANOS;

    /// Converts the FileTime to a PrimitiveDateTime, saturating past year 9999
    /// like `PrimitiveDateTime::from(file_time)`.
    #[deprecated(
        since = "0.15.0",
        note = "use `PrimitiveDateTime::from(file_time)`, or `FileTime::try_date_time` to detect dates past year 9999"
    )]
    pub fn date_time(&self) -> PrimitiveDateTime {
        PrimitiveDateTime::from(*self)
    }

    /// Converts the FileTime to a PrimitiveDateTime, or returns `None` if the
    /// date is past the end of `PrimitiveDateTime` (year 9999).
    pub fn try_date_time(&self) -> Option<PrimitiveDateTime> {
        let duration = time::Duration::try_from(self.since_epoch()).ok()?;
        Self::EPOCH.checked_add(duration)
    }

    /// Converts the FileTime to a SystemTime, or returns `None` if the
    /// platform's `SystemTime` can't hold it (on Windows, values above `i64::MAX`).
    pub fn try_system_time(&self) -> Option<SystemTime> {
        SystemTime::from(Self::EPOCH.as_utc()).checked_add(self.since_epoch())
    }

    /// A constant representing a zero FileTime value.
    pub const ZERO: FileTime = FileTime { value: 0 };

    /// Returns true if the FileTime value is zero.
    ///
    /// This is usually an indicator of "no time" or "not set".
    pub fn is_zero(&self) -> bool {
        self.value == 0
    }

    /// Returns the duration since the FILETIME epoch (January 1, 1601).
    ///
    /// This is useful for cases where the file time represents a duration offset.
    pub fn since_epoch(&self) -> Duration {
        let secs = self.value / Self::SCALE_VALUE_TO_SECS;
        let nanos = self.value % Self::SCALE_VALUE_TO_SECS * Self::SCALE_VALUE_TO_NANOS;
        Duration::new(secs, nanos as u32)
    }
}

/// Formats the date, or the raw value if it is past year 9999.
impl Display for FileTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.try_date_time() {
            Some(date_time) => date_time.fmt(f),
            None => self.value.fmt(f),
        }
    }
}

/// Formats the date, or the raw value if it is past year 9999.
impl std::fmt::Debug for FileTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.try_date_time() {
            Some(date_time) => f.debug_tuple("FileTime").field(&date_time).finish(),
            None => f.debug_tuple("FileTime").field(&self.value).finish(),
        }
    }
}

impl From<u64> for FileTime {
    fn from(value: u64) -> Self {
        Self { value }
    }
}

impl From<PrimitiveDateTime> for FileTime {
    fn from(dt: PrimitiveDateTime) -> Self {
        let duration = dt - Self::EPOCH;
        Self {
            value: duration.whole_nanoseconds() as u64 / Self::SCALE_VALUE_TO_NANOS,
        }
    }
}

/// A FileTime can hold dates up to about year 60056, but a `PrimitiveDateTime`
/// ends at year 9999. Values past that saturate to [`PrimitiveDateTime::MAX`];
/// use [`FileTime::try_date_time`] to detect them.
impl From<FileTime> for PrimitiveDateTime {
    fn from(val: FileTime) -> Self {
        val.try_date_time().unwrap_or(PrimitiveDateTime::MAX)
    }
}

impl Deref for FileTime {
    type Target = u64;

    fn deref(&self) -> &Self::Target {
        &self.value
    }
}

/// Values the platform's `SystemTime` can't hold (on Windows, above `i64::MAX`,
/// which Windows itself rejects as a FILETIME) saturate to `i64::MAX`;
/// use [`FileTime::try_system_time`] to detect them.
impl From<FileTime> for SystemTime {
    fn from(src: FileTime) -> SystemTime {
        src.try_system_time()
            .or_else(|| FileTime::from(i64::MAX as u64).try_system_time())
            .expect("SystemTime holds every FILETIME up to i64::MAX: i64 seconds on Unix, i64 FILETIME intervals on Windows")
    }
}

#[cfg(test)]
// The tests keep covering the deprecated `date_time` until it is removed.
#[allow(deprecated)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const TEST_VAL1_U64: u64 = 133818609802776324;
    const TEST_VAL1_DT: PrimitiveDateTime = datetime!(2025-01-20 15:36:20.277632400);

    #[test]
    pub fn test_file_time_from_u64_correct() {
        assert_eq!(FileTime::from(TEST_VAL1_U64).date_time(), TEST_VAL1_DT);
        let result: SystemTime = FileTime::from(TEST_VAL1_U64).into();
        assert_eq!(time::UtcDateTime::from(result), TEST_VAL1_DT.as_utc());
    }

    #[test]
    pub fn test_file_time_from_datetime_correct() {
        assert_eq!(*FileTime::from(TEST_VAL1_DT), TEST_VAL1_U64)
    }

    /// FILETIME values whose nanosecond count overflows u64 (#215).
    const LARGE_VALUES: [u64; 3] = [u64::MAX / 100 + 1, i64::MAX as u64, u64::MAX];

    #[test]
    pub fn test_large_file_time_formats() {
        for value in LARGE_VALUES {
            let ft = FileTime::from(value);
            let _ = format!("{ft:?} {ft}");
        }
        assert_eq!(
            format!("{:?}", FileTime::from(u64::MAX)),
            format!("FileTime({})", u64::MAX)
        );
        assert_eq!(FileTime::from(u64::MAX).to_string(), u64::MAX.to_string());
    }

    #[test]
    pub fn test_large_file_time_to_date_time() {
        // Past the old u64 nanosecond overflow, still representable.
        assert_eq!(
            FileTime::from(u64::MAX / 100 + 1).try_date_time(),
            Some(datetime!(2185-07-21 23:34:33.7095517))
        );
        // The last representable PrimitiveDateTime, and one tick past it.
        const LAST_VALUE: u64 = 2650467743999999999;
        assert_eq!(
            FileTime::from(LAST_VALUE).try_date_time(),
            Some(datetime!(9999-12-31 23:59:59.9999999))
        );
        assert_eq!(FileTime::from(LAST_VALUE + 1).try_date_time(), None);
        for value in [LAST_VALUE + 1, i64::MAX as u64, u64::MAX] {
            assert_eq!(FileTime::from(value).try_date_time(), None);
            assert_eq!(FileTime::from(value).date_time(), PrimitiveDateTime::MAX);
        }
    }

    #[test]
    pub fn test_large_file_time_to_system_time() {
        for value in LARGE_VALUES {
            let ft = FileTime::from(value);
            let _: SystemTime = ft.into();
        }
        let max_valid = FileTime::from(i64::MAX as u64);
        assert!(max_valid.try_system_time().is_some());
        assert_eq!(
            SystemTime::from(max_valid),
            max_valid.try_system_time().unwrap()
        );
    }

    #[test]
    pub fn test_zero_file_time() {
        let ft = FileTime::ZERO;
        assert!(ft.is_zero());
        assert_eq!(ft.date_time(), FileTime::EPOCH);
    }
}

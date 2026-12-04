//! Dates: what a file time is in days and hours, and back.
//!
//! The conversions are arithmetic and have one answer. Local time is this
//! machine's setting, so only a simulated world has one: it keeps to UTC.

use remu64::Result;

use super::clock::{TICKS_PER_MILLISECOND, system_time_as_file_time};
use super::world::{Row, world_of};
use super::{ApiCall, ShimAbi, probe_work};

const ERROR_INVALID_PARAMETER: u32 = 87;
const MILLISECONDS_PER_DAY: u64 = 86_400_000;
/// `GetTimeZoneInformation`: the zone has no summer time.
const TIME_ZONE_ID_UNKNOWN: u64 = 0;

/// A `SYSTEMTIME`: year, month, day of the week, day, hour, minute, second,
/// millisecond.
pub(super) type Date = [u16; 8];

fn leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn month_lengths(year: u64) -> [u64; 12] {
    let february = 28 + u64::from(leap(year));
    [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
}

/// The days from 1601 to the start of `year`.
fn days_before(year: u64) -> u64 {
    let years = year - 1601;
    years * 365 + years / 4 - years / 100 + years / 400
}

/// `None` for what Windows takes as negative.
fn date(file_time: u64) -> Option<Date> {
    if file_time > i64::MAX as u64 {
        return None;
    }
    let milliseconds = file_time / TICKS_PER_MILLISECOND;
    let (days, time) = (
        milliseconds / MILLISECONDS_PER_DAY,
        milliseconds % MILLISECONDS_PER_DAY,
    );
    // At most one too early.
    let mut year = 1601 + days * 400 / 146_097;
    while days_before(year + 1) <= days {
        year += 1;
    }
    while days_before(year) > days {
        year -= 1;
    }
    let (mut month, mut day) = (1, days - days_before(year));
    for length in month_lengths(year) {
        if day < length {
            break;
        }
        day -= length;
        month += 1;
    }
    let fields = [
        year,
        month,
        (days + 1) % 7,
        day + 1,
        time / 3_600_000,
        time / 60_000 % 60,
        time / 1000 % 60,
        time % 1000,
    ];
    Some(fields.map(|field| field as u16))
}

/// `None` for no such date. The day of the week is not looked at.
fn file_time(date: Date) -> Option<u64> {
    let [year, month, _, day, hour, minute, second, millisecond] = date.map(u64::from);
    let months = (1601..=30827)
        .contains(&year)
        .then(|| month_lengths(year))?;
    let length = *months.get((month as usize).checked_sub(1)?)?;
    if !(1..=length).contains(&day) || hour > 23 || minute > 59 || second > 59 || millisecond > 999
    {
        return None;
    }
    let before: u64 = months[..month as usize - 1].iter().sum();
    let days = days_before(year) + before + day - 1;
    let time = ((hour * 60 + minute) * 60 + second) * 1000 + millisecond;
    Some((days * MILLISECONDS_PER_DAY + time) * TICKS_PER_MILLISECOND)
}

/// The date and time now.
pub(super) fn now(call: &mut ApiCall<'_>) -> Date {
    date(system_time_as_file_time(call.engine())).unwrap_or_default()
}

/// `date` with its day of the week, if it is one. What has only a time has no day.
pub(super) fn corrected(mut whole: Date, only_time: bool) -> Option<Date> {
    if only_time {
        whole[..4].copy_from_slice(&[2000, 1, 0, 1]);
    } else {
        whole[4..].fill(0);
    }
    date(file_time(whole)?)
}

fn read_file_time(call: &ApiCall<'_>, at: u64) -> Result<u64> {
    let mut bytes = [0; 8];
    probe_work::read(call.engine_ref(), at, &mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

pub(super) fn read_date(call: &ApiCall<'_>, at: u64) -> Result<Date> {
    let mut bytes = [0; 16];
    probe_work::read(call.engine_ref(), at, &mut bytes)?;
    Ok(std::array::from_fn(|n| {
        u16::from_le_bytes([bytes[2 * n], bytes[2 * n + 1]])
    }))
}

fn write_date(call: &mut ApiCall<'_>, at: u64, date: Date) -> Result<()> {
    let bytes: Vec<u8> = date.iter().flat_map(|field| field.to_le_bytes()).collect();
    probe_work::write(call.engine(), at, &bytes)
}

fn wrong(call: &mut ApiCall<'_>) -> Result<u64> {
    call.set_last_error(ERROR_INVALID_PARAMETER)?;
    Ok(0)
}

/// `BOOL FileTimeToSystemTime(const FILETIME *, LPSYSTEMTIME)`.
fn to_date(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, to) = (call.arg(0)?, call.arg(1)?);
    let Some(date) = date(read_file_time(call, from)?) else {
        return wrong(call);
    };
    write_date(call, to, date)?;
    Ok(1)
}

/// `BOOL SystemTimeToFileTime(const SYSTEMTIME *, LPFILETIME)`.
fn to_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, to) = (call.arg(0)?, call.arg(1)?);
    let Some(time) = file_time(read_date(call, from)?) else {
        return wrong(call);
    };
    probe_work::write(call.engine(), to, &time.to_le_bytes())?;
    Ok(1)
}

/// `BOOL FileTimeToDosDateTime(const FILETIME *, LPWORD date, LPWORD time)`.
fn to_dos(call: &mut ApiCall<'_>) -> Result<u64> {
    let (from, date_to, time_to) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    // To the next of its units of two seconds.
    let unit = 2000 * TICKS_PER_MILLISECOND;
    let time = read_file_time(call, from)?.saturating_add(unit - 1) / unit * unit;
    let Some([year @ 1980..=2107, month, _, day, hour, minute, second, _]) = date(time) else {
        return wrong(call);
    };
    let date = ((year - 1980) << 9) | month << 5 | day;
    let time = hour << 11 | minute << 5 | (second / 2);
    probe_work::write(call.engine(), date_to, &date.to_le_bytes())?;
    probe_work::write(call.engine(), time_to, &time.to_le_bytes())?;
    Ok(1)
}

/// `BOOL DosDateTimeToFileTime(WORD date, WORD time, LPFILETIME)`.
fn from_dos(call: &mut ApiCall<'_>) -> Result<u64> {
    let (date, time) = (call.arg_u32(0)? as u16, call.arg_u32(1)? as u16);
    let to = call.arg(2)?;
    let (year, month, day) = (1980 + (date >> 9), date >> 5 & 15, date & 31);
    let (hour, minute, second) = (time >> 11, time >> 5 & 63, 2 * (time & 31));
    let Some(time) = file_time([year, month, 0, day, hour, minute, second, 0]) else {
        return wrong(call);
    };
    probe_work::write(call.engine(), to, &time.to_le_bytes())?;
    Ok(1)
}

/// `LONG CompareFileTime(const FILETIME *, const FILETIME *)`.
fn compare(call: &mut ApiCall<'_>) -> Result<u64> {
    let (one, other) = (call.arg(0)?, call.arg(1)?);
    let order = read_file_time(call, one)?.cmp(&read_file_time(call, other)?);
    Ok(order as i32 as u32 as u64)
}

/// `void GetSystemTime(LPSYSTEMTIME)`.
fn system_time(call: &mut ApiCall<'_>) -> Result<u64> {
    let to = call.arg(0)?;
    let now = system_time_as_file_time(call.engine());
    if let Some(date) = date(now) {
        write_date(call, to, date)?;
    }
    Ok(0)
}

/// `void GetLocalTime(LPSYSTEMTIME)`.
fn local_time(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    system_time(call)
}

/// `BOOL FileTimeToLocalFileTime(const FILETIME *, LPFILETIME)`, and back.
fn same_file_time(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let (from, to) = (call.arg(0)?, call.arg(1)?);
    let time = read_file_time(call, from)?;
    if time > i64::MAX as u64 {
        return wrong(call);
    }
    probe_work::write(call.engine(), to, &time.to_le_bytes())?;
    Ok(1)
}

/// `BOOL SystemTimeToTzSpecificLocalTime(const TIME_ZONE_INFORMATION *, const
/// SYSTEMTIME *, LPSYSTEMTIME)`, and back, in the machine's own zone.
fn same_date(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let (zone, from, to) = (call.arg(0)?, call.arg(1)?, call.arg(2)?);
    if zone != 0 {
        return Err(call.fail("a time zone of the caller's own is not modelled"));
    }
    let Some(date) = file_time(read_date(call, from)?).and_then(date) else {
        return wrong(call);
    };
    write_date(call, to, date)?;
    Ok(1)
}

/// `DWORD GetTimeZoneInformation(LPTIME_ZONE_INFORMATION)`.
fn time_zone(call: &mut ApiCall<'_>) -> Result<u64> {
    world_of(call);
    let to = call.arg(0)?;
    let mut zone = [0; 172];
    // The names of standard and summer time.
    for name in [4, 88] {
        for (n, letter) in "Coordinated Universal Time".bytes().enumerate() {
            zone[name + 2 * n] = letter;
        }
    }
    probe_work::write(call.engine(), to, &zone)?;
    Ok(TIME_ZONE_ID_UNKNOWN)
}

pub(super) const HANDLERS: &[Row] = &[
    ("FileTimeToSystemTime", ShimAbi::stdcall(2), to_date),
    ("SystemTimeToFileTime", ShimAbi::stdcall(2), to_file_time),
    ("FileTimeToDosDateTime", ShimAbi::stdcall(3), to_dos),
    ("DosDateTimeToFileTime", ShimAbi::stdcall(3), from_dos),
    ("CompareFileTime", ShimAbi::stdcall(2), compare),
    ("GetSystemTime", ShimAbi::stdcall(1), system_time),
];

/// The ones only a simulated world answers.
pub(super) const LOCAL: &[Row] = &[
    ("GetLocalTime", ShimAbi::stdcall(1), local_time),
    (
        "FileTimeToLocalFileTime",
        ShimAbi::stdcall(2),
        same_file_time,
    ),
    (
        "LocalFileTimeToFileTime",
        ShimAbi::stdcall(2),
        same_file_time,
    ),
    (
        "SystemTimeToTzSpecificLocalTime",
        ShimAbi::stdcall(3),
        same_date,
    ),
    (
        "TzSpecificLocalTimeToSystemTime",
        ShimAbi::stdcall(3),
        same_date,
    ),
    ("GetTimeZoneInformation", ShimAbi::stdcall(1), time_zone),
];

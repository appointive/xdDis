use std::ops::Range;

/// Bytes at or above entry SP that may have changed on some incoming path.
/// Unknown writes and highly fragmented sets cover the entire input area.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct StackWrites(Option<Vec<Range<i64>>>);

impl StackWrites {
    pub fn entry() -> Self {
        Self(Some(Vec::new()))
    }

    pub fn forget(&mut self) {
        self.0 = None;
    }

    pub fn join(&mut self, incoming: &Self) -> bool {
        let Some(ranges) = &incoming.0 else {
            return self.0.take().is_some();
        };
        let mut changed = false;
        for range in ranges {
            changed |= self.write(range.start, range.end);
        }
        changed
    }

    pub fn write(&mut self, start: i64, end: i64) -> bool {
        if end <= 0 {
            return false;
        }
        let Some(ranges) = &mut self.0 else {
            return false;
        };
        let mut start = start.max(0);
        let mut end = end;
        let first = ranges.partition_point(|range| range.end < start);
        if ranges
            .get(first)
            .is_some_and(|range| range.start <= start && end <= range.end)
        {
            return false;
        }
        let tail = first + ranges[first..].partition_point(|range| range.start <= end);
        if first < tail {
            start = start.min(ranges[first].start);
            end = end.max(ranges[tail - 1].end);
        }
        ranges.splice(first..tail, [start..end]);
        if ranges.len() > 64 {
            self.forget();
        }
        true
    }

    pub fn is_unchanged(&self, offset: i64, width: u32) -> bool {
        let Some(end) = offset.checked_add(i64::from(width / 8)) else {
            return false;
        };
        offset >= 0
            && self.0.as_ref().is_some_and(|ranges| {
                let next = ranges.partition_point(|range| range.end <= offset);
                ranges.get(next).is_none_or(|range| range.start >= end)
            })
    }
}

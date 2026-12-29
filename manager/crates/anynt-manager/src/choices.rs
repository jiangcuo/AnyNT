//! The lists behind the drop-down boxes, and the way from a stored number to a line of a list and back.

pub const RESOLUTIONS: [(u32, u32); 5] = [(1280, 720), (1440, 900), (1920, 1080), (2560, 1440), (3840, 2160)];
const DPIS: [u32; 7] = [96, 120, 144, 168, 192, 240, 288];
const CODE_PAGES: [(u32, &str); 8] = [
    (0, "自动"),
    (936, "简体中文（936）"),
    (950, "繁体中文（950）"),
    (932, "日文（932）"),
    (949, "韩文（949）"),
    (1252, "西欧（1252）"),
    (1251, "俄文（1251）"),
    (65001, "UTF-8（65001）"),
];

pub fn resolution_label((w, h): (u32, u32)) -> String {
    format!("{w} × {h}")
}

/// The fixed sizes, and last the line that opens the two number fields.
pub fn resolution_labels() -> Vec<String> {
    RESOLUTIONS.iter().map(|&r| resolution_label(r)).chain(["自定义".to_string()]).collect()
}

pub fn resolution_index(size: (u32, u32)) -> usize {
    RESOLUTIONS.iter().position(|&r| r == size).unwrap_or(RESOLUTIONS.len())
}

/// The known values, and `current` as well when somebody set another one with `anyntctl` or by hand.
fn with_current(known: &[u32], current: u32) -> Vec<u32> {
    let mut all = known.to_vec();
    if !all.contains(&current) {
        all.push(current);
    }
    all
}

pub fn dpis(current: u32) -> Vec<u32> {
    with_current(&DPIS, current)
}

pub fn dpi_label(dpi: u32) -> String {
    format!("{}%", (dpi * 100 + 48) / 96)
}

pub fn code_pages(current: u32) -> Vec<u32> {
    let known: Vec<u32> = CODE_PAGES.iter().map(|c| c.0).collect();
    with_current(&known, current)
}

pub fn code_page_label(page: u32) -> String {
    CODE_PAGES
        .iter()
        .find(|c| c.0 == page)
        .map(|c| c.1.to_string())
        .unwrap_or_else(|| format!("代码页 {page}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_values_get_a_line_of_their_own() {
        assert_eq!(dpis(96).len(), DPIS.len());
        assert_eq!(dpis(110).last(), Some(&110));
        assert_eq!(dpi_label(110), "115%");
        assert_eq!(code_page_label(*code_pages(874).last().unwrap()), "代码页 874");
    }

    #[test]
    fn unlisted_sizes_open_the_custom_line() {
        assert_eq!(resolution_index((1440, 900)), 1);
        assert_eq!(resolution_labels()[resolution_index((1366, 768))], "自定义");
    }
}

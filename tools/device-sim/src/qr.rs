//! A QR code drawn in the terminal.

use qrcode::{Color, EcLevel, QrCode};

/// Modules of blank border. The standard asks for four.
const BORDER: usize = 4;

/// Draws `text` as a QR code, two rows of modules to a line of text, black
/// on white whatever the terminal's own colours are. `None` if the text is
/// too long for a QR code.
pub fn draw(text: &str) -> Option<String> {
    let code = QrCode::with_error_correction_level(text, EcLevel::L).ok()?;
    let width = code.width();
    let colors = code.to_colors();
    let size = width + 2 * BORDER;
    let dark = |x: usize, y: usize| {
        let inside = |v: usize| (BORDER..BORDER + width).contains(&v);
        inside(x) && inside(y) && colors[(y - BORDER) * width + (x - BORDER)] == Color::Dark
    };
    let mut out = String::new();
    for y in (0..size).step_by(2) {
        // Black on bright white, then back to the terminal's colours.
        out.push_str("  \x1b[30;107m");
        for x in 0..size {
            out.push(match (dark(x, y), y + 1 < size && dark(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push_str("\x1b[0m\n");
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads the drawing back into modules.
    fn modules(drawing: &str) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in drawing.lines() {
            let cells: Vec<char> = line
                .trim_start_matches(' ')
                .trim_start_matches("\x1b[30;107m")
                .trim_end_matches("\x1b[0m")
                .chars()
                .collect();
            rows.push(cells.iter().map(|c| matches!(c, '█' | '▀')).collect());
            rows.push(cells.iter().map(|c| matches!(c, '█' | '▄')).collect());
        }
        rows
    }

    #[test]
    fn draws_every_module_with_a_border() {
        let text = "https://example.test/app/#".to_string() + &"A".repeat(215);
        let drawing = draw(&text).expect("fits");
        let code = QrCode::with_error_correction_level(&text, EcLevel::L).unwrap();
        let width = code.width();
        let colors = code.to_colors();
        let rows = modules(&drawing);
        for (y, row) in rows.iter().enumerate() {
            assert_eq!(row.len(), width + 2 * BORDER);
            for (x, &dark) in row.iter().enumerate() {
                let inside =
                    (BORDER..BORDER + width).contains(&x) && (BORDER..BORDER + width).contains(&y);
                let expected = inside && colors[(y - BORDER) * width + (x - BORDER)] == Color::Dark;
                assert_eq!(dark, expected, "module {x},{y}");
            }
        }
        // A pairing link fits an 80-column terminal.
        assert!(width + 2 * BORDER + 2 <= 80, "{width} modules wide");
    }

    #[test]
    fn refuses_what_cannot_fit() {
        assert!(draw(&"x".repeat(8000)).is_none());
    }
}

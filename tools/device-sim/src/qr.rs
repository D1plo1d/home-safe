//! A QR code drawn in the terminal, and as a picture.

use qrcode::{Color, EcLevel, QrCode};

/// Modules of blank border. The standard asks for four.
const BORDER: usize = 4;

/// The modules of a QR code with its border: `true` is dark.
pub struct Code {
    size: usize,
    dark: Vec<bool>,
}

impl Code {
    /// `None` if the text is too long for a QR code.
    pub fn new(text: &str) -> Option<Self> {
        let code = QrCode::with_error_correction_level(text, EcLevel::L).ok()?;
        let width = code.width();
        let colors = code.to_colors();
        let size = width + 2 * BORDER;
        let mut dark = vec![false; size * size];
        for y in 0..width {
            for x in 0..width {
                dark[(y + BORDER) * size + x + BORDER] = colors[y * width + x] == Color::Dark;
            }
        }
        Some(Self { size, dark })
    }

    /// Whether a module is dark. Anything outside the code is light.
    fn dark(&self, x: isize, y: isize) -> bool {
        let inside = |v: isize| (0..self.size as isize).contains(&v);
        inside(x) && inside(y) && self.dark[y as usize * self.size + x as usize]
    }

    /// Draws the code for a terminal, two rows of modules to a line of
    /// text, black on white whatever the terminal's own colours are.
    ///
    /// A terminal fills a character's whole cell with its background
    /// colour, but the half-block characters that put two modules in one
    /// cell are drawn from the font, and in some terminals do not quite
    /// reach the edges of the cell. Stripes of the background then show
    /// between them. So a cell whose two modules are alike is drawn as
    /// background alone, and a cell with one of each lets the half block be
    /// whichever colour leaves its edges against the other colour, where a
    /// stripe cannot be seen.
    pub fn terminal(&self) -> String {
        const BLACK_ON_WHITE: &str = "\x1b[30;107m";
        const WHITE_ON_BLACK: &str = "\x1b[97;40m";
        let mut out = String::new();
        for y in (0..self.size as isize).step_by(2) {
            out.push_str("  ");
            let mut colours = "";
            for x in 0..self.size as isize {
                let (upper, lower) = (self.dark(x, y), self.dark(x, y + 1));
                let (wanted, glyph) = if upper == lower {
                    // Background alone.
                    (
                        if upper {
                            WHITE_ON_BLACK
                        } else {
                            BLACK_ON_WHITE
                        },
                        ' ',
                    )
                } else {
                    // The dark half's row, the rows outside each half.
                    let (dark_row, dark_beyond, light_row, light_beyond) = if upper {
                        (y, y - 1, y + 1, y + 2)
                    } else {
                        (y + 1, y + 2, y, y - 1)
                    };
                    // Edges where a stripe would show: drawing the dark half,
                    // those against dark neighbours; drawing the light half,
                    // those against light ones.
                    let dark_edges = [
                        self.dark(x - 1, dark_row),
                        self.dark(x + 1, dark_row),
                        self.dark(x, dark_beyond),
                    ];
                    let light_edges = [
                        !self.dark(x - 1, light_row),
                        !self.dark(x + 1, light_row),
                        !self.dark(x, light_beyond),
                    ];
                    let count = |edges: [bool; 3]| edges.iter().filter(|&&e| e).count();
                    let draw_dark = count(dark_edges) <= count(light_edges);
                    match (draw_dark, upper) {
                        (true, true) => (BLACK_ON_WHITE, '▀'),
                        (true, false) => (BLACK_ON_WHITE, '▄'),
                        (false, true) => (WHITE_ON_BLACK, '▄'),
                        (false, false) => (WHITE_ON_BLACK, '▀'),
                    }
                };
                if wanted != colours {
                    out.push_str(wanted);
                    colours = wanted;
                }
                out.push(glyph);
            }
            // Back to the terminal's own colours.
            out.push_str("\x1b[0m\n");
        }
        out
    }

    /// The code as an SVG picture, for a browser to show.
    pub fn svg(&self) -> String {
        let mut path = String::new();
        for y in 0..self.size {
            let mut x = 0;
            while x < self.size {
                if !self.dark[y * self.size + x] {
                    x += 1;
                    continue;
                }
                let start = x;
                while x < self.size && self.dark[y * self.size + x] {
                    x += 1;
                }
                path.push_str(&format!("M{start} {y}h{}v1h-{}z", x - start, x - start));
            }
        }
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {size} {size}\" \
             width=\"{pixels}\" height=\"{pixels}\" shape-rendering=\"crispEdges\">\
             <rect width=\"{size}\" height=\"{size}\" fill=\"#fff\"/>\
             <path d=\"{path}\" fill=\"#000\"/></svg>",
            size = self.size,
            pixels = self.size * 8,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads a terminal drawing back into modules, as a terminal that fills
    /// every cell perfectly would show it.
    fn modules(drawing: &str) -> Vec<Vec<bool>> {
        let mut rows = Vec::new();
        for line in drawing.lines() {
            let (mut upper, mut lower) = (Vec::new(), Vec::new());
            // Whether the character colour and the background are dark.
            let (mut ink_dark, mut paper_dark) = (false, false);
            let mut rest = line.trim_start_matches(' ');
            while let Some(c) = rest.chars().next() {
                if let Some(code) = rest.strip_prefix("\x1b[") {
                    let (colours, after) = code.split_once('m').unwrap();
                    match colours {
                        "30;107" => (ink_dark, paper_dark) = (true, false),
                        "97;40" => (ink_dark, paper_dark) = (false, true),
                        "0" => {}
                        other => panic!("unexpected colours {other}"),
                    }
                    rest = after;
                    continue;
                }
                let (top, bottom) = match c {
                    ' ' => (paper_dark, paper_dark),
                    '▀' => (ink_dark, paper_dark),
                    '▄' => (paper_dark, ink_dark),
                    other => panic!("unexpected character {other:?}"),
                };
                upper.push(top);
                lower.push(bottom);
                rest = &rest[c.len_utf8()..];
            }
            rows.push(upper);
            rows.push(lower);
        }
        rows
    }

    fn link() -> String {
        "https://example.test/app/#".to_string() + &"A".repeat(215)
    }

    #[test]
    fn the_terminal_drawing_has_every_module_and_a_border() {
        let code = Code::new(&link()).expect("fits");
        let rows = modules(&code.terminal());
        for (y, row) in rows.iter().enumerate() {
            assert_eq!(row.len(), code.size);
            for (x, &dark) in row.iter().enumerate() {
                assert_eq!(dark, code.dark(x as isize, y as isize), "module {x},{y}");
            }
        }
        // The border is light, and a pairing link fits an 80-column terminal.
        assert!(rows[0].iter().all(|&dark| !dark));
        assert!(code.size + 2 <= 80, "{} modules wide", code.size);
    }

    #[test]
    fn nothing_in_the_terminal_drawing_relies_on_a_full_block_character() {
        // Solid areas are background colour, which always fills its cell.
        let drawing = Code::new(&link()).unwrap().terminal();
        assert!(!drawing.contains('█'));
        assert!(drawing.contains("\x1b[97;40m "));
    }

    #[test]
    fn a_half_block_is_drawn_in_the_colour_with_fewer_edges_that_would_show() {
        // A dark module alone in the light: drawn as a dark half block, and
        // its edges are against light, where a gap cannot be seen.
        let mut code = Code {
            size: 6,
            dark: vec![false; 36],
        };
        code.dark[2 * 6 + 2] = true;
        let line = code.terminal().lines().nth(1).unwrap().to_string();
        assert!(line.contains("\x1b[30;107m  ▀"), "{line:?}");
        // A light module alone in the dark: the other way round.
        let mut code = Code {
            size: 6,
            dark: vec![true; 36],
        };
        code.dark[2 * 6 + 2] = false;
        let line = code.terminal().lines().nth(1).unwrap().to_string();
        assert!(line.contains("\x1b[97;40m  ▀"), "{line:?}");
    }

    #[test]
    fn the_picture_has_every_dark_module() {
        let code = Code::new(&link()).unwrap();
        let svg = code.svg();
        // Add up the lengths of the runs drawn.
        let drawn: usize = svg
            .split('h')
            .skip(1)
            .filter_map(|run| run.split('v').next()?.parse::<usize>().ok())
            .sum();
        assert_eq!(drawn, code.dark.iter().filter(|&&d| d).count());
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    }

    #[test]
    fn refuses_what_cannot_fit() {
        assert!(Code::new(&"x".repeat(8000)).is_none());
    }
}

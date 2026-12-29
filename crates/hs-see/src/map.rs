//! How a camera sees a machine.

/// Which way and how far something goes in a camera's pictures when the machine moves it. Good
/// for a camera that looks straight at a plane, and for what is in that.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Map {
    /// Millimetres along X for a dot to the right and one down, and the same along Y.
    pub of: [[f32; 2]; 2],
}

/// Where the machine was, in millimetres, and at which dot something was seen then.
pub type Seen = ([f32; 2], [f32; 2]);

impl Map {
    /// Works it out from where the machine was, in millimetres, and where something was seen
    /// then. Three places at least, not in a line. Also the dot at which it would be seen with
    /// the machine at zero, and by how many millimetres the worst of them is off.
    pub fn fit(seen: &[Seen]) -> Option<(Self, [f32; 2], f32)> {
        let count = seen.len() as f32;
        if seen.len() < 3 {
            return None;
        }
        let sum = |of: &dyn Fn(&Seen) -> f32| seen.iter().map(of).sum::<f32>();
        let q = [0, 1].map(|i| sum(&|s| s.0[i]) / count);
        let p = [0, 1].map(|i| sum(&|s| s.1[i]) / count);
        let [xx, xy, yy] =
            [(0, 0), (0, 1), (1, 1)].map(|(i, k)| sum(&|s| (s.0[i] - q[i]) * (s.0[k] - q[k])));
        let whole = xx * yy - xy * xy;
        if whole.is_nan() || whole <= 1e-4 * (xx + yy) * (xx + yy) {
            return None;
        }
        // Dots for each millimetre.
        let dots = [0, 1].map(|i| {
            let [a, b] = [0, 1].map(|k| sum(&|s| (s.1[i] - p[i]) * (s.0[k] - q[k])));
            [(a * yy - b * xy) / whole, (b * xx - a * xy) / whole]
        });
        let zero = [0, 1].map(|i| p[i] - dots[i][0] * q[0] - dots[i][1] * q[1]);
        let map = Self {
            of: turned_round(dots)?,
        };
        let worst = seen.iter().map(|(at, dot)| {
            let [x, y] = map.go([dot[0] - zero[0], dot[1] - zero[1]]);
            libm::hypotf(x - at[0], y - at[1])
        });
        let worst = worst.fold(0.0, f32::max);
        worst.is_finite().then_some((map, zero, worst))
    }

    /// How many millimetres so many dots are.
    pub fn go(&self, dots: [f32; 2]) -> [f32; 2] {
        self.of.map(|[a, b]| a * dots[0] + b * dots[1])
    }

    /// How many dots so many millimetres are. `None` if this is of no use.
    pub fn back(&self, mm: [f32; 2]) -> Option<[f32; 2]> {
        Some(turned_round(self.of)?.map(|[a, b]| a * mm[0] + b * mm[1]))
    }

    /// How large a dot is, in millimetres.
    pub fn dot(&self) -> f32 {
        let [[a, b], [c, d]] = self.of;
        libm::sqrtf(libm::fabsf(a * d - b * c))
    }

    /// By how much something is turned on the machine, in degrees against the clock as seen from
    /// above, that is turned by so much in the picture, with the clock.
    pub fn turn(&self, turn: f32) -> f32 {
        let (sin, cos) = libm::sincosf(turn.to_radians());
        let [x, y] = self.go([cos, sin]);
        libm::atan2f(y, x).to_degrees()
    }

    /// Whether it is as a camera sees something that it looks straight at: as large one way as the
    /// other to within a tenth, and square.
    pub fn is_sound(&self) -> bool {
        let [[a, b], [c, d]] = self.of;
        let (right, down) = (libm::hypotf(a, c), libm::hypotf(b, d));
        let lean = libm::fabsf(a * b + c * d) / (right * down);
        self.dot() > 1e-4 && right / down > 0.9 && right / down < 1.1 && lean < 0.1
    }
}

fn turned_round([[a, b], [c, d]]: [[f32; 2]; 2]) -> Option<[[f32; 2]; 2]> {
    let whole = a * d - b * c;
    let sound = whole.is_finite() && whole != 0.0;
    sound.then_some([[d / whole, -b / whole], [-c / whole, a / whole]])
}

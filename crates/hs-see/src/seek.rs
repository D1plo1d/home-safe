//! What a camera is asked to look for, and what it remembers from one picture to the next.

use crate::{Found, Grey, Place, round, thing};

/// What to look for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum For {
    /// A round mark or a hole that is about so many dots wide: [`round`].
    Round(f32),
    /// What was not in the picture that is remembered, and has so many dots from corner to corner
    /// at most: [`thing`].
    Thing(f32),
    /// Nothing. This picture is remembered in place of the one before.
    Nothing,
}

/// Something to look for, in one picture.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Seek {
    /// What.
    pub what: For,
    /// About where. Anywhere if nobody knows.
    pub near: Option<Place>,
}

/// What came of it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sought {
    /// There it is.
    There(Found),
    /// It is not to be seen.
    NotThere,
    /// The picture is remembered.
    Remembered,
    /// No picture is remembered of what was there before.
    Forgotten,
    /// This camera cannot look for anything: it makes only film.
    Cannot,
    /// No picture came, or no answer.
    Late,
}

/// Looks for things, and remembers a picture.
#[derive(Clone, Debug, Default)]
pub struct Seeker {
    before: Option<Grey>,
}

impl Seeker {
    /// Looks for something in a picture.
    pub fn look(&mut self, seek: &Seek, picture: Grey) -> Sought {
        let anywhere = Place {
            at: picture.middle(),
            reach: picture.width().max(picture.height()) as f32,
        };
        let place = seek.near.unwrap_or(anywhere);
        let found = match (seek.what, &self.before) {
            (For::Round(wide), _) => round(&picture, wide, &place),
            (For::Thing(large), Some(before)) => thing(&picture, before, large, &place),
            (For::Thing(_), None) => return Sought::Forgotten,
            (For::Nothing, _) => {
                self.before = Some(picture);
                return Sought::Remembered;
            }
        };
        found.map_or(Sought::NotThere, Sought::There)
    }

    /// Gives its memory back.
    pub fn forget(&mut self) {
        self.before = None;
    }
}

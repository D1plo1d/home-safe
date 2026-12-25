//! Makes the camera's web app one file: `web/camera-app/index.html`, with the scripts that it
//! names between `/*` and `*/` in it.

use std::path::Path;
use std::{env, fs};

/// A module as a script whose exports are in one constant.
fn module(name: &str, module: &str) -> String {
    let exported = module.lines().filter_map(|line| {
        let line = line.strip_prefix("export ")?;
        let line = line.strip_prefix("async ").unwrap_or(line);
        let (_, rest) = line.split_once(' ')?;
        rest.split(|c: char| !c.is_alphanumeric() && c != '_')
            .next()
    });
    let names = exported.collect::<Vec<_>>().join(", ");
    let module = format!("\n{module}").replace("\nexport ", "\n");
    assert!(!module.contains("\nimport "), "{name} stands alone");
    // Two that are named on a line with another.
    let more = if name == "film" { ", KEY, FOLLOWS" } else { "" };
    format!("const {name} = (() => {{\n{module}\nreturn {{ {names}{more} }};\n}})();\n")
}

fn main() {
    let web = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let read = |path: &str| {
        let path = web.join(path);
        println!("cargo::rerun-if-changed={}", path.display());
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    let mut page = read("camera-app/index.html");
    for (place, script) in [
        (
            "/*proto*/",
            module("proto", &read("bootstrap/www/proto.js")),
        ),
        ("/*says*/", module("says", &read("camera-app/messages.js"))),
        ("/*film*/", module("film", &read("film/film.js"))),
        ("/*app*/", read("camera-app/app.js")),
    ] {
        assert!(!script.contains("</script"), "it would end there");
        assert_eq!(page.matches(place).count(), 1, "{place}");
        page = page.replace(place, &script);
    }
    let out = env::var("OUT_DIR").expect("cargo says");
    fs::write(Path::new(&out).join("app.html"), page).expect("there is room");
}

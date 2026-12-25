// Made from proto/every.proto by `cargo run -p hs-proto-gen`: change that, not this.
// proto.js reads and writes messages with it.
export const Colour = { RED: 0, GREEN: 1, BLUE: 7 };
export const Place = { 1: ["x", "float"], 2: ["y", "signed"] };
export const Inner = { 1: ["name", "text"], 2: ["place", Place, 1], 3: ["numbers", ["number"]] };
export const Nothing = {};
export const Every = { 1: ["number", "number"], 2: ["long", "number"], 3: ["signed", "signed"], 4: ["fraction", "float"], 5: ["four", "fixed"], 6: ["flag", "bool"], 7: ["text", "text"], 8: ["data", "bytes"], 9: ["colour", "number"], 10: ["inner", Inner, 1], 11: ["oneNumber", "number", 1], 12: ["oneSigned", "signed", 1], 13: ["oneFraction", "float", 1], 14: ["oneFour", "fixed", 1], 15: ["oneFlag", "bool", 1], 16: ["oneText", "text", 1], 17: ["oneData", "bytes", 1], 18: ["oneColour", "number", 1], 19: ["oneInner", Inner, 1], 20: ["oneNothing", Nothing, 1], 21: ["oneLong", "number", 1], 31: ["perhapsNumber", "number", 1], 32: ["perhapsSigned", "signed", 1], 33: ["perhapsFraction", "float", 1], 34: ["perhapsFour", "fixed", 1], 35: ["perhapsFlag", "bool", 1], 36: ["perhapsText", "text", 1], 37: ["perhapsData", "bytes", 1], 38: ["perhapsColour", "number", 1], 101: ["numbers", ["number"]], 102: ["longs", ["number"]], 103: ["signeds", ["signed"]], 104: ["fractions", ["float"]], 105: ["inners", [Inner]] };

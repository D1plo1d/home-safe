// Made from proto/camera.proto by `cargo run -p hs-proto-gen`: change that, not this.
// proto.js reads and writes messages with it.
export const Refusal = { UNKNOWN: 0, NOT_THE_OWNER: 1, NOT_THERE: 2 };
export const Eye = { NONE: 0, BEGINS: 1, WORKS: 2, FAILS: 3, OFF: 4 };
export const Card = { NO_CARD: 0, GOOD: 1, LOST: 2 };
export const Nothing = {};
export const Settings = { 1: ["off", "bool"], 2: ["liveOnly", "bool"], 3: ["days", "number"] };
export const Read = { 1: ["film", "number"], 2: ["at", "number"], 3: ["ms", "number", 1] };
export const Films = { 1: ["number", ["number"]] };
export const Request = { 1: ["state", Nothing, 1], 2: ["set", Settings, 1], 3: ["read", Read, 1], 4: ["forget", Films, 1], 5: ["forgetAll", Nothing, 1] };
export const Film = { 1: ["number", "number"], 2: ["began", "number"], 3: ["lasts", "number"], 4: ["bytes", "number"] };
export const State = { 1: ["eye", "number"], 2: ["trouble", "text"], 3: ["width", "number"], 4: ["height", "number"], 5: ["aSecond", "number"], 6: ["film", "bool"], 7: ["settings", Settings, 1], 8: ["card", "number"], 9: ["films", [Film]], 10: ["now", "number"], 11: ["owner", "bool"], 12: ["recording", "number"] };
export const Piece = { 1: ["at", "number"], 2: ["bytes", "bytes"], 3: ["over", "bool"] };
export const Answer = { 1: ["state", State, 1], 2: ["piece", Piece, 1], 3: ["refused", "number", 1] };

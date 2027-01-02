// Made from proto/access.proto by `cargo run -p hs-proto-gen`: change that, not this.
// proto.js reads and writes messages with it.
export const Kind = { NONE: 0, ADMINS: 1, ACCESS: 2, PASS: 3 };
export const For = { PEOPLE: 0, AGENTS: 1, DEVICES: 2 };
export const Sort = { AGENT: 0, GUEST: 1, CODE: 2 };
export const Signature = { 1: ["key", "bytes"], 2: ["signature", "bytes"] };
export const Signed = { 1: ["kind", "number"], 2: ["body", "bytes"], 3: ["signature", [Signature]] };
export const Key = { 1: ["hash", "bytes"] };
export const Admins = { 1: ["fleet", "bytes"], 2: ["version", "number"], 3: ["after", "bytes"], 4: ["key", [Key]], 5: ["need", "number"] };
export const Grant = { 1: ["what", "text"], 2: ["under", "bytes"] };
export const Place = { 1: ["device", "bytes"], 2: ["cell", "number"] };
export const Somewhere = { 1: ["place", [Place]], 2: ["may", [Grant]] };
export const Role = { 1: ["id", "number"], 2: ["name", "text"], 3: ["to", "number"], 4: ["may", [Grant]], 5: ["some", [Somewhere]] };
export const Given = { 1: ["role", "number"], 2: ["place", [Place]] };
export const Person = { 1: ["identity", "bytes"], 2: ["key", "bytes"], 3: ["name", "text"], 4: ["given", [Given]] };
export const DeviceRole = { 1: ["device", "bytes"], 2: ["given", [Given]] };
export const Rule = { 1: ["id", "number"], 2: ["name", "text"], 3: ["off", "bool"], 4: ["when", Place, 1], 5: ["event", "text"], 6: ["then", Place, 1], 7: ["action", "text"], 8: ["with", "bytes"], 9: ["anHour", "number"] };
export const Access = { 1: ["fleet", "bytes"], 2: ["serial", "number"], 3: ["role", [Role]], 4: ["person", [Person]], 5: ["device", [DeviceRole]], 6: ["rule", [Rule]], 7: ["daysApart", "number"], 8: ["known", [Grant]] };
export const Deed = { 1: ["action", "text"], 2: ["with", "bytes"] };
export const Pass = { 1: ["fleet", "bytes"], 2: ["id", "bytes"], 3: ["serial", "number"], 4: ["ended", "bool"], 5: ["by", "bytes"], 6: ["name", "text"], 7: ["sort", "number"], 8: ["holder", "bytes"], 9: ["key", "bytes"], 10: ["role", "number"], 11: ["may", [Grant]], 12: ["place", [Place]], 13: ["thing", "bytes"], 14: ["until", "number"], 16: ["deed", Deed, 1], 17: ["times", "number"] };

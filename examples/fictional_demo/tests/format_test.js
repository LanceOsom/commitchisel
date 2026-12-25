const test = require("node:test");
const assert = require("node:assert/strict");
const { formatBadge } = require("../lantern_ledger/format.js");

test("formatBadge renders rounded hours", () => {
  assert.equal(formatBadge("pine", 8.5), "pine: 8.5h");
});

test("formatBadge rejects negative hours", () => {
  assert.throws(() => formatBadge("pine", -1), RangeError);
});

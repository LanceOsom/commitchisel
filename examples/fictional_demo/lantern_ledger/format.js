/**
 * Format estimated lantern hours into a compact badge string.
 * @param {string} label
 * @param {number} hours
 * @returns {string}
 */
function formatBadge(label, hours) {
  if (!label || typeof hours !== "number" || hours < 0) {
    throw new RangeError("invalid badge input");
  }
  return `${label}: ${hours.toFixed(1)}h`;
}

module.exports = { formatBadge };

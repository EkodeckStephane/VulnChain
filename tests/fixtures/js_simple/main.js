const { increment } = require("./service");

function run() {
  return increment(41);
}

module.exports = { run };

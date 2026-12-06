const { realpathSync } = require('node:fs')
const { join } = require('node:path')

const pin = '8e2fc8760f659832fbe5e1d948526348839034f4'

function locateOrca() {
  return realpathSync(join(__dirname, '../../vendor/orca', pin))
}

module.exports = { locateOrca }

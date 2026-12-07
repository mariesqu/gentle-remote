const { withGradleProperties } = require('expo/config-plugins')

// Set the generated application's minimum alongside the library's minimum.
module.exports = (config) => withGradleProperties(config, (config) => {
  const key = 'android.minSdkVersion'
  const existing = config.modResults.find((item) => item.type === 'property' && item.key === key)
  if (existing) {
    existing.value = String(Math.max(31, Number(existing.value) || 0))
  } else {
    config.modResults.push({ type: 'property', key, value: '31' })
  }
  return config
})

const { join } = require('node:path')
const { locateOrca } = require('./resolve-orca.cjs')

const orca = locateOrca()
const modules = join(__dirname, 'node_modules')
const at = (path) => [join(modules, path)]
console.log(JSON.stringify({
  extends: join(__dirname, 'tsconfig.json'),
  compilerOptions: {
    typeRoots: at('@types'),
    types: ['node', 'react'],
    paths: {
      '@orca-mobile/*': [join(orca, 'mobile', '*')],
      '@orca-shared/*': [join(orca, 'src', 'shared', '*')],
      'react': at('@types/react/index.d.ts'),
      'react/jsx-runtime': at('@types/react/jsx-runtime.d.ts'),
      'react-native': at('react-native/types_generated/index.d.ts'),
      'ws': at('@types/ws/index.d.ts'),
      '*': at('*')
    }
  }
}))

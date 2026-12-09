import { registerRootComponent } from 'expo'
import { AppRegistry } from 'react-native'
import { App } from './src/App'
import { KEEP_ALIVE_TASK, keepAlive } from './src/keep-alive'

// Registered at load, because native starts this task from the connection service: while it is active,
// React Native keeps its timers running with the activity paused (the phone locked).
AppRegistry.registerHeadlessTask(KEEP_ALIVE_TASK, keepAlive.taskProvider)

registerRootComponent(App)

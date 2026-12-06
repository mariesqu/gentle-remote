const label = 'Gentle Mobile self-check'

export async function runSelfCheck(): Promise<string> {
  try {
    // Require actual exports, not type-only imports; don't contact a host or use stored credentials.
    const {
      createDirectSocketFraming,
      MobileE2EEV2ClientSession,
      MobileRelayE2eeLink,
      selectDialableRelayCredentials,
      readHostDeviceToken,
      saveMobileRelayPairingJournal,
      exchangePairingTicket,
      RelayReconnectController,
      sodium
    } = await import('./self-check-modules')

    if (typeof MobileE2EEV2ClientSession !== 'object' || ![
      createDirectSocketFraming, MobileRelayE2eeLink, selectDialableRelayCredentials,
      readHostDeviceToken, saveMobileRelayPairingJournal, exchangePairingTicket,
      RelayReconnectController
    ].every((entry) => typeof entry === 'function')) {
      throw new Error('Orca module exports missing')
    }

    const message = Uint8Array.of(71, 77, 1)
    const key = sodium.randombytes_buf(32)
    const nonce = sodium.randombytes_buf(24)
    const box = sodium.crypto_secretbox_easy(message, nonce, key)
    const opened = sodium.crypto_secretbox_open_easy(box, nonce, key)
    if (opened.length !== message.length || !message.every((byte, i) => byte === opened[i])) {
      throw new Error('Native libsodium round trip mismatch')
    }

    console.log(`${label} PASS`)
    return 'PASS'
  } catch (error) {
    console.error(`${label} FAIL`)
    const reason = error instanceof Error ? error.message.split(/\r?\n/, 1)[0] : 'Unknown error'
    console.error(`${label} reason: ${reason}`)
    return 'FAIL'
  }
}

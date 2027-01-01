// ===================
// © AngelaMos | 2026
// websocket-manager.ts
//
// Keeps one WebSocket to the server open and sends through it
//
// A lost connection is made again after one second, and after twice as long each
// time that fails, up to 30 seconds. An attempt has failed if the connection is
// lost before the server has said anything. The server accepts it first and looks
// for the session then, so an open connection alone does not mean that it works.
//
// A message is kept until the server has confirmed or refused it, and every new
// connection sends it again. The server recognizes it by its temp_id and stores
// it once. Receipts, typing and presence are dropped while there is no
// connection. Messages that will not be sent any more are reported.
//
// It does not try again when the session has ended. If the account has too many
// connections already, it tries again every 30 seconds, and at once with the next
// message, because one of them may have ended. The app hears of that once, and
// again when a message is lost with it.
//
// Key exports:
//   wsManager - start(), stop() and send() for the connection of this tab
//   $connectionStatus - Whether it is connected, but no screen shows it yet
//
// Connects to:
//   chat.service.ts - starts and stops it, and hears what arrives or was not sent
//   message.service.ts, ChatInput.tsx - send messages, receipts and typing
//   guards.ts - isWSMessage() decides what is understood
//   config.ts - the address, the heartbeat and the pauses
//   websocket.py (api) - the other end, on the server
// ===================
import { atom } from 'nanostores'
import {
  WS_HEARTBEAT_INTERVAL,
  WS_MAX_RECONNECT_DELAY,
  WS_RECONNECT_DELAY,
  webSocketUrl,
} from '../config'
import type { WSMessage, WSOutgoingMessage } from '../types'
import { isWSMessage } from '../types/guards'

export type ConnectionStatus = 'disconnected' | 'connecting' | 'connected'

export const $connectionStatus = atom<ConnectionStatus>('disconnected')

const SESSION_ENDED_CODE = 4401
const TOO_MANY_CONNECTIONS = 'max_connections'

interface ConnectionEvents {
  onConnected: () => void
  onMessage: (message: WSMessage) => void
  onNotSent: (tempId: string) => void
  onSessionEnded: () => void
}

function answeredTempId(message: WSMessage): string | undefined {
  if (message.type === 'message_sent') return message.temp_id
  if (message.type === 'error') return message.details?.temp_id
  return undefined
}

class WebSocketManager {
  private socket: WebSocket | null = null
  private events: ConnectionEvents | null = null
  private heartbeat: ReturnType<typeof setInterval> | undefined
  private reconnect: ReturnType<typeof setTimeout> | undefined
  private failedAttempts = 0
  private isTurnedAway = false
  private readonly unanswered = new Map<string, WSOutgoingMessage>()

  start(events: ConnectionEvents): void {
    this.stop()
    this.events = events
    this.connect()
  }

  stop(): void {
    this.disconnect()
    this.events = null
    this.failedAttempts = 0
    this.isTurnedAway = false
  }

  send(message: WSOutgoingMessage): boolean {
    if (this.events === null) return false

    if (message.type === 'encrypted_message') {
      this.unanswered.set(message.temp_id, message)
      if (this.isTurnedAway && this.socket === null) this.connect()
    }
    this.transmit(message)
    return true
  }

  private transmit(message: WSOutgoingMessage): void {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify(message))
    }
  }

  private disconnect(): void {
    clearInterval(this.heartbeat)
    clearTimeout(this.reconnect)

    const socket = this.socket
    this.socket = null
    socket?.close()
    $connectionStatus.set('disconnected')

    const notSent = [...this.unanswered.keys()]
    this.unanswered.clear()
    for (const tempId of notSent) this.events?.onNotSent(tempId)
  }

  private connectAfter(delay: number): void {
    this.reconnect = setTimeout(() => this.connect(), delay)
  }

  private connect(): void {
    clearTimeout(this.reconnect)
    $connectionStatus.set('connecting')
    const socket = new WebSocket(webSocketUrl())
    this.socket = socket

    socket.onopen = () => this.handleOpen()
    socket.onmessage = (event: MessageEvent<string>) =>
      this.handleMessage(event.data)
    socket.onclose = (event) => {
      if (this.socket === socket) this.handleClose(event.code)
    }
  }

  private handleOpen(): void {
    $connectionStatus.set('connected')
    this.heartbeat = setInterval(
      () => this.send({ type: 'heartbeat' }),
      WS_HEARTBEAT_INTERVAL
    )

    for (const message of this.unanswered.values()) this.transmit(message)
    this.events?.onConnected()
  }

  private handleMessage(data: string): void {
    this.failedAttempts = 0
    const message: unknown = JSON.parse(data)
    if (!isWSMessage(message)) {
      console.warn('Ignored a message this version does not understand')
      return
    }
    if (message.type === 'error' && message.error_code === TOO_MANY_CONNECTIONS) {
      this.handleTurnedAway(message)
      return
    }

    this.isTurnedAway = false
    const tempId = answeredTempId(message)
    if (tempId !== undefined) this.unanswered.delete(tempId)
    this.events?.onMessage(message)
  }

  private handleTurnedAway(refusal: WSMessage): void {
    const isNews = !this.isTurnedAway || this.unanswered.size > 0
    this.isTurnedAway = true
    this.disconnect()
    this.connectAfter(WS_MAX_RECONNECT_DELAY)
    if (isNews) this.events?.onMessage(refusal)
  }

  private handleClose(code: number): void {
    if (code === SESSION_ENDED_CODE) {
      const events = this.events
      this.stop()
      events?.onSessionEnded()
      return
    }

    clearInterval(this.heartbeat)
    this.socket = null
    $connectionStatus.set('disconnected')

    const delay = Math.min(
      WS_RECONNECT_DELAY * 2 ** this.failedAttempts,
      WS_MAX_RECONNECT_DELAY
    )
    this.failedAttempts++
    this.connectAfter(delay)
  }
}

export const wsManager = new WebSocketManager()

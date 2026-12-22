// ===================
// © AngelaMos | 2026
// websocket-manager.ts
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
  onSessionEnded: () => void
}

class WebSocketManager {
  private socket: WebSocket | null = null
  private events: ConnectionEvents | null = null
  private heartbeat: ReturnType<typeof setInterval> | undefined
  private reconnect: ReturnType<typeof setTimeout> | undefined
  private failedAttempts = 0
  private unsent: WSOutgoingMessage[] = []

  start(events: ConnectionEvents): void {
    this.stop()
    this.events = events
    this.connect()
  }

  stop(): void {
    this.events = null
    this.failedAttempts = 0
    this.unsent = []
    clearInterval(this.heartbeat)
    clearTimeout(this.reconnect)

    const socket = this.socket
    this.socket = null
    socket?.close()
    $connectionStatus.set('disconnected')
  }

  /**
   * Messages and receipts wait for the connection to come back. Typing and
   * presence describe this moment, so they are dropped instead
   */
  send(message: WSOutgoingMessage): void {
    if (this.socket?.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify(message))
    } else if (
      message.type === 'encrypted_message' ||
      message.type === 'receipt'
    ) {
      this.unsent.push(message)
    }
  }

  private connect(): void {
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
    this.failedAttempts = 0
    $connectionStatus.set('connected')
    this.heartbeat = setInterval(
      () => this.send({ type: 'heartbeat' }),
      WS_HEARTBEAT_INTERVAL
    )

    const waiting = this.unsent
    this.unsent = []
    for (const message of waiting) this.send(message)
    this.events?.onConnected()
  }

  private handleMessage(data: string): void {
    const message: unknown = JSON.parse(data)
    if (!isWSMessage(message)) {
      console.warn('Ignored a message this version does not understand')
      return
    }
    this.events?.onMessage(message)
    if (message.type === 'error' && message.error_code === TOO_MANY_CONNECTIONS) {
      this.stop()
    }
  }

  private handleClose(code: number): void {
    const events = this.events
    clearInterval(this.heartbeat)
    this.socket = null
    $connectionStatus.set('disconnected')
    if (events === null) return

    if (code === SESSION_ENDED_CODE) {
      this.stop()
      events.onSessionEnded()
      return
    }

    const delay = Math.min(
      WS_RECONNECT_DELAY * 2 ** this.failedAttempts,
      WS_MAX_RECONNECT_DELAY
    )
    this.failedAttempts++
    this.reconnect = setTimeout(() => this.connect(), delay)
  }
}

export const wsManager = new WebSocketManager()

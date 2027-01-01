// ===================
// ©AngelaMos | 2026
// audio.ts
//
// Store for the sound that audio.ts in lib plays
//
// It has the audio context, the decoded sound, and whether the browser allows
// sound already. The page does not use it yet, as nothing calls lib/audio.ts.
//
// Connects to:
//   audio.ts (lib) - fills the store and plays from it
// ===================

import { create } from 'zustand'

interface AudioStore {
  ctx: AudioContext | null
  buffer: AudioBuffer | null
  unlocked: boolean
  setCtx: (ctx: AudioContext | null) => void
  setBuffer: (b: AudioBuffer | null) => void
  setUnlocked: (u: boolean) => void
}

export const useAudioStore = create<AudioStore>((set) => ({
  ctx: null,
  buffer: null,
  unlocked: false,
  setCtx: (ctx) => set({ ctx }),
  setBuffer: (buffer) => set({ buffer }),
  setUnlocked: (unlocked) => set({ unlocked }),
}))

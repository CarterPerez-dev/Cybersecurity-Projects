// ===================
// ©AngelaMos | 2026
// About.tsx
//
// Dialog that explains the dashboard and credits the sources of its data
//
// The text depends on what the backend has turned on. Without Coinbase it speaks
// of ten feeds instead of eleven, and the outages are credited to Radar or to
// IODA. The close button, Escape or a click beside the dialog closes it.
//
// Connects to:
//   ui.ts - aboutOpen says whether the dialog is open
//   useCollectors.ts - useHasPrices() and useOutageSource()
//   TopStrip.tsx - has the button that opens it
//   Dashboard.tsx - renders it
// ===================

import { useEffect, useRef } from 'react'
import { FiX } from 'react-icons/fi'
import { useHasPrices, useOutageSource } from '@/api/hooks'
import { useUIStore } from '@/stores/ui'
import styles from './About.module.scss'

const NVD_NOTICE =
  'This product uses the NVD API but is not endorsed or certified by the NVD.'

export function About(): React.ReactElement {
  const isOpen = useUIStore((s) => s.aboutOpen)
  const close = useUIStore((s) => s.closeAbout)
  const hasRadar = useOutageSource() === 'cfradar'
  const hasPrices = useHasPrices()
  const dialogRef = useRef<HTMLDialogElement>(null)

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (isOpen && !dialog.open) {
      dialog.showModal()
    } else if (!isOpen && dialog.open) {
      dialog.close()
    }
  }, [isOpen])

  function handleBackdropClick(e: React.MouseEvent<HTMLDialogElement>): void {
    if (e.target === dialogRef.current) close()
  }

  function handleKeyDown(e: React.KeyboardEvent<HTMLDialogElement>): void {
    if (e.key === 'Escape') close()
  }

  return (
    <dialog
      ref={dialogRef}
      className={styles.dialog}
      onClose={close}
      onClick={handleBackdropClick}
      onKeyDown={handleKeyDown}
    >
      <header className={styles.head}>
        <span className={styles.title}>Monitoring the Situation</span>
        <button
          type="button"
          className={styles.close}
          onClick={close}
          aria-label="Close"
        >
          <FiX aria-hidden />
        </button>
      </header>
      <div className={styles.body}>
        <p>
          "Monitoring the situation" is a Twitter/X meme from June 2025. This is
          the version that actually monitors the situation.
        </p>
        <p>
          Operator-grade real-time dashboard pulling live data from{' '}
          {hasPrices ? 'eleven' : 'ten'} high-signal feeds: DShield mass-scan,{' '}
          {hasRadar ? 'Cloudflare Radar BGP/outage' : 'IODA internet outages'},
          NVD + EPSS CVE velocity, CISA KEV, ransomware.live,{' '}
          {hasPrices && 'Coinbase BTC/ETH ticks, '}
          USGS earthquakes, NOAA SWPC space weather, Wikipedia ITN + GDELT theme
          spikes, and the ISS live position. Single Go binary backend, React 19
          frontend, Postgres + Redis, served behind a Cloudflare Tunnel.
        </p>
        <p>{NVD_NOTICE}</p>
        <p>
          The data of DShield is licensed under{' '}
          <Terms href="https://creativecommons.org/licenses/by-nc-sa/4.0/">
            CC BY-NC-SA 4.0
          </Terms>{' '}
          and the text of Wikipedia under{' '}
          <Terms href="https://creativecommons.org/licenses/by-sa/4.0/">
            CC BY-SA 4.0
          </Terms>
          .{' '}
          {hasRadar ? (
            <>
              Outages and hijacks come from Cloudflare Radar, licensed under{' '}
              <Terms href="https://creativecommons.org/licenses/by-nc/4.0/">
                CC BY-NC 4.0
              </Terms>
              .
            </>
          ) : (
            <>
              The outages are calculated from data of{' '}
              <Terms href="https://ioda.inetintel.cc.gatech.edu/">IODA</Terms>,
              copyright Georgia Tech Research Corporation.
            </>
          )}{' '}
          The theme spikes are calculated from data of the{' '}
          <Terms href="https://www.gdeltproject.org/">GDELT Project</Terms>.
        </p>
        <p>
          <span className={styles.kbd}>F</span> enters presentation mode (full
          viewport, chrome hidden). <span className={styles.kbd}>Esc</span> exits
          or closes this dialog.
        </p>
      </div>
    </dialog>
  )
}

About.displayName = 'About'

interface TermsProps {
  href: string
  children: string
}

function Terms({ href, children }: TermsProps): React.ReactElement {
  return (
    <a
      className={styles.link}
      href={href}
      target="_blank"
      rel="noreferrer noopener"
    >
      {children}
    </a>
  )
}

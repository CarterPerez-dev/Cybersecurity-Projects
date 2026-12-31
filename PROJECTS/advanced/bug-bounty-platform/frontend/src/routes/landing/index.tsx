// ===================
// AngelaMos | 2026
// index.tsx
//
// Landing page, also for /unauthorized and for addresses that do not exist
//
// It does not say why somebody ended up here. The button Browse Programs leads
// a visitor to the login page first, because ProtectedRoute is around the page
// with the list. The API itself sends the active public programs to everybody.
//
// Key components:
//   Component - the page, under the name that lazy routes of the router expect
//
// Connects to:
//   routers.tsx - shows it for these three kinds of addresses
//   programs/index.tsx, register/index.tsx - the pages behind the two buttons
// ===================

import { LuBug, LuShield, LuTarget, LuTrophy } from 'react-icons/lu'
import { Link } from 'react-router-dom'
import { ROUTES } from '@/config'
import styles from './landing.module.scss'

export function Component(): React.ReactElement {
  return (
    <div className={styles.page}>
      <header className={styles.header}>
        <h1 className={styles.title}>Bug Bounty Platform</h1>
        <p className={styles.subtitle}>Find vulnerabilities. Get rewarded.</p>
      </header>

      <div className={styles.content}>
        <p className={styles.description}>
          A platform connecting security researchers with organizations. Report
          vulnerabilities responsibly and earn bounties for your discoveries.
        </p>

        <div className={styles.sections}>
          <section className={styles.section}>
            <div className={styles.sectionIcon}>
              <LuTarget />
            </div>
            <h2 className={styles.sectionTitle}>Browse Programs</h2>
            <p className={styles.sectionText}>
              Explore active bug bounty programs from various organizations. Each
              program defines its scope, rules, and reward tiers.
            </p>
          </section>

          <section className={styles.section}>
            <div className={styles.sectionIcon}>
              <LuBug />
            </div>
            <h2 className={styles.sectionTitle}>Submit Reports</h2>
            <p className={styles.sectionText}>
              Found a vulnerability? Submit detailed reports with steps to
              reproduce, impact assessment, and severity rating.
            </p>
          </section>

          <section className={styles.section}>
            <div className={styles.sectionIcon}>
              <LuShield />
            </div>
            <h2 className={styles.sectionTitle}>Responsible Disclosure</h2>
            <p className={styles.sectionText}>
              Work directly with the security team in the comments of your report.
              Only you and the company can read them.
            </p>
          </section>

          <section className={styles.section}>
            <div className={styles.sectionIcon}>
              <LuTrophy />
            </div>
            <h2 className={styles.sectionTitle}>Earn Rewards</h2>
            <p className={styles.sectionText}>
              The company sets the bounty when it triages your report. Your
              dashboard adds up what your accepted reports have earned.
            </p>
          </section>
        </div>

        <div className={styles.actions}>
          <Link to={ROUTES.PROGRAMS.LIST} className={styles.button}>
            Browse Programs
          </Link>
          <Link to={ROUTES.REGISTER} className={styles.buttonOutline}>
            Create Account
          </Link>
        </div>
      </div>
    </div>
  )
}

Component.displayName = 'Landing'

// ===========================
// ©AngelaMos | 2025
// NewScanForm.tsx
//
// Form for a new scan: the target, a token for it, the tests and their limit
//
// uiStore.ts keeps what was typed, except for the token. It belongs to the
// target and is only in the state of this component. All fields are checked
// when the form is sent. An overlay covers the page while the scan runs.
//
// Connects to:
//   DashboardPage.tsx - shows it
//   useScan.ts - useCreateScan() starts the scan, then opens its results
//   validation.ts - scanSchema has the rules, findErrors() the complaints
//   uiStore.ts - keeps the other fields until a scan has worked
//   constants.ts - SCAN_TEST_TYPES, there is a checkbox for each, and the limit
//   LoadingOverlay.tsx - the overlay
// ===========================

import { useEffect, useState } from 'react'
import { Button } from '@/components/common/Button'
import { Input } from '@/components/common/Input'
import { LoadingOverlay } from '@/components/common/LoadingOverlay'
import {
  MAX_REQUESTS_PER_TEST,
  SCAN_TEST_TYPES,
  type ScanTestType,
  TEST_TYPE_LABELS,
} from '@/config/constants'
import { useCreateScan } from '@/hooks/useScan'
import { type FieldErrors, findErrors, scanSchema } from '@/lib/validation'
import { useUIStore } from '@/store/uiStore'
import './ScanForm.css'

type Field = 'targetUrl' | 'authToken' | 'testsToRun' | 'maxRequests'

export const NewScanForm = (): React.ReactElement => {
  const scanFormState = useUIStore((state) => state.scanForm)
  const setScanFormField = useUIStore((state) => state.setScanFormField)
  const clearScanForm = useUIStore((state) => state.clearScanForm)
  const clearExpiredData = useUIStore((state) => state.clearExpiredData)

  const [targetUrl, setTargetUrl] = useState<string>('')
  const [authToken, setAuthToken] = useState<string>('')
  const [selectedTests, setSelectedTests] = useState<ScanTestType[]>([])
  const [maxRequests, setMaxRequests] = useState<string>('')
  const [errors, setErrors] = useState<FieldErrors<Field>>({})

  const { mutate: createScan, isPending } = useCreateScan()

  useEffect(() => {
    clearExpiredData()
    setTargetUrl(scanFormState.targetUrl)
    setSelectedTests(scanFormState.selectedTests)
    setMaxRequests(scanFormState.maxRequests)
  }, [
    clearExpiredData,
    scanFormState.targetUrl,
    scanFormState.selectedTests,
    scanFormState.maxRequests,
  ])

  const handleTargetUrlChange = (value: string): void => {
    setTargetUrl(value)
    setScanFormField('targetUrl', value)
  }

  const handleMaxRequestsChange = (value: string): void => {
    setMaxRequests(value)
    setScanFormField('maxRequests', value)
  }

  const handleTestToggle = (test: ScanTestType): void => {
    const newTests = selectedTests.includes(test)
      ? selectedTests.filter((t) => t !== test)
      : [...selectedTests, test]

    setSelectedTests(newTests)
    setScanFormField('selectedTests', newTests)
  }

  const handleSubmit = (e: React.SubmitEvent<HTMLFormElement>): void => {
    e.preventDefault()

    const values = {
      targetUrl: targetUrl.trim(),
      authToken: authToken.trim(),
      testsToRun: selectedTests,
      maxRequests: parseInt(maxRequests, 10),
    }
    const found = findErrors<Field>(scanSchema, values)
    setErrors(found)
    if (Object.keys(found).length > 0) return

    createScan(
      {
        target_url: values.targetUrl,
        auth_token: values.authToken === '' ? null : values.authToken,
        tests_to_run: values.testsToRun,
        max_requests: values.maxRequests,
      },
      {
        onSuccess: () => {
          clearScanForm()
        },
      }
    )
  }

  return (
    <>
      {isPending ? <LoadingOverlay tests={selectedTests} /> : null}
      <form className="scan-form" onSubmit={handleSubmit}>
        <div className="scan-form__fields">
          <Input
            label="Target URL"
            type="url"
            value={targetUrl}
            onChange={(e) => handleTargetUrlChange(e.target.value)}
            error={errors.targetUrl}
            placeholder="https://api.example.com/endpoint"
            required
          />

          <Input
            label="Auth Token (Optional)"
            type="text"
            value={authToken}
            onChange={(e) => setAuthToken(e.target.value)}
            error={errors.authToken}
            placeholder="Bearer token"
            autoComplete="off"
          />

          <div className="scan-form__field">
            <span className="scan-form__label">
              Select Tests
              {errors.testsToRun !== undefined ? (
                <span className="scan-form__error" role="alert">
                  {errors.testsToRun}
                </span>
              ) : null}
            </span>
            <div className="scan-form__checkboxes">
              {Object.values(SCAN_TEST_TYPES).map((test) => (
                <label key={test} className="scan-form__checkbox-label">
                  <input
                    type="checkbox"
                    checked={selectedTests.includes(test)}
                    onChange={() => handleTestToggle(test)}
                    className="scan-form__checkbox"
                  />
                  <span>{TEST_TYPE_LABELS[test]}</span>
                </label>
              ))}
            </div>
          </div>

          <Input
            label="Max Requests"
            type="number"
            value={maxRequests}
            onChange={(e) => handleMaxRequestsChange(e.target.value)}
            error={errors.maxRequests}
            placeholder={MAX_REQUESTS_PER_TEST.toString()}
            min="1"
            max={MAX_REQUESTS_PER_TEST}
            required
          />
        </div>

        <Button type="submit" isLoading={isPending} loadingText="Running Scan...">
          Start Scan
        </Button>
      </form>
    </>
  )
}

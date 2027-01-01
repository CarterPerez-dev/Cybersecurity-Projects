// ===========================
// ©AngelaMos | 2026
// DeleteScan.tsx
//
// Button that deletes a scan, after a second press on another one
//
// The width of the page decides which of the two answers appears where the first
// button was. So presses within half a second of each other count as one, and a
// double click only asks. Both answers wait until the list is loaded again.
//
// Connects to:
//   ScansList.tsx - has one in every row
//   useScan.ts - useDeleteScan() sends the request and loads the list
// ===========================

import { useRef, useState } from 'react'
import { Button } from '@/components/common/Button'
import { useDeleteScan } from '@/hooks/useScan'

const DOUBLE_CLICK_MS = 500

interface DeleteScanProps {
  scanId: number
}

export const DeleteScan = ({ scanId }: DeleteScanProps): React.ReactElement => {
  const [isAsking, setIsAsking] = useState<boolean>(false)
  const lastPressAt = useRef<number>(-DOUBLE_CLICK_MS)
  const { mutate: deleteScan, isPending } = useDeleteScan()

  const handlePress = (
    { timeStamp }: React.MouseEvent,
    act: () => void
  ): void => {
    const isNewPress = timeStamp - lastPressAt.current >= DOUBLE_CLICK_MS
    lastPressAt.current = timeStamp
    if (isNewPress) act()
  }

  return (
    <>
      <Button
        variant="ghost"
        size="sm"
        disabled={isPending}
        onClick={(press) => handlePress(press, () => setIsAsking(!isAsking))}
      >
        {isAsking ? 'Keep' : 'Delete'}
      </Button>
      {isAsking ? (
        <Button
          variant="secondary"
          size="sm"
          isLoading={isPending}
          loadingText="Deleting..."
          onClick={(press) => handlePress(press, () => deleteScan(scanId))}
        >
          Delete for good
        </Button>
      ) : null}
    </>
  )
}

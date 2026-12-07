import { Ban, CircleHelp, Lock, ShieldAlert, ShieldCheck, ShieldHalf, type LucideIcon } from 'lucide-react'
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import type { Cls } from './api'

/** Every class has a label and an icon, so color is never the only signal. */
/** tone groups classes for drawings: q hybrid/post-quantum, x vulnerable, n symmetric, r not assessed. */
export type Tone = 'q' | 'x' | 'n' | 'r'
export const CLASS: Record<Cls, { label: string; icon: LucideIcon; tone: Tone; text: string; dot: string; soft: string }> = {
  pq: { label: 'Post-quantum', tone: 'q', icon: ShieldCheck, text: 'text-quantum', dot: 'bg-quantum', soft: 'bg-quantum/10' },
  'hybrid-pq': { label: 'Hybrid PQ', tone: 'q', icon: ShieldHalf, text: 'text-quantum', dot: 'bg-quantum', soft: 'bg-quantum/10' },
  'quantum-vulnerable': { label: 'Quantum-vulnerable', tone: 'x', icon: ShieldAlert, text: 'text-exposure', dot: 'bg-exposure', soft: 'bg-exposure/10' },
  'symmetric-review': { label: 'Symmetric', tone: 'n', icon: Lock, text: 'text-neutral', dot: 'bg-neutral', soft: 'bg-neutral/10' },
  unknown: { label: 'Unknown', tone: 'r', icon: CircleHelp, text: 'text-review', dot: 'bg-review', soft: 'bg-review/10' },
  unsupported: { label: 'Unsupported', tone: 'r', icon: Ban, text: 'text-review', dot: 'bg-review', soft: 'bg-review/10' },
}

export const FUNCTIONS: Record<string, { label: string; explain: string }> = {
  key_exchange: {
    label: 'Key exchange',
    explain:
      'How both sides agree on a secret for this connection. Classical methods (X25519, P-256) can be recorded today and decrypted once a large quantum computer exists. Hybrid adds ML-KEM (NIST FIPS 203) alongside the classical method.',
  },
  key_exchange_supported: {
    label: 'Supported group',
    explain: 'A key exchange group the server accepted when the scanner offered it alone. Supported is not the same as used: older clients may still negotiate a classical group.',
  },
  server_auth: {
    label: 'Handshake signature',
    explain: "The server proves it owns its certificate by signing the handshake. Classical signatures can't be attacked retroactively, but must be migrated before a quantum attacker exists.",
  },
  cert_key: {
    label: 'Certificate key',
    explain: "The public key inside the server's certificate. It decides which handshake signatures are possible.",
  },
  cert_signature: {
    label: 'Certificate signed with',
    explain: 'How the issuing certificate authority signed this certificate. Changing it means migrating the CA, not just this server.',
  },
  host_key: {
    label: 'Host key',
    explain: "SSH's equivalent of a certificate: the key the server uses to prove its identity.",
  },
  symmetric: {
    label: 'Bulk cipher',
    explain: 'Encrypts the data after the handshake. Symmetric ciphers like AES and ChaCha20 are assessed separately; they are not broken the way RSA and elliptic-curve cryptography are.',
  },
}

export const fnLabel = (f: string) => FUNCTIONS[f]?.label ?? f

export function ClassBadge({ cls, compact = false }: { cls: Cls; compact?: boolean }) {
  const c = CLASS[cls]
  const Icon = c.icon
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap ${c.text} ${compact ? 'text-xs' : 'text-[13px]'}`}>
      <Icon aria-hidden size={compact ? 13 : 15} strokeWidth={2} />
      {c.label}
    </span>
  )
}

/** "What is this?" explainer: a small button that opens a plain-English note. */
export function Explain({ title, children }: { title: string; children: ReactNode }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const ref = useRef<HTMLSpanElement>(null)
  useEffect(() => {
    if (!open) return
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === 'Escape' : !ref.current?.contains(e.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', close)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', close)
    }
  }, [open])
  return (
    <span ref={ref} className="relative inline-flex">
      <button
        type="button"
        aria-label={`What is ${title}?`}
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
        className="grid size-5 place-items-center rounded-full text-fg-3 transition-colors hover:bg-raised-2 hover:text-fg"
      >
        <CircleHelp aria-hidden size={14} />
      </button>
      {open && (
        <span
          id={id}
          role="note"
          className="absolute top-7 left-1/2 z-30 w-72 -translate-x-1/2 rounded-xl border border-line-strong bg-raised p-3 text-left text-[13px] leading-5 font-normal tracking-normal text-fg-2 normal-case shadow-[0_4px_16px_rgb(31_27_22/0.1)]"
        >
          <span className="mb-1 block font-medium text-fg">{title}</span>
          {children}
        </span>
      )}
    </span>
  )
}

const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })
export function ago(iso: string, now = Date.now()): string {
  const s = Math.round((new Date(iso).getTime() - now) / 1000)
  const steps: [Intl.RelativeTimeFormatUnit, number][] = [['second', 60], ['minute', 60], ['hour', 24], ['day', 365]]
  let v = s
  for (const [unit, size] of steps) {
    if (Math.abs(v) < size) return rtf.format(v, unit)
    v = Math.round(v / size)
  }
  return rtf.format(v, 'year')
}

export function duration(a: string, b: string | null): string {
  if (!b) return '—'
  const ms = new Date(b).getTime() - new Date(a).getTime()
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`
}

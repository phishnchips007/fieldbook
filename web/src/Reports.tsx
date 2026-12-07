import { Archive, FileJson, FileText, Network, type LucideIcon } from 'lucide-react'
import { url, type Scan } from './api'
import { Explain } from './ui'

const EXPORTS: { name: string; title: string; icon: LucideIcon; what: string }[] = [
  {
    name: 'summary.md',
    title: 'Summary',
    icon: FileText,
    what: 'A readable report: what was found per service, the migration plan with every sentence marked accepted or rejected, the latest lab result, and what could not be observed. Markdown, so it pastes into a ticket or a wiki.',
  },
  {
    name: 'cbom.json',
    title: 'CBOM',
    icon: Network,
    what: 'The cryptography that was observed, as a CycloneDX 1.6 Cryptography Bill of Materials: algorithms, certificates and protocols, linked to the services that use them, each with its class and evidence. Checked against the official schema.',
  },
  {
    name: 'inventory.json',
    title: 'Inventory',
    icon: FileJson,
    what: 'Every target and observation from this survey, with tool versions, exactly as Fieldbook stores them.',
  },
  {
    name: 'evidence.zip',
    title: 'Evidence bundle',
    icon: Archive,
    what: "Every probe's raw output as recorded, with a manifest of sha256 hashes, so anyone can check nothing was changed after the survey.",
  },
]

export function Reports({ scan }: { scan: Scan | null }) {
  if (!scan) return <p className="surface px-6 py-16 text-center">Run a survey first. The reports are built from its results.</p>
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
        <p className="text-[14px]">
          From survey <span className="figure text-fg">{scan.id}</span>, {new Date(scan.started_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}
        </p>
        <Explain title="What is a CBOM?">
          A Cryptography Bill of Materials lists the cryptography a system uses, the way a software bill of materials lists its
          libraries. CycloneDX is the open standard for it, so a CBOM from Fieldbook can be read by other inventory and risk tools.
          Fieldbook only lists what it observed in a handshake; a service it couldn't assess says so instead of appearing clean.
        </Explain>
      </div>
      <ul className="grid gap-4 md:grid-cols-2">
        {EXPORTS.map(({ name, title, icon: Icon, what }) => (
          <li key={name} className="surface flex flex-col px-6 py-5">
            <div className="flex items-center gap-3">
              <Icon aria-hidden size={18} className="text-fg-2" />
              <h2 className="font-serif text-xl font-normal">{title}</h2>
              <span className="figure ml-auto text-xs text-fg-3">{name}</span>
            </div>
            <p className="mt-2 flex-1 text-[14px]">{what}</p>
            <a
              href={url(`/api/scans/${scan.id}/export/${name}`)}
              download={`fieldbook-${scan.id}-${name}`}
              className="mt-4 self-start rounded-[10px] border border-line-strong bg-card px-4 py-1.5 text-sm font-medium text-fg hover:bg-raised"
            >
              Download {title === 'CBOM' ? title : title.toLowerCase()}
            </a>
          </li>
        ))}
      </ul>
    </div>
  )
}

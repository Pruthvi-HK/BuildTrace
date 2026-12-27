import type { SVGProps } from 'react'

const paths = {
  bell: 'M5 17h14l-2-3V9a5 5 0 0 0-10 0v5l-2 3Zm5 3h4',
  layers: 'M12 3 3 8l9 5 9-5-9-5Z M3 12l9 5 9-5 M3 16l9 5 9-5',
  projects: 'M3 7h6l2 2h10v10H3z M3 7V5h6l2 2h8',
  grid: 'M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h6v6h-6z',
  chevron: 'm9 6 6 6-6 6',
  down: 'm6 9 6 6 6-6',
  search: 'M20 20l-4.2-4.2 M18 11a7 7 0 1 1-14 0 7 7 0 0 1 14 0Z',
  sun: 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19m0-14-1.4 1.4M6.4 17.6 5 19 M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0Z',
  moon: 'M20.9 13.4A9 9 0 0 1 10.6 3.1a9 9 0 1 0 10.3 10.3Z',
  archive: 'M4 8v12h16V8 M3 4h18v4H3z M10 12h4',
  pulse: 'M2 12h5l3-6 4 12 3-6h5',
  building: 'M4 21V5h12v16M16 10h4v11M2 21h20M8 9h1m3 0h1M8 13h1m3 0h1M8 17h1m3 0h1',
  book: 'M12 6c-3-2-6-2-9-1v14c3-1 6-1 9 1 3-2 6-2 9-1V5c-3-1-6-1-9 1Zm0 0v14',
  close: 'm6 6 12 12M18 6 6 18',
  info: 'M12 11v5m0-8h.01M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0Z',
  check: 'm5 12 4 4L19 6',
  menu: 'M4 6h16M4 12h16M4 18h16',
  sort: 'M9 6H4m12 6H4m15 6H4M18 4v7m-3-3 3 3 3-3',
  calendar: 'M4 5h16v16H4z M4 9h16 M8 3v4m8-4v4',
  external: 'M8 16 18 6M9 6h9v9',
  lock: 'M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4',
} as const

export type IconName = keyof typeof paths

export function Icon({ name, ...props }: { name: IconName } & SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>
      <path d={paths[name]} />
    </svg>
  )
}

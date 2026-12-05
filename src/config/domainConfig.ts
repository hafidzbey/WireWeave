/**
 * WireWeave — Domain configuration
 *
 * Central, immutable branding & product-domain constants for the WireWeave
 * visual orchestration studio. Imported once in `src/App.tsx` and reused by
 * the breadcrumb bar & node catalog so the brand stays a single source.
 */
export const domainConfig = {
  /** Product / brand name rendered in the top breadcrumb bar. */
  appName: 'WireWeave',

  /** One-line product promise shown in the hero & README. */
  tagline: 'Visual data orchestration & workflow automation studio',

  /** Unique reverse-DNS style domain identifier (routing / analytics scope). */
  domain: 'data-orchestration',

  /** Semantic accent color token consumed by the M3 design system. */
  accent: 'var(--m3-primary)',

  /** Domain feature flags surfaced in the UI & README capability matrix. */
  features: ['Workflow canvas', 'SQL/REST/JS nodes', 'Cron jobs', 'PDF/S3 export'],

  /** M3 radius variants: pill buttons (rounded-full), cards (rounded-2xl). */
  radius: {
    button: '9999px', // rounded-full (pill)
    card: '1rem', // rounded-2xl
  },
} as const;

export type DomainConfig = typeof domainConfig;

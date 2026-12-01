/** The name of a server in a title or a badge: its label, and the named vault of the profile behind it (ADR-0036). */
export const serverName = (label: string, vault: string | null | undefined): string => (vault ? `${label} (${vault})` : label);

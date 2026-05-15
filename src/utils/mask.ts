export function maskSecret(value: string): string {
  if (value.length <= 10) return `${value.slice(0, 2)}***`;
  return `${value.slice(0, 6)}...${value.slice(-4)}`;
}

export function truncate(value: string, max = 180): string {
  return value.length <= max ? value : `${value.slice(0, max)}...`;
}


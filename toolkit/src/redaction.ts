const quotedAssignment = /([A-Za-z0-9_-]*(?:api[_-]?key|client[_-]?secret|access[_-]?token|signing[_-]?secret|password)[A-Za-z0-9_-]*\s*[:=]\s*)(["'])[^"'\r\n]+\2/gi
const unquotedAssignment = /([A-Za-z0-9_-]*(?:api[_-]?key|client[_-]?secret|access[_-]?token|signing[_-]?secret|password)[A-Za-z0-9_-]*\s*[=]\s*)([^\s'";,]{8,})/gi
const commonToken = /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16})\b/g

export function redactText(input: string, secrets: string[] = []): string {
  let output = input
  for (const secret of secrets) {
    if (secret.length >= 8) output = output.split(secret).join('[REDACTED]')
  }
  output = output.replace(quotedAssignment, '$1$2[REDACTED]$2')
  output = output.replace(unquotedAssignment, '$1[REDACTED]')
  output = output.replace(commonToken, '[REDACTED]')
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(output)) return '[PRIVATE KEY MATERIAL REDACTED]'
  return output.trim().slice(0, 320)
}

export function verifyRedaction(artifacts: Array<object | string>, secrets: string[]): void {
  const serialized = artifacts.map((artifact) => typeof artifact === 'string' ? artifact : JSON.stringify(artifact))
  const leaked = secrets.some((secret) => secret.length >= 8 && serialized.some((output) => output.includes(secret)))
  if (leaked) throw new Error('Redaction verification failed. No artifacts were written; review the redaction rules.')
}

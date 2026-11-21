export type HealthState = 'excellent' | 'good' | 'fair' | 'poor'
export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved'
export type EventLevel = 'info' | 'warning' | 'error' | 'critical'

export interface Collector {
  id: string
  hostname: string
  ip: string
  os: string
  region: string
  health: HealthState
  cpu: number
  memory: number
  eventsPerMin: number
  lastSeen: string
  version: string
}

export interface TelemetryEvent {
  id: string
  timestamp: string
  source: string
  type: string
  level: EventLevel
  message: string
}

export interface Incident {
  id: string
  title: string
  severity: Severity
  status: IncidentStatus
  asset: string
  assignee: string
  detected: string
  category: string
}

export const collectors: Collector[] = [
  { id: 'COL-1042', hostname: 'edge-fw-nyc-01', ip: '10.12.4.21', os: 'Ubuntu 24.04', region: 'us-east-1', health: 'excellent', cpu: 18, memory: 42, eventsPerMin: 4210, lastSeen: '12s ago', version: '3.8.2' },
  { id: 'COL-1043', hostname: 'dc-auth-nyc-02', ip: '10.12.6.14', os: 'Windows Server 2022', region: 'us-east-1', health: 'good', cpu: 46, memory: 61, eventsPerMin: 2874, lastSeen: '8s ago', version: '3.8.2' },
  { id: 'COL-1051', hostname: 'k8s-node-sfo-07', ip: '10.40.2.88', os: 'Bottlerocket 1.20', region: 'us-west-2', health: 'excellent', cpu: 22, memory: 38, eventsPerMin: 6120, lastSeen: '4s ago', version: '3.8.2' },
  { id: 'COL-1058', hostname: 'db-pg-fra-03', ip: '10.66.1.9', os: 'RHEL 9.4', region: 'eu-central-1', health: 'fair', cpu: 71, memory: 82, eventsPerMin: 1390, lastSeen: '31s ago', version: '3.7.9' },
  { id: 'COL-1064', hostname: 'mail-gw-lon-01', ip: '10.70.3.41', os: 'Debian 12', region: 'eu-west-2', health: 'good', cpu: 35, memory: 57, eventsPerMin: 980, lastSeen: '15s ago', version: '3.8.1' },
  { id: 'COL-1071', hostname: 'vpn-conc-sgp-02', ip: '10.90.8.12', os: 'Ubuntu 22.04', region: 'ap-southeast-1', health: 'poor', cpu: 94, memory: 91, eventsPerMin: 312, lastSeen: '4m ago', version: '3.6.4' },
  { id: 'COL-1077', hostname: 'web-lb-syd-01', ip: '10.94.1.5', os: 'Amazon Linux 2023', region: 'ap-southeast-2', health: 'excellent', cpu: 14, memory: 33, eventsPerMin: 3540, lastSeen: '6s ago', version: '3.8.2' },
  { id: 'COL-1080', hostname: 'siem-relay-chi-01', ip: '10.18.9.70', os: 'Ubuntu 24.04', region: 'us-central-1', health: 'good', cpu: 52, memory: 64, eventsPerMin: 5210, lastSeen: '10s ago', version: '3.8.2' },
  { id: 'COL-1086', hostname: 'erp-app-tok-04', ip: '10.82.5.33', os: 'Windows Server 2019', region: 'ap-northeast-1', health: 'fair', cpu: 68, memory: 77, eventsPerMin: 742, lastSeen: '48s ago', version: '3.7.9' },
  { id: 'COL-1092', hostname: 'iot-hub-ams-02', ip: '10.72.4.18', os: 'Yocto 4.0', region: 'eu-west-1', health: 'excellent', cpu: 9, memory: 27, eventsPerMin: 1860, lastSeen: '3s ago', version: '3.8.2' },
]

export const kpis = {
  totalCollectors: { value: 1248, delta: 3.2, hint: '32 added this week' },
  healthySystems: { value: 1187, delta: 1.4, hint: '95.1% of fleet' },
  activeIncidents: { value: 17, delta: -12.5, hint: '3 critical, 5 high' },
  eventsReceived: { value: 48_300_000, delta: 8.7, hint: 'Last 24 hours' },
}

export const healthDistribution: { state: HealthState; count: number; description: string }[] = [
  { state: 'excellent', count: 842, description: 'All checks passing, low load' },
  { state: 'good', count: 345, description: 'Minor warnings, operating normally' },
  { state: 'fair', count: 44, description: 'Degraded performance detected' },
  { state: 'poor', count: 17, description: 'Unreachable or failing checks' },
]

function series(base: number, amplitude: number, seed: number, min = 0, max = 100) {
  return Array.from({ length: 24 }, (_, i) => {
    const wave = Math.sin((i + seed) / 3.2) * amplitude + Math.cos((i * seed) / 5) * (amplitude / 2.5)
    return Math.round(Math.min(max, Math.max(min, base + wave)) * 10) / 10
  })
}

const hours = Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`)
const cpu = series(44, 16, 2)
const memory = series(63, 7, 5)
const inbound = series(620, 220, 3, 120, 2000)
const outbound = series(340, 140, 7, 80, 2000)

export const resourceUsage = hours.map((time, i) => ({
  time,
  cpu: cpu[i],
  memory: memory[i],
  inbound: inbound[i],
  outbound: outbound[i],
}))

export const diskUsage = [
  { volume: '/var/log', used: 78 },
  { volume: '/data', used: 64 },
  { volume: '/opt', used: 41 },
  { volume: '/home', used: 29 },
  { volume: '/', used: 52 },
]

export const telemetryEvents: TelemetryEvent[] = [
  { id: 'EVT-90812', timestamp: '2026-11-21 14:32:08', source: 'edge-fw-nyc-01', type: 'Network', level: 'warning', message: 'Port scan detected from 185.220.101.42 (1,024 ports)' },
  { id: 'EVT-90811', timestamp: '2026-11-21 14:31:55', source: 'dc-auth-nyc-02', type: 'Authentication', level: 'error', message: '27 failed logins for svc-backup within 60s' },
  { id: 'EVT-90810', timestamp: '2026-11-21 14:31:41', source: 'k8s-node-sfo-07', type: 'Process', level: 'info', message: 'Container image verified: payments-api:4.12.0' },
  { id: 'EVT-90809', timestamp: '2026-11-21 14:31:20', source: 'vpn-conc-sgp-02', type: 'System', level: 'critical', message: 'Collector heartbeat missed for 240 seconds' },
  { id: 'EVT-90808', timestamp: '2026-11-21 14:30:58', source: 'mail-gw-lon-01', type: 'Email', level: 'warning', message: 'Quarantined attachment with macro payload (invoice_Q4.docm)' },
  { id: 'EVT-90807', timestamp: '2026-11-21 14:30:33', source: 'db-pg-fra-03', type: 'Database', level: 'warning', message: 'Unusual bulk SELECT on customers table (412k rows)' },
  { id: 'EVT-90806', timestamp: '2026-11-21 14:30:12', source: 'web-lb-syd-01', type: 'Network', level: 'info', message: 'TLS certificate renewed for api.algosafe.io' },
  { id: 'EVT-90805', timestamp: '2026-11-21 14:29:47', source: 'siem-relay-chi-01', type: 'System', level: 'info', message: 'Log pipeline throughput normalized (5.2k evt/min)' },
  { id: 'EVT-90804', timestamp: '2026-11-21 14:29:15', source: 'erp-app-tok-04', type: 'File Integrity', level: 'error', message: 'Unexpected modification of C:\\Windows\\System32\\drivers\\etc\\hosts' },
  { id: 'EVT-90803', timestamp: '2026-11-21 14:28:52', source: 'iot-hub-ams-02', type: 'Network', level: 'info', message: 'New device enrolled: sensor-ams-2291' },
  { id: 'EVT-90802', timestamp: '2026-11-21 14:28:30', source: 'dc-auth-nyc-02', type: 'Authentication', level: 'warning', message: 'MFA push fatigue pattern for user j.martinez' },
  { id: 'EVT-90801', timestamp: '2026-11-21 14:28:01', source: 'k8s-node-sfo-07', type: 'Process', level: 'error', message: 'Privileged container spawned outside allowlist' },
]

export const incidents: Incident[] = [
  { id: 'INC-2291', title: 'Credential stuffing against SSO portal', severity: 'critical', status: 'investigating', asset: 'dc-auth-nyc-02', assignee: 'R. Okafor', detected: '14 min ago', category: 'Identity' },
  { id: 'INC-2290', title: 'Ransomware precursor behavior on ERP host', severity: 'critical', status: 'contained', asset: 'erp-app-tok-04', assignee: 'L. Chen', detected: '42 min ago', category: 'Malware' },
  { id: 'INC-2289', title: 'Data exfiltration attempt over DNS tunnel', severity: 'high', status: 'open', asset: 'db-pg-fra-03', assignee: 'Unassigned', detected: '1 h ago', category: 'Exfiltration' },
  { id: 'INC-2288', title: 'Privileged container launched in production', severity: 'high', status: 'investigating', asset: 'k8s-node-sfo-07', assignee: 'M. Ruiz', detected: '2 h ago', category: 'Cloud' },
  { id: 'INC-2287', title: 'Phishing campaign targeting finance team', severity: 'medium', status: 'contained', asset: 'mail-gw-lon-01', assignee: 'A. Novak', detected: '3 h ago', category: 'Email' },
  { id: 'INC-2286', title: 'VPN concentrator collector offline', severity: 'medium', status: 'open', asset: 'vpn-conc-sgp-02', assignee: 'S. Patel', detected: '4 h ago', category: 'Availability' },
  { id: 'INC-2285', title: 'Outdated agent version on 12 endpoints', severity: 'low', status: 'open', asset: 'Fleet', assignee: 'D. Kim', detected: '6 h ago', category: 'Hygiene' },
  { id: 'INC-2284', title: 'External port scan from Tor exit node', severity: 'low', status: 'resolved', asset: 'edge-fw-nyc-01', assignee: 'R. Okafor', detected: '9 h ago', category: 'Network' },
]

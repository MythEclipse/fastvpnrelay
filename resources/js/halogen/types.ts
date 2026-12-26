export type UsagePeriod = 'today' | '24h' | '7d' | '30d' | 'all';

export interface UsageTotals {
    totalRequests: number;
    allowedRequests: number;
    deniedRequests: number;
    bytesIn: number;
    bytesOut: number;
    totalBytes: number;
    activeConnections: number;
    liveRequests: number;
    deniedAuth: number;
    deniedRate: number;
    deniedPolicy: number;
    upstreamErrors: number;
    activeKeys: number;
    publicNoAuth: boolean;
    publicBandwidthBps: number;
}

export interface UsageTrends {
    requests: number[];
    bytesIn: number[];
    bytesOut: number[];
    allowed: number[];
    denied: number[];
}

export interface UsageSeriesPoint {
    label: string;
    requests: number;
    allowed: number;
    denied: number;
    bytesIn: number;
    bytesOut: number;
    totalBytes: number;
}

export interface KeyUsageRow {
    keyName: string;
    requests: number;
    allowed: number;
    denied: number;
    bytesIn: number;
    bytesOut: number;
    totalBytes: number;
    lastUsed: string;
}

export interface HostUsageRow {
    host: string;
    requests: number;
    allowed: number;
    denied: number;
    bytesIn: number;
    bytesOut: number;
    totalBytes: number;
    lastUsed: string;
}

export interface ErrorBreakdownRow {
    reason: string;
    count: number;
}

export interface RecentRequestRow {
    id: number;
    keyName: string;
    method: string;
    host: string;
    port: number;
    allowed: boolean;
    reason: string | null;
    bytesIn: number;
    bytesOut: number;
    createdAt: string;
}

export interface WatchdogStatus {
    ok?: boolean;
    ip?: string;
    exit_ip?: string;
    country?: string;
    status?: string;
    [key: string]: unknown;
}

export interface UsageStatsPayload {
    period: UsagePeriod;
    totals: UsageTotals;
    trends: UsageTrends;
    series: UsageSeriesPoint[];
    heatTimestamps: string[];
    byKey: KeyUsageRow[];
    byHost: HostUsageRow[];
    errorBreakdown: ErrorBreakdownRow[];
    recentRequests: RecentRequestRow[];
    watchdog: WatchdogStatus | null;
}

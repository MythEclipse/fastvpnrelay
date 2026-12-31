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
    cooldownSecs?: number;
    autoRotate?: boolean;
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

export interface WatchdogRotationEntry {
    ts: string;
    reason?: string;
    old_profile?: string;
    new_profile?: string;
    old_ip?: string;
    new_ip?: string;
}

export interface RegionLatencyEntry {
    region: string;
    profile: string;
    latency_ms: number | null;
    reachable: boolean;
}

export interface RegionSubLocation {
    location: string;
    is_virtual: boolean;
    best_profile: string;
    best_transport: string | null;
    latency_ms: number | null;
    reachable: boolean;
    tcp_profile: string | null;
    tcp_latency_ms: number | null;
    udp_profile: string | null;
    udp_latency_ms: number | null;
}

export interface RegionGroup {
    region: string;
    best_profile: string;
    best_location: string;
    best_transport: string | null;
    latency_ms: number | null;
    reachable: boolean;
    sub_count: number;
    profile_count: number;
    has_tcp: boolean;
    has_udp: boolean;
    all_virtual: boolean;
    locations: RegionSubLocation[];
}

export interface WarmStandbyEntry {
    profile: string;
    region: string | null;
    location?: string;
    transport?: string | null;
    exit_ip: string | null;
    local_ip: string;
    alive: boolean;
}

export interface WatchdogStatus {
    ok?: boolean;
    profile?: string;
    active_region?: string | null;
    active_location?: string | null;
    active_transport?: string | null;
    ip?: string;
    exit_ip?: string;
    host_ip?: string;
    country?: string;
    healthy?: boolean;
    rotating?: boolean;
    profiles_available?: number;
    regions_available?: number;
    available_regions?: string[];
    regions?: RegionGroup[];
    warm_pool_target?: number;
    active_regions_count?: number;
    warm_standbys?: WarmStandbyEntry[];
    last_rotate_at?: number;
    proxy_failures?: number;
    prefer_fastest?: boolean;
    latency_ms?: number | null;
    fastest_region?: string | null;
    fastest_profile?: string | null;
    latency_checked_at?: number | null;
    region_latencies?: RegionLatencyEntry[];
    rotations?: WatchdogRotationEntry[];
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

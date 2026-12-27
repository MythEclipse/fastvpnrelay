export function formatBytes(bytes: number): string {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let value = bytes;
    let idx = 0;
    while (value >= 1024 && idx < units.length - 1) {
        value /= 1024;
        idx += 1;
    }
    const decimals = idx === 0 ? 0 : value >= 100 ? 0 : value >= 10 ? 1 : 2;
    return `${value.toFixed(decimals)} ${units[idx]}`;
}

export function formatCount(value: number): string {
    if (!Number.isFinite(value) || value <= 0) return '0';
    if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
    if (value >= 1_000) return `${(value / 1_000).toFixed(1)}K`;
    return Math.round(value).toString();
}

export function formatTimeAgo(timestamp: string, nowMs: number = Date.now()): string {
    const ms = new Date(timestamp).getTime();
    if (!Number.isFinite(ms)) return '—';
    const diff = Math.max(0, Math.floor((nowMs - ms) / 1000));
    if (diff < 60) return `${diff}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
}

export function bucketTimestampsByDowHour(timestamps: string[]): {
    grid: number[][];
    max: number;
    total: number;
} {
    const grid = Array.from({ length: 7 }, () => Array<number>(24).fill(0));
    let max = 0;
    let total = 0;

    for (const raw of timestamps) {
        const d = new Date(raw);
        if (Number.isNaN(d.getTime())) continue;
        // Convert JS Sun=0..Sat=6 to Mon=0..Sun=6.
        const dow = (d.getDay() + 6) % 7;
        const hour = d.getHours();
        const next = grid[dow][hour] + 1;
        grid[dow][hour] = next;
        if (next > max) max = next;
        total += 1;
    }

    return { grid, max, total };
}

export function getCsrfToken(): string | null {
    if (typeof document === 'undefined') return null;
    const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : null;
}

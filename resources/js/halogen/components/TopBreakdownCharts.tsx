import type { HostUsageRow, KeyUsageRow } from '../types';
import { formatBytes, formatCount } from '../utils/format';

interface TopBreakdownChartsProps {
    byKey: KeyUsageRow[];
    byHost: HostUsageRow[];
}

export function TopBreakdownCharts({ byKey, byHost }: TopBreakdownChartsProps) {
    const topKeys = byKey.slice(0, 8);
    const maxKeyBytes = topKeys.reduce((m, r) => Math.max(m, r.totalBytes), 0);

    const topHosts = byHost.slice(0, 8);
    const maxHostBytes = topHosts.reduce((m, r) => Math.max(m, r.totalBytes), 0);

    return (
        <div className="grid min-w-0 grid-cols-1 gap-3 lg:grid-cols-2">
            <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                    Traffic by API Key
                </span>
                {topKeys.length === 0 ? (
                    <p className="py-8 text-center text-xs text-text-muted">No API key usage recorded yet.</p>
                ) : (
                    <div className="flex flex-col gap-2.5">
                        {topKeys.map((row) => {
                            const pct = maxKeyBytes > 0 ? Math.max(3, (row.totalBytes / maxKeyBytes) * 100) : 0;
                            const isPublic = row.keyName === 'public';
                            return (
                                <div key={row.keyName} className="flex flex-col gap-1">
                                    <div className="flex items-center justify-between gap-2 text-xs">
                                        <span className="flex min-w-0 items-center gap-2 font-mono">
                                            <span
                                                className={`inline-block size-2 shrink-0 rounded-full ${
                                                    isPublic ? 'bg-warning' : 'bg-primary'
                                                }`}
                                            />
                                            <span className="truncate font-medium text-text-main">{row.keyName}</span>
                                        </span>
                                        <span className="shrink-0 font-mono text-[11px] text-text-muted">
                                            {formatBytes(row.totalBytes)} · {formatCount(row.requests)} req
                                        </span>
                                    </div>
                                    <div className="h-2 w-full overflow-hidden rounded-full bg-surface-2">
                                        <div
                                            className={`h-full rounded-full ${isPublic ? 'bg-warning' : 'bg-primary'}`}
                                            style={{ width: `${pct}%` }}
                                        />
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                )}
            </div>

            <div className="flex min-w-0 flex-col gap-3 rounded-[14px] border border-border-subtle bg-surface p-4">
                <span className="text-xs font-semibold tracking-wider text-text-muted uppercase">
                    Top Destination Hosts
                </span>
                {topHosts.length === 0 ? (
                    <p className="py-8 text-center text-xs text-text-muted">No destination host traffic yet.</p>
                ) : (
                    <div className="flex flex-col gap-2.5">
                        {topHosts.map((row) => {
                            const pct = maxHostBytes > 0 ? Math.max(3, (row.totalBytes / maxHostBytes) * 100) : 0;
                            return (
                                <div key={row.host} className="flex flex-col gap-1">
                                    <div className="flex items-center justify-between gap-2 text-xs">
                                        <span
                                            className="truncate font-mono font-medium text-text-main"
                                            title={row.host}
                                        >
                                            {row.host}
                                        </span>
                                        <span className="shrink-0 font-mono text-[11px] text-text-muted">
                                            {formatBytes(row.totalBytes)} · {formatCount(row.requests)} req
                                        </span>
                                    </div>
                                    <div className="h-2 w-full overflow-hidden rounded-full bg-surface-2">
                                        <div className="h-full rounded-full bg-info" style={{ width: `${pct}%` }} />
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                )}
            </div>
        </div>
    );
}
